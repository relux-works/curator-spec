"""Curator draft.15. Public SealLink handoff data and independently authored consumer outcomes."""
from __future__ import annotations

import base64
import copy
import hashlib

from _pqc_kats import DRAFT15_CONTEXTS, DRAFT15_EVIDENCE, DRAFT15_RECEIPTS, DRAFT15_RECOVERY, DRAFT15_WIRE
from _vector_expectations import jcs

SIGNER = "custody-signer-v1"
ARTIFACT = "seallink-artifact-v1"
AUTHORITY = "seallink-authority-v1"
BROKER = "service-broker-v1"
RULES = {SIGNER: ["PR-CUST-004"], ARTIFACT: ["PR-SLNK-004"], AUTHORITY: ["PR-SLNK-008"],
         BROKER: ["PR-SBRK-003", "PR-SLNK-008"]}
A, B, C, D = (ch * 64 for ch in "abcd")
WIRE = "WIRE_MEMBER"
DENY = "DELEGATION_VERIFICATION_FAILED"
UNAVAILABLE = "TRUST_VERIFICATION_UNAVAILABLE"
POLICY = "ARTIFACT_POLICY_DENIED"
INVALID = "TICKET_PROOF_INVALID"
PERMANENT = "TRUST_REVOKED_PERMANENT"
COMPROMISED = "TRUST_LOG_COMPROMISED"
DISABLED = "MODULE_UNSUPPORTED"
NO_MODULE = {"reason": "module_disabled"}
CUSTODY = "CUSTODY_CALLER_UNAUTHORIZED"
MISMATCH = {"reason": "signer_profile_role_mismatch"}
DIRECT = "seallink_direct_release"
LOG = "seallink_transparency"
TARGET = "3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105"
TREE = {"scheme": "works.relux.curator/dir-tree-sha256",
        "digest": "82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d"}
CTX = dict(authenticated=True, provider_id="sl-ver", operation_id="a" * 32, request_digest="sha256:" + B)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _bound(doc):
    doc.setdefault("binding", {})["request_digest"] = "sha256:" + _sha(jcs({"operation": doc["operation"], "payload": doc["payload"]}))
    return doc


class Cases:
    def __init__(self, build, earlier):
        self.build = build
        self.prior = {c["case_id"]: c["inputs"] for c in earlier}
        self.cases = []

    def get(self, key):
        return copy.deepcopy(self.prior[key])

    def add(self, name, desc, inputs, *, module, runner="wire_validate", control=None,
            code=None, outputs=None, verdict=None):
        cid = "d14b-" + name
        assert cid not in self.prior
        if runner == "wire_validate" and "enabled_modules" not in inputs:
            inputs = dict(inputs, enabled_modules=["core", module])
        if code:
            assert control in self.prior
        expected = {"verdict": verdict or ("refuse" if code else "admit"), "refusal_code": code}
        if outputs is not None:
            expected["outputs"] = outputs
        row = self.build(cid, runner, desc, copy.deepcopy(inputs), expected, module=module,
                         rule_ids=RULES[module], positive_control_id=control if code else None)
        self.prior[cid] = row["inputs"]
        self.cases.append(row)
        return cid


def _signer(c):
    def verify(name, desc, env, ok=None, code=None, out=None, **opts):
        return c.add("p2-" + name, desc, dict(op="seallink_envelope_v2", envelope=env, **opts),
                     module=SIGNER, runner="trust_proof_gate", control=ok, code=code, outputs=out)

    # The exact producer bytes and three independent digest domains are all binding.
    controls = {}
    for key, golden in DRAFT15_WIRE.items():
        env = golden["envelope"]
        out = {k: golden[k] for k in ("object_id", "content_addr", "signing_digest_hex")}
        out.update(role_policy_sha256=_sha(jcs(env["policy"])), profile="seallink_v2",
                   ctx_hex=("seallink-v2:" + env["policy"]["alg"]).encode().hex())
        controls[key] = verify(key.lower().replace("+", "-plus-"), "Verify the signed SealLink v2 control " + key,
                               env, out=out)
    for key, (original, sig) in DRAFT15_CONTEXTS.items():
        env = copy.deepcopy(DRAFT15_WIRE[original]["envelope"])
        env["sigs"][0]["sig"] = sig
        verify(key.lower(), "A different signature context cannot verify as SealLink v2", env,
               controls[original], "CRYPTO_SIGNATURE_INVALID")
    # A legitimate signature must also fail in the Curator registry domain.
    for alg in ("ml-dsa-65", "slh-dsa-sha2-192s"):
        g = DRAFT15_WIRE["B-" + alg + "-grant"]
        sig = g["envelope"]
        data = dict(alg=alg, min_suite="pqc-only", domain_prefix="seallink-v2", pubkey=sig["policy"]["pks"][0],
                    sig=sig["sigs"][0]["sig"], digest_hex=g["signing_digest_hex"])
        good = c.add("p2-context-" + alg, "Check the raw structured digest with the v2 context",
                     data, module=SIGNER, runner="crypto_policy")
        c.add("p2-curator-context-" + alg, "A valid external signature does not authorize a Curator object",
              dict(data, domain_prefix="curator-v2"), module=SIGNER, runner="crypto_policy",
              control=good, code="CRYPTO_SIGNATURE_INVALID")
    for alg in ("p256", "ed25519"):
        legacy = "sec-d6-legacy-" + alg + "-real-kat-admit"
        c.add("p2-legacy-context-" + alg, "A valid classical signature cannot gain v2 authority by relabeling",
              dict(c.get(legacy), domain_prefix="seallink-v2"), module=SIGNER, runner="crypto_policy",
              control="d14b-p2-context-ml-dsa-65", code="CRYPTO_SIGNATURE_INVALID")
    name = "B-ml-dsa-65-grant"
    control = controls[name]
    threshold = DRAFT15_WIRE[name]["envelope"]
    policy, sig = threshold["policy"], threshold["sigs"][0]
    # The same key and signature still commit a particular policy encoding.
    # Changing only the indexed key list must not relabel the signer.
    single = DRAFT15_WIRE["B-ml-dsa-65-invocation"]["envelope"]
    keyed = single["policy"]
    verify("policy-reencoded", "A single-key policy and one-of-one list are distinct commitments",
           dict(single, policy=dict(alg=keyed["alg"], m=1, pks=[keyed["pk"]])),
           controls["B-ml-dsa-65-invocation"], "CRYPTO_SIGNATURE_INVALID")
    verify("role-reencoded", "Role-issued records bind the exact authorizing policy",
           dict(threshold, policy=dict(alg=policy["alg"], pk=policy["pks"][0])),
           control, "CRYPTO_SIGNATURE_INVALID")
    for family in ("controller-genesis", "credential-break", "receipt"):
        key = "B-ml-dsa-65-" + family
        env = DRAFT15_WIRE[key]["envelope"]
        key_spec = dict(alg=env["policy"]["alg"], pk=env["policy"]["pks"][0])
        verify(family + "-policy", "Reject a substituted " + family + " authorizing policy",
               dict(env, policy=key_spec), controls[key], "CRYPTO_SIGNATURE_INVALID")
    key = "B-ml-dsa-65-controller-genesis"
    genesis = DRAFT15_WIRE[key]["envelope"]
    verify("controller-epoch", "A first controller must start at epoch one",
           dict(genesis, payload=dict(genesis["payload"], controller_epoch=2)),
           controls[key], "WIRE_NUMBER")
    verify("disabled", "An absent signer profile has no fallback", threshold, control, DISABLED, NO_MODULE,
           enabled_modules=["core"])
    for slug, changes, code in [
        ("extra", {"extra": 1}, WIRE), ("empty", {"sigs": []}, "CRYPTO_SIGNATURE_INVALID"),
        ("not-array", {"sigs": {}}, WIRE), ("signature-shape", {"sigs": [dict(sig, extra=1)]}, WIRE),
        ("index-equal-count", {"sigs": [dict(sig, i=1)]}, WIRE),
        ("index-past-count", {"sigs": [dict(sig, i=2)]}, WIRE),
        ("index-boolean", {"sigs": [dict(sig, i=False)]}, WIRE),
        ("duplicate-index", {"sigs": [sig, sig]}, WIRE),
        ("bad-signature", {"sigs": [dict(sig, sig="bad=")]}, "CRYPTO_SIGNATURE_INVALID"),
        ("unknown-policy", {"policy": dict(policy, alg="bip340")}, "CRYPTO_ALG_UNSUPPORTED"),
        ("wrong-algorithm", {"policy": dict(policy, alg="slh-dsa-sha2-192s")}, "CRYPTO_KEY_INVALID"),
        ("policy-mixed", {"policy": dict(policy, pk=policy["pks"][0])}, WIRE),
        ("policy-array", {"policy": dict(policy, pks="invalid")}, WIRE),
        ("threshold-bool", {"policy": dict(policy, m=True)}, WIRE),
        ("zero-threshold", {"policy": dict(policy, m=0)}, "CRYPTO_KEY_INVALID"),
        ("excess-threshold", {"policy": dict(policy, m=2)}, "CRYPTO_KEY_INVALID"),
        ("reused-key", {"policy": dict(policy, pks=policy["pks"] * 2)}, "CRYPTO_KEY_INVALID"),
        ("malformed-pk", {"policy": dict(policy, pks=["!"])}, "CRYPTO_KEY_INVALID"),
        ("key-length", {"policy": dict(policy, pks=["AQ"])}, "CRYPTO_KEY_INVALID"),
        ("disallowed-tag", {"payload": {"type": "seallink-grant/1"}}, "WIRE_TYPE"),
        ("open-payload", {"payload": dict(threshold["payload"], extra=True)}, WIRE),
    ]:
        verify(slug, "Enforce closed policy, payload and indexed signatures (" + slug + ")",
               dict(threshold, **changes), control, code)
    upper = DRAFT15_WIRE["C-ml-dsa-65-16-of-16"]["envelope"]
    verify("below-quorum", "Fifteen distinct valid signatures cannot satisfy a sixteen-key threshold",
           dict(upper, sigs=upper["sigs"][:-1]), control, "CRYPTO_SIGNATURE_INVALID")
    verify("key-limit", "An oversized key inventory is invalid before counting signatures",
           dict(threshold, policy=dict(policy, pks=upper["policy"]["pks"] + policy["pks"])),
           control, "CRYPTO_KEY_INVALID")

    # Both raw preimages and structured key, caller and policy gates are exercised.
    def custody(slug, desc, data, code=None, outputs=None, ok=None):
        return c.add("p2-" + slug, desc, data, module=SIGNER, runner="profile_gate", code=code,
                     outputs=outputs, control=ok)

    for alg in ("ml-dsa-65", "slh-dsa-sha2-192s"):
        golden = DRAFT15_WIRE["B-" + alg + "-invocation"]
        body = golden["envelope"]["payload"]
        req = dict(op="custody_signer", action="sign", request_profile="seallink_v2", request_key_role="invocation",
                   request_object_type=body["type"], request_algorithm=alg, key_profile="seallink_v2",
                   key_role="invocation", key_algorithm=alg, domain_separator="seallink-v2",
                   preimage_mode="h_tag512_64", caller_policy_authorized=True, caller_signature_valid=True,
                   caller_peer_cred_matches=True, caller_debugged_or_unhardened=False, jcs_payload_b64=_b64(jcs(body)))
        out = dict(sign_admitted=True, profile="seallink_v2", preimage_digest=golden["signing_digest_hex"],
                   preimage_bytes=64, alg=alg, signing_digest_hex=golden["signing_digest_hex"], ctx_hex=golden["ctx_hex"])
        ok = custody("sign-" + alg, "The authorized caller obtains only the prescribed preimage and context", req, outputs=out)
        custody("implicit-" + alg, "Omitting redundant tags still selects the exact signed domain",
                {k: v for k, v in req.items() if k not in ("preimage_mode", "domain_separator")}, outputs=out)
        if alg != "ml-dsa-65":
            continue
        for slug, edit in [
            *((a, {"request_algorithm": a, "key_algorithm": a}) for a in
              ("bip340", "p256", "ed25519", "ssh-ed25519", "fido2-es256", "fido2-eddsa", "ml-dsa-44")),
            ("role", {"request_key_role": "receipt", "key_role": "receipt"}),
            ("v1-key", {"key_profile": "seallink_v1"}), ("domain", {"domain_separator": "curator-v2"}),
            ("legacy", {"domain_separator": "seallink-v1"}), ("git", {"domain_separator": "git"}),
            ("preimage", {"preimage_mode": "h_tag_32"}), ("guardian", {"preimage_mode": "guardian_slot_bound"}),
            ("sshsig", {"preimage_mode": "git_sshsig"}),
            ("foreign", {"request_object_type": "seallink-grant/1",
                         "jcs_payload_b64": _b64(jcs({"type": "seallink-grant/1"}))}),
        ]:
            custody("deny-" + slug, "The signer refuses cross-profile or unauthorized key use (" + slug + ")",
                    dict(req, **edit), CUSTODY, MISMATCH, ok)
        for slug, edit, code, detail in [
            ("module-off", {"enabled_modules": ["core"]}, DISABLED, NO_MODULE),
            ("raw", {"raw_hash_sign_attempted": True}, WIRE, None),
            ("garbage", {"jcs_payload_b64": "!"}, WIRE, None),
            ("type-confusion", {"request_object_type": "seallink-grant/2"}, WIRE, None),
            ("missing-fields", {"jcs_payload_b64": _b64(jcs({"type": body["type"]}))}, WIRE, None),
            ("whitespace", {"jcs_payload_b64": _b64(b" " + jcs(body))}, "WIRE_NOT_CANONICAL", None),
            ("denied", {"caller_policy_authorized": False}, CUSTODY, {"reason": "signer_policy_unauthorized"}),
            ("signature", {"caller_signature_valid": False}, CUSTODY, {"reason": "caller_signature_invalid"}),
            ("debugged", {"caller_debugged_or_unhardened": True}, CUSTODY, {"reason": "caller_debugged_or_unhardened"}),
            ("peer", {"caller_peer_cred_matches": False}, CUSTODY, {"reason": "caller_peer_cred_mismatch"}),
        ]:
            custody("caller-" + slug, "Reject invalid signing prerequisites (" + slug + ")",
                    dict(req, **edit), code, detail, ok)

        frame = c.get("d13-wire-cs-sign-seallink-bip340-req-admit")
        doc = frame["doc"]
        doc["payload"].update(profile="seallink_v2", algorithm=alg, object_type=body["type"],
                              key_role="invocation", preimage_mode="h_tag512_64", domain_separator="seallink-v2",
                              jcs_payload_b64=req["jcs_payload_b64"])
        _bound(doc)
        good = c.add("p2-sign-request", "The live v2 custody request parses and binds its structured payload",
                     frame, module=SIGNER)
        c.add("p2-sign-disabled", "Disabled custody is resolved before touching a key",
              dict(frame, enabled_modules=["core"]), module=SIGNER, control=good, code=DISABLED, outputs=NO_MODULE)
        for field, value in [("algorithm", "bip340"), ("domain_separator", "seallink-v1"),
                             ("preimage_mode", "h_tag_32"), ("object_type", "seallink-grant/1"),
                             ("jcs_payload_b64", "!")]:
            bad = copy.deepcopy(doc)
            bad["payload"][field] = value
            c.add("p2-wire-" + field.replace("_", "-"), "Schema and typed payload deny an invalid " + field,
                  dict(frame, doc=_bound(bad)), module=SIGNER, control=good, code=WIRE)
        response = {k: doc[k] for k in ("type", "role", "provider_id", "operation", "operation_id", "binding")}
        response.update(direction="response", verdict="refuse", refusal_code=CUSTODY,
                        reason="signer_profile_role_mismatch", payload={})
        c.add("p2-refusal-response", "An unauthorized caller receives no signature",
              dict(frame, doc=response), module=SIGNER)
    for mode in ("list-keys", "get-pubkey"):
        wire = c.get("d13-wire-cs-" + mode + "-req-admit")
        wire["doc"]["payload"]["profile"] = "seallink_v2"
        if mode == "list-keys":
            wire["doc"]["payload"]["key_role"] = "invocation"
        _bound(wire["doc"])
        c.add("p2-" + mode, "The active profile supports " + mode, wire, module=SIGNER)
        # Inventory and public-key replies cannot advertise a classical
        # signing handle under an otherwise valid v2 profile.
        reply = c.get("d13-wire-cs-" + mode + "-resp-admit")
        reply["doc"]["binding"] = wire["doc"]["binding"]
        data = reply["doc"]["payload"]
        key = data["keys"][0] if mode == "list-keys" else data
        key.update(profile="seallink_v2", key_role="invocation", algorithm="ml-dsa-65")
        if mode == "list-keys":
            key["allowed_object_types"] = ["seallink-invocation/2"]
        else:
            key.update(pubkey=keyed["pk"], pubkey_encoding="base64url")
        valid = c.add("p2-" + mode + "-response", "Return the v2 public signing identity", reply, module=SIGNER)
        key["algorithm"] = "ed25519"
        c.add("p2-" + mode + "-wrong-alg", "Reject an incompatible v2 key inventory entry", reply,
              module=SIGNER, control=valid, code=WIRE)


def build_draft15_cases(build, earlier):
    cases = Cases(build, earlier)
    _signer(cases)
    _authority(cases)
    _invocations(cases)
    _artifact_wire(cases)
    _artifact(cases)
    _edges(cases)
    return cases.cases


def _authority(c):
    def add(slug, desc, data, ok=None, code=None, out=None):
        if code:
            out = {"writes": 0, **(out or {})}
        return c.add(slug, desc, dict(data, op="seallink_interop"), module=AUTHORITY, runner="profile_gate",
                     control=ok, code=code, outputs=out)

    # P1. The exact byte budget includes owner-defined top-level data.
    nested = {"link": {"v": 2, "c": "r", "ctrl": A}, "m": {"h": B, "s": 1}}
    name = dict(action="v2_name_resolve", name_value=nested)
    opened = dict(controller_id=A, manifest_sha256=B, sequence=1, writes=0)
    resolved = add("p1-nested", "Resolve the nested v2 controller and manifest", name, out=opened)
    full = dict(nested, extra="")
    full["extra"] = "x" * (520 - len(jcs(full)))
    assert len(jcs(full)) == 520
    add("p1-exact", "A 520-byte name including unrelated owner data fits", dict(name, name_value=full), out=opened)
    # Owner data contributes no authority, but the whole document must
    # still be Restricted JCS. Check both parsed and original UTF-8 input.
    annotated = dict(nested, note={"items": ["café", 0, True]})
    canonical = jcs(annotated).decode()
    raw_ok = add("p1-raw-owner", "Accept canonical UTF-8 with a nested owner annotation",
                 dict(name, name_value=canonical), out=opened)
    for slug, value, error in [
        ("nul", dict(nested, note="hi\x00there"), "WIRE_STRING"),
        ("lf", dict(nested, note="hi\nthere"), "WIRE_STRING"),
        ("nested", dict(nested, note={"items": ["hi\x7fthere"]}), "WIRE_STRING"),
        ("key", dict(nested, note={"é": 1}), "WIRE_STRING"),
        ("raw-control", canonical.replace("café", "a\\u0000b"), "WIRE_STRING"),
        ("raw-space", " " + canonical, "WIRE_NOT_CANONICAL"),
        ("raw-escape", canonical.replace("é", "\\u00e9"), "WIRE_NOT_CANONICAL"),
    ]:
        add("p1-owner-" + slug, "Validate the complete owner annotation (" + slug + ")",
            dict(name, name_value=value), raw_ok, error)
    for slug, value, error in [
        ("oversize", dict(full, extra=full["extra"] + "x"), "WIRE_SIZE"),
        ("v1", dict(v=1, c="r", ctrl=A, m=nested["m"]), WIRE),
        ("wrong-link", dict(nested, link=dict(nested["link"], v=1)), WIRE),
        ("boolean-version", dict(nested, link=dict(nested["link"], v=True)), WIRE),
        ("empty-manifest", dict(nested, m={}), WIRE),
        ("alias", dict(nested, Link={}), "WIRE_DUPLICATE"),
        ("fold", jcs(dict(nested, **{"lin\u212a": {}})).decode(), "WIRE_DUPLICATE"),
        ("ligature", jcs(dict(nested, **{"no\ufb05r": {}})).decode(), "WIRE_DUPLICATE"),
        ("duplicate", '{"m":{},"m":{}}', "WIRE_DUPLICATE"),
        ("non-object", "[]", WIRE),
        ("fraction", '{"m":{"s":1.5}}', "WIRE_NUMBER"),
        ("minus-zero", '{"m":{"s":-0}}', "WIRE_NUMBER"),
        ("integer-at-width", '{"m":{"s":10000000000000000000}}', WIRE),
        ("integer-width", '{"m":{"s":100000000000000000000}}', "WIRE_NUMBER"),
        ("bad-hash-end", dict(nested, link=dict(nested["link"], ctrl=A + "\n")), WIRE),
    ]:
        add("p1-" + slug, "Reject invalid or aliased name data (" + slug + ")",
            dict(name, name_value=value), resolved, error)
    add("p1-disabled", "No authority access without module opt-in", dict(name, enabled_modules=["core"]),
        resolved, DISABLED, NO_MODULE)

    # F5. The local two-member binding survives renewal and planned policy
    # rotation. The three-member executor reference never loses its policy.
    caller = dict(actor_id=A, controller_epoch=1)
    current = dict(caller, role_policy_sha256=B)
    affiliation = dict(org_actor_id=C, org_controller_epoch=2, member_entry_id=B,
                       reciprocal_statement_id=D, required_roles=["review", "invoke"])
    binding = dict(caller, org_actor_id=C, org_controller_epoch=2, active=True, roles=["review", "invoke"])
    member = dict(binding, member_entry_id=B)
    reciprocal = dict(binding, reciprocal_statement_id=D)
    continuity = dict(action="v2_continuity_eval", caller_actor=caller, current_ref=current, role="invocation",
                      proof_verified=True)
    live = dict(continuity, affiliation_ref=affiliation, member=member, reciprocal=reciprocal)
    bound = {"caller_actor": caller, "writes": 0}
    cont = add("f5-renew", "Rolling lease renewal retains actor continuity", continuity, out=bound)
    add("f5-row4", "A planned policy rotation within the epoch preserves the binding",
        dict(continuity, current_ref=dict(current, role_policy_sha256=D)), out=bound)
    add("f5-bilateral", "Both current statements cover every required role", live, out=bound)
    broken = dict(actor_id=A, closure_kind="role_broken", role="invocation", broken_policy_sha256=B,
                  cutoff_height=99, confirmation_height=101, break_id=C)
    add("f5-unrelated-role", "A scoped break leaves other roles usable in the same epoch",
        dict(continuity, role="release", controller_closures=[broken]), out=bound)
    add("f5-other-actor", "A closure on a different actor cannot change this binding",
        dict(continuity, controller_closures=[dict(broken, actor_id=B)]), out=bound)
    add("f5-other-policy", "A scoped break is pinned to the broken policy",
        dict(continuity, current_ref=dict(current, role_policy_sha256=C), controller_closures=[broken]), out=bound)
    for slug, change in [("local-ref", dict(caller_actor=current)), ("executor-ref", dict(current_ref=caller)),
                         ("empty-roles", dict(affiliation_ref=dict(affiliation, required_roles=[])))]:
        add("f5-" + slug, "Enforce distinct binding and affiliation shapes (" + slug + ")",
            dict(live, **change), cont, WIRE)
    for slug, change, reason in [
        ("row7a", dict(current_ref=dict(current, controller_epoch=2)), "epoch_changed_reauth_required"),
        ("row7b", dict(controller_closures=[dict(broken, closure_kind="epoch_superseded")]), "epoch_changed_reauth_required"),
        ("row8", dict(controller_closures=[dict(broken, closure_kind="retired")]), "epoch_changed_reauth_required"),
        ("actor", dict(current_ref=dict(current, actor_id=D)), "epoch_changed_reauth_required"),
        ("break", dict(controller_closures=[broken]), "scoped_role_broken"),
        ("break-and-gap", dict(controller_closures=[broken], proof_verified=False), "scoped_role_broken"),
        ("member-revoked", dict(member=dict(member, active=False)), "affiliation_revoked_or_invalid"),
        ("member-replaced", dict(member=dict(member, member_entry_id=A)), "affiliation_revoked_or_invalid"),
        ("reciprocal-revoked", dict(reciprocal=dict(reciprocal, active=False)), "affiliation_revoked_or_invalid"),
        ("reciprocal-replaced", dict(reciprocal=dict(reciprocal, reciprocal_statement_id=C)), "affiliation_revoked_or_invalid"),
        ("not-revived", dict(member=dict(member, member_entry_id=C),
                             reciprocal=dict(reciprocal, reciprocal_statement_id=A)), "affiliation_revoked_or_invalid"),
        ("one-sided", dict(reciprocal={}), "affiliation_revoked_or_invalid"),
        ("new-org-epoch", dict(member=dict(member, org_controller_epoch=3)), "affiliation_revoked_or_invalid"),
        ("member-roles", dict(member=dict(member, roles=["invoke"])), "affiliation_revoked_or_invalid"),
        ("reciprocal-roles", dict(reciprocal=dict(reciprocal, roles=["review"])), "affiliation_revoked_or_invalid"),
        ("role-type", dict(member=dict(member, roles="invoke")), "affiliation_revoked_or_invalid"),
    ]:
        add("f5-" + slug, "Enforce the pinned authority and role scope (" + slug + ")",
            dict(live, **change), cont, DENY, {"reason": reason})
    add("f5-missing-proof", "An unresolved off-chain proof grants no authority and erases no closure",
        dict(live, proof_verified=False, controller_closures=[dict(broken, role="other")]), cont, DENY,
        {"reason": "controller_proof_unavailable", "observation": "unavailable"})
    add("f5-unresolved-controller", "Missing proof need not invent a resolved actor reference",
        {k: v for k, v in dict(live, proof_verified=False).items() if k != "current_ref"}, cont, DENY,
        {"reason": "controller_proof_unavailable", "observation": "unavailable"})

    # Only an invocation broker can negotiate this profile or carry authority bindings.
    wire = c.get("d13-wire-sbrk-acquire-kind-seallink-invocation-broker-admit")
    payload = wire["doc"]["payload"]
    payload.update(seallink_profile="seallink_v2", caller_actor=caller, executor_ref=current, affiliation_ref=affiliation)
    _bound(wire["doc"])
    broker = c.add("f5-broker-v2", "The invocation broker carries separate caller and executor bindings",
                   wire, module=BROKER)
    for field in ("caller_actor", "executor_ref", "seallink_profile", "affiliation_ref"):
        plain = c.get("d13-wire-sbrk-acquire-req-admit")
        plain["doc"]["payload"][field] = payload[field]
        _bound(plain["doc"])
        c.add("f5-tool-" + field.replace("_", "-"), "Tool authentication rejects " + field,
              plain, module=BROKER, control=broker, code=WIRE)
    for field, value in (("caller_actor", current), ("executor_ref", caller), ("seallink_profile", "seallink_v1")):
        changed = copy.deepcopy(wire)
        changed["doc"]["payload"][field] = value
        _bound(changed["doc"])
        c.add("f5-confuse-" + field.replace("_", "-"), "The broker rejects a mismatched " + field,
              changed, module=BROKER, control=broker, code=WIRE)
    for missing in (SIGNER, AUTHORITY):
        modules = [m for m in wire["enabled_modules"] if m != missing]
        c.add("f5-without-" + missing, "Endpoint acquisition requires " + missing,
              dict(wire, enabled_modules=modules), module=BROKER, control=broker, code=DISABLED, outputs=NO_MODULE)


def _invocations(c):
    # Authenticated F7 control data comes from the same upstream reservation.
    # Construct expected states directly from the signed bytes and the cut.
    inv = DRAFT15_RECEIPTS["invocation"]
    iv = inv["payload"]
    terminal = DRAFT15_RECEIPTS["admit"]["payload"]
    caller = {k: iv[k] for k in ("actor_id", "controller_epoch")}
    executor = dict(actor_id=terminal["actor_id"], controller_epoch=terminal["controller_epoch"],
                    role_policy_sha256=terminal["executor_policy_sha256"])
    pin = dict(operation_id=A[:32], invocation_id=_sha(jcs(iv)), invocation_content_addr=_sha(jcs(inv)),
               grant_id=iv["grant_id"], caller_actor=caller, executor_ref=executor)
    assert pin["invocation_id"] == terminal["invocation_id"]
    empty = dict(type="curator-seallink-invocation-state/2", network=iv["network"], genesis=iv["genesis"],
                 journal_id=D, operations=[], closed_grants=[], controller_closures=[])
    pending = dict(pin, state="pending_dispatch", dispatch_count=0, effect_count=0, settlement_count=0,
                   recorded_at_unix=iv["issued_at"])
    l1 = dict(pending, state="reserved_or_unknown", dispatch_count=1)
    l2 = dict(l1, effect_count=1)
    blocked = dict(l1, state="closed_blocked")
    receipts = DRAFT15_RECEIPTS
    uncertain = dict(l2, state="uncertain_held", receipt_content_addr=_sha(jcs(receipts["uncertain"])),
                     receipt_verdict="UNCERTAIN")
    admit = dict(l2, state="settled_admit", settlement_count=1, receipt_content_addr=_sha(jcs(receipts["admit"])),
                 receipt_verdict="ADMIT")
    refuse = dict(l2, state="settled_refuse", settlement_count=1, receipt_content_addr=_sha(jcs(receipts["refuse"])),
                  receipt_verdict="REFUSE", receipt_refusal_code="INVOKE_ACTION_DENIED")
    grant = {"grant_id": iv["grant_id"], "effective_height": 108, "reason": "revoked"}
    other_grant = dict(grant, grant_id=A)
    close = dict(actor_id=B, closure_kind="role_broken", role="notary", break_id=A, cutoff_height=104,
                 confirmation_height=109, broken_policy_sha256=C)

    def state(row, **kw):
        return {**empty, "operations": [row], **kw}

    # Every persisted state has a positive wire witness and a neighboring malformed control.
    good = c.add("f7-empty", "An initialized journal contains no invocations", {"doc": empty}, module=AUTHORITY)
    for row in (pending, l1, uncertain, admit, refuse, blocked):
        slug = row["state"].replace("_", "-") + "-state"
        valid = c.add("f7-wire-" + slug, "Persist the exact " + row["state"] + " representation",
                      {"doc": state(row, closed_grants=[grant], controller_closures=[close])}, module=AUTHORITY)
        bad = dict(row)
        if "receipt_verdict" in row:
            bad["receipt_verdict"] = "REFUSE" if row["receipt_verdict"] != "REFUSE" else "ADMIT"
        else:
            bad["receipt_content_addr"] = A
        c.add("f7-wrong-" + slug, "Receipt fields and state must agree (" + slug + ")",
              {"doc": state(bad)}, module=AUTHORITY, control=valid, code=WIRE)
    for slug, doc in [
        ("missing-code", state({k: v for k, v in refuse.items() if k != "receipt_refusal_code"})),
        ("missing-addr", state({k: v for k, v in uncertain.items() if k != "receipt_content_addr"})),
        ("unknown", dict(empty, unknown=True)), ("unknown-operation", state(dict(l2, unknown=True))),
        ("actor-shape", state(dict(l1, caller_actor=executor))), ("executor-shape", state(dict(l1, executor_ref=caller))),
        ("duplicate-id", dict(empty, operations=[l1, l2])),
        ("operations-order", dict(empty, operations=[dict(l1, operation_id=B[:32]), pending])),
        ("grant-order", dict(empty, closed_grants=[grant, other_grant])),
        ("grant-duplicate", dict(empty, closed_grants=[grant, dict(grant, reason="other")])),
        ("network", dict(empty, network="wrong")), ("counter", state(dict(l2, effect_count=True))),
    ]:
        c.add("f7-wire-bad-" + slug, "Reject ambiguous recovery bytes (" + slug + ")",
              {"doc": doc}, module=AUTHORITY, control=good, code=WIRE)
    c.add("f7-disabled", "The state type belongs only to the optional authority module",
          {"doc": empty, "enabled_modules": ["core"]}, module=AUTHORITY, control=good, code=DISABLED)

    def step(slug, desc, inp, out, *, code=None, control=None):
        return c.add("f7-" + slug, desc, dict(inp, op="seallink_interop", action="v2_invoke_reconcile"),
                     module=AUTHORITY, runner="profile_gate", outputs=out, code=code, control=control)

    base = dict(journal_id=D, invocation=inv, executor_ref=executor, operation_id=pin["operation_id"])
    approval = dict(base, caller_actor=caller, current_ref=dict(caller, role_policy_sha256=iv["caller_policy_sha256"]),
                    grant_id=iv["grant_id"], locally_authorized=True, proof_verified=True, role="invocation",
                    now_utc=iv["issued_at"])
    reserved = [dict(account="own", amount="1", bucket_id="term", kind="seallink/count",
                     resource="station:id/station:jobs", scope="grant", unit="starts", window="term")]
    external = dict(pin, authenticated=True, journal_id=D, buckets=reserved, effect_count=1)
    init = dict(approval, state=empty, phase="prepare")
    ok = step("prepare", "Durably bind the exact signed invocation before dispatch", init, dict(state=state(pending), writes=1))
    reserve = dict(approval, state=state(pending), phase="admit_and_reserve_v2")
    step("reserve", "One initial dispatch, without a receipt or effect", reserve, dict(state=state(l1), writes=1, dispatch=True))
    step("last-second", "Fresh dispatch one second before expiry preserves the original operation",
         dict(reserve, now_utc=iv["expires_at"] - 1), dict(state=state(l1), writes=1, dispatch=True))
    for label, row in (("l1", l1), ("l2", l2)):
        step(label, "A lost reply cannot authorize a second dispatch or imply UNCERTAIN (" + label + ")",
             dict(base, state=state(row), reservation=dict(external, effect_count=row["effect_count"]), phase="recover"),
             dict(state=state(row), writes=0, dispatch=False))
    effect = dict(base, state=state(l1), reservation=external, phase="record_effect")
    step("effect", "An independently observed effect advances the effect counter once", effect,
         dict(state=state(l2), writes=1, dispatch=False))
    step("effect-recovered", "The independent reader recovers an effect unseen by the original process",
         dict(effect, phase="recover"), dict(state=state(l2), writes=1, dispatch=False))
    # Recovery checks all authenticated debit keys, even before a terminal
    # receipt. The first two entries exercise the row and session bindings.
    multiple = [dict(reserved[0], resource=f"station:id/station:job-{n}") for n in range(65)]
    multiple[0].update(account="row", parent_grant_id=B, row_ordinal=1)
    multiple[1].update(account="session", session_id=C)
    step("hold-limit", "Sixty-four original holds including row and session debits fit the receipt boundary",
         dict(effect, reservation=dict(external, buckets=multiple[:64])), dict(state=state(l2), writes=1, dispatch=False))
    settle = dict(base, phase="settle_invocation_v2", reservation=external, state=state(l2))
    for key, row in (("uncertain", uncertain), ("admit", admit), ("refuse", refuse)):
        receipt = receipts[key]
        lines = receipt["payload"]["settlements"]
        step("settle-" + key + "-receipt", "Authenticate and bind the separately signed " + key + " receipt",
             dict(settle, receipt=receipt), dict(state=state(row), writes=1, released=lines[0]["released"],
                                                settlements=[dict(lines[0], bucket_id="term")]))
        step("retry-" + key + "-receipt", "An identical receipt retry never releases quota twice (" + key + ")",
             dict(settle, receipt=receipt, state=state(row)), dict(state=state(row), writes=0, released="0"))
    closed = state(uncertain, closed_grants=[grant], controller_closures=[close])
    step("terminal-after-closure", "The original bucket remains authoritative after grant closure and window rollover",
         dict(settle, state=closed, receipt=receipts["refuse"], now_utc=iv["issued_at"] + 86400),
         dict(state=dict(closed, operations=[refuse]), writes=1, released="1",
              settlements=[dict(receipts["refuse"]["payload"]["settlements"][0], bucket_id="term")]))
    session = dict(state=closed, phase="session_close", journal_id=D, session_authenticated=True)
    step("close", "An authenticated session close survives revocation", session,
         dict(state=closed, writes=0, close_authorized=True))

    # Exercise the same bytes at wire ingress and on recovery. An authenticated
    # session close cannot normalize, overwrite or otherwise accept bad state.
    clean_closed = dict(blocked, dispatch_count=0, effect_count=0)
    distinct = dict(pending, operation_id=B[:32], invocation_id=C, invocation_content_addr=D)
    for slug, doc in [
        ("before-dispatch", state(clean_closed)),
        ("after-effect", state(dict(blocked, effect_count=1))),
        ("two-operations", dict(empty, operations=[pending, distinct])),
    ]:
        c.add("f7-journal-" + slug, "Accept consistent operation identities and counters (" + slug + ")",
              {"doc": doc}, module=AUTHORITY)
        step("recover-" + slug, "Leave consistent state intact on session close (" + slug + ")",
             dict(session, state=doc), dict(state=doc, writes=0, close_authorized=True))
    for slug, doc, code in [
        ("operation-lf", state(dict(pending, operation_id=pending["operation_id"] + "\n")), "WIRE_STRING"),
        ("reason-lf", state(l1, closed_grants=[dict(grant, reason="revoked\n")]), "WIRE_STRING"),
        ("receipt-lf", state(dict(refuse, receipt_refusal_code="WIRE_MEMBER\n")), "WIRE_STRING"),
        ("nested-lf", state(dict(l1, caller_actor=dict(caller, actor_id=A + "\n"))), "WIRE_STRING"),
        ("extension-nul", state(l1, extensions={"non_critical": {
            "curator.example/note": {"values": ["a\x00b"]}}}), "WIRE_STRING"),
        ("uncertain-code", state(dict(uncertain, receipt_refusal_code="QUOTA_EXCEEDED")), WIRE),
        ("pending-dispatch", state(dict(pending, dispatch_count=1)), WIRE),
        ("pending-effect", state(dict(pending, effect_count=1)), WIRE),
        ("pending-terminal", state(dict(pending, settlement_count=1)), WIRE),
        ("pending-all", state(dict(pending, dispatch_count=1, effect_count=1, settlement_count=1)), WIRE),
        ("reserved-undispatched", state(dict(l1, dispatch_count=0)), WIRE),
        ("reserved-terminal", state(dict(l1, settlement_count=1)), WIRE),
        ("uncertain-undispatched", state(dict(uncertain, dispatch_count=0, effect_count=0)), WIRE),
        ("uncertain-terminal", state(dict(uncertain, settlement_count=1)), WIRE),
        ("admission-unsettled", state(dict(admit, settlement_count=0)), WIRE),
        ("refusal-unsettled", state(dict(refuse, settlement_count=0)), WIRE),
        ("blocked-effect", state(dict(clean_closed, effect_count=1)), WIRE),
        ("blocked-terminal", state(dict(blocked, settlement_count=1)), WIRE),
        ("repeat-dispatch", state(dict(blocked, dispatch_count=2)), WIRE),
        ("repeat-effect", state(dict(l2, effect_count=2)), WIRE),
        ("repeat-settlement", state(dict(admit, settlement_count=2)), WIRE),
        ("invocation-reused", dict(empty, operations=[pending, dict(distinct, invocation_id=pin["invocation_id"])]), WIRE),
    ]:
        c.add("f7-journal-bad-" + slug, "Reject inconsistent invocation state (" + slug + ")",
              {"doc": doc}, module=AUTHORITY, code=code, control="d14b-f7-journal-two-operations")
        step("recover-bad-" + slug, "A corrupt journal prevents acknowledgement (" + slug + ")",
             dict(session, state=doc), dict(reason="f7_recovery_incomplete", writes=0),
             code=DENY, control="d14b-f7-close")

    def deny(slug, data, reason="f7_recovery_incomplete", code=DENY):
        expect = {"writes": 0}
        if reason:
            expect["reason"] = reason
        if reason == "controller_proof_unavailable":
            expect["observation"] = "unavailable"
        step("deny-" + slug, "No dispatch, effect or settlement on " + slug, data, expect, control=ok, code=code)

    replay = "settlement_replay_or_orphan"
    # The signed terminal fixture is deliberately later than the original
    # charge window. A dual grant/capability receipt reverses its debit order.
    for kind, buckets, release in [
        ("seconds", ["sec:1765756800"], "1"), ("blocks", ["blk:110"], "1"), ("dual", ["term", "term"], "2"),
    ]:
        sample = DRAFT15_RECOVERY[kind]
        original = sample["invocation"]
        request = original["payload"]
        bound = dict(pin, invocation_id=_sha(jcs(request)), invocation_content_addr=_sha(jcs(original)),
                     grant_id=request["grant_id"])
        row = dict(l2, **bound, recorded_at_unix=request["issued_at"])
        record = dict(bound, journal_id=D, buckets=sample["debits"], effect_count=1, authenticated=True)
        action = dict(settle, invocation=original, state=state(row), reservation=record)
        if "final" in sample:
            interim = sample["receipt"]
            held = dict(row, state="uncertain_held", receipt_content_addr=_sha(jcs(interim)), receipt_verdict="UNCERTAIN")
            step(kind + "-uncertain", "Keep the original " + kind + " bucket on a signed uncertain outcome",
                 dict(action, receipt=interim), dict(state=state(held), writes=1, released="0",
                 settlements=[dict(interim["payload"]["settlements"][0], bucket_id=buckets[0])]))
            action.update(state=state(held), now_utc=request["issued_at"] + 86400)
        final = sample.get("final", sample["receipt"])
        payload = final["payload"]
        settled = dict(row, state="settled_" + payload["verdict"].lower(), receipt_verdict=payload["verdict"],
                       receipt_content_addr=_sha(jcs(final)), settlement_count=1)
        if "refusal_code" in payload:
            settled["receipt_refusal_code"] = payload["refusal_code"]
        lines = [dict(line, bucket_id=bid) for line, bid in zip(payload["settlements"], buckets, strict=True)]
        step(kind + "-final", "Release only the original debit for " + kind, dict(action, receipt=final),
             dict(state=state(settled), writes=1, released=release, settlements=lines))
        step(kind + "-replay", "Reopening the " + kind + " settlement cannot credit another window",
             dict(action, receipt=final, state=state(settled)), dict(state=state(settled), writes=0, released="0"))
    for slug in ("wrong_grant", "archival", "unbalanced", "duplicate", "wrong_key", "no_refusal_code"):
        deny("receipt-" + slug.replace("_", "-"), dict(settle, receipt=DRAFT15_RECOVERY[slug]),
             replay if slug == "wrong_grant" else "f7_recovery_incomplete")
    deny("session", dict(session, session_authenticated=False), "seallink_session_invalid")
    deny("not-yet-valid", dict(init, now_utc=iv["issued_at"] - 1), "delegation_expired")
    deny("at-expiry", dict(reserve, now_utc=iv["expires_at"]), "delegation_expired")
    deny("clock-type", dict(init, now_utc=True))
    deny("duplicate", dict(reserve, state=state(l1)), replay)
    deny("duplicate-prepare", dict(init, state=state(l2)), replay)
    deny("invocation-relabel", dict(init, state=state(l2), operation_id=B[:32]))
    deny("orphan", dict(reserve, state=empty))
    deny("blocked", dict(reserve, state=state(blocked)))
    deny("closed-grant", dict(reserve, state=state(pending, closed_grants=[grant])), "delegation_revoked")
    deny("closed-affiliation", dict(reserve, affiliation_ref={"org_actor_id": A, "org_controller_epoch": 1,
         "member_entry_id": A, "reciprocal_statement_id": B, "required_roles": ["invoke"]}), "affiliation_revoked_or_invalid")
    deny("early-receipt", dict(reserve, receipt=receipts["admit"]), "delegation_missing")
    deny("not-authorized", dict(init, locally_authorized=False), "delegation_missing")
    deny("wrong-grant", dict(init, grant_id=A), "delegation_missing")
    deny("wrong-policy", dict(init, current_ref=dict(approval["current_ref"], role_policy_sha256=A)), "delegation_missing")
    deny("caller", dict(init, caller_actor=dict(caller, actor_id=A),
                        current_ref=dict(approval["current_ref"], actor_id=A)), "delegation_missing")
    deny("missing-proof", dict(init, proof_verified=False), "controller_proof_unavailable")
    deny("bad-wire", dict(effect, invocation=dict(inv, sigs=[])))
    deny("receipt-as-invocation", dict(effect, invocation=receipts["admit"]))
    deny("network", dict(effect, state=state(l1, network="namecoin:main")))
    deny("genesis", dict(effect, state=state(l1, genesis=B)))
    deny("corrupt", dict(effect, state=state(dict(l1, invocation_content_addr=A))))
    deny("incomplete", dict(effect, state=state({k: v for k, v in l1.items() if k != "grant_id"})))
    deny("wrong-journal", dict(effect, journal_id=C))
    deny("effect-with-receipt", dict(effect, receipt=receipts["uncertain"]))
    deny("effect-absent", dict(effect, reservation=dict(external, effect_count=0)))
    deny("effect-after-close", dict(effect, state=state(dict(admit, effect_count=0))), replay)
    deny("receipt-absent", settle)
    deny("receipt-conflict", dict(settle, receipt=receipts["refuse"], state=state(admit)), replay)
    deny("after-terminal", dict(settle, receipt=receipts["uncertain"], state=state(refuse)), replay)
    deny("unverified-reservation", dict(effect, reservation=dict(external, authenticated=False)))
    deny("reservation-caller-type", dict(effect, reservation=dict(external, caller_actor=dict(caller, controller_epoch=True))))
    deny("reservation-executor-type", dict(effect, executor_ref=dict(executor, controller_epoch=True)))
    deny("reservation-incomplete-bucket", dict(effect, reservation=dict(external, buckets=[{}])))
    deny("reservation-count", dict(effect, reservation=dict(external, buckets=multiple)))
    deny("reservation-row", dict(effect, reservation=dict(external, buckets=[dict(reserved[0], account="row")])))
    deny("reservation-session", dict(effect, reservation=dict(external, buckets=[dict(reserved[0], account="session")])))
    deny("reservation-duplicate-bucket", dict(effect, reservation=dict(external, buckets=reserved * 2)))
    deny("reservation-extra-bucket", dict(effect, reservation=dict(external, buckets=terminal["settlements"])))
    for label, edit in [("denomination", {"bucket_id": "sec:0"}), ("bad-bucket", {"bucket_id": "sec:01"}),
                        ("bad-scope", {"scope": "station"}), ("bad-amount", {"amount": "01"}),
                        ("settled", {"settled": "0"}), ("release", {"released": "0"})]:
        deny("reservation-" + label, dict(effect, reservation=dict(external, buckets=[dict(reserved[0], **edit)])))
    deny("changed-hold", dict(settle, receipt=receipts["admit"],
                               reservation=dict(external, buckets=[dict(reserved[0], amount="2")])))
    deny("reservation-changed-retry", dict(settle, state=state(admit), receipt=receipts["admit"],
                                          reservation=dict(external, buckets=[])))
    deny("reservation-grant", dict(effect, reservation=dict(external, grant_id=D)))
    deny("reservation-journal", dict(effect, reservation=dict(external, journal_id=C)))
    deny("reservation-missing", dict(effect, reservation={}))
    deny("effect-regression", dict(effect, state=state(l2), reservation=dict(external, effect_count=0)))
    deny("effect-null", dict(effect, reservation=dict(external, effect_count=False)))
    deny("effect-duplicate", dict(effect, reservation=dict(external, effect_count=2)))
    deny("undispatched", dict(effect, state=state(pending)))
    deny("bucket", dict(settle, receipt=receipts["refuse"], reservation=dict(external, buckets=[])))
    deny("signed-uncertain-release", dict(settle, receipt=receipts["invalid_release"]))
    deny("damaged-signature", dict(settle, receipt=dict(receipts["admit"], sigs=[])), None, "CRYPTO_SIGNATURE_INVALID")
    deny("effect-not-recovered", dict(settle, state=state(l1), receipt=receipts["admit"]))
    for field, val in (("actor_id", B), ("role_policy_sha256", A), ("controller_epoch", 2)):
        ref = dict(executor, **{field: val})
        deny(field.replace("_", "-"), dict(settle, receipt=receipts["admit"], executor_ref=ref,
             state=state(dict(l2, executor_ref=ref)), reservation=dict(external, executor_ref=ref)), "receipt_executor_mismatch")
    for field, val in (("dispatch_count", 0), ("effect_count", 2), ("settlement_count", 1)):
        deny("counter-" + field.replace("_", "-"), dict(effect, state=state(dict(l1, **{field: val}))))


_F1 = "A1-ml-dsa-65-package/published"
_TWO = "B1-batch-2-to-0/two"
_EMPTY = "B1-batch-2-to-0/heartbeat"
_HARDENED = "B1-hardened/three-heads"
_GAP = "B1-omitted/incomplete"
_D2 = "D2-retain-cross-height/live"


def _provider(key):
    # Project the pinned fields independently. Producer results never supply
    # the caller's identity, request digest, tier or verified witness set.
    result = DRAFT15_EVIDENCE[key]
    header = dict(type="curator-provider-envelope/2", direction="response", operation="verify-artifact",
                  role="trust-verifier/1", provider_id=CTX["provider_id"], operation_id=CTX["operation_id"],
                  binding={"request_digest": CTX["request_digest"]})
    if result["verdict"] == "REFUSE":
        return dict(header, verdict="refuse", refusal_code=UNAVAILABLE, payload={"diagnostics": result["diagnostics"]})
    e = copy.deepcopy(result["evidence"])
    anchor = e.get("release_anchor", e.get("release_checkpoint"))
    e.update(observation="present", admission="admit", obligations=[], anchor_type="seallink-ledger",
             algorithms_used=["ml-dsa-65"], witness_verified=False, witness_key_ids=[], notary_key_ids=[],
             verification_tier="tier1_chainview", anchor_height=anchor["block_height"])
    if "publisher_head" in e:
        h = e["publisher_head"]
        e.update(log_id=h["log_id"], checkpoint_seq=h["seq"], tree_size=h["seq"] - 1,
                 denials_root=h["denials_root"], checkpoints_root=h["checkpoints_root"], batch_root=h["batch_root"],
                 checkpoint_digest="sha256:" + h["content_addr"])
    return dict(header, verdict="admit", payload=e)


def _marks(key):
    e = DRAFT15_EVIDENCE[key]["evidence"]
    marks = []
    for r in e["per_authority_status"]:
        h = r["head"]
        marks.append(dict(kind="log-head", head=dict(
            evidence_mode=LOG, log_id=h["log_id"], checkpoint_seq=h["seq"], tree_size=h["seq"] - 1,
            batch_root=h["batch_root"], checkpoints_root=h["checkpoints_root"], denials_root=h["denials_root"],
            cumulative_entries_count=h["cumulative_entries_count"], checkpoint_state_id=h["checkpoint_state_id"],
            updated_at_unix=e["observation_point"]["timestamp"])))
    return marks


def _trust(*marks, closures=()):
    return dict(type="curator-trust-state/2", anchor_set_digest="sha256:" + A,
                log_high_water_marks=list(marks), durable_closures=list(closures))


def _artifact_wire(c):
    for short, mode in (("f1-direct", DIRECT), ("f2-transparency", LOG)):
        frame = c.get("d14a-04-unsigned-ticket-ref")
        doc = frame["doc"]
        del doc["payload"]["seallink_ticket"]
        doc["payload"]["evidence_mode"] = mode
        _bound(doc)
        wire = c.add(short + "-request", "Bind the activated " + mode + " request", frame, module=ARTIFACT)
        c.add(short + "-disabled", "A disabled evidence module cannot use a different trust source",
              dict(frame, enabled_modules=["core"]), module=ARTIFACT, code=DISABLED, control=wire, outputs=NO_MODULE)
        bad = copy.deepcopy(doc)
        bad["payload"]["artifact_identity"] = dict(scheme="works.relux.curator/dir-tree-sha512", digest="a" * 128)
        c.add(short + "-sha512", "Reject a local-only scheme at the external request boundary",
              dict(frame, doc=_bound(bad)), module=ARTIFACT, code=WIRE, control=wire)
        # A1-registered-params and A1-params differ only by the metadata
        # key. The producer returns just the pair on success.
        for suffix, params, code in [("registered", {"dir": "bin"}, None),
                                     ("unknown", {"filename": "unknown"}, WIRE)]:
            request = copy.deepcopy(doc)
            request["payload"]["artifact_identity"]["params"] = params
            c.add(short + "-params-" + suffix, "Validate local parameters before projection (" + suffix + ")",
                  dict(frame, doc=_bound(request)), module=ARTIFACT, code=code, control=wire)

    # Success, scoped diagnostics and a bare refusal have disjoint shapes.
    direct, trans, refused = _provider(_F1), _provider(_TWO), _provider(_GAP)
    controls = {}
    for label, doc in (("direct", direct), ("transparency", trans), ("refusal", refused),
                       ("omitted", dict(refused, payload={})), ("tracked-acts", _provider(_HARDENED))):
        controls[label] = c.add("f2-wire-" + label, "Accept the closed " + label + " observation",
                                {"doc": doc}, module=ARTIFACT)
    for label, doc, mutations in [
        ("direct", direct, [("authorities", {"per_authority_status": []}), ("complete", {"veto_coverage": "complete"}),
                            ("log", {"log_id": A}), ("age", {"checkpoint_age_seconds": 0}),
                            ("revocation", {"revocation_state_seq": 1}), ("mapping", {"subject_mapping_version": "curator-registry-id-v2"}),
                            ("wrong-opcode", {"release_anchor": dict(direct["payload"]["release_anchor"], seal_opcode="0x04")}),
                            ("witness", {"witness_verified": True, "witness_key_ids": ["fake"]})]),
        ("transparency", trans, [("witness", {"witness_verified": True}), ("global", {"revocation_state_seq": 0}),
                                 ("empty", {"per_authority_status": []}), ("mixed", {"release_anchor": direct["payload"]["release_anchor"]}),
                                 ("old-break", {"break_status": "broken"}), ("missing-details", {"break_status": "compromised_at_cutoff"}),
                                 ("false-break", {"break_details": DRAFT15_EVIDENCE["D1-release-104/current"]["diagnostics"]["break_details"]})]),
        ("refusal", refused, [("null", {"diagnostics": None}), ("evidence", {"evidence": direct["payload"]}),
                              ("mode", {"evidence_mode": DIRECT}), ("untyped", {"diagnostics": {}})]),
    ]:
        for slug, change in mutations:
            edited = dict(doc, payload=dict(doc["payload"], **change))
            c.add("f2-wire-" + label + "-" + slug, "Reject incompatible " + label + " evidence (" + slug + ")",
                  {"doc": edited}, module=ARTIFACT, code=WIRE, control=controls[label])
    for label, frame, required in (("direct", direct, ("issuer", "release_anchor", "observation_point", "presented_acts", "artifact_identity")),
                                   ("transparency", trans, ("release_checkpoint", "publisher_head", "per_authority_status", "checkpoint_digest", "tree_size"))):
        for key in required:
            changed = copy.deepcopy(frame)
            del changed["payload"][key]
            c.add("f2-" + label + "-missing-" + key.replace("_", "-"), "A " + label + " response must bind " + key,
                  {"doc": changed}, control=controls[label], module=ARTIFACT, code=WIRE)
    bad = copy.deepcopy(trans)
    bad["payload"]["per_authority_status"][0]["subjects"][0]["denial_state_seq"] = 0
    c.add("f2-denial-zero", "A missing denial sequence must be omitted", {"doc": bad},
          module=ARTIFACT, control=controls["transparency"], code=WIRE)
    record = _provider("C3-reinstatement/restored")
    good = c.add("f2-reinstated-wire", "A reinstatement carries the complete positive denial record",
                 {"doc": record}, module=ARTIFACT)
    subject = next(s for r in record["payload"]["per_authority_status"]
                   for s in r["subjects"] if "denial_state_seq" in s)
    subject["denial_state_seq"] = 0
    c.add("f2-denial-record-zero", "Even with every proof member a denial sequence starts at one",
          {"doc": record}, module=ARTIFACT, control=good, code=WIRE)
    # The same zero-leaf mark is legal only for the first external checkpoint.
    first = _marks(_TWO)[0]["head"]
    raw = {"doc": _trust(first)}
    ok = c.add("f2-state-first", "Persist the empty history MMR without a registry revocation sequence",
               raw, module=ARTIFACT)
    for slug, mark in [
        ("size", dict(first, tree_size=1)), ("global", dict(first, revocation_state_seq=0)),
        ("no-state", {k: v for k, v in first.items() if k != "checkpoint_state_id"}),
        ("no-total", {k: v for k, v in first.items() if k != "cumulative_entries_count"}),
        ("implicit", {k: v for k, v in first.items() if k not in ("evidence_mode", "checkpoint_state_id", "cumulative_entries_count")}),
    ]:
        c.add("f2-state-" + slug, "Refuse a misclassified or incomplete high-water mark (" + slug + ")",
              {"doc": _trust(mark)}, control=ok, module=ARTIFACT, code=WIRE)


def _artifact(c):
    def add(slug, desc, data, outputs, code=None, control=None, verdict=None):
        return c.add(slug, desc, dict(data, op="seallink_artifact_v2"), runner="trust_proof_gate",
                     module=ARTIFACT, code=code, control=control, outputs=outputs, verdict=verdict)

    def source(key, **opts):
        return dict(result=DRAFT15_EVIDENCE[key], context=CTX, algorithms=["ml-dsa-65"], artifact_identity=TREE, **opts)

    def admitted(mode, delta=()):
        return dict(producer_verdict="ADMIT", obligations=[], writes=len(delta), delta=list(delta),
                    evidence_mode=mode, target_sha256=TARGET)

    def refused(key, delta=(), obligations=()):
        r = DRAFT15_EVIDENCE[key]
        return dict(producer_verdict="REFUSE", producer_refusal_code=r["refusal_code"],
                    writes=len(delta), delta=list(delta), obligations=list(obligations))

    def close(scope, code=PERMANENT, dry=False, **other):
        return dict(kind="durable_close", closure_scope=scope, refusal_code=code,
                    status="pending_readonly" if dry else "committed", **other)

    def bare(doc, **opts):
        return dict(envelope=doc, context=CTX, artifact_identity=TREE, **opts)

    # A direct publication is valid without reviews under the release-only policy.
    direct = _provider(_F1)
    positive = add("f1-published", "Direct publication requires no invented log evidence", source(_F1), admitted(DIRECT))
    add("f1-registered-params", "Registered directory metadata does not alter the tagged two-member identity",
        dict(source(_F1), artifact_identity=dict(TREE, params={"dir": "bin"})), admitted(DIRECT))
    add("f1-frame", "The bound consumer envelope yields the same release", bare(direct), admitted(DIRECT))
    linked = "A1-ml-dsa-65-package/reviewed"
    reviewers = ["id/notary-a", "id/notary-b"]
    add("f1-claim-quorum", "One independent notary signed both required claims",
        source(linked, policy=dict(notary_quorum=1, claims=["audited", "reproducible"], required_notaries=reviewers[:1])),
        admitted(DIRECT))
    consent = dict(requires_consent=True, granted_digest="sha256:" + TARGET, granted_subject_id=direct["payload"]["release_id"])
    add("f1-confirmed", "Consent binds the tagged target and logical release together",
        source(_F1, policy=consent), admitted(DIRECT))
    for slug, key, policy, code in [
        ("direct-veto", _F1, {"require_complete_veto": True}, POLICY),
        ("tier", _F1, {"min_verification_tier": "tier2_spv"}, POLICY),
        ("notary", _F1, {"required_notaries": reviewers}, POLICY),
        ("same-actor", linked, {"notary_quorum": 2}, POLICY),
        ("claim", linked, {"claims": ["missing"], "notary_quorum": 1}, POLICY),
        ("consent", _F1, {"requires_consent": True}, "INTERACTION_REQUIRED"),
        ("consent-subject", _F1, dict(consent, granted_subject_id=A), "INTERACTION_REQUIRED"),
        ("unproven-veto", _F1, {"veto_authorities": reviewers}, UNAVAILABLE),
    ]:
        add("f1-policy-" + slug, "Local admission is independent of publication (" + slug + ")",
            source(key, policy=policy), admitted(DIRECT), code, positive)
    for slug, changes, code in [
        ("disabled", {"enabled_modules": ["core"]}, DISABLED),
        ("missing-auth", {"context": dict(CTX, authenticated=False)}, UNAVAILABLE),
        ("wrong-target", {"artifact_identity": dict(TREE, digest=A)}, INVALID),
        ("wrong-provider", {"context": dict(CTX, provider_id="other")}, "PROVIDER_PROTOCOL_ERROR"),
        ("wrong-request", {"context": dict(CTX, request_digest="sha256:" + A)}, "PROVIDER_PROTOCOL_ERROR"),
        ("both", {"result": DRAFT15_EVIDENCE[_F1]}, WIRE),
        ("bad-mode", {"read_only": "yes"}, WIRE),
    ]:
        add("f1-" + slug, "A failed input check leaves no writes (" + slug + ")", dict(bare(direct), **changes),
            dict(writes=0, **(NO_MODULE if code == DISABLED else {})), code, positive)
    add("f1-sha512-local-invalid", "Local SHA-512 cannot cross the interchange and adds no diagnostics",
        dict(source("A1-sha512-local/invalid"), artifact_identity=dict(scheme="works.relux.curator/dir-tree-sha512", digest="a"*128)),
        {"writes": 0}, WIRE, positive)
    # The ceiling applies to compact wrapper bytes, including valid namespaced
    # extensions. Only the expansion recipe is stored in the published corpus.
    chunks = [64] * 15 + [62]
    groups = {str(k): ["x" * 4096] * v for k, v in enumerate(chunks)}
    groups["tail"] = ""
    padded = dict(direct, extensions={"non_critical": {"curator.example/padding": groups}})
    extra = 4194304 - len(jcs(padded))
    assert 0 < extra < 4096
    exact = add("f1-size-exact", "The complete 4194304-byte compact response fits",
                bare(direct, extension_chunks=chunks, extension_tail=extra), admitted(DIRECT))
    add("f1-size-over", "A complete response one byte over the ceiling cannot be truncated",
        bare(direct, extension_chunks=chunks, extension_tail=extra+1), {"writes": 0}, "WIRE_SIZE", exact)

    # Three distinct transparency controls exercise five independent provenance
    # fields, multi-authority coverage and a legitimate missing proof.
    initial, heartbeat = _marks(_TWO)[0]["head"], _marks(_EMPTY)[0]["head"]
    assert [(i["tree_size"], i["cumulative_entries_count"]) for i in (initial, heartbeat)] == [(0, 2), (1, 2)]
    first = add("f2-batch-two", "First checkpoint has no prior leaves and two cumulative entries",
                source(_TWO), admitted(LOG, _marks(_TWO)))
    add("f2-heartbeat", "A zero-entry heartbeat advances the MMR by one leaf only",
        source(_EMPTY, trust_state=_trust(initial)), admitted(LOG, _marks(_EMPTY)))
    add("f2-retry", "Identical checkpoint state requires no second write",
        source(_EMPTY, trust_state=_trust(heartbeat)), admitted(LOG))
    add("f2-readonly", "A preview never advances the high-water mark", source(_EMPTY, read_only=True), admitted(LOG))
    hardened = dict(notary_quorum=2, claims=["reproducible", "audited"], require_complete_veto=True,
                    required_notaries=reviewers, veto_authorities=reviewers)
    add("f2-three-heads", "Two independent reviews and the publisher cover vetoes without a witness assertion",
        source(_HARDENED, policy=hardened), admitted(LOG, _marks(_HARDENED)))
    add("f2-omitted", "Missing veto coverage supplies diagnostics but no usable evidence",
        source(_GAP, policy=hardened), refused(_GAP), UNAVAILABLE, first)
    add("f2-incomplete", "An admitted tracked release alone cannot meet a local complete veto requirement",
        source(_TWO, policy={"require_complete_veto": True}), admitted(LOG), UNAVAILABLE, first)
    add("f2-partial-status", "A missing act proof cannot cover the act prefix",
        source("B3-act-status-gap/known-issuance", policy={"notary_quorum": 1}), admitted(LOG), POLICY, first)
    tracked = _provider(_TWO)
    p = tracked["payload"]
    now = p["observation_point"]["timestamp"]
    header = dict(block_hash=p["publisher_head"]["block_hash"], block_height=p["publisher_head"]["block_height"],
                  timestamp=now - 60)
    timed = dict(CTX, now_utc=now, authenticated_header=header)
    add("f2-clock", "An authenticated sixty-second age meets a sixty-second policy",
        dict(source(_TWO), context=timed, policy={"max_age_seconds": 60}), admitted(LOG, _marks(_TWO)))
    add("f2-expired", "An authenticated sixty-one-second age exceeds a sixty-second policy",
        dict(source(_TWO), context=dict(timed, now_utc=now + 1), policy={"max_age_seconds": 60}), admitted(LOG), UNAVAILABLE, first)
    for slug, offset, code in [("limit", 300, None), ("future", 301, INVALID)]:
        clock = dict(timed, authenticated_header=dict(header, timestamp=now + offset))
        add("f2-skew-" + slug, "Check authenticated future header skew before clamping its age",
            dict(source(_TWO), context=clock, policy={"max_age_seconds": 0}),
            {"writes": 0} if code else admitted(LOG, _marks(_TWO)), code, first)
    for slug, metadata, code in [
        ("horizon", {"horizon_height": 110}, None),
        ("evaluation", {"eval_height": 110}, None),
        ("bad-horizon", {"horizon_height": 109}, INVALID),
        ("bad-evaluation", {"eval_height": 109}, INVALID),
        ("foreign-network", {"network": "namecoin:main"}, INVALID),
        ("foreign-genesis", {"genesis": A}, INVALID),
        ("future-observation", {"now_utc": now - 301}, INVALID),
        ("wrong-clock", {"now_utc": True}, WIRE),
    ]:
        add("f2-point-" + slug, "Compare the observation point with the authenticated request (" + slug + ")",
            dict(source(_TWO), context=dict(CTX, **metadata)), {"writes": 0} if code else admitted(LOG), code, first)
    add("f2-point-skew-limit", "An observation at the inclusive clock skew limit remains usable",
        dict(source(_TWO), context=dict(CTX, now_utc=now - 300)), admitted(LOG, _marks(_TWO)))
    # Verify a current checkpoint at the exact boundary with its real block hash.
    anchored = copy.deepcopy(tracked)
    point = anchored["payload"]["observation_point"]
    head = anchored["payload"]["publisher_head"]
    point.update(block_height=head["block_height"], eval_height=head["block_height"],
                 block_hash=head["block_hash"], eval_block_hash=head["block_hash"])
    add("f2-at-issuance", "The exact confirmation block includes the release and checkpoint",
        bare(anchored), admitted(LOG, _marks(_TWO)))
    wrong_path = copy.deepcopy(tracked)
    row = wrong_path["payload"]["per_authority_status"][0]
    row["head"]["lineage"]["checkpoint_ids"][-1] = A
    row["lineage"]["checkpoint_ids"][-1] = A
    wrong_path["payload"]["publisher_head"]["lineage"]["checkpoint_ids"][-1] = A
    add("f2-detached-lineage", "A consistent lineage copy must end at the claimed head",
        bare(wrong_path), {"writes": 0}, INVALID, first)
    wrong_status = copy.deepcopy(tracked)
    wrong_status["payload"]["per_authority_status"][0]["subjects"][0]["status_checkpoint_id"] = A
    add("f2-detached-issuer", "A status proof for another checkpoint cannot advance this log",
        bare(wrong_status), {"writes": 0}, INVALID, first)
    generic = {k: p[k] for k in ("admission", "observation", "obligations", "algorithms_used",
                                  "witness_verified", "witness_key_ids", "notary_key_ids")}
    add("f2-other-anchor", "A valid generic observation cannot substitute a ledger result",
        bare(dict(tracked, payload=dict(generic, anchor_type="signed-git-registry"))), {"writes": 0}, WIRE, first)
    add("f2-missing-binding", "A bare result without its request binding cannot establish authority",
        bare({k: v for k, v in tracked.items() if k != "binding"}), {"writes": 0}, WIRE, first)
    add("f2-header-bool", "An authenticated block time is a Uint53, never a boolean",
        dict(source(_TWO), context=dict(timed, authenticated_header=dict(header, timestamp=True))),
        {"writes": 0}, WIRE, first)
    direct_act = _provider(linked)
    # A log-tracked act can also be carried on a direct release, with no
    # per-authority rows to cross-check the status proof for us.
    logged = _provider(_HARDENED)["payload"]["presented_acts"][0]
    direct_act["payload"]["presented_acts"] = [logged]
    linked_direct = add("f1-tracked-review", "A direct release can carry a self-contained tracked review",
                        bare(direct_act, policy={"notary_quorum": 1}), admitted(DIRECT))
    # This envelope is the B1-auxiliary/tracked-act projection. Its notary
    # has an authenticated log head even though the publisher has no log.
    review_head = logged["status_proof"]["head"]
    scope = "log:" + review_head["log_id"]
    current = next(mark["head"] for mark in _marks(_HARDENED)
                   if mark["head"]["log_id"] == review_head["log_id"])
    tracked_request = bare(direct_act, policy={"notary_quorum": 1})
    durable = dict(closure_scope=scope, refusal_code=COMPROMISED, reason="log_equivocation", committed_at_unix=1)
    frozen = dict(kind="log-freeze", log_id=review_head["log_id"], actor_id=logged["notary_actor_id"],
                  affected_role="notary", cutoff_height=review_head["block_height"],
                  confirmation_height=review_head["block_height"], break_id=B, txid=C)
    add("f1-review-closed", "A direct review cannot authorize a locally closed notary log",
        dict(tracked_request, trust_state=_trust(closures=[durable])),
        dict(admitted(DIRECT), obligations=[close(scope, COMPROMISED)]), COMPROMISED, linked_direct, "close")
    add("f1-review-frozen", "An authenticated freeze at the notary head cutoff is effective",
        dict(tracked_request, facts=[frozen]),
        dict(admitted(DIRECT), obligations=[close(scope, PERMANENT, break_id=B)]), PERMANENT, linked_direct, "close")
    add("f1-review-frozen-readonly", "Read-only review reports a freeze without writing it again",
        dict(tracked_request, facts=[frozen], read_only=True),
        dict(admitted(DIRECT), obligations=[close(scope, PERMANENT, dry=True, break_id=B)]),
        PERMANENT, linked_direct, "pending_close")
    for name, change in [("actor", {"actor_id": A}), ("role", {"affected_role": "release"}),
                         ("log", {"log_id": A}), ("later", {"cutoff_height": frozen["cutoff_height"] + 1}),
                         ("future", {"confirmation_height": 111})]:
        add("f1-review-unaffected-" + name, "A freeze outside the authenticated notary scope has no effect (" + name + ")",
            dict(tracked_request, facts=[dict(frozen, **change)]), admitted(DIRECT))
    fork = dict(kind="log-compromised", log_id=review_head["log_id"], reason="head_equivocation",
                observed_height=direct_act["payload"]["observation_point"]["block_height"],
                evidence_sha256=_sha(jcs(review_head)))
    add("f1-review-equal", "An equal auxiliary notary head grants no additional write",
        dict(tracked_request, trust_state=_trust(current)), admitted(DIRECT))
    add("f1-review-fork", "A conflicting root at the same notary sequence closes the log",
        dict(tracked_request, trust_state=_trust(dict(current, checkpoints_root=C))),
        dict(admitted(DIRECT, [fork]), obligations=[close(scope, COMPROMISED)]), COMPROMISED, linked_direct, "close")
    add("f1-review-retained-fork", "Retained proof of log compromise blocks a direct review even on a later read",
        dict(tracked_request, facts=[fork], read_only=True),
        dict(admitted(DIRECT), obligations=[close(scope, COMPROMISED, dry=True)]),
        COMPROMISED, linked_direct, "pending_close")
    newer = dict(current, checkpoint_seq=current["checkpoint_seq"] + 1, tree_size=current["tree_size"] + 1,
                 checkpoints_root=D)
    add("f1-review-rollback", "A live direct review cannot roll back the notary high-water mark",
        dict(tracked_request, trust_state=_trust(newer)), admitted(DIRECT), "REVOCATION_STATE_ROLLBACK", linked_direct)
    for slug in ("height", "lineage", "log", "issuance-log", "anchor-log"):
        bad = copy.deepcopy(tracked_request)
        act = bad["envelope"]["payload"]["presented_acts"][0]
        proof = act["status_proof"]
        if slug == "height":
            proof["head"]["block_height"] = 111
        elif slug == "lineage":
            proof["head"]["lineage"]["checkpoint_ids"][-1] = D
        elif slug == "log":
            proof["head"]["log_id"] = A
        elif slug == "issuance-log":
            proof["subject"]["issuance"]["log_id"] = A
        else:
            act["anchor"]["log_id"] = A
        add("f1-review-detached-" + slug, "Reject an unbound direct review head (" + slug + ")",
            bad, {"writes": 0}, INVALID, linked_direct)
    for slug, field in (("subject", "key"), ("head", "status_checkpoint_id")):
        bad = copy.deepcopy(direct_act)
        bad["payload"]["presented_acts"][0]["status_proof"]["subject"][field] = "act:" + A + "|*" if slug == "subject" else A
        add("f1-tracked-" + slug, "A tracked review needs its own bound " + slug,
            bare(bad), {"writes": 0}, INVALID, linked_direct)
    add("f2-no-clock", "A block delta cannot satisfy a clock-based policy", source(_TWO, policy={"max_age_seconds": 60}),
        admitted(LOG), UNAVAILABLE, first)
    for label, change in [("height", {"block_height": 1}), ("hash", {"block_hash": B})]:
        add("f2-header-" + label, "The header must be authenticated for this publisher block",
            dict(source(_TWO), context=dict(timed, authenticated_header=dict(header, **change))),
            {"writes": 0}, INVALID, first)
    for slug, edit, code in [
        ("mmr", {"tree_size": 2}, INVALID), ("seq", {"checkpoint_seq": 2}, INVALID),
        ("hash", {"checkpoint_digest": "sha256:" + A}, INVALID), ("log", {"log_id": A}, INVALID),
        ("root", {"batch_root": A}, INVALID), ("age", {"checkpoint_age_seconds": 0}, INVALID),
        ("height", {"anchor_height": 1}, INVALID), ("target", {"target_sha256": B}, INVALID),
        ("witness-key", {"witness_verified": True, "witness_key_ids": ["unverified"]}, INVALID),
        ("witness-empty", {"witness_verified": True}, WIRE), ("v1-alg", {"algorithms_used": ["ed25519"]}, "CRYPTO_SUITE_POLICY_DENIED"),
        ("global-counter", {"revocation_state_seq": 1}, WIRE),
        ("history-absent", {"release_checkpoint": {}}, WIRE), ("foreign", {"subject_mapping_version": "curator-registry-id-v2"}, WIRE),
    ]:
        add("f2-prefix-" + slug, "Reject an unbound projection (" + slug + ")",
            bare(dict(tracked, payload=dict(p, **edit))), {"writes": 0}, code, first)
    for slug, key, value in [("log", "log_id", A), ("actor", "authority_actor_id", A),
                              ("coverage", "coverage", []), ("head", "head", _provider(_EMPTY)["payload"]["publisher_head"])]:
        bad = copy.deepcopy(tracked)
        bad["payload"]["per_authority_status"][0][key] = value
        add("f2-per-authority-" + slug, "Reject authority drift (" + slug + ")",
            bare(bad), {"writes": 0}, INVALID, first)
    # A projection can have a valid JSON shape but inconsistent provenance.
    for slug in ("release-checkpoint", "future-anchor", "future-evaluation", "point-hash",
                 "authority-order", "act-target", "other-subject", "detached-status"):
        bad = _provider(_HARDENED)
        data = bad["payload"]
        point = data["observation_point"]
        review = data["presented_acts"][0]
        if slug == "release-checkpoint":
            data["release_checkpoint"]["content_addr"] = B
        elif slug == "future-anchor":
            review["anchor"]["block_height"] = point["eval_height"] + 1
        elif slug == "future-evaluation":
            point["eval_height"] = point["block_height"] + 1
        elif slug == "point-hash":
            point["eval_block_hash"] = B
        elif slug == "authority-order":
            data["per_authority_status"].reverse()
        elif slug == "act-target":
            review["target_sha256"] = B
        elif slug == "other-subject":
            review["status_proof"]["subject"]["key"] = "act:" + A + "|*"
        else:
            review["status_proof"]["subject"]["proof_sha256"] = B
        add("f2-binding-" + slug, "Reject an unbound " + slug + " before advancing any head",
            bare(bad), {"writes": 0}, INVALID, first)
    # A signed fork overrides ordinary rollback. A regressed but consistent
    # checkpoint does not establish a new permanent closure.
    add("f2-rollback", "An older, otherwise consistent head cannot replace the high-water mark",
        source(_TWO, trust_state=_trust(heartbeat)), admitted(LOG), "REVOCATION_STATE_ROLLBACK", first)
    # An older checkpoint can have the same cumulative total after a
    # heartbeat. It cannot contain more entries than a later checkpoint.
    past = dict(CTX, eval_height=110, horizon_height=110)
    add("f2-rollback-historical", "A consistent earlier head is observable without regressing the live mark",
        dict(source(_TWO, trust_state=_trust(heartbeat)), context=past), admitted(LOG))
    backwards = copy.deepcopy(source(_TWO, trust_state=_trust(heartbeat)))
    view = backwards["result"]["evidence"]
    publisher = view["per_authority_status"][0]
    for head in (view["publisher_head"], view["release_checkpoint"], publisher["head"],
                 publisher["subjects"][0]["issuance"]):
        head.update(batch_count=5, cumulative_entries_count=5)
    fork = dict(kind="log-compromised", log_id=heartbeat["log_id"], reason="head_equivocation",
                observed_height=110, evidence_sha256=_sha(jcs(view["publisher_head"])))
    for slug, options, dry in [("live", {}, False), ("historical", {"context": past}, True),
                               ("readonly", {"read_only": True}, True)]:
        add("f2-reverse-fork-" + slug, "A larger earlier cumulative count proves a fork (" + slug + ")",
            dict(backwards, **options), dict(admitted(LOG, [] if dry else [fork]),
            obligations=[close("log:" + heartbeat["log_id"], COMPROMISED, dry=dry)]),
            COMPROMISED, first, "pending_close" if dry else "close")
    add("f2-invalid-history", "Persisted leaf count and sequence must agree",
        source(_TWO, trust_state=_trust(dict(initial, tree_size=1))), {"writes": 0}, INVALID, first)
    for slug, key, prior in [
        ("conflict-root", _TWO, dict(initial, denials_root=B)), ("conflict-state", _TWO, dict(initial, checkpoint_state_id=A)),
        ("same-root", _EMPTY, dict(initial, checkpoints_root=heartbeat["checkpoints_root"])),
        ("total-shrink", _EMPTY, dict(initial, cumulative_entries_count=3)),
        ("total-growth", _EMPTY, dict(initial, cumulative_entries_count=1)),
    ]:
        view = DRAFT15_EVIDENCE[key]["evidence"]
        log_id = prior["log_id"]
        fork = dict(kind="log-compromised", log_id=log_id, reason="head_equivocation",
                    observed_height=view["observation_point"]["block_height"], evidence_sha256=_sha(jcs(view["publisher_head"])))
        out = dict(admitted(LOG, [fork]), obligations=[close("log:" + log_id, COMPROMISED)])
        add("f2-" + slug, "A divergent authenticated checkpoint closes only its own log (" + slug + ")",
            source(key, trust_state=_trust(prior)), out, COMPROMISED, first, "close")

    # Closed refusal diagnostics are optional, never null. A failed producer
    # cannot smuggle a success envelope or claim a more favorable mode.
    empty = "A1-sha512-local/invalid"
    add("f3-bare-refusal", "An early refusal omits diagnostics and has zero writes",
        source(empty), refused(empty), WIRE, positive)
    for k, v in [("diagnostics", None), ("evidence", {}), ("evidence_mode", DIRECT), ("refusal_code", "x")]:
        bad = dict(DRAFT15_EVIDENCE[empty], **{k: v})
        add("f3-invalid-" + k.replace("_", "-"), "A producer refusal cannot carry invalid " + k,
            dict(source(empty), result=bad), {"writes": 0}, WIRE, positive)
    for slug, change in [("operation", {"operation": "unknown"}), ("writes", {"journal_writes": {}}),
                         ("verdict", {"verdict": "UNKNOWN"}), ("extra", {"other": True})]:
        add("f3-result-" + slug, "Check the producer result discriminator and closed fields",
            dict(source(_F1), result=dict(DRAFT15_EVIDENCE[_F1], **change)), {"writes": 0}, WIRE, positive)
    for slug, edit in [("extra", {"extra": False}), ("wrong-mode", {"evidence_mode": "other"})]:
        forged = copy.deepcopy(source(_F1))
        forged["result"]["evidence"].update(edit)
        add("f3-success-" + slug, "Reject an open or unrecognized producer success",
            forged, {"writes": 0}, WIRE, positive)
    gap = _provider(_GAP)
    for slug, edit, code in [
        ("null", {"payload": {"diagnostics": None}}, WIRE),
        ("unrelated", {"refusal_code": POLICY}, "PROVIDER_PROTOCOL_ERROR"),
        ("wrong-role", {"role": "session-host/1"}, "PROVIDER_PROTOCOL_ERROR"),
    ]:
        add("f3-frame-" + slug, "Refusal diagnostics remain bound to the provider and outer code",
            bare(dict(gap, **edit)), {"writes": 0}, code, first)

    # C2. Derive the expected withdrawal record from the independently
    # authenticated producer write. A proof gap cannot invent a verified cause.
    def spent_record(label):
        record = DRAFT15_EVIDENCE[label]["journal_writes"][0]["body"]
        return dict(kind="item-withdrawal", act_id=record["subject_id"], effective_height=record["chain_effective_height"],
                    **{k: record[k] for k in ("spend_txid", "cause_verified", "cause_commitment", "withdrawal_content_addr")
                       if k in record})

    spent = spent_record("C2-upgrade/pending")
    upgraded = spent_record("C2-upgrade/authenticated")
    act = close("act:" + spent["act_id"])
    inconsistent = copy.deepcopy(source("C2-upgrade/authenticated"))
    cause = next(r for r in inconsistent["result"]["diagnostics"]["presented_acts"] if r["cause_verified"])
    cause["status_proof"]["withdrawal_content_addr"] = A
    add("f3-unbound-cause", "A cause proof must match the commitment in the observed spend",
        inconsistent, {"writes": 0}, INVALID, positive)
    unrelated = copy.deepcopy(source(_D2))
    unrelated["result"]["diagnostics"]["release"]["target_sha256"] = A
    add("f4-foreign-target", "Never import authenticated closures from an unrelated target",
        unrelated, {"writes": 0}, INVALID, first)
    for slug, prior, delta in [
        ("pending", [], [spent]), ("mismatch", [spent], []), ("authenticated", [spent], [upgraded]),
        ("retry", [upgraded], []),
    ]:
        key = "C2-upgrade/" + slug
        add("f3-upgrade-" + slug, "Issue and upgrade one scoped withdrawal (" + slug + ")",
            source(key, facts=prior), refused(key, delta, [act]), PERMANENT, positive, "close")
    add("f3-historical", "An earlier evaluation cannot write or erase a later tombstone",
        source("C2-upgrade/historical", facts=[upgraded]), admitted(DIRECT))
    add("f3-withdrawal-only", "One withdrawn notary does not permanently ban package bytes",
        source("C2-adverse-observation/published"), admitted(DIRECT, [upgraded]))
    add("f3-withdrawal-gap", "An independent missing proof does not erase a confirmed withdrawal",
        source("D3-withdrawal-and-gap/missing-first"),
        refused("D3-withdrawal-and-gap/missing-first", [upgraded], [act]), PERMANENT, positive, "close")
    add("f3-spent-readonly", "An authenticated dry observation only reports a pending closure",
        source("C2-upgrade/pending", read_only=True),
        refused("C2-upgrade/pending", obligations=[close("act:" + spent["act_id"], dry=True)]),
        PERMANENT, positive, "pending_close")
    for field in ("cause_commitment", "spend_txid"):
        add("f3-conflict-" + field.replace("_", "-"), "The upgrade cannot change the existing spend identity",
            source("C2-upgrade/authenticated", facts=[dict(spent, **{field: C})]), {"writes": 0}, INVALID, positive)
    local = dict(closure_scope="target:" + TARGET, refusal_code=PERMANENT, reason="artifact_revoked_for_cause",
                 committed_at_unix=1)
    restored = "C3-reinstatement/restored"
    add("f3-restored", "A verified reinstatement can restore external status", source(restored), admitted(LOG, _marks(restored)))
    add("f3-permanent", "External reinstatement cannot clear a permanent local target closure",
        source(restored, trust_state=_trust(closures=[local])), dict(admitted(LOG), obligations=[close("target:" + TARGET)]),
        PERMANENT, first, "close")

    # D2. Keep every freeze at its own (cutoff, confirmation) point. No
    # synthetic (104,108) fact can be manufactured by joining two records.
    freezes = [dict(kind=w["kind"], **w["body"]) for w in DRAFT15_EVIDENCE[_D2]["journal_writes"]]
    assert [(f["cutoff_height"], f["confirmation_height"]) for f in freezes] == [(105, 108), (104, 109)]
    obligations = [close("log:" + f["log_id"], break_id=f["break_id"]) for f in freezes]
    add("f4-freezes", "Retain two authenticated freezes independently of break status", source(_D2),
        refused(_D2, freezes, obligations), PERMANENT, first, "close")
    add("f4-repeat", "A repeated observation cannot duplicate either freeze", source(_D2, facts=freezes),
        refused(_D2, obligations=obligations), PERMANENT, first, "close")
    add("f4-earlier", "An earlier confirmation can improve only the same freeze ID",
        source(_D2, facts=[dict(freezes[0], confirmation_height=110), freezes[1]]),
        refused(_D2, [freezes[0]], obligations), PERMANENT, first, "close")
    add("f4-tied-publication", "Prefer the lower transaction ID for otherwise tied standalone freezes",
        source(_D2, facts=[dict(freezes[0], txid="f" * 64), freezes[1]]),
        refused(_D2, [freezes[0]], obligations), PERMANENT, first, "close")
    add("f4-same-block-retry", "Inferior publication evidence cannot replace an existing freeze",
        source(_D2, facts=[dict(freezes[0], txid="0" * 64), freezes[1]]),
        refused(_D2, obligations=obligations), PERMANENT, first, "close")
    add("f4-actor-mismatch", "The same freeze ID cannot move to another actor",
        source(_D2, facts=[dict(freezes[0], actor_id=A)]), {"writes": 0}, INVALID, first)
    add("f4-id-mismatch", "One break ID cannot silently replace an existing cutoff",
        source(_D2, facts=[dict(freezes[0], cutoff_height=104)]), {"writes": 0}, INVALID, first)
    at108 = "D2-retain-cross-height/stored-104-108"
    at109 = "D2-retain-cross-height/stored-104-109"
    add("f4-at108", "At E104 and H108 neither complete freeze pair applies",
        source(at108, facts=freezes), admitted(LOG))
    add("f4-at109", "The cutoff at 104 becomes confirmed only at 109",
        source(at109, facts=freezes), refused(at109, obligations=[dict(obligations[1], status="pending_readonly")]),
        PERMANENT, first, "pending_close")
    fraud = "B3-proven-fraud/contradiction"
    fact = dict(kind="log-compromised", **DRAFT15_EVIDENCE[fraud]["journal_writes"][0]["body"])
    add("f4-compromise", "Verified equivocation survives a provider refusal without a provisional head",
        source(fraud), refused(fraud, [fact], [close("log:" + fact["log_id"], COMPROMISED)]), COMPROMISED, first, "close")
    key = "D1-release-104/current"
    b = DRAFT15_EVIDENCE[key]["journal_writes"][0]["body"]["closures"][0]
    record = dict(kind="controller-closure", role_policy_sha256=b["broken_policy_sha256"],
                  **{k: b[k] for k in ("actor_id", "role", "break_id", "confirmation_height", "cutoff_height")})
    add("f4-break", "A confirmed controller break produces a scoped credential obligation",
        source(key), refused(key, [record], [close("cred:" + record["role_policy_sha256"], break_id=b["break_id"])]),
        PERMANENT, first, "close")
    add("f4-break-history", "An explicit historical horizon is read-only even when E equals H",
        dict(source(key), context=dict(CTX, horizon_height=110)),
        refused(key, obligations=[close("cred:" + record["role_policy_sha256"], dry=True, break_id=b["break_id"])]),
        PERMANENT, first, "pending_close")
    # Only a break on the publisher and its policy, confirmed by the current
    # horizon and effective by issuance, can close this particular release.
    issued = direct["payload"]["anchor_height"]
    issuer = direct["payload"]["issuer"]
    pin = dict(record, actor_id=issuer["actor_id"], role_policy_sha256=issuer["role_policy_sha256"],
               cutoff_height=issued, confirmation_height=110, role="release")
    for slug, edit in [("other-actor", {"actor_id": A}), ("other-role", {"role": "notary"}),
                       ("later-issuance", {"cutoff_height": issued + 1}), ("later-horizon", {"confirmation_height": 111})]:
        add("f4-scope-" + slug, "Retained closures are scoped to an affected issuance (" + slug + ")",
            source(_F1, facts=[dict(pin, **edit)]), admitted(DIRECT))
    add("f4-scope-exact", "A matching publisher break at the exact issuance and confirmation is decisive",
        source(_F1, facts=[pin]), dict(admitted(DIRECT), obligations=[
            close("cred:" + pin["role_policy_sha256"], break_id=pin["break_id"])]), PERMANENT, positive, "close")
    review = DRAFT15_EVIDENCE[_HARDENED]["evidence"]["presented_acts"][0]
    scoped = dict(pin, role="notary", actor_id=review["notary_actor_id"],
                  role_policy_sha256=review["role_policy_sha256"], cutoff_height=review["anchor"]["block_height"])
    for slug, edit, blocked in [
        ("cutoff", {}, True), ("publisher-only", {"role": "release"}, False),
        ("different-actor", {"actor_id": A}, False), ("other-key", {"role_policy_sha256": B}, False),
        ("not-yet-confirmed", {"confirmation_height": 111}, False),
        ("after-issuance", {"cutoff_height": scoped["cutoff_height"] + 1}, False),
    ]:
        add("f4-review-" + slug, "Count only endorsements independent of the scoped break (" + slug + ")",
            source(_HARDENED, policy=hardened, facts=[dict(scoped, **edit)]),
            admitted(LOG, [] if blocked else _marks(_HARDENED)), POLICY if blocked else None,
            "d14b-f2-three-heads")
    withdrawn = dict(spent, act_id=review["act_id"], effective_height=110)
    add("f4-withdrawn-at-tip", "A prior spend effective exactly at E removes the withdrawn review",
        source(_HARDENED, policy=hardened, facts=[withdrawn]), admitted(LOG), POLICY, "d14b-f2-three-heads")
    add("f4-before-withdrawal", "A later spend does not disqualify a review at the earlier evaluation",
        source(_HARDENED, policy=hardened, facts=[dict(withdrawn, effective_height=111)]), admitted(LOG, _marks(_HARDENED)))


def _edges(c):
    # Structural checks have independent controls on either side of the
    # signing and state byte limits. The signatures below still cover the
    # original payload, so a changed but well-shaped payload fails verification.
    sign_ok = "d14b-p2-b-ml-dsa-65-invocation"
    signed = c.get(sign_ok)
    env = signed["envelope"]
    sig_error = "CRYPTO_SIGNATURE_INVALID"
    tx = env["payload"]
    nested = []
    # The signed payload and its arguments map consume two of the 64
    # containers. Count the innermost empty array as one level too.
    for _ in range(61):
        nested = [nested]
    for name, change, code in [
        ("integer-max", {"issued_at": 9007199254740991}, sig_error),
        ("integer-over", {"issued_at": 9007199254740992}, "WIRE_NUMBER"),
        ("negative", {"issued_at": -1}, "WIRE_NUMBER"),
        ("integer-type", {"issued_at": True}, WIRE),
        ("argument-key", {"arguments": {"é": 1}}, "WIRE_STRING"),
        ("argument-controls", {"arguments": {"value": "\u007f"}}, "WIRE_STRING"),
        ("argument-map", {"arguments": {str(i): i for i in range(64)}}, sig_error),
        ("argument-depth-limit", {"arguments": {"nested": nested}}, sig_error),
        ("argument-depth", {"arguments": {"nested": [nested]}}, "WIRE_SIZE"),
    ]:
        data = dict(signed, envelope=dict(env, payload=dict(tx, **change)))
        c.add("p2-" + name, "Validate the signed payload boundary (" + name + ")", data, module=SIGNER,
              runner="trust_proof_gate", control=sign_ok, code=code)
    c.add("p2-missing-alg", "A malformed policy cannot select an implicit signing algorithm",
          dict(signed, envelope=dict(env, policy={})), module=SIGNER, runner="trust_proof_gate", control=sign_ok, code=WIRE)
    receipt = DRAFT15_WIRE["B-ml-dsa-65-receipt"]["envelope"]
    room = 262144 - len(jcs(dict(receipt["payload"], diagnostic="")))
    for extra, code in enumerate((sig_error, "WIRE_SIZE")):
        c.add("p2-max-payload-" + str(extra), "Measure signing payload bytes before verifying the signature",
              dict(signed, envelope=receipt, diagnostic_bytes=room + extra), module=SIGNER, runner="trust_proof_gate",
              code=code, control="d14b-p2-b-ml-dsa-65-receipt")

    # API corruption must not produce a successful close or a new operation.
    ok = "d14b-f7-close"
    close = c.get(ok)
    data = close["state"]
    row = data["operations"][0]
    stale = dict(row, invocation_content_addr=A)
    broken = {"reason": "f7_recovery_incomplete", "writes": 0}
    # Independently check structure and canonical ordering, even for a
    # session close that need not re-read any individual operation.
    for label, damaged in [
        ("shape", dict(data, unrecognized=True)),
        ("order", dict(data, closed_grants=[dict(data["closed_grants"][0], grant_id=D),
                                          dict(data["closed_grants"][0], grant_id=A)])),
    ]:
        c.add("f7-invalid-journal-" + label, "Do not acknowledge a journal with invalid " + label,
              dict(close, state=damaged), module=AUTHORITY, runner="profile_gate",
              control=ok, code=DENY, outputs=broken)
    for label, ops in [
        ("count", [dict(row, dispatch_count=0, effect_count=0)]),
        ("blocked", [dict(row, state="closed_blocked", dispatch_count=2)]),
        ("order", [dict(row, operation_id=D[:32]), stale]),
        ("duplicate", [row, dict(stale, operation_id=D[:32])]),
    ]:
        if label == "blocked":
            del ops[0]["receipt_verdict"], ops[0]["receipt_content_addr"]
        c.add("f7-damaged-" + label, "Retain all state when the recovered record is inconsistent (" + label + ")",
              dict(close, state=dict(data, operations=ops)), module=AUTHORITY, runner="profile_gate",
              control=ok, code=DENY, outputs=broken)
    chunks = [64, 63]
    fields = {str(i): ["x" * 4096] * n for i, n in enumerate(chunks)}
    padded = dict(data, extensions={"non_critical": {"curator.example/padding": dict(fields, tail="")}})
    tail = 524288 - len(jcs(padded))
    assert 0 < tail < 4096
    for extra, reason in enumerate(("seallink_session_invalid", "f7_recovery_incomplete")):
        c.add("f7-limit-" + str(extra), "Check the complete state size before accepting session evidence",
              dict(close, extension_chunks=chunks, extension_tail=tail+extra, session_authenticated=False),
              module=AUTHORITY, runner="profile_gate", control=ok, code=DENY, outputs=dict(reason=reason, writes=0))
    # The reservation fits byte-for-byte, but its maximum terminal receipt
    # cannot be acknowledged in the same state file. Refuse before dispatch.
    reserved = c.get("d14b-f7-l1")["state"]
    available = 524288 - len(jcs(dict(reserved, extensions=padded["extensions"])))
    assert 0 < available < 4096
    for phase in ("prepare", "reserve"):
        original = c.get("d14b-f7-" + phase)
        c.add("f7-no-room-" + phase, "Require space to persist the terminal outcome before " + phase,
              dict(original, extension_chunks=chunks, extension_tail=available), module=AUTHORITY,
              runner="profile_gate", control="d14b-f7-" + phase, code="RESOURCE_LIMIT_EXCEEDED", outputs={"writes": 0})
    cut = c.get("d14b-f7-l2")
    for label, update in [("boolean", {"effect_count": True}), ("buckets", {"buckets": {}})]:
        c.add("f7-reservation-" + label, "Only a complete typed reservation qualifies for recovery",
              dict(cut, reservation=dict(cut["reservation"], **update)), module=AUTHORITY, runner="profile_gate",
              control=ok, code=DENY, outputs=broken)
    c.add("f7-off", "A live invocation needs the signer and broker in addition to authority",
          dict(cut, enabled_modules=[AUTHORITY]), module=AUTHORITY, runner="profile_gate",
          control=ok, code=DISABLED, outputs=dict(NO_MODULE, writes=0))
    corrupt = c.get("d14b-f7-retry-admit-receipt")
    corrupt["state"]["operations"][0]["receipt_content_addr"] = _sha(jcs(DRAFT15_RECEIPTS["refuse"]))
    corrupt["receipt"] = DRAFT15_RECEIPTS["refuse"]
    c.add("f7-corrupt-retry", "A matching address cannot substitute a different recorded verdict", corrupt,
          module=AUTHORITY, runner="profile_gate", control=ok, code=DENY, outputs=broken)
    corrupt = c.get("d14b-f7-retry-refuse-receipt")
    corrupt["state"]["operations"][0]["receipt_refusal_code"] = "INVOKE_REPLAY"
    c.add("f7-corrupt-retry-code", "An identical REFUSE retry must also match the recorded refusal code",
          corrupt, module=AUTHORITY, runner="profile_gate", control="d14b-f7-retry-refuse-receipt",
          code=DENY, outputs=broken)

    # These cases deliberately keep the provider envelope well-formed while
    # varying the independent source or local-policy assertion.
    f1 = c.get("d14b-f1-published")
    two = _provider(_TWO)
    def check(label, inp, code, *, out=None, control="d14b-f1-published"):
        c.add("f2-edge-" + label, "Enforce the consumer boundary (" + label + ")", inp, runner="trust_proof_gate",
              module=ARTIFACT, code=code, outputs=out or {"writes": 0}, control=control)

    for label, diff in [("local-scheme", {"scheme": "unknown"}), ("local-length", {"digest": "abc"})]:
        check(label, dict(f1, artifact_identity=dict(TREE, **diff)), WIRE)
    check("no-response", {k: v for k, v in f1.items() if k != "result"}, WIRE)
    check("extra-identity", dict(f1, artifact_identity=dict(TREE, extra=True)), WIRE)
    check("unregistered-param", dict(f1, artifact_identity=dict(TREE, params={"filename": "unknown"})), WIRE)
    fsverity = dict(scheme="fsverity-sha256", digest=A)
    fixed = dict(version=1, hash_alg="sha256", block_size=4096, salt_hex="")
    check("fixed-missing", dict(f1, artifact_identity=fsverity), WIRE)
    check("fixed-wrong", dict(f1, artifact_identity=dict(fsverity, params=dict(fixed, block_size=512))), WIRE)
    check("fixed-other-target", dict(f1, artifact_identity=dict(fsverity, params=fixed)), INVALID)
    for label, code in [("unknown-code", "UNKNOWN_PROVIDER_CODE"), ("outer-close", COMPROMISED)]:
        frame = dict(_provider(_GAP), payload={}, refusal_code=code)
        check(label, dict(op="seallink_artifact_v2", context=CTX, envelope=frame, artifact_identity=TREE), WIRE)
    check("unbound", dict(f1, context={"authenticated": True}), WIRE)
    check("invalid-quorum", dict(f1, policy={"notary_quorum": True}), WIRE)
    check("foreign-field", dict(f1, result=dict(f1["result"], evidence=dict(f1["result"]["evidence"], observation="present"))), WIRE)
    gap = dict(DRAFT15_EVIDENCE[_GAP])
    check("other-reason", dict(f1, result=dict(gap, refusal_code="CRED_ISSUER_CLOSED")), WIRE)
    frame = _provider(_D2)
    frame["refusal_code"] = POLICY
    freezes = c.prior["d14b-f4-freezes"]
    expected_freeze = next(row["expected"] for row in c.cases if row["case_id"] == "d14b-f4-freezes")
    c.add("f4-outer-code", "Local closures are composed only after authenticating the provider refusal",
          {**{k: v for k, v in freezes.items() if k != "result"}, "envelope": frame}, module=ARTIFACT,
          runner="trust_proof_gate", code=PERMANENT, control="d14b-f2-batch-two",
          verdict="close", outputs=expected_freeze["outputs"])

    def projected(doc, **edits):
        return dict(op="seallink_artifact_v2", context=CTX, envelope=doc, artifact_identity=TREE) | edits

    tracked_out = dict(writes=0, delta=[], obligations=[], producer_verdict="ADMIT", evidence_mode=LOG, target_sha256=TARGET)
    witness = dict(two, payload=dict(two["payload"], witness_verified=True, witness_key_ids=["independent"]))
    check("witness", projected(witness, context=dict(CTX, verified_witnesses=["independent"]), read_only=True),
          None, out=tracked_out)
    spv = dict(two, payload=dict(two["payload"], verification_tier="tier2_spv"))
    check("spv-assertion", projected(spv), INVALID)
    check("spv-verified", projected(spv, context=dict(CTX, spv_verified=True), read_only=True,
          policy={"min_verification_tier": "tier2_spv"}), None, out=tracked_out)
    bad = copy.deepcopy(two)
    authority = bad["payload"]["per_authority_status"][0]
    bad["payload"]["per_authority_status"].append(dict(authority, name="id/alternate"))
    check("second-publisher", projected(bad), WIRE)
    check("malformed-status", projected(dict(two, payload=dict(two["payload"], log_failures=[]))), WIRE)
    check("missing-break", projected(dict(two, payload=dict(two["payload"], break_status="unavailable"))), WIRE)
    details = [{"subject_kind": "status", "assessment": "unavailable", "missing_proof": "controller"}]
    check("unknown-status", projected(dict(two, payload=dict(two["payload"], break_status="unavailable",
          break_details=details))), UNAVAILABLE, out=tracked_out)
    # A verified veto remains adverse independently of the claim count.
    stale = _provider("B3-act-status-gap/known-issuance")
    row = next(r for r in stale["payload"]["per_authority_status"] if r["role"] == "notary")
    check("missing-status", projected(stale, policy={"veto_authorities": [row["name"]]}), UNAVAILABLE, out=tracked_out)
    unpublished = copy.deepcopy(two)
    unpublished["payload"]["per_authority_status"][0]["fresh"] = False
    check("stale-publisher", projected(unpublished), UNAVAILABLE, out=tracked_out)
    vetoed = _provider(_HARDENED)
    review = next(r for r in vetoed["payload"]["per_authority_status"] if r["role"] == "notary")
    subject = next(t for t in review["subjects"] if t["key"].startswith("target:"))
    subject.update(status="vetoed", denial_state_seq=1, record_content_addr=B, record_checkpoint_id=C,
                   record_batch_proof_sha256=D, record_kind="revocation")
    check("active-veto", projected(vetoed), POLICY, out=tracked_out)
    # Stored evidence and an otherwise admissible response exercise exact
    # equality for both heights without relying on the producer's verdict.
    second = freezes["result"]["journal_writes"][1]["body"]
    early = _provider("D2-retain-cross-height/stored-104-108")
    early["payload"]["observation_point"]["block_height"] = 109
    report = dict(kind="durable_close", closure_scope="log:" + second["log_id"], refusal_code=PERMANENT,
                  break_id=second["break_id"], status="pending_readonly")
    c.add("f4-apply-saved-cutoff", "At the exact confirmation and cutoff, saved evidence independently blocks use",
          projected(early, facts=[dict(kind="log-freeze", **second)]), module=ARTIFACT, runner="trust_proof_gate",
          code=PERMANENT, verdict="pending_close", control="d14b-f4-at108", outputs=dict(tracked_out, obligations=[report]))
