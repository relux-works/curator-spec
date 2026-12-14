"""Wave 14A contract witnesses. All expected decisions are authored here."""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path

from _pqc_kats import DRAFT14_EVIDENCE, DRAFT14_WIRE
from _vector_expectations import jcs, load_json

ROOT = Path(__file__).resolve().parent.parent
A, B, C, D = (c * 64 for c in "abcd")
TARGET = "3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105"
TREE = {"scheme": "works.relux.curator/dir-tree-sha256",
        "digest": "82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d"}


def _sha(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _request(doc: dict) -> dict:
    doc = copy.deepcopy(doc)
    doc.setdefault("binding", {})["request_digest"] = _sha(jcs({"operation": doc["operation"], "payload": doc["payload"]}))
    return doc


class _Cases:
    def __init__(self, build, earlier):
        self.build = build
        self.index = {row["case_id"]: row for row in earlier}
        self.rows = []

    def inputs(self, cid):
        return copy.deepcopy(self.index[cid]["inputs"])

    def add(self, slug, desc, inputs, *, runner=None, rules=None, module=None, cls=None,
            control=None, code=None, outputs=None, verdict=None):
        source = self.index[control] if control else {}
        expected = {"verdict": verdict or ("refuse" if code else "admit"), "refusal_code": code}
        if outputs is not None:
            expected["outputs"] = outputs
        cid = "d14a-" + slug
        assert cid not in self.index
        assert not code or source["expected"]["verdict"] == "admit"
        owner = module or source.get("module", "core")
        row = self.build(cid, runner or source["runner"], desc, copy.deepcopy(inputs), expected,
                         module=owner, rule_ids=rules or source["rule_ids"],
                         conformance_class=cls or (source.get("conformance_class") if owner == source.get("module") else None),
                         positive_control_id=control if code else None)
        self.rows.append(row)
        self.index[cid] = row
        return cid


def _evidence(c):
    # Wire checks verify structure. The gate tests independently verify coverage and both signatures.
    valid = c.add("01-signed-matrix", "Closed class-qualified evidence embeds the signed pairs",
                  {"doc": DRAFT14_EVIDENCE}, runner="wire_validate", rules=["CR-WIRE-002", "CR-ARCH-010"])
    for key in ("revision", "platforms", "declared_modules"):
        inp = c.inputs(valid)
        del inp["doc"]["implementations"]["curator-py"][key]
        c.add("01-omit-" + key.replace("_", "-"), "Each participant binds " + key,
              inp, control=valid, code="WIRE_MEMBER")
    inp = c.inputs(valid)
    inp["doc"]["implementations"]["curator-py"]["conformance_class"] = "all"
    c.add("01-all-is-not-live", "The full reference scope cannot appear as a live class", inp,
          control=valid, code="WIRE_MEMBER")
    inp = c.inputs(valid)
    del inp["doc"]["differential_pair_runs"]
    c.add("01-no-sidecar", "External pair records cannot replace the signed matrix", inp,
          control=valid, code="WIRE_MEMBER")
    inp = c.inputs(valid)
    runs = inp["doc"]["differential_pair_runs"][0]["executed_variants"]
    runs[-1] = runs[0]
    c.add("01-duplicate-execution", "A repeated execution cannot replace an omitted execution", inp,
          control=valid, code="WIRE_MEMBER")


def _client(c):
    # A client never discards an unresolved lease or retries an ambiguous spawn.
    client = {"op": "host_client", "enabled_modules": ["core", "session-host-v1"],
              "operation_id": A, "reply_operation_id": A, "reconcile_state": "started"}
    good = c.add("03-host-reconcile", "A bound started response retains the lease", client,
                 runner="provider_gate", rules=["CR-PROV-008", "CR-HOME-008"],
                 outputs={"lease_retained": True, "may_retry": False})
    c.add("03-host-not-started", "Only verified not_started permits a retry", dict(client, reconcile_state="not_started"),
          control=good, outputs={"lease_retained": False, "may_retry": True})
    for slug, delta, code, out in [
        ("disabled", {"enabled_modules": ["core"]}, "MODULE_UNSUPPORTED", {"reason": "module_disabled", "effects": []}),
        ("lost-ack", {"reconcile_state": "unknown"}, "LEASE_RECONCILE_REQUIRED", {"lease_retained": True}),
        ("wrong-reply", {"reply_operation_id": B}, "PROVIDER_PROTOCOL_ERROR", None),
        ("unrecognized", {"reconcile_state": "stale"}, "WIRE_MEMBER", None),
    ]:
        c.add("03-host-" + slug, "Client rejects an unsafe reconciliation outcome (" + slug + ")",
              dict(client, **delta), control=good, code=code, outputs=out)
    frame = c.add("03-frame-spawn-limit", "A spawn frame can reach the 4 MiB cap",
                  {"op": "host_client_frame", "host_op": "spawn", "payload_bytes": 4194304},
                  runner="provider_gate", rules=["CR-PROV-008"])
    c.add("03-frame-spawn-over", "Reject an oversized spawn frame before dispatch",
          dict(c.inputs(frame), payload_bytes=4194305), control=frame, code="WIRE_SIZE")

    # Preserve richer homes, including overlapping roots and leases of foreign providers.
    gc = dict(op="shared_home_gc", complete=True, dormant_references=[A, C], active_leases={"foreign": B},
              generation_pins=[C], store=[A, B, C, D])
    expected = dict(protected=[A, B, C], collectible=[D], retained_leases=["foreign"], effects=[])
    scan = c.add("03-gc-richer-home", "Dormant references and a foreign active lease both protect store objects",
                 gc, runner="policy_eval", rules=["CR-LOCK-012"], outputs=expected)
    c.add("03-gc-no-collection", "Every object reachable through a pin, reference or lease survives",
          dict(gc, store=[B, C, A], generation_pins=[C, D]), control=scan,
          outputs=dict(expected, protected=[A, B, C, D], collectible=[]))
    c.add("03-gc-incomplete", "A partial scan gives no deletion authority", dict(gc, complete=False),
          control=scan, code="STATE_CONTENTION", outputs={"effects": []})

    # The same provider admit is subordinate to local freshness, pinning, vetoes and consent.
    reply = c.inputs("sec-d5-schema-trust-verifier-signed-git-registry-omits-log-fields-admit")["doc"]
    reply["provider_id"] = "pinned"
    reply["payload"].update(anchor_type="https-witness", evidence_mode="curator_registry",
                            subject_mapping_version="curator-registry-id-v2", log_id=A,
                            checkpoint_seq=2, tree_size=2, checkpoints_root=B, batch_root=C, denials_root=D,
                            revocation_state_seq=1, checkpoint_digest="sha256:" + A, checkpoint_age_seconds=60,
                            algorithms_used=["ml-dsa-65"], witness_verified=True, witness_key_ids=["witness"],
                            notary_key_ids=["notary"], veto_coverage="complete",
                            per_authority_status=[{"authority_id": "notary", "status": "present"}])
    consent = dict(requires_consent=True, target_digest="sha256:" + C, granted_digest="sha256:" + C,
                   target_subject_id="pkg", granted_subject_id="pkg")
    hwm = dict(checkpoint_seq=1, tree_size=1, checkpoints_root=A, batch_root=B, denials_root=C, revocation_state_seq=0)
    obs = dict(op="provider_verdict", enabled_modules=["core", "registry-service-v1"], response=reply,
               operation_id=reply["operation_id"], request_digest="sha256:" + A, provider_id="pinned", log_id=A,
               witness_key_ids=["witness"], checkpoint_max_age_seconds=60, min_pq_category=3,
               required_notaries=["notary"], require_complete_veto=True, consent=consent, read_only=False,
               persisted_hwm=hwm)
    accept = c.add("03-bound-provider", "Pinned fresh evidence meets local floors at equality", obs,
                   runner="trust_proof_gate", rules=["CR-PROV-007", "CR-PLCY-007"],
                   outputs={"gatekeeper_admitted": True, "persist_hwm": True})
    c.add("03-bound-read-only", "A dry check reports admission without persisting a high-water mark",
          dict(obs, read_only=True), control=accept, outputs={"gatekeeper_admitted": True, "persist_hwm": False})
    for slug, change, code in [
        ("unavailable", {"response": None}, "TRUST_VERIFICATION_UNAVAILABLE"),
        ("wrong-request", {"request_digest": "sha256:" + B}, "PROVIDER_PROTOCOL_ERROR"),
        ("wrong-operation", {"operation_id": B}, "PROVIDER_PROTOCOL_ERROR"),
        ("wrong-provider", {"provider_id": "other"}, "PROVIDER_PROTOCOL_ERROR"),
        ("wrong-log", {"log_id": C}, "TICKET_PROOF_INVALID"),
        ("wrong-witness", {"witness_key_ids": ["other"]}, "CRYPTO_KEY_INVALID"),
        ("local-floor", {"min_pq_category": 5}, "CRYPTO_SUITE_POLICY_DENIED"),
        ("missing-notary", {"required_notaries": ["notary", "second"]}, "ARTIFACT_POLICY_DENIED"),
        ("consent-digest", {"consent": dict(consent, granted_digest="sha256:" + A)}, "INTERACTION_REQUIRED"),
        ("consent-subject", {"consent": dict(consent, granted_subject_id="other")}, "INTERACTION_REQUIRED"),
        ("consent-missing", {"consent": {"requires_consent": True}}, "INTERACTION_REQUIRED"),
        ("rollback", {"persisted_hwm": dict(hwm, tree_size=3, checkpoint_seq=3, revocation_state_seq=2)}, "REVOCATION_STATE_ROLLBACK"),
    ]:
        inp = dict(obs, **change)
        if change.get("response", False) is None:
            del inp["response"]
        c.add("03-verdict-" + slug, "Local client refuses " + slug + " independently of provider approval",
              inp, control=accept, code=code)
    c.add("03-proof-disabled", "A required but disabled proof provider fails closed",
          dict(obs, enabled_modules=["core"]), control=accept, code="MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})
    for slug, delta, code in [
        ("stale", {"checkpoint_age_seconds": 61}, "TRUST_VERIFICATION_UNAVAILABLE"),
        ("partial-veto", {"veto_coverage": "presented_only"}, "ARTIFACT_POLICY_DENIED"),
        ("unavailable-veto", {"per_authority_status": [{"authority_id": "notary", "status": "unavailable"}]}, "ARTIFACT_POLICY_DENIED"),
        ("missing-root", {"batch_root": None}, "WIRE_MEMBER"),
    ]:
        inp = c.inputs(accept)
        inp["response"]["payload"].update(delta)
        c.add("03-verdict-" + slug, "A nominal provider admit cannot override " + slug, inp, control=accept, code=code)
    for ro in (False, True):
        c.add("03-fork-" + ("report" if ro else "commit"), "Divergent roots at equal sequence close locally",
              dict(obs, read_only=ro, persisted_hwm=dict(hwm, checkpoint_seq=2, tree_size=2)), control=accept,
              code="TRUST_LOG_COMPROMISED", verdict="pending_close" if ro else "close")

    # Bind actual role responses before composing a verified closure. A stale
    # or unpinned assertion cannot create a permanent tombstone.
    closing = c.inputs(accept)
    closing["response"].update(verdict="close", refusal_code="TRUST_REVOKED_PERMANENT")
    closing["response"]["payload"].update(
        admission="refuse", obligations=[{"kind": "durable_close", "refusal_code": "TRUST_REVOKED_PERMANENT",
                                         "reason": "artifact_revoked_for_cause", "closure_scope": "target:" + A}])
    for ro in (False, True):
        for missing in (False, True):
            c.add("03-verified-close-" + ("dry" if ro else "persist") + ("-unavailable" if missing else ""),
                  "Bound fresh closure is reported on dry runs and survives independent unavailability",
                  dict(closing, read_only=ro, other_source_unavailable=missing), control=accept,
                  code="TRUST_REVOKED_PERMANENT", verdict="pending_close" if ro else "close",
                  outputs={"obligations_count": 1, "obligation_status": "pending_readonly" if ro else "committed",
                           "secondary_refusal_code": "TRUST_VERIFICATION_UNAVAILABLE" if missing else None})
    unverified = copy.deepcopy(closing)
    payload = unverified["response"]["payload"]
    keep = {"admission", "algorithms_used", "anchor_type", "notary_key_ids",
            "obligations", "witness_key_ids", "witness_verified"}
    unverified["response"]["payload"] = {**{k: payload[k] for k in keep}, "observation": "unavailable"}
    c.add("03-unverified-close", "One unavailable assertion cannot establish a new verified closure",
          unverified, control=accept, code="TRUST_VERIFICATION_UNAVAILABLE")
    for name, delta, code in [
        ("no-witness", {"witness_verified": False}, "CRYPTO_KEY_INVALID"),
        ("unknown-witness", {"witness_key_ids": ["witness", "other"]}, "CRYPTO_KEY_INVALID"),
        ("stale", {"checkpoint_age_seconds": 61}, "TRUST_VERIFICATION_UNAVAILABLE"),
        ("no-algorithm", {"algorithms_used": []}, "CRYPTO_SUITE_POLICY_DENIED"),
    ]:
        inp = copy.deepcopy(closing)
        inp["response"]["payload"].update(delta)
        c.add("03-close-" + name, "Reject unqualified closure before persistence (" + name + ")",
              inp, code=code, control=accept)

    # SPEC-04 §4.4. A verified fork closes the pinned log even on first contact
    # with an expired checkpoint. An outage remains a separate observation.
    fork = copy.deepcopy(closing)
    del fork["persisted_hwm"]
    fork["response"]["refusal_code"] = "TRUST_LOG_COMPROMISED"
    log_close = dict(kind="durable_close", refusal_code="TRUST_LOG_COMPROMISED",
                     reason="checkpoint_equivocation", closure_scope="log:" + A)
    fork["response"]["payload"].update(checkpoint_age_seconds=61, obligations=[log_close])
    for ro in (False, True):
        for missing in (False, True):
            c.add("03-stale-fork-" + ("report" if ro else "commit") + ("-unavailable" if missing else ""),
                  "Verified first-contact equivocation survives expiry and independent unavailability",
                  dict(fork, read_only=ro, other_source_unavailable=missing), control=accept,
                  verdict="pending_close" if ro else "close", code="TRUST_LOG_COMPROMISED",
                  outputs={"obligations_count": 1, "obligation_status": "pending_readonly" if ro else "committed",
                           "secondary_refusal_code": "TRUST_VERIFICATION_UNAVAILABLE" if missing else None})

    # Only qualified evidence about the bound log can trigger an early closure.
    c.add("03-stale-fork-unpinned", "An unpinned witness cannot establish a log fork",
          dict(fork, witness_key_ids=["other"]), control=accept, code="CRYPTO_KEY_INVALID")
    wrong_scope = copy.deepcopy(fork)
    wrong_scope["response"]["payload"]["obligations"][0]["closure_scope"] = "log:" + B
    c.add("03-stale-fork-scope", "The verified log cannot authorize closing another log",
          wrong_scope, control=accept, code="TICKET_PROOF_INVALID")

    # Neither the provider's ordering nor its primary code bypasses local
    # precedence. Only a fresh checkpoint can add a new artifact tombstone.
    revocation = closing["response"]["payload"]["obligations"][0]
    for age, count, secondary in [(60, 2, None), (61, 1, "TRUST_VERIFICATION_UNAVAILABLE")]:
        for first in (True, False):
            mixed = copy.deepcopy(fork)
            obligations = [log_close, revocation] if first else [revocation, log_close]
            mixed["response"]["refusal_code"] = obligations[0]["refusal_code"]
            mixed["response"]["payload"].update(checkpoint_age_seconds=age, obligations=obligations)
            c.add(f"03-mixed-close-{age}-" + ("log-first" if first else "artifact-first"),
                  "Equivocation takes priority and only fresh evidence adds the artifact closure",
                  mixed, control=accept, code="TRUST_LOG_COMPROMISED", verdict="close",
                  outputs={"obligations_count": count, "obligation_status": "committed",
                           "secondary_refusal_code": secondary})
    regressed = copy.deepcopy(fork)
    regressed["response"]["payload"].update(checkpoint_age_seconds=60, obligations=[log_close, revocation])
    c.add("03-fork-before-rollback", "A regressed checkpoint cannot suppress verified equivocation",
          dict(regressed, persisted_hwm=dict(hwm, tree_size=3, checkpoint_seq=3, revocation_state_seq=2),
               other_source_unavailable=True),
          control=accept, code="TRUST_LOG_COMPROMISED", verdict="close",
          outputs={"obligations_count": 1, "obligation_status": "committed",
                   "secondary_refusal_code": "REVOCATION_STATE_ROLLBACK"})
    c.add("03-fork-corroborated", "Local and provider evidence of the same fork report one pending closure",
          dict(fork, read_only=True, persisted_hwm=dict(hwm, checkpoint_seq=2, tree_size=2)),
          control=accept, code="TRUST_LOG_COMPROMISED", verdict="pending_close",
          outputs={"obligations_count": 1, "obligation_status": "pending_readonly", "secondary_refusal_code": None})

    for threshold in (0, True, 2, 17):
        c.add("03-local-threshold-" + str(threshold).lower(), "A delegated admit still has to meet a valid local quorum",
              dict(obs, witness_threshold=threshold), control=accept,
              code="CRYPTO_SIGNATURE_INVALID" if threshold == 2 else "CONFIG_KNOB_UNKNOWN")
    threshold_max = c.inputs(accept)
    threshold_max.update(witness_key_ids=[f"w{i}" for i in range(16)], witness_threshold=16)
    threshold_max["response"]["payload"]["witness_key_ids"] = threshold_max["witness_key_ids"]
    c.add("03-quorum-max", "Exactly sixteen pinned distinct witnesses meet the upper boundary",
          threshold_max, control=accept, outputs={"gatekeeper_admitted": True, "persist_hwm": True})
    c.add("03-missing-other-required", "Admission needs every required source",
          dict(obs, other_source_unavailable=True), control=accept, code="TRUST_VERIFICATION_UNAVAILABLE")
    refused = c.inputs(accept)
    refused["response"].update(verdict="refuse", refusal_code="TRUST_VERIFICATION_UNAVAILABLE",
                               reason="verifier_unreachable", payload={})
    c.add("03-verifier-refused", "An authenticated unavailable reply never grants access", refused,
          control=accept, code="TRUST_VERIFICATION_UNAVAILABLE")

    # A verified independent closure survives a simultaneous unavailable source in either order.
    vc = c.add("03-composition", "Two available local decisions admit without closure",
               {"checks": [{"observation": "present", "verdict": "admit"}] * 2},
               runner="verdict_compose", rules=["CR-WIRE-008"], outputs={"obligations_count": 0})
    for ro in (False, True):
        for reverse in (False, True):
            checks = [{"observation": "unavailable", "verdict": "refuse", "refusal_code": "TRUST_VERIFICATION_UNAVAILABLE"},
                      {"observation": "present", "verdict": "close", "refusal_code": "TRUST_REVOKED_PERMANENT", "scope": "target:" + A}]
            c.add("03-closure-" + ("report" if ro else "commit") + ("-first" if reverse else "-last"),
                  "Unavailability cannot discard a separately verified permanent closure",
                  {"checks": checks[::-1] if reverse else checks, "read_only": ro}, control=vc,
                  code="TRUST_REVOKED_PERMANENT", verdict="pending_close" if ro else "close",
                  outputs={"obligations_count": 1, "obligation_status": "pending_readonly" if ro else "committed",
                           "secondary_refusal_code": "TRUST_VERIFICATION_UNAVAILABLE"})


def _interop(c):
    # Shared artifact target and the local-only SHA-512 scheme have different boundaries.
    rules = ["PR-SLNK-002", "CR-WIRE-005"]
    artifact = c.add("04-tree-digest-sha256-ignores-ds-store", "Joint ADR 1 target for tree-digest-sha256-ignores-ds-store",
                     {"artifact_identity": TREE, "boundary": "seallink"}, runner="artifact_target_id",
                     rules=rules, module="seallink-artifact-v1", outputs={"target_sha256": TARGET})
    sha512 = {"scheme": "works.relux.curator/dir-tree-sha512", "digest": "f" * 128}
    c.add("04-sha512-local", "The full 128-hex tree identity is valid in Curator",
          {"artifact_identity": sha512, "boundary": "curator"}, runner="artifact_target_id", rules=["CR-WIRE-005"])
    c.add("04-sha512-interchange", "The interchange refuses SHA-512 without truncation",
          {"artifact_identity": sha512, "boundary": "seallink"}, control=artifact, code="WIRE_MEMBER")
    c.add("04-sha512-relabel", "Relabeling 128 hex as SHA-256 is invalid",
          {"artifact_identity": dict(TREE, digest="f" * 128), "boundary": "seallink"}, control=artifact, code="WIRE_MEMBER")
    c.add("04-boundary-closed", "Unknown interchange cannot default to the local rules",
          {"artifact_identity": TREE, "boundary": "unknown"}, control=artifact, code="WIRE_MEMBER")

    # Retain a transitive module failure after removing the registry edge on artifacts.
    receipt = c.inputs("sec-d8-wire-gc-readonly-import-receipt-admit")["doc"]
    imp = c.add("03-import-dependencies", "A converter with its harness dependency can read its receipt",
                {"doc": receipt, "enabled_modules": ["core", "session-import-v1", "harness-qualification-v1"]},
                runner="wire_validate", rules=["PR-SIMP-001", "CR-WIRE-009"], module="session-import-v1")
    c.add("03-import-missing-harness", "Enabling the converter alone does not satisfy unconditional dependencies",
          {"doc": receipt, "enabled_modules": ["core", "session-import-v1"]}, control=imp, code="MODULE_UNSUPPORTED")
    c.add("03-store-dormant-receipt", "An unextended store can inspect the same receipt strictly for GC roots",
          {"doc": receipt, "enabled_modules": ["core"], "gc_readonly_root_traversal": True},
          runner="wire_validate", cls="core-store", rules=["CR-LOCK-012", "CR-WIRE-009"])

    # No external ticket is embedded. Recalculate every enclosing request binding.
    gate = c.inputs("sec-d6-wire-step7b-embedded-seallink-ticket-module-gated")
    gate["enabled_modules"] = ["core", "seallink-artifact-v1"]
    doc = gate["doc"]
    doc["payload"]["artifact_identity"] = TREE
    ticket = doc["payload"]["seallink_ticket"]
    ticket.update(target_sha256=TARGET, ticket_digest=_sha(b"opaque external evidence"))
    gate["doc"] = _request(doc)
    valid = c.add("04-unsigned-ticket-ref", "A local reference parses without a signature, broker or signer",
                  gate, runner="wire_validate", rules=["PR-SLNK-003", "PR-SLNK-004"], module="seallink-artifact-v1")
    for slug, change, code in [
        ("signed-ref", {"signatures": []}, "WIRE_MEMBER"),
        ("foreign-target", {"target_sha256": B}, "TICKET_PROOF_INVALID"),
        ("bad-ticket-digest", {"ticket_digest": A}, "WIRE_MEMBER"),
    ]:
        inp = c.inputs(valid)
        inp["doc"]["payload"]["seallink_ticket"].update(change)
        inp["doc"] = _request(inp["doc"])
        c.add("04-" + slug, "Reject a ticket reference with " + slug, inp, control=valid, code=code)
    inp = c.inputs(valid)
    inp["doc"]["payload"]["artifact_identity"] = sha512
    inp["doc"] = _request(inp["doc"])
    c.add("04-sha512-provider", "The same interchange restriction applies at the provider",
          inp, control=valid, code="WIRE_MEMBER")
    c.add("04-authority-is-not-trust", "Broker and signing rights never enable artifact verification",
          dict(gate, enabled_modules=["core", "seallink-authority-v1", "service-broker-v1", "custody-signer-v1"]),
          control=valid, code="MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})

    # Selector recognition alone reaches the unsupported gate. No live 14B exchange is constructed.
    for mode in ("seallink_direct_release", "seallink_transparency"):
        inp = c.inputs(valid)
        del inp["doc"]["payload"]["seallink_ticket"]
        inp["doc"]["payload"]["evidence_mode"] = mode
        inp["doc"] = _request(inp["doc"])
        c.add("04-reserved-" + mode.replace("_", "-"), "Recognize and refuse reserved evidence selection " + mode,
              inp, control=valid, code="MODULE_UNSUPPORTED", outputs={"reason": "module_unimplemented"})
    for name in ("list-keys", "get-pubkey", "sign-seallink-bip340"):
        cid = "d13-wire-cs-" + name + "-req-admit"
        inp = c.inputs(cid)
        inp["doc"]["payload"]["profile"] = "seallink_v2"
        inp["doc"] = _request(inp["doc"])
        c.add("04-reserved-signing-" + name, "The reserved signer selector cannot downgrade to compatibility",
              inp, control=cid, code="MODULE_UNSUPPORTED", outputs={"reason": "module_unimplemented"})
    cid = "d13-custody-sign-seallink-bip340-admit"
    c.add("04-no-classical-retry", "A reserved signer request produces no classical signing digest",
          dict(c.inputs(cid), request_profile="seallink_v2"), control=cid,
          code="MODULE_UNSUPPORTED", outputs={"reason": "module_unimplemented"})

    # Verify positive signatures and negative context controls independently for all four families.
    for name, env in [("release", DRAFT14_WIRE["release"]), ("notary", DRAFT14_WIRE["notary"]),
                      ("revocation", c.inputs("d11-wire-direct-revocation")["doc"]),
                      ("reinstatement", DRAFT14_WIRE["reinstate"])]:
        p, ss = env["payload"], env["signatures"]
        prefix = hashlib.sha512(p["type"].encode()).digest()
        sig = dict(alg="ml-dsa-65", min_suite="pqc-only", domain_prefix="curator-v2",
                   pubkey=ss["policy"]["pks"][0], sig=ss["sigs"][0]["sig"],
                   digest_hex=hashlib.sha512(prefix + prefix + jcs(p)).hexdigest())
        ok = c.add("04-signed-" + name, "Verify the reissued " + name + " signature under curator-v2",
                   sig, runner="crypto_policy", rules=["CR-WIRE-007", "PR-REGS-002"], module="registry-service-v1")
        c.add("04-context-" + name, "The same signature cannot cross into a foreign context",
              dict(sig, domain_prefix="seallink-v1"), control=ok, code="CRYPTO_SIGNATURE_INVALID")
    for missing in ["seallink-authority-v1", "custody-signer-v1"]:
        cid = "d13-wire-sbrk-acquire-kind-seallink-invocation-broker-admit"
        inp = c.inputs(cid)
        inp["enabled_modules"].remove(missing)
        inp["enabled_modules"].append("seallink-artifact-v1")
        c.add("03-invocation-needs-" + missing, "Artifact verification cannot replace " + missing,
              inp, control=cid, code="MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})
    for kind, prerequisite in (("signing-broker", "custody-signer-v1"), ("mcp-bridge", "mcp-v1")):
        cid = "d13-wire-sbrk-acquire-kind-" + kind + "-admit"
        inp = c.inputs(cid)
        inp["enabled_modules"].remove(prerequisite)
        c.add("03-broker-kind-" + kind, "A specialized endpoint requires " + prerequisite + " at acquisition",
              inp, control=cid, code="MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})
    cid = "d13-wire-sbrk-acquire-req-admit"
    c.add("03-tool-auth-independent", "An ordinary tool endpoint needs only service-broker-v1",
          dict(c.inputs(cid), enabled_modules=["core", "service-broker-v1"]), control=cid)


def _cli(c):
    # These are wire examples, including correctly encoded refusals. No live module is invoked.
    cfg = load_json(ROOT / "registry/commands.json")
    sid, lid = "ses-" + "1" * 16, "2" * 32
    caps = {"containment_tiers": ["tier2_os_sandbox"], "custody_tiers": ["tier2_app_bound_keychain"]}
    idle = dict(gateway_id="local-a", running=False, ready=True, active_holders=0, available_capabilities=caps,
                custody_tier="tier2_app_bound_keychain")
    sample = {
        "CliDataDoctor": {"checks": [{"name": "locks", "status": "ok"}], "pending_recovery": False},
        "CliDataInspection": {"checks": [{"name": "integrity", "status": "ok"}]},
        "CliDataPlan": c.inputs("sec-d7-cli-data-plan-admit")["doc"]["data"],
        "CliDataExecOrRun": dict(launch_id=lid, session_id=sid, lease_state="bound",
                                 realized_containment_tier="tier2_os_sandbox",
                                 realized_custody_tier="tier2_app_bound_keychain"),
        "CliDataSessionStatus": dict(session_id=sid, state="running", launch_id=lid),
        "CliDataSessionDeliver": dict(session_id=sid, accepted=True, delivery_state="submitted", operation_id=A),
        "CliDataSessionConvert": dict(operation_id=A, bundle_digest="sha256:" + B,
                                      target_home_id=lid, target_generation_digest="sha256:" + C),
        "CliDataGc": dict(outcome="complete", deleted_count=0, retained_count=1, dry_run=True),
        "CliDataRecover": dict(recovered_tx_ids=[], retained_tx_ids=[], actions=[]),
        "CliDataMutation": dict(changed=True),
        "CliDataInventory": {"items": [{"id": "default", "state": "current"}]},
        "CliDataSlots": {"profile_name": "default", "items": [{"slot_tag": "blue", "active": False}]},
        "CliDataSchema": {"object_type": "curator-skill/2",
                          "schema_json": jcs(load_json(ROOT / "schemas/curator-skill.schema.json")).decode()},
        "CliDataConfig": {"items": [dict(namespace="security", key="posture", value_jcs='"standard"',
                                      origin="builtin", overridden_layers=[])]},
        "CliDataCatalog": {"catalog_id": "central"},
        "CliDataGateway": {"gateway_id": "local-a"},
        "CliDataLocalModel": {"model_profile_id": "local-b"},
    }
    controls = {}
    for row in cfg["commands"]:
        verb, canonical = row["verb"], row["canonical_verb"]
        slug = "02-cli-" + verb.replace(" ", "-")
        cls = "core-launch" if row["min_class"] == "core-launch" else "core-store"
        family = row["cli_data_schema"]
        if not row["supports_json"]:
            continue
        scope = "project" if canonical.startswith("project ") else "profile"
        if family == "CliDataStatus":
            data = dict(scope="home" if verb == "env status" else scope, currentness="current", pending_recovery=False)
            if verb == "profile fork":
                data.update(profile_name="default", slot_tag="blue")
        elif family == "CliDataInstallOrUpdate":
            data = dict(scope=scope, lock_digest="sha256:" + A, entries_written=1)
        elif verb in ("catalog list", "gateway list", "local-model list", "local-model recommend"):
            data = {"items": [sample[family]]}
        elif verb == "gateway status":
            data = idle
        else:
            data = sample[family]
        env = dict(type="curator-cli-envelope/2", spec_version=cfg["version"], verb=verb, verdict="admit",
                   exit_code=0, refusal_code=None, recovery_class="none", evidence_class="observed",
                   complete=True, obligations=[], warnings=[], data=data)
        controls[verb] = c.add(slug, f"{verb} admits its registered {family} shape", {"doc": env},
                               runner="wire_validate", rules=["CR-CLI-001", "CR-CLI-002"], cls=cls)
        if row["required_modules"]:
            refused = dict(env, verdict="refuse", refusal_code="MODULE_UNSUPPORTED", exit_code=3,
                           reason="module_disabled", data=None)
            c.add(slug + "-disabled", f"{verb} returns the Safe Absence envelope without side effects",
                  {"doc": refused}, runner="wire_validate", rules=["CR-CLI-001", "CR-CLI-002"], cls=cls)
    for verb in ("completion", "__complete"):
        c.add("02-cli-shell-" + verb.lstrip("_"), "Shell output is outside JSON mode",
              {"doc": dict(c.inputs(controls["schema"])["doc"], verb=verb)},
              control=controls["schema"], code="WIRE_MEMBER")

    status = controls["gateway status"]
    workload = dict(idle, session_id=sid, launch_id=lid, running=True, active_holders=1,
                    containment_status="realized", realized_containment_tier="tier2_os_sandbox")
    unavailable = dict(idle, session_id=sid, launch_id=lid, containment_status="unavailable")
    for slug, data, err in [
        ("bound", workload, None), ("unavailable", unavailable, None),
        ("unbound", dict(idle, realized_containment_tier="tier2_os_sandbox"), "WIRE_MEMBER"),
        ("legacy-tier", dict(idle, containment_tier="tier2_os_sandbox"), "WIRE_MEMBER"),
        ("idle-usage", dict(idle, request_count=100), "WIRE_MEMBER"),
        ("idle-fabricated", dict(workload, running=False, active_holders=0), "WIRE_MEMBER"),
        ("missing-launch", {k: v for k, v in workload.items() if k != "launch_id"}, "WIRE_MEMBER"),
        ("missing-session", {k: v for k, v in workload.items() if k != "session_id"}, "WIRE_MEMBER"),
        ("missing-tier", {k: v for k, v in workload.items() if k != "realized_containment_tier"}, "WIRE_MEMBER"),
        ("unavailable-claim", dict(unavailable, realized_containment_tier="tier0_uncontained"), "WIRE_MEMBER"),
    ]:
        c.add("02-gateway-" + slug, "Workload status requires a consistent launch binding (" + slug + ")",
              {"doc": dict(c.inputs(status)["doc"], data=data)}, control=status, code=err)

    for verb, changes in [
        ("plan", {"realized_custody_tier": "tier0_ephemeral_memory"}),
        ("plan", {"realized_containment_tier": "tier0_uncontained"}),
        ("plan", {"containment_tier": "tier0_uncontained"}),
        ("plan", {"plan_digest": "sha512:" + A + A}),
        ("exec", {"lease_state": "prepared"}), ("run", {"lease_state": "start_requested"}),
    ]:
        cid = controls[verb]
        inp = c.inputs(cid)
        inp["doc"]["data"].update(changes)
        c.add("02-no-premature-" + verb + "-" + next(iter(changes)).replace("_", "-"),
              "Requested and available tiers do not establish realized conditions",
              inp, control=cid, code="WIRE_MEMBER")
    for verb in ("profile list", "gateway list"):
        cid = controls[verb]
        env = dict(c.inputs(cid)["doc"], complete=False)
        c.add("02-incomplete-" + verb.split()[0], "A bounded partial listing identifies its truncation bound",
              {"doc": dict(env, truncation_bound="page-limit")}, control=cid)
        c.add("02-truncation-" + verb.split()[0], "A partial listing cannot omit the bound",
              {"doc": env}, control=cid, code="WIRE_MEMBER")

    # The preview describes the identical operation. Hash exactly the executable object minus its digest.
    launch = c.inputs("sec-b08-b11-launch-spec-env-secret-bindings-and-native-trust-valid")["doc"]
    del launch["plan_digest"]
    launch["plan_digest"] = _sha(b"curator-launch-digest/2\x00" + jcs(launch))
    preview = c.inputs(controls["plan"])["doc"]
    preview["data"].update({k: launch[k] for k in ("plan_digest", "launch_id", "generation_digest", "lock_digest")})
    preview["data"]["pending_gateway_confirmation_digest"] = "sha256:" + C
    inp = dict(op="plan_preview", launch_spec_utf8=jcs(launch).decode(), preview=preview)
    ok = c.add("02-preview-exact", "Canonical stdout bytes and a preview of the same operation agree",
               inp, runner="cli_contract_gate", rules=["CR-CLI-002", "CR-HOME-009"],
               outputs={"plan_digest": launch["plan_digest"]})
    for field in ("plan_digest", "launch_id", "generation_digest", "lock_digest"):
        altered = c.inputs(ok)
        old = altered["preview"]["data"][field]
        altered["preview"]["data"][field] = old[:-1] + ("1" if old[-1] == "0" else "0")
        c.add("02-preview-wrong-" + field.replace("_", "-"), "The preview must agree on " + field,
              altered, control=ok, code="LAUNCH_DIGEST_MISMATCH")
    changed = dict(launch, issued_at_unix=launch["issued_at_unix"] + 1)
    c.add("02-preview-changed-body", "A jointly copied digest cannot cover changed canonical bytes",
          dict(inp, launch_spec_utf8=jcs(changed).decode()), control=ok, code="LAUNCH_DIGEST_MISMATCH")
    c.add("02-preview-trailing-lf", "Executable plan bytes cannot carry an extra line break",
          dict(inp, launch_spec_utf8=inp["launch_spec_utf8"] + "\n"), control=ok, code="WIRE_NOT_CANONICAL")
    c.add("02-preview-wrong-type", "A preview envelope is not executable",
          dict(inp, launch_spec_utf8=jcs(preview).decode()), control=ok, code="WIRE_TYPE")
    c.add("02-preview-malformed", "Malformed executable bytes fail strict parsing",
          dict(inp, launch_spec_utf8="{"), control=ok, code="WIRE_JSON")
    c.add("02-preview-wrong-verb", "A run result cannot substitute for a preview",
          dict(inp, preview=c.inputs(controls["run"])["doc"]), control=ok, code="WIRE_MEMBER")

    # Trace checks cover writes that rollback would hide as well as leaked final state.
    trace = dict(op="command_effects", verb="gc", flags=["--dry-run"], events=["read", "private_tmp_write"],
                 before=A, after=A, scratch_removed=True)
    pure = c.add("02-dry-gc", "An isolated cleaned helper leaves the protected roots untouched", trace,
                 runner="cli_contract_gate", rules=["CR-CLI-006"], cls="core-store",
                 outputs={"read_only": True, "conforms": True})
    for label, patch, expected in [
        ("always", {"verb": "doctor", "flags": []}, True),
        ("profile-install", {"verb": "profile install"}, True),
        ("recovery", {"verb": "recover"}, True),
        ("profile-write", {"verb": "profile install", "flags": []}, None),
        ("no-flag", {"flags": []}, None),
        ("mutation", {"verb": "profile update", "flags": []}, None),
        ("real-home", {"events": ["home_write", "restore"]}, False),
        ("workspace", {"events": ["workspace_create", "unlink"]}, False),
        ("state", {"events": ["store_rename"]}, False),
        ("lock", {"events": ["acquire_lock"]}, False),
        ("lease", {"events": ["acquire_lease"]}, False),
        ("leak", {"scratch_removed": False}, False),
        ("final-drift", {"after": B}, False),
    ]:
        c.add("02-purity-" + label, "Read-only classification checks " + label,
              dict(trace, **patch), control=pure, outputs=({"read_only": False} if expected is None else
                                                         {"read_only": True, "conforms": expected}))
    c.add("02-unknown-command", "Unknown labels have no implied effect permission", dict(trace, verb="unknown"),
          control=pure, code="CLI_USAGE_ERROR")


def _replay(c):
    # An empty cache need not possess the tag. The actual fetched bytes must still match.
    oid, other = "1" * 40, "2" * 40
    entries = [{"path": "SKILL.md", "content": "# Demo\n"},
               {"path": "references/guide.md", "content": "Details\n"}]
    lock = {"tag": "v1.0.0", "commit": oid, "tree_digest": "sha256:" + TREE["digest"]}
    replay = dict(resolution_mode="locked_install", url="https://code.example/repo.git",
                  constraint={"tag": "v1.0.0"}, old_lock_member=lock, repo_tags={}, commit_trees={oid: entries})
    out = dict(resolved_commit=oid, tree_digest=lock["tree_digest"], tag_resolved=False, lock_rewritten=False)
    ok = c.add("02-deleted-tag-install", "A retrievable locked commit replays from an empty store after tag deletion",
               replay, runner="git_resolve_and_delta", rules=["CR-MNFT-009", "CR-LOCK-002"], outputs=out)
    c.add("02-moved-tag-install", "A locked install never consults the moved tag",
          dict(replay, repo_tags={"v1.0.0": other}), control=ok, outputs=out)
    for slug, patch, code in [
        ("missing-commit", {"commit_trees": {}}, "TRANSPORT_UNAVAILABLE"),
        ("wrong-bytes", {"commit_trees": {oid: entries[:1]}}, "CRYPTO_DIGEST_MISMATCH"),
        ("invalid-pin", {"old_lock_member": dict(lock, commit="main")}, "LOCK_INTEGRITY_FAILED"),
        ("invalid-flow", {"resolution_mode": "ambiguous"}, "WIRE_MEMBER"),
    ]:
        c.add("02-replay-" + slug, "Replay refuses " + slug, dict(replay, **patch), control=ok, code=code)
    update = dict(replay, resolution_mode="update", repo_tags={"v1.0.0": oid})
    good = c.add("02-update-matching", "Explicit update checks the existing tag pin", update, control=ok)
    c.add("02-update-moved-tag", "Update cannot silently move a pinned tag binding",
          dict(update, repo_tags={"v1.0.0": other}), control=good, code="TRANSPORT_TAG_BINDING_FAILED")
    c.add("02-update-deleted-tag", "Update cannot replace a missing tag with an identically named branch",
          dict(update, repo_tags={}), control=good, code="SCOPE_RESOLUTION_CONFLICT")


def _boundaries(c):
    # Repeat client frame boundaries through the authenticated host path. The host must check these itself.
    base = dict(op="session_host_op", host_op="deliver", session_exists=True, payload_bytes=65536,
                recorded_argv=["a", "b"], executed_argv=["a", "b"])
    host = c.add("03-host-delivery-cap", "A host accepts a live-session delivery at exactly 64 KiB",
                 base, runner="provider_gate", module="session-host-v1", rules=["PR-SESS-002"])
    for slug, patch, code in [
        ("argv", {"executed_argv": ["b", "a"]}, "PROVIDER_PROTOCOL_ERROR"),
        ("unknown", {"host_op": "unknown"}, "PROVIDER_PROTOCOL_ERROR"),
        ("noninteger", {"payload_bytes": True}, "WIRE_MEMBER"),
        ("negative", {"payload_bytes": -1}, "WIRE_SIZE"),
        ("oversized", {"payload_bytes": 65537}, "WIRE_SIZE"),
    ]:
        c.add("03-host-delivery-" + slug, "Host independently rejects " + slug + " delivery",
              dict(base, **patch), control=host, code=code)
    c.add("03-host-zero", "A host can encode an empty payload", dict(base, payload_bytes=0), control=host)
    c.add("03-client-zero", "Client frame boundary includes zero bytes",
          {"op": "host_client_frame", "payload_bytes": 0}, control="d14a-03-frame-spawn-limit")

    # Adjacent wire failures exercise the receiver, independently of the corresponding emitter.
    domain = "sec-d4-provider-op-trust-verifier-verify-signature-request-valid"
    inp = c.inputs(domain)
    inp["doc"]["payload"]["domain_prefix"] = "seallink-v1"
    inp["doc"] = _request(inp["doc"])
    c.add("04-registry-prefix", "A Curator registry request cannot select a foreign signature context",
          inp, control=domain, code="WIRE_MEMBER")
    home = "d13-wire-home-marker-slot-blue-admit"
    inp = c.inputs(home)
    inp["doc"]["root_profile"] = "other"
    c.add("03-slot-origin", "A slot cannot change its provisioning root", inp, control=home, code="WIRE_MEMBER")
    gateway = "d13-wire-gw-policy-proxy-null-url-rpm-telem-pool-admit"
    inp = c.inputs(gateway)
    windows = inp["doc"]["rpm_policy"]["windows"]
    windows.append(dict(windows[0], start="12:00", end="13:00"))
    c.add("02-gateway-duplicate-window", "Two distinct rate windows cannot share a name",
          inp, control=gateway, code="WIRE_MEMBER")
    esf = "d13-wire-esf-multiplexed-placeholders-admit"
    inp = c.inputs(esf)
    projections = inp["doc"]["gateway_placeholders"]["file_projections"]
    projections.append(dict(projections[0], content_b64="e30="))
    c.add("03-host-repeated-projection", "A single delivery cannot target the same file twice",
          inp, control=esf, code="WIRE_MEMBER")

    verified = "d14a-03-bound-provider"
    for slug, change in [
        ("wrong-role", {"role": "runtime-provider/1"}),
        ("wrong-direction", {"direction": "request"}),
    ]:
        inp = c.inputs(verified)
        inp["response"].update(change)
        c.add("03-provider-" + slug, "Reject an envelope with " + slug, inp, control=verified, code="WIRE_MEMBER")
    for slug, change in [
        ("missing-coverage", {"per_authority_status": []}),
        ("observed-break", {"break_status": "broken"}),
    ]:
        inp = c.inputs(verified)
        inp["response"]["payload"].update(change)
        c.add("03-verdict-" + slug, "Claimed complete coverage still requires unbroken authority evidence",
              inp, control=verified, code="ARTIFACT_POLICY_DENIED")
    wire = c.inputs(verified)["response"]
    confirmed = c.add("03-registry-result", "An HTTPS artifact reply binds all nine transparency fields",
                      {"doc": wire}, runner="wire_validate", cls="core-store", rules=["CR-PROV-007"])
    for k in ("log_id", "tree_size", "checkpoint_seq", "checkpoints_root", "batch_root", "denials_root",
              "revocation_state_seq", "checkpoint_age_seconds", "checkpoint_digest"):
        inp = c.inputs(confirmed)
        del inp["doc"]["payload"][k]
        c.add("03-registry-omit-" + k.replace("_", "-"), "Present registry evidence requires " + k,
              inp, control=confirmed, code="WIRE_MEMBER")
    for k, value in [("observation", "unavailable"), ("subject_mapping_version", "seallink-payload-sha256"),
                     ("admission", "refuse"), ("witness_verified", False)]:
        inp = c.inputs(confirmed)
        inp["doc"]["payload"][k] = value
        c.add("03-registry-wrong-" + k.replace("_", "-"), "Reject inconsistent " + k + " on a successful registry reply",
              inp, control=confirmed, code="WIRE_MEMBER")
    # A generic status result does not fabricate release evidence.
    plain = c.inputs("sec-d5-schema-trust-verifier-signed-git-registry-omits-log-fields-admit")["doc"]
    plain["payload"].pop("checkpoint_age_seconds", None)
    for role in ("signed-git-registry", "offline-bundle", "https-witness"):
        resp = copy.deepcopy(plain)
        resp.update(operation="check-revocation")
        resp["payload"]["anchor_type"] = role
        if role != "signed-git-registry":
            resp["payload"].update(witness_verified=True, witness_key_ids=["pinned"])
        c.add("04-generic-" + role, "Generic revocation status needs no log or release fields for " + role,
              {"doc": resp}, runner="wire_validate", cls="core-store", rules=["CR-PROV-007"])

    # A present offline bundle records the registry subject mapping without
    # fabricating a live checkpoint, release ID or ledger evidence mode.
    offline = c.inputs("d14a-04-generic-offline-bundle")
    offline["doc"]["operation"] = "verify-bundle"
    offline["doc"]["payload"].update(evidence_mode="curator_registry",
                                       subject_mapping_version="curator-registry-id-v2")
    bundle = c.add("04-offline-mapped", "An offline registry result omits all nine live log fields",
                   offline, runner="wire_validate", cls="core-store", rules=["CR-PROV-007"])
    wrong = c.inputs(bundle)
    wrong["doc"]["payload"]["subject_mapping_version"] = "seallink-payload-sha256"
    c.add("04-offline-foreign-mapping", "An offline Curator result cannot claim the external subject formula",
          wrong, control=bundle, code="WIRE_MEMBER")


def _separation(c):
    # A valid registry signature request remains tied to its registered role and Curator context.
    wire = "d13-wire-cs-sign-curator-v2-seallink-revocation-req-admit"
    local = "d13-custody-sign-curator-v2-seallink-revocation-admit"
    for name, patch, code in (
        ("classical", {"domain_separator": "seallink-v1"}, "WIRE_MEMBER"),
        ("reserved", {"domain_separator": "seallink-v2"}, "WIRE_MEMBER"),
        ("git", {"domain_separator": "git"}, "CUSTODY_CALLER_UNAUTHORIZED"),
        ("git-preimage", {"preimage_mode": "git_sshsig"}, "CUSTODY_CALLER_UNAUTHORIZED"),
        ("wrong-role", {"key_role": "notary"}, "CUSTODY_CALLER_UNAUTHORIZED"),
    ):
        inp = c.inputs(wire)
        inp["doc"]["payload"].update(patch)
        inp["doc"] = _request(inp["doc"])
        c.add("04-custody-wire-" + name, "Registry signing refuses " + name + " substitution",
              inp, control=wire, code=code)
        policy = c.inputs(local)
        policy.update(patch)
        if name == "wrong-role":
            policy["request_key_role"] = "notary"
        c.add("04-custody-policy-" + name, "An authorized handle cannot bypass the registry " + name + " check",
              policy, control=local, code="CUSTODY_CALLER_UNAUTHORIZED",
              outputs={"reason": "signer_profile_role_mismatch"})
    # A well-formed selector is recognized before checking for disabled services.
    profile = c.inputs("d14a-04-reserved-signing-sign-seallink-bip340")
    profile["enabled_modules"] = ["core"]
    c.add("04-disabled-reserved", "Recognition does not depend on provisioning a classical signer",
          profile, control=wire, code="MODULE_UNSUPPORTED", outputs={"reason": "module_unimplemented"})
    malformed = c.inputs("d14a-04-reserved-signing-sign-seallink-bip340")
    malformed["doc"]["payload"]["jcs_payload_b64"] = "!"
    malformed["doc"] = _request(malformed["doc"])
    c.add("04-malformed-reserved", "Malformed framing remains a wire error",
          malformed, control=wire, code="WIRE_MEMBER")
    reserved = c.inputs("d14a-04-no-classical-retry")
    reserved["raw_hash_sign_attempted"] = True
    c.add("04-reserved-raw-hash", "A profile selector does not authorize raw-hash requests",
          reserved, control=local, code="WIRE_MEMBER")
    for key, role in (("04-reserved-signing-sign-seallink-bip340", "signer"),
                      ("04-reserved-seallink-direct-release", "verifier")):
        inp = c.inputs("d14a-" + key)
        request = inp["doc"]
        response = {k: request[k] for k in ("type", "role", "provider_id", "operation", "operation_id", "binding")}
        response.update(direction="response", verdict="refuse", refusal_code="MODULE_UNSUPPORTED",
                        reason="module_unimplemented", payload={})
        c.add("04-reserved-response-" + role, "Closed " + role + " refusal returns no signature, grant or evidence",
              dict(inp, doc=response), runner="wire_validate", cls="core-store", rules=["CR-PROV-002", "CR-WIRE-009"])
    # Only the matching request predicate activates the registry. No registry is necessary for an opaque reference.
    request = c.inputs("d14a-04-unsigned-ticket-ref")["doc"]
    del request["payload"]["seallink_ticket"]
    request["payload"]["evidence_mode"] = "curator_registry"
    reg = {"doc": _request(request), "enabled_modules": ["core", "registry-service-v1"]}
    ok = c.add("04-select-registry", "An explicit registry mode requires only the registry provider", reg,
               runner="wire_validate", cls="core-store", rules=["CR-PROV-007"])
    c.add("04-select-registry-disabled", "An artifact verifier alone cannot enable the registry",
          dict(reg, enabled_modules=["core", "seallink-artifact-v1"]), control=ok,
          code="MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})

    # Deleting an upstream tag cannot relax identity or transport checks.
    lock = "d14a-02-deleted-tag-install"
    for slug, patch, code in [
        ("wrong-name", {"requested_name": "expected", "manifest_name": "other"}, "MANIFEST_INVALID"),
        ("wrong-dir", {"dir": "elsewhere"}, "LOCK_INTEGRITY_FAILED"),
        ("missing-lock", {"old_lock_member": {}}, "LOCK_INTEGRITY_FAILED"),
        ("bad-content-pin", {"old_lock_member": {"commit": "1" * 40, "tree_digest": "invalid"}}, "LOCK_INTEGRITY_FAILED"),
        ("transport", {"remote_unreachable": True}, "TRANSPORT_UNAVAILABLE"),
        ("unsafe-entry", {"commit_trees": {"1" * 40: [{"path": "../escape", "content": "bad"}]}}, "TREE_UNSAFE"),
    ]:
        c.add("02-locked-" + slug, "Direct replay still rejects " + slug, dict(c.inputs(lock), **patch),
              control=lock, code=code)
    update = "d14a-02-update-matching"
    c.add("02-update-missing-pin", "Existing tag binding requires a complete commit locator",
          dict(c.inputs(update), old_lock_member={"tag": "v1.0.0"}), control=update, code="LOCK_INTEGRITY_FAILED")


def _qualified_edges(c):
    # Disabled proof providers and hosts refuse at dispatch. The positive
    # controls run genuine registered operations with their providers enabled.
    for cid in ("d11-host-deliver", "registry-merkle-inclusion-admit",
                "sec-crit02-merkle-consistency-2-to-3-admit", "registry-smt256-absent-admits",
                "sec-d5-witness-quorum-distinct-lineages-admit"):
        inp = c.inputs(cid)
        slug = inp["op"].replace("_", "-")
        c.add("03-disabled-" + slug, "Do not dispatch " + slug + " to a disabled provider",
              dict(inp, enabled_modules=["core"]), control=cid,
              code="MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})
    c.add("02-no-unregistered-dry-run", "An unknown dry-run flag cannot accidentally become a mutation",
          dict(c.inputs("d14a-02-dry-gc"), verb="config set"), control="d14a-02-dry-gc", code="CLI_USAGE_ERROR")
    gc = c.inputs("d14a-02-cli-gc")
    gc["doc"]["data"]["deleted_count"] = 1
    c.add("02-dry-gc-cannot-delete", "Dry traversal never reports actual deletions",
          gc, control="d14a-02-cli-gc", code="WIRE_MEMBER")
    for verb, wrong_scope in (("install", "profile"), ("status", "project"), ("env status", "profile")):
        ctrl = "d14a-02-cli-" + verb.replace(" ", "-")
        inp = c.inputs(ctrl)
        inp["doc"]["data"]["scope"] = wrong_scope
        c.add(ctrl.removeprefix("d14a-") + "-scope", "Scope must match the canonical command for " + verb,
              inp, control=ctrl, code="WIRE_MEMBER")
    update = "d14a-02-update-matching"
    c.add("02-explicit-resolve-moved", "An explicit resolution cannot ignore a matching tag pin",
          dict(c.inputs(update), resolution_mode="resolve", repo_tags={"v1.0.0": "2" * 40}),
          control=update, code="TRANSPORT_TAG_BINDING_FAILED")
    c.add("02-explicit-resolve-new", "An explicitly changed tag name creates a new binding",
          dict(c.inputs(update), resolution_mode="resolve", constraint={"tag": "v1.0.1"},
               repo_tags={"v1.0.1": "2" * 40}), control=update)


def build_draft14_cases(build, earlier):
    c = _Cases(build, earlier)
    _evidence(c)
    _client(c)
    _interop(c)
    _cli(c)
    _replay(c)
    _boundaries(c)
    _separation(c)
    _qualified_edges(c)
    return c.rows
