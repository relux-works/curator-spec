"""Draft 11 independent regression witnesses, grouped by normative contract."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from typing import Any, Callable

import curator_pqc as pqc
from _pqc_kats import DRAFT14_WIRE, PQC_KATS
from _vector_expectations import digest, launch_descriptor, launcher


def _canonical(value: Any) -> bytes:
    """All object keys in these fixtures are ASCII."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tagged(tag: str, body: Any, hash_fn=hashlib.sha256) -> bytes:
    prefix = hash_fn(tag.encode()).digest()
    return hash_fn(prefix * 2 + _canonical(body)).digest()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _request(doc: dict[str, Any]) -> dict[str, Any]:
    doc = copy.deepcopy(doc)
    preimage = {"operation": doc["operation"], "payload": doc["payload"]}
    doc.setdefault("binding", {})["request_digest"] = "sha256:" + _sha(_canonical(preimage))
    return doc


class _Cases:
    def __init__(self, build: Callable, earlier: list[dict[str, Any]]):
        self.build = build
        self.index = {c["case_id"]: c for c in earlier}
        self.cases: list[dict[str, Any]] = []

    def inputs(self, cid: str) -> dict[str, Any]:
        return copy.deepcopy(self.index[cid]["inputs"])

    def add(self, slug: str, desc: str, inp: dict[str, Any], *,
            like: str | None = None, runner: str | None = None, module: str | None = None,
            rules: list[str] | None = None, error: str | None = None, out: dict | None = None) -> str:
        source = self.index[like] if like else {}
        expected = {"verdict": "refuse" if error else "admit", "refusal_code": error}
        if out:
            expected["outputs"] = out
        cid = "d11-" + slug
        assert cid not in self.index and (not error or like)
        item = self.build(cid, runner or source["runner"], desc, copy.deepcopy(inp), expected,
                          module=module or source.get("module", "core"), rule_ids=rules or source["rule_ids"],
                          positive_control_id=like if error else None)
        self.index[cid] = item
        self.cases.append(item)
        return cid


def _trust(c: _Cases) -> None:
    # Real signatures over the same checkpoint distinguish valid unrelated
    # witnesses from d and n-d. Keep the rest of the signed ticket unchanged.
    base = c.inputs("sec-d6-verify-trust-ticket-fresh-mldsa65-admit")
    ck = base["ticket"]["checkpoint"]
    body = {k: v for k, v in ck.items() if k != "witness_signatures"}
    digest = _tagged("curator-registry-checkpoint/2", body)
    state = {k: body[k] for k in ("batch_root", "batch_size", "checkpoint_seq", "denials_root",
                                  "issued_at_unix", "log_id", "revocation_state_seq", "tree_size")}
    legacy = {"min_suite": "transitional", "enabled_modules": ["core", "registry-service-v1", "legacy-ecc-v1"]}
    warnings = ["CRYPTO_CLASSICAL_LEGACY_WARNING"]
    for alg, n, pub, sign in (
        ("p256", pqc.P256_N, pqc.p256_pubkey_from_priv, pqc.p256_sign_prehash),
        ("p384", pqc.P384_N, pqc.p384_pubkey_from_priv, pqc.p384_sign_prehash),
    ):
        prehash = digest if alg == "p256" else hashlib.sha384(digest).digest()
        for negated, second in ((False, 17), (True, n - 7)):
            entries = [{"key_id": f"witness-{idx}", "alg": alg, "pubkey": pub(d).hex(),
                        "sig": sign(d, prehash).hex()} for idx, d in enumerate((7, second))]
            anchors = [{"key_id": x["key_id"], "alg": alg, "pubkey": x["pubkey"],
                        "roles": ["registry_witness"]} for x in entries]
            sigs = [{k: x[k] for k in ("key_id", "alg", "sig")} for x in entries]
            if negated:
                assert pub(7)[1:] == pub(second)[1:] and pub(7)[0] != pub(second)[0]
            inp = {**legacy, "digest_hex": digest.hex(), "domain_prefix": "curator-v2",
                   "multi_signatures": entries, "threshold": 2}
            ticket = copy.deepcopy(base)
            ticket.update(legacy, witness_threshold=2)
            ticket["trust_anchors"] = [a for a in ticket["trust_anchors"] if "registry_witness" not in a["roles"]] + anchors
            ticket["ticket"]["checkpoint"]["witness_signatures"] = sigs
            if not negated:
                multi_ok = c.add(f"{alg}-distinct-signers", f"Two independent {alg} signatures meet threshold two",
                                 inp, runner="crypto_policy", rules=["CR-WIRE-007"], module="legacy-ecc-v1",
                                 out={"verified_count": 2, "warnings": warnings})
                ticket_ok = c.add(f"{alg}-distinct-witnesses", f"Two independent {alg} witnesses verify the full ticket",
                                  ticket, like="sec-d6-verify-trust-ticket-fresh-mldsa65-admit",
                                  out={"checkpoint_seq": ck["checkpoint_seq"], "log_id": ck["log_id"],
                                       "checkpoint_state_id": _tagged("curator-checkpoint-state-id/2", state).hex(),
                                       "denial_proofs_verified": len(ticket["ticket"]["denial_proofs"]),
                                       "gatekeeper_admitted": True, "passes": 1, "tree_size": ck["tree_size"],
                                       "verified_witnesses": 2, "target_sha256": ticket["expected_target_sha256"],
                                       "warnings": warnings})
                anchor_ok = c.add(f"{alg}-distinct-anchors", f"Separate {alg} anchors have independent lineages",
                                  {"op": "witness_quorum", "trust_anchors": anchors, "witness_threshold": 2,
                                   "witness_signatures": [{"key_id": a["key_id"]} for a in anchors]},
                                  like="sec-d5-witness-quorum-distinct-lineages-admit",
                                  out={"verified_witnesses": 2, "quorum_met": True})
            else:
                c.add(f"{alg}-negation-multi", f"Two valid {alg} signatures from opposite points share one secret",
                      inp, like=multi_ok, error="CRYPTO_KEY_INVALID")
                c.add(f"{alg}-negation-ticket", f"A checkpoint signed by opposite {alg} points cannot satisfy two witnesses",
                      ticket, like=ticket_ok, error="CRYPTO_KEY_INVALID")
                for label, raw in (("negation", pub(second)), ("prefix", b"\x04" + pub(second)[1:]),
                                   ("off-curve", b"\x02" + b"\xff" * (len(pub(second)) - 1))):
                    wi = c.inputs(anchor_ok)
                    wi["trust_anchors"][1]["pubkey"] = raw.hex()
                    c.add(f"{alg}-{label}-anchor", f"{alg} anchors reject {label} before counting votes",
                          wi, like=anchor_ok, error="CRYPTO_KEY_INVALID")
    hybrid = lambda d, fill: _b64(pqc.p256_pubkey_from_priv(d) + bytes([fill]) * 1952)
    pos = {"op": "gatekeeper_eval", "publisher_key_id": "pub", "notary_verdicts": [{"key_id": "not", "verdict": "pass"}],
           "trust_anchors": [{"key_id": "pub", "alg": "p256+ml-dsa-65", "pubkey": hybrid(7, 9), "roles": ["release_issuer"]},
                             {"key_id": "not", "alg": "p256+ml-dsa-65", "pubkey": hybrid(17, 8), "roles": ["notary"]}]}
    good = c.add("hybrid-notary", "Independent hybrid notary can attest the release", pos,
                 like="registry-gatekeeper-quorum-admits", rules=["PR-REGS-003"], out={"passes": 1, "gatekeeper_admitted": True})
    for label, alg, key in (("hybrid", "p256+ml-dsa-65", hybrid(pqc.P256_N - 7, 8)),
                            ("standalone", "p256", pqc.p256_pubkey_from_priv(pqc.P256_N - 7).hex())):
        bad = c.inputs(good)
        bad["trust_anchors"][1].update(alg=alg, pubkey=key)
        c.add(f"p256-negation-{label}-notary", f"Reject {label} notary reusing the negated publisher component",
              bad, like=good, error="CRYPTO_KEY_INVALID")
    # Wire structure alone cannot establish m <= n, component independence or decoded lengths.
    wire = c.inputs("sec-med02-seallink-release-admitted-under-registry-service-alone")
    ss = wire["doc"]["signatures"] = copy.deepcopy(DRAFT14_WIRE["hybrid"])
    pk1, pk2 = (base64.urlsafe_b64decode(value + "==") for value in ss["policy"]["pks"])
    wire_ok = c.add("wire-hybrid-policy", "Two distinct hybrid components satisfy Step 8 wire semantics",
                    wire, like="sec-med02-seallink-release-admitted-under-registry-service-alone", out={"type": "curator-registry-release/2"})
    for label, value in (("negation", _b64(bytes([pk1[0] ^ 1]) + pk1[1:33] + pk2[33:])),
                         ("duplicate-ml", _b64(pk2[:33] + pk1[33:])),
                         ("short", _b64(bytes(1984))), ("off-curve", _b64(b"\x03" + b"\xff" * 1984))):
        bad = c.inputs(wire_ok)
        bad["doc"]["signatures"]["policy"]["pks"][1] = value
        c.add("wire-hybrid-" + label, "Step 8 rejects a hybrid key with defect " + label, bad,
              like=wire_ok, error="CRYPTO_KEY_INVALID")
    bad = c.inputs(wire_ok)
    bad["doc"]["signatures"]["policy"]["m"] = 3
    c.add("wire-hybrid-threshold", "Threshold cannot exceed key count", bad, like=wire_ok, error="CRYPTO_KEY_INVALID")
    for label, indices, code in (("missing", [0], "CRYPTO_SIGNATURE_INVALID"), ("repeated", [0, 0], "CRYPTO_KEY_INVALID"),
                                 ("out-of-range", [0, 2], "CRYPTO_KEY_INVALID")):
        bad = c.inputs(wire_ok)
        bad["doc"]["signatures"]["sigs"] = [{"i": idx, "sig": ss["sigs"][0]["sig"]} for idx in indices]
        c.add("wire-hybrid-indices-" + label, "Step 8 checks signer indices and count for " + label, bad,
              like=wire_ok, error=code)

    # Relocation leaves the unsigned preimage intact. Only header ordering can catch it.
    for family, cid in (("sha1", "sec-d8-git-sshsig-commit-mldsa44-ed25519-admit"),
                        ("sha256", "sec-d10-w1-git-sha256-commit-gpgsig-sha256-admit")):
        entry = c.inputs(cid)
        header, message = entry["git_object_utf8"].split("\n\n", 1)
        fields = header.split("\n")
        for where in ("author", "committer"):
            offset = next(i for i, field in enumerate(fields) if field.startswith(where + " "))
            sig = next(i for i, field in enumerate(fields) if field.startswith("gpgsig"))
            entry["git_object_utf8"] = "\n".join(fields[:offset] + fields[sig:] + fields[offset:sig]) + "\n\n" + message
            c.add(f"git-{family}-signature-before-{where}", f"{family} signature header cannot precede {where}",
                  entry, like=cid, error="CRYPTO_SIGNATURE_INVALID")
    body = {"class_a_watchdog_rules": [{"exact_prompt": "first\nsecond"}]}
    tag = "curator-qualification-record/2"
    dig = _tagged(tag, body, hashlib.sha512)
    good = c.add("watchdog-lf", "Only the signed watchdog prompt admits an embedded LF",
                 {"kind": "signing_digest_512", "record_type": tag, "body": body},
                 like="sec-d10-w1-digest-signing-digest-512-seallink-golden", out={"digest": dig.hex(), "digest_b64url": _b64(dig)})
    c.add("watchdog-lf-other", "A sibling field cannot inherit the prompt LF exception",
          {**c.inputs(good), "body": {"exact_prompt": "first\nsecond"}}, like=good, error="WIRE_STRING")



def _wire(c: _Cases, parent: str, slug: str, description: str, path: tuple, value: Any,
          code: str | None = "WIRE_MEMBER", rules: list[str] | None = None) -> str:
    """Change one property and recompute request framing to reach the intended check."""
    inp = c.inputs(parent)
    doc = inp["doc"]
    node = doc
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    if doc.get("direction") == "request":
        inp["doc"] = _request(doc)
    return c.add(slug, description, inp, like=parent, error=code, rules=rules,
                 out=None if code else {"type": doc["type"]})


def _models(c: _Cases) -> None:
    fetch = "w4b-wire-mf-fetch-admit"
    model = "w4b-mfet-https-admit"
    p = ("payload",)
    deny = "TRANSPORT_ENDPOINT_DENIED"
    widen = "POLICY_WIDENING_FORBIDDEN"
    request = c.inputs(fetch)
    pay = request["doc"]["payload"]
    files = pay["expected_files"]
    _wire(c, fetch, "fetch-mismatch", "Envelope and source must name the same fetcher", p + ("fetcher",), "local_file")
    _wire(c, fetch, "fetch-deny-empty", "Empty host ceiling forbids the requested host", p + ("allowed_model_hosts",), [], deny)
    _wire(c, fetch, "fetch-other-host", "Host must be covered by an admitted rule", p + ("allowed_model_hosts",), ["other.example"], deny)
    for idx, root in enumerate(("/tmp/weights", "relative", "/opt/../tmp", "/", "C:\\", "D:\\Windows\\Temp", "D:\\Profiles\\u\\AppData\\Local\\Temp")):
        _wire(c, fetch, f"fetch-staging-{idx}", "Reject unsafe staging directory", p + ("staging_dir",), root)
        _wire(c, fetch, f"fetch-root-{idx}", "Every local root must be private and absolute", p + ("local_file_allowed_roots",), ["/srv", root])
    for idx, (root, path) in enumerate((("/srv/weights", "/srv/weights/model"), ("D:\\models", "D:/models/q.gguf"))):
        local_pay = {**pay, "fetcher": "local_file", "source": {"fetcher": "local_file", "path": path},
                     "local_file_allowed_roots": [root]}
        local = _wire(c, fetch, f"fetch-local-{idx}", "A real child of an explicit root is admitted", p, local_pay, None)
        for j, outside in enumerate((root, root + "-extra/model", root + "/../x", "/tmp/x")):
            _wire(c, local, f"fetch-outside-{idx}-{j}", "No root equality, traversal or lexical prefix escape",
                  p + ("source", "path"), outside, deny)
    probe = copy.deepcopy(request)
    probe["doc"].update(operation="probe", payload={"fetcher": "local_file", "sensitive_egress": False,
                      "allowed_model_hosts": [".safe.example"], "local_file_allowed_roots": ["/srv/weights"]})
    probe["doc"] = _request(probe["doc"])
    probe_id = c.add("model-probe", "Probe accepts a private root and registrable suffix", probe,
                     like=fetch, out={"type": "curator-provider-envelope/2"})
    _wire(c, probe_id, "probe-root", "Probe rejects shared roots", p + ("local_file_allowed_roots",), ["/tmp"])
    _wire(c, probe_id, "probe-host", "Probe rejects public suffixes", p + ("allowed_model_hosts",), [".pages.dev"])
    # Verify the response independently of any staged inventory ordering.
    response = copy.deepcopy(request)
    env = response["doc"]
    env.pop("deadline_ms")
    digest = _sha(b"curator-model-bundle-sha256/2\0" + _canonical(sorted(files, key=lambda e: e["rel_path"].encode())))
    env.update(direction="response", verdict="admit", payload={"staged_files": files[::-1],
               "bundle_sha256": "sha256:" + digest, "total_bytes": sum(f["bytes"] for f in files)})
    resp = c.add("model-response", "Reordered shards bind the exact total and sorted bundle digest",
                 response, like=fetch, out={"type": env["type"]})
    for key, value in (("bundle_sha256", "sha256:" + "0" * 64), ("total_bytes", 1)):
        _wire(c, resp, "response-wrong-" + key.replace("_", "-"), "Reject false response " + key,
              p + (key,), value, "MODEL_DIGEST_MISMATCH")
    _wire(c, resp, "response-duplicate", "Repeated staged path is structurally ambiguous",
          p + ("staged_files",), files * 2)
    catalog = "w4b-wire-catalog-admit"
    artifact = ("models", "qwen3-coder-32b", "artifacts", "q4_k_m")
    source_path = artifact + ("sources",)
    # Same tree rule on every input surface, including folded parent aliases.
    for label, paths in (("fold", ["Q", "q"]), ("prefix", ["d/f", "d"]),
                         ("ancestor", ["X/f", "x/g"]), ("ignored", [".DS_Store", "y"])):
        unsafe = [{**files[0], "rel_path": path} for path in paths]
        for parent, key, name in ((fetch, p + ("expected_files",), "request"), (resp, p + ("staged_files",), "response"),
                                  (catalog, artifact + ("files",), "catalog"),
                                  ("w4b-wire-local-model-profile-admit", ("extra_model_files",), "profile")):
            _wire(c, parent, f"tree-{name}-{label}", f"CR-LOCK-005 rejects {label} in the {name} inventory", key, unsafe)
        c.add("bundle-" + label, "Model digest rejects a nonportable inventory",
              {"kind": "model_bundle_sha256", "entries": unsafe}, like="w4b-digest-model-bundle-admit", error="WIRE_MEMBER")
        c.add("model-" + label, "Runtime expected inventory must be portable",
              {**c.inputs(model), "expected_files": unsafe}, like=model, error="WIRE_MEMBER")
    c.add("bundle-unknown-key", "The bundle digest covers exactly three fields per file",
          {"kind": "model_bundle_sha256", "entries": [{**files[0], "size": 1}]},
          like="w4b-digest-model-bundle-admit", error="WIRE_MEMBER")
    c.add("model-staged-duplicate", "Staging a shard twice is an inventory mismatch",
          {**c.inputs(model), "staged_files": files + files[:1]}, like=model, error="MODEL_DIGEST_MISMATCH")
    c.add("model-shape-before-policy", "Duplicate expected file precedes disallowed fetcher",
          {**c.inputs(model), "expected_files": files * 2, "allowed_model_fetchers": []}, like=model, error="WIRE_MEMBER")
    for slug, updates, code in (
        ("allow-string", {"allowed_model_fetchers": "https"}, "WIRE_MEMBER"),
        ("allow-wildcard", {"allowed_model_fetchers": ["https", "*"]}, "WIRE_MEMBER"),
        ("allow-number", {"allowed_model_fetchers": [1]}, "WIRE_MEMBER"),
        ("quota-bool", {"max_bytes_quota": True}, "WIRE_MEMBER"),
        ("quota-string", {"max_bytes_quota": "500"}, "WIRE_MEMBER"),
        ("unknown", {"fetcher": "custom-fetch", "allowed_model_fetchers": ["custom-fetch"]}, widen),
        ("hardened", {"posture": "hardened"}, deny),
        ("empty-url", {"allowed_model_hosts": [], "target_url": ""}, deny),
        ("no-url", {"allowed_model_hosts": []}, deny),
        ("hf-no-url", {"fetcher": "huggingface", "allowed_model_hosts": []}, deny),
        ("private-target", {"target_url": "https://169.254.169.254/x"}, deny),
        ("tmp-root", {"local_file_allowed_roots": ["/tmp/model"]}, deny),
    ):
        mi = c.inputs(model)
        mi.pop("allowed_model_hosts")
        if slug.endswith("no-url"):
            mi.pop("target_url")
        control = {"custom-fetch": "d11-model-trusted-extension", "huggingface": "d11-model-huggingface"}.get(updates.get("fetcher"), model)
        c.add("model-" + slug, "Runtime model policy rejects " + slug, {**mi, **updates}, like=control, error=code)
    bt = "w4b-mfet-bittorrent-opt-in-admit"
    for label, ip in (("loopback", "127.0.0.1"), ("link-local", "169.254.169.254"), ("ipv6", "::1")):
        c.add("torrent-rebind-" + label, "Block tracker DNS rebinding to " + label, {**c.inputs(bt), "resolved_ip": ip},
              like=bt, error=deny)
    magnet = "magnet:?xt=urn:btih:" + "a" * 40
    tracker = "&tr=https%3A%2F%2Fmodels.corp.example%2Fa"
    btpay = {**pay, "fetcher": "bittorrent", "source": {"fetcher": "bittorrent", "magnet": magnet + tracker}}
    bt_ok = _wire(c, fetch, "torrent-request", "Percent-decode and check a permitted HTTPS tracker", p, btpay, None)
    for slug, xt in (("base32", "btih:" + "Z" * 32), ("v2", "btmh:1220" + "b" * 64)):
        _wire(c, bt_ok, "torrent-" + slug, "Admit pinned torrent " + slug, p + ("source", "magnet"),
              "magnet:?xt=urn:" + xt + tracker, None)
    for slug, tail in (("trackerless", ""), ("private", "&tr=https://127.0.0.1/x"),
                       ("udp", "&tr=udp://tracker.example/x"), ("second", tracker + "&tr=https://169.254.169.254/x")):
        src = {"fetcher": "bittorrent", "magnet": magnet + tail}
        _wire(c, bt_ok, "torrent-" + slug, "Reject " + slug + " tracker configuration", p + ("source",), src, deny)
        _wire(c, catalog, "catalog-magnet-" + slug, "Catalog checks every tracker for " + slug, source_path, [src], deny)
    _wire(c, bt_ok, "torrent-unlisted", "A tracker must meet the host ceiling", p + ("source", "magnet"),
          magnet + "&tr=https://other.example/x", deny)
    _wire(c, bt_ok, "torrent-file-host", "Torrent metadata host must meet the ceiling", p + ("source",),
          {"fetcher": "bittorrent", "torrent_url": "https://other.example/x"}, deny)
    _wire(c, catalog, "catalog-local-tmp", "Reject a shared local catalog source", source_path,
          [{"fetcher": "local_file", "path": "/tmp/x"}], deny)
    _wire(c, catalog, "catalog-mixed-source", "Built-in sources forbid unrelated locator keys", source_path,
          [{"fetcher": "https", "url": "https://safe.example/x", "path": "/opt/file"}])
    _wire(c, catalog, "catalog-extension", "A plugin identifier can extend the fetcher set", source_path,
          [{"fetcher": "oci", "url": "https://models.example/q"}], None)
    _wire(c, catalog, "catalog-engine-custom", "An operator may select a custom engine",
          ("models", "qwen3-coder-32b", "supported_engines"), ["custom"], None)
    for group in ("profiles", "overlays", "skills"):
        key = next(iter(c.inputs(catalog)["doc"][group]))
        for slug, source in (("helper", "ext::invalid"), ("file", "file:///repo"), ("imds", "https://169.254.169.254/repo")):
            _wire(c, catalog, f"catalog-{group}-{slug}", f"Reject {slug} in catalog {group}", (group, key, "source"), source, deny)



def _gateway(c: _Cases) -> None:
    profile = "w4b-wire-gateway-profile-admit"
    config = "w4b-wire-config-sys-network-knobs-admit"
    deny = "TRANSPORT_ENDPOINT_DENIED"
    widen = "POLICY_WIDENING_FORBIDDEN"
    route = "NETWORK_ROUTE_CONFLICT"
    # An optional dot is outside the 253-octet host. The PSL wildcard for
    # *.ck has an exception for www.ck, which remains registrable.
    h253 = ".".join(["a" * 63] * 3 + ["b" * 61])
    for n, h in enumerate((h253, "." + h253, "www.ck", "ok.github.io", ".customer.vercel.app")):
        _wire(c, config, f"psl-valid-{n}", "Admit a registrable host within both octet limits",
              ("knobs", "network", "allowed_model_hosts"), [h], None)
    for n, h in enumerate(("127.1", "0177.0.0.1", "0x7f.0.0.1", "example.0x7f", "a.localhost", ".a.localhost",
                           "localhost", "b.ck", ".co.uk", ".ac.uk", ".org.au", ".net.au", ".co.nz", ".com.cn",
                           ".github.io", ".amazonaws.com", ".vercel.app", ".pages.dev", ".appspot.com",
                           "x" * 64 + ".example", h253 + "b", "." + h253 + "b")):
        _wire(c, profile, f"psl-deny-{n}", "Reject public suffix, IP alias, local name or oversize rule " + h[:35],
              ("connect_relay", "run_allowed_hosts"), [h])
    for n, (path, value) in enumerate((
        (("connect_relay", "zone_header"), "Authorization"),
        (("connect_relay", "zone_header"), "X-Gateway-Token"),
        (("connect_relay", "zone_header"), "X-Egress-Zone"),
        (("local_transport", "capability_header"), "x-relay-zone"),
        (("local_transport", "capability_header"), "Host"),
        (("local_transport", "bind_host"), "vsock"),
        (("ca_bundle_path",), "/tmp/roots.pem"),
        (("connect_relay", "ca_bundle_path"), "ca.pem"),
        (("upstream_proxy",), "http://example.org"),
    )):
        _wire(c, profile, f"gateway-profile-{n}", "Validate gateway " + ".".join(path), path, value)
    _wire(c, profile, "gateway-proxy-private", "Upstream proxy cannot route to metadata",
          ("upstream_proxy",), "https://169.254.169.254", deny)
    _wire(c, profile, "gateway-proxy-public", "A public HTTPS proxy is admitted",
          ("upstream_proxy",), "https://proxy.example", None)
    nop = "w4b-launch-core-synthesized-no-proxy-admit"
    for phase in ("login_allowed_hosts", "run_allowed_hosts", "gui_connect_allowed_hosts", "blocked_hosts"):
        label = phase.replace("_", "-")
        if phase != "blocked_hosts":
            _wire(c, profile, "gateway-overlap-" + label, "A blocked apex cannot be reopened by a phase suffix",
                  ("connect_relay", phase), [".api.openai.com"])
        c.add("no-proxy-overlap-" + label, "An internal bypass must be disjoint from " + phase,
              {**c.inputs(nop), phase: ["corp.internal"]}, like=nop, error=route)
    c.add("secret-claude", "Reserved environment prefix wins over an explicit secret allowlist",
          {**c.inputs(nop), "env_secret_vars": ["CLAUDE_UNLISTED"], "allowlisted_env_secret_vars": ["CLAUDE_UNLISTED"]},
          like=nop, error="ENV_RESERVED_NAME")
    _wire(c, "sec-d7-wire-run-request-valid-golden", "run-claude", "Run environment uses the same reserved prefix",
          ("env", "CLAUDE_UNLISTED"), "x", "ENV_RESERVED_NAME")

    # Null is widening only when it is an explicit CLI override of an active ceiling.
    for knob, high in (("allowed_gateway_origins", ["https://a.example"]), ("allowed_model_hosts", ["a.example"])):
        label = knob.replace("_", "-")
        inp = {"op": "compose_knobs", "address": ["network", knob], "higher": high}
        for slug, lower in (("absent", {"lower_is_cli": True}), ("inherit", {"lower": None}), ("empty", {"lower": [], "lower_is_cli": True})):
            ok = c.add(f"m20-{label}-{slug}", "Preserve inherited ceiling or narrow to the empty set", {**inp, **lower},
                       like="w4b-policy-compose-model-hosts-psl-admit",
                       out={"effective": [] if slug == "empty" else high, "overridden": False})
        for suffix, ceiling in (("list", high), ("empty", [])):
            c.add(f"m20-{label}-null-{suffix}", "Explicit CLI null cannot erase the " + suffix + " ceiling",
                  {**inp, "higher": ceiling, "lower": None, "lower_is_cli": True}, like=ok, error=widen)
    for k, value in (("local_file_allowed_roots", ["/tmp/a"]), ("allowed_model_fetchers", ["*"])):
        c.add("knob-" + k.replace("_", "-"), "Reject unsafe " + k,
              {"op": "compose_knobs", "address": ["network", k], "lower": value},
              like="w4b-policy-compose-model-hosts-psl-admit", error="CONFIG_KNOB_UNKNOWN")
    families = {"op": "compose_knobs", "address": ["crypto", "allowed_crypto_families"],
                "higher": ["hybrid", "hash"], "lower": ["hash"], "lower_is_cli": True}
    fam = c.add("crypto-family-narrow", "A family allowlist can narrow by exact membership", families, runner="policy_eval",
                rules=["CR-PLCY-010"], out={"effective": ["hash"], "overridden": False})
    for idx, value in enumerate(([], ["other"], ["hash", "hash"], ["lattice"])):
        c.add(f"crypto-family-invalid-{idx}", "Reject malformed or widened family allowlist", {**families, "lower": value},
              like=fam, error=widen if idx == 3 else "CONFIG_KNOB_UNKNOWN")
    _wire(c, config, "system-family", "SystemKnobs accepts an explicit crypto family subset",
          ("knobs", "crypto"), {"allowed_crypto_families": ["hash"]}, None)
    for slug, updates, code in (
        ("egress-floor", {"system_posture": "hardened", "network_route": "direct", "network_sensitive_egress": False}, route),
        ("model-floor", {"allow_local_models": True, "system_allow_local_models": False}, widen),
        ("bypass-floor", {"system_posture": "hardened", "system_permissions_level": "bypass",
                          "bypass_qualified": True, "destructive_bypass_qualified": True, "allow_destructive_bypass": True}, widen),
        ("headless", {"launch_class": "headless"}, "CLI_USAGE_ERROR"),
        ("owner", {"owner": "station:dev1"}, "CLI_USAGE_ERROR"),
        ("no-defaults", {"no_defaults": True}, "CLI_USAGE_ERROR"),
    ):
        c.add("system-" + slug, "Apply system policy without relying on a machine default for " + slug,
              {"op": "system_policy_layer", **updates}, like="w4b-policy-layer-base-admit", error=code)
    slot = "w4b-ngtw-slot-system-locked-admit"
    for n, updates in enumerate(({"posture": "hardened"}, {"posture": "hardened", "upstream_base_url": ""},
                                 {"allowed_gateway_origins": []}, {"upstream_base_url": "https://127.0.0.1"},
                                 {"connect_broker_url": "https://169.254.169.254"}, {"upstream_base_url": "http://a.example"})):
        c.add(f"slot-origin-{n}", "Validate slot URLs even without a supplied origin ceiling",
              {"op": "network_gateway", "action": "slot_resolve", **updates}, like=slot, error=deny)
    c.add("slot-lock-before-origin", "The locked slot wins before an origin denial",
          {**c.inputs(slot), "gateway_slot": "unlisted", "allowed_gateway_origins": []}, like=slot, error=widen)
    for n, value in enumerate((None, "", 7)):
        updates = {} if value is None else {"echoed_zone": value, "expected_zone": value}
        c.add(f"zone-required-{n}", "Matching absent, empty or non-string zones are insufficient",
              {"op": "network_gateway", "action": "data_plane", "require_zone_echo": True, **updates},
              like="w4b-ngtw-dp-admit", error="NETWORK_ROUTE_UNAVAILABLE")
    lm = "w4b-ngtw-lm-admit"
    wire_lm = "w4b-wire-local-model-profile-admit"
    lm_in = {"op": "network_gateway", "action": "local_model"}
    for n, updates in enumerate(({}, {"allow_local_models": True, "sensitive_egress": False},
                                 {"system_enabled_local_models": True})):
        c.add(f"hardened-local-{n}", "Hardened launch needs both local-model grants",
              {**lm_in, "posture": "hardened", **updates}, like=lm, error=widen)
    for n, args in enumerate((["--mlock", "--no-mmap", "-t", "8", "--top-p=0.75", "--n-predict", "-1"],
                              ["--numa=isolate", "-tb=4", "--prio=2", "--seed", "0", "--repeat-penalty=1.1"])):
        c.add(f"tuning-{n}", "Consume booleans and typed one- and two-token values", {**lm_in, "operator_extra_args": args},
              like=lm, out={"local_model_admitted": True})
        _wire(c, wire_lm, f"wire-tuning-{n}", "The wire accepts the same tuning grammar",
              ("runtime_params", "operator_extra_args"), args, None)
    for n, args in enumerate((["--mlock=1"], ["--no-mmap="], ["--threads"], ["--threads", "--mlock"],
                              ["-t=0"], ["--threads=5\n"], ["--seed=../x"], ["--top-p=1.01"], ["--numa=anything"],
                              ["--threads=4", "--host=x"], ["4"], ["--min-p", "0.5\t"], ["--threads=4=2"])):
        c.add(f"bad-tuning-{n}", "Malformed or unowned engine tokens cannot escape the closed grammar",
              {**lm_in, "operator_extra_args": args}, like=lm, error=widen)
        _wire(c, wire_lm, f"wire-bad-tuning-{n}", "Reject invalid engine tokens at ingress",
              ("runtime_params", "operator_extra_args"), args, "WIRE_STRING" if n in (5, 11) else widen)
    for key in ("executable", "weights_path", "uds_path"):
        for n, path in enumerate(("/tmp/model", "relative", "/opt/../var/m")):
            c.add(f"local-path-{key.replace('_','-')}-{n}", "Runtime rejects an unsafe " + key,
                  {**lm_in, key: path}, like=lm, error=deny)
            if key != "uds_path":
                _wire(c, wire_lm, f"wire-local-path-{key.replace('_','-')}-{n}", "Reject unsafe " + key, (key,), path)
    for n, ep in enumerate(("http://127.0.0.1:8080?x", "http://[::1]#frag", "http://127.0.0.1/%2e",
                            "http://127.0.0.1/..", "http://a@127.0.0.1", "https://127.0.0.1", "/tmp/m.sock")):
        c.add(f"bad-attach-{n}", "Attach only to a clean loopback HTTP origin or private UDS",
              {**lm_in, "lifecycle_mode": "attached", "attached_endpoint": ep}, like="w4b-ngtw-lm-attached-admit", error=deny)
        _wire(c, "w4b-wire-local-model-attached-loopback-admit", f"wire-attach-{n}", "Attached endpoint fails Step 8",
              ("attached_endpoint",), ep, "WIRE_MEMBER" if ep.startswith("/") else deny)
    acquire = "w4b-wire-ngw-acquire-resp-uds-admit"
    _wire(c, acquire, "acquire-shared", "The engine socket must be private", ("payload", "uds_socket_path"), "/tmp/x")
    _wire(c, acquire, "acquire-header", "Capability cannot replace a reserved header", ("payload", "capability_header"), "Authorization")
    loop = c.inputs(acquire)["doc"]["payload"]
    loop.pop("uds_socket_path")
    loop.update(data_plane_mode="loopback-http-header-cap", reverse_proxy_url="http://127.0.0.1:8888",
                connect_proxy_url="http://[::1]:8899", secret_channel_descriptors=[
                    {"purpose": "connect_proxy_cap2", "channel": "gateway_runtime_cap2", "handle_or_ref": "cap-ref"}])
    cap = _wire(c, acquire, "acquire-loopback", "Both proxy endpoints are literal loopback origins", ("payload",), loop, None)
    for name in ("reverse_proxy_url", "connect_proxy_url"):
        _wire(c, cap, "acquire-" + name.replace("_", "-"), "Reject an external proxy endpoint",
              ("payload", name), "http://other.example:8080", deny)
    _wire(c, "w4b-wire-ngw-status-response-admit", "status-prefix", "Provider prefixes forbid parent traversal",
          ("payload", "provider_prefixes"), {"x": "/../upstream"})


def _launch(c: _Cases) -> None:
    defaults = "w4b-wire-launch-defaults-admit"
    _wire(c, defaults, "defaults-permissions", "Prompt mode cannot enable destructive bypass",
          ("defaults", "claude_code", "permissions", "allow_destructive_bypass"), True)
    for n, key in enumerate(("con", "com1", "nul.txt")):
        _wire(c, defaults, f"defaults-project-device-{n}", "Windows device stems are invalid project names",
              ("projects", key), {})
    _wire(c, defaults, "defaults-project-id", "ProjectID and SafeName alternatives are disjoint",
          ("projects", "proj-" + "a" * 32), {"new_adapter": {}}, None)
    _wire(c, defaults, "defaults-extension", "Future harness identifiers are portable SafeNames",
          ("defaults", "new_adapter"), {"args": ["--model", "local"]}, None)
    for n, flag in enumerate(("--dangerously-skip-permissions", "--sandbox=disabled", "--mcp-config", "--permissionMode:bypass",
                              "--opt=--yolo", "--dangerously-bypass-approvals-and-sandbox")):
        _wire(c, defaults, f"defaults-flag-{n}", "Launch defaults cannot supply " + flag,
              ("defaults", "claude_code", "args"), [flag], "PASSTHROUGH_ARG_DENIED")
    ls = "w4b-wire-launch-spec-gateway-admit"
    _wire(c, ls, "launch-direct-gateway", "Direct mode cannot carry symbolic gateway bindings",
          ("effective_policy", "network_route"), "direct")
    _wire(c, ls, "launch-proxy-shadow", "Proxy binding cannot shadow the launch environment in any case",
          ("env", "HtTp_PrOxY"), "x", "NETWORK_ROUTE_CONFLICT")
    for n, name in enumerate(("NO_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")):
        _wire(c, ls, f"launch-proxy-secret-{n}", "Proxy variables cannot use generic secret bindings",
              ("env_secret_bindings",), [{"channel": "exec_env_from_broker", "env_var": name, "credential_ref_id": "ref"}],
              "ENV_RESERVED_NAME")
    broker = {"channel": "exec_env_from_broker", "proxy_env_vars": ["https_proxy"]}
    _wire(c, ls, "launch-broker-no-ref", "Broker proxy binding requires a credential reference",
          ("gateway_proxy_auth_binding",), broker)
    _wire(c, ls, "launch-broker", "Broker proxy binding carries an opaque reference",
          ("gateway_proxy_auth_binding",), {**broker, "credential_ref_id": "broker-ref"}, None)
    _wire(c, "sec-d7-wire-qual-gui-bundle-admit", "qual-gui-psl", "GUI qualification rejects private suffixes",
          ("gui_bundle", "gui_connect_allowed_hosts"), [".github.io"])
    for key in ("allowlisted_native_tail", "qualified_provider_flags"):
        for n, pattern in enumerate((r"^(a)\1$", "(?=admin)", "(?<!admin)", "[")):
            _wire(c, "w4b-wire-qual-local-model-argv-only-admit", f"qual-{key.replace('_','-')}-{n}",
                  "Qualification requires RE2-safe value patterns", (key,),
                  [{"flag": "--model", "arity": 1, "value_pattern": pattern}])



def _launchers(c: _Cases) -> None:
    # Every emitted Windows template has a matching wire witness. A local
    # executable pin cannot change the portable descriptor bytes.
    for cid in ("sec-d7-launcher-generation-binary-windows-golden",
                "sec-d7-launcher-generation-wheel-windows-golden",
                "sec-d7-launcher-generation-script-worker-windows-golden",
                "sec-d7-launcher-project-bin-windows-verbatim-golden",
                "sec-d9-w3-launcher-project-bin-wheel-windows-golden",
                "sec-d9-w3-launcher-project-bin-script-worker-windows-golden"):
        inp = c.inputs(cid)
        desc = launch_descriptor(inp)
        label = inp["kind"].replace("_", "-")
        ok = c.add("descriptor-" + label, "Closed Windows descriptor for " + label,
                   {"doc": desc}, runner="wire_validate", rules=["CR-LOCK-006"], out={"type": desc["type"]})
        _wire(c, ok, "descriptor-extra-" + label, "Local PE pin is outside the portable descriptor",
              ("trampoline_sha256",), "sha256:" + "1" * 64)
        _wire(c, ok, "descriptor-args-" + label, "Fixed arguments must match the exact launcher kind",
              ("fixed_argv",), ["--extra"])
        if inp["kind"] == "generation_binary":
            for n in (1, 2):
                pin = "sha256:" + str(n) * 64
                sample = dict(inp, posture="hardened", trampoline_sha256=pin, observed_trampoline_sha256=pin)
                c.add(f"compiler-pin-{n}", "Changing only the PE build preserves descriptor bytes",
                      sample, like=cid, out=launcher(sample))
            for n, bad in enumerate(("..", "A~1.dir", "NUL", "bad%name", "C:", "bad*name")):
                _wire(c, ok, f"descriptor-path-{n}", "The sealed store locator must remain relative and portable",
                      ("store_rel_path",), "sha256\\" + "a" * 64 + "\\" + bad + "\\tool.exe")
    for n, token in enumerate(("${PYTHONPYCACHEPREFIX}", "%APPDATA%", "%LOCALAPPDATA%", "%SYSTEMROOT%", "{", "}", "$", "%1")):
        for key, cid in (("manager_home", "sec-d7-launcher-project-bin-windows-verbatim-golden"),
                         ("qualified_python3", "sec-d9-w3-launcher-project-bin-wheel-windows-golden"),
                         ("pythonpycacheprefix", "sec-d7-launcher-generation-wheel-windows-golden")):
            c.add(f"windows-{key.replace('_','-')}-{n}", "Reject Windows substitution characters in " + key,
                  {**c.inputs(cid), key: "C:\\root\\" + token + "\\dir"}, like=cid, error="TREE_UNSAFE")
    py = "sec-d7-launcher-generation-wheel-and-entrypoint-golden"
    for n, ch in enumerate((";", "'", '"', chr(96), "$")):
        c.add(f"posix-cache-meta-{n}", "A POSIX bytecode cache path cannot contain shell syntax",
              {**c.inputs(py), "platform": "linux", "pythonpycacheprefix": "/srv/a" + ch + "b"}, like=py, error="TREE_UNSAFE")
    # Manifest ordering and identity ignore compiler-local custody.
    manifest = c.inputs("sec-d3p2-digest-generation-mode-independent")["manifest"]
    canonical = {k: v for k, v in manifest.items() if k not in ("generation_digest", "created_at_unix", "materialization_mode")}
    canonical.update(store_refs=sorted(manifest["store_refs"]),
                     exported_commands=sorted(manifest["exported_commands"], key=lambda x: x["command"]),
                     files=sorted(manifest["files"], key=lambda x: x["path"].encode()))
    for n in (1, 2):
        c.add(f"generation-compiler-{n}", "Portable generation identity excludes PE attestation",
              {"kind": "generation_digest", "manifest": {**manifest, "trampoline_sha256": "sha256:" + str(n) * 64}},
              like="sec-d3p2-digest-generation-mode-independent",
              out={"digest": digest("curator-generation-digest/2", canonical)})


def _legacy(c: _Cases) -> None:
    skill = "sec-d10-w3-v1-translate-real-agent-skill-full-shape-golden"
    v1 = {"legacy_kind": "agent-skill", "raw_doc": {"schema_version": 9, "name": "sample"}}
    script = {"type": "script", "command": "worker", "runtime": "python3", "unix_path": "scripts/run.py"}
    forbidden = {**script, "command": "invalid", "unix_path": "scripts/unsafe.sh. "}
    for n, commands in enumerate(([script, forbidden], [forbidden, script])):
        c.add(f"v1-script-order-{n}", "A disabled worker cannot mask a shell path in either order",
              {**v1, "raw_doc": {**v1["raw_doc"], "commands": commands}}, like=skill,
              error="MANIFEST_INVALID", out={"reason": "v1_shell_script_unsupported"})
    for n, path in enumerate(("../entry.py", "/tmp/a", "con.py", "scripts/run.bat .")):
        c.add(f"v1-win-path-{n}", "Ignored legacy Windows paths still undergo path and shell checks",
              {**v1, "raw_doc": {**v1["raw_doc"], "commands": [{**script, "win_path": path}]}}, like=skill,
              error="MANIFEST_INVALID", out={"reason": "v1_shell_script_unsupported"} if n == 3 else None)
    dep = {"type": "skill", "name": "helper", "skill": "tools"}
    for n, raw in enumerate(({"commands": [dep]}, {"dependencies": {"commands": [{**dep, "name": "con"}]}},
                             {"dependencies": {"commands": [{**dep, "skill": "../unsafe"}]}})):
        c.add(f"v1-dependency-only-{n}", "Skill command references need portable names and dependency placement",
              {**v1, "raw_doc": {**v1["raw_doc"], **raw}}, like=skill, error="MANIFEST_INVALID")
    for key in ("git", "url"):
        ctx = "sec-d10-w3-v1-translate-agent-context-requires-mcp-git-pkg-golden"
        for n, ep in enumerate(("http://example.org/repo", "https://git.example/org/npx/repo")):
            bad = c.inputs(ctx)
            bad["enabled_modules"].remove("mcp-v1")
            bad["raw_doc"]["requires"]["mcp"]["docs-srv"] = {key: ep, "range": "^1.0.0"}
            c.add(f"v1-mcp-{key}-{n}", "Legacy MCP aliases reject unsafe endpoints before module checks",
                  bad, like=ctx, error="MANIFEST_INVALID")
    go = c.inputs(skill)
    go["raw_doc"]["commands"]["mygo"].pop("package_target")
    go["raw_doc"]["commands"]["mygo"]["target"] = "bare"
    c.add("v1-go-bare", "A bare legacy Go target fails translated package path validation",
          go, like=skill, error="WIRE_MEMBER")
    for n, group in enumerate(({"tools": [{"id": "rg"}]}, {"mcp": [{"name": "x", "url": "https://mcp.example/x"}]})):
        c.add(f"v1-closed-before-module-{n}", "Closed legacy syntax precedes optional feature availability",
              {**v1, "raw_doc": {**v1["raw_doc"], **group}}, like=skill, error="MANIFEST_INVALID")

    mcp = "sec-d7-mcp-gate-validate-entries-admit"
    inline = {"name": "first", "server": {"kind": "inline", "command": "tool"}}
    for n, (server, code) in enumerate((
        ({"kind": "endpoint", "endpoint": "https://example.org", "command": "tool"}, "WIRE_MEMBER"),
        ({"kind": "package", "package_ref": "@scope/pkg@1", "runtime_pin": "binary", "command": "tool"}, "WIRE_MEMBER"),
        ({"kind": "inline", "command": "tool", "endpoint": "https://example.org"}, "WIRE_MEMBER"),
        ({"kind": "package", "package_ref": "bad..ref", "runtime_pin": "binary"}, "MANIFEST_INVALID"),
        ({"kind": "endpoint", "endpoint": "https://127.0.0.1/x"}, "TRANSPORT_ENDPOINT_DENIED"),
    )):
        c.add(f"mcp-shape-before-owner-{n}", "Validate the complete server collection before inline ownership",
              {"op": "mcp_gate", "action": "validate_entries", "mcp_entries": [inline, {"name": "other", "server": server}]},
              like=mcp, error=code)
    # Every Zs character and every forbidden delimiter has an executable witness.
    wire = "sec-d9-w2-wire-skill-description-plain-lt-amp-admit"
    for cp in (0xa0, 0x1680, *range(0x2000, 0x200b), 0x202f, 0x205f, 0x3000):
        _wire(c, wire, f"xml-zs-{cp:04x}", f"Reject spaced XML closer using U+{cp:04X}", ("description",),
              "<" + chr(cp) + "/description>", "MANIFEST_INVALID")
    for n, text in enumerate(("</>", "< tool", "< _name", '<tag="x"', "<tag'attr", '<tag"attr', "<tag\u3000attr")):
        _wire(c, wire, f"xml-delimiter-{n}", "Reject an ambiguous tag boundary in skill text",
              ("description",), text, "MANIFEST_INVALID")


def _wire_types(c: _Cases) -> None:
    doc = {"type": "curator-lock-holder/2", "lock_tier": "store", "operation": "install",
           "holder": {"boot_id": "boot-1", "pid": 42, "uid": "501", "start_time": "1500"}, "acquired_at_unix": 1501}
    lock = c.add("holder", "Typed lock holder records the process incarnation", {"doc": doc},
                 runner="wire_validate", rules=["CR-LOCK-008"], out={"type": doc["type"]})
    _wire(c, lock, "holder-boot-empty", "Kernel process identity requires a boot identifier", ("holder", "boot_id"), "")
    ticket = c.inputs("sec-d6-verify-trust-ticket-fresh-mldsa65-admit")["ticket"]
    ticket["anchor_mode"] = "offline-bundle"
    ck = ticket["checkpoint"]
    bundle = {"type": "curator-offline-bundle/2", "bundle_id": "a" * 32, "log_id": ck["log_id"],
              "created_at_unix": ck["issued_at_unix"], "checkpoints": [ck], "tickets": [ticket],
              "bundle_signatures": copy.deepcopy(DRAFT14_WIRE["bundle_signatures"])}
    offline = c.add("offline-bundle", "An offline envelope and nested policy satisfy structural and Step 8 checks",
                    {"doc": bundle, "enabled_modules": ["core", "registry-service-v1"]}, runner="wire_validate",
                    module="registry-service-v1", rules=["PR-REGS-006"], out={"type": bundle["type"]})
    _wire(c, offline, "bundle-policy", "Nested offline policies require full-length public keys",
          ("tickets", 0, "release", "signatures", "policy", "pks", 0), "A" * 86, "CRYPTO_KEY_INVALID")



def _state(c: _Cases) -> None:
    # Exercise all 22 response branches, including closed item fields.
    for family, key, actions in (
        ("catalog", "catalog_id", "add list update install status remove"),
        ("gateway", "gateway_id", "add list status login logout sync alias remove"),
        ("local-model", "model_profile_id", "list status pull install start stop remove recommend"),
    ):
        for action in actions.split():
            inp = c.inputs("w4b-wire-cli-envelope-gateway-status-admit")
            row = {key: "local-a"}
            if family == "gateway" and action == "status":
                row.update({"running": False, "custody_tier": "tier0_ephemeral_memory", "available_capabilities": {"containment_tiers": ["tier0_uncontained"], "custody_tiers": ["tier0_ephemeral_memory"]}})
            many = action in ("list", "recommend")
            inp["doc"].update(verb=family + " " + action, data={"items": [row]} if many else row)
            ok = c.add(f"cli-{family}-{action}", f"Admit closed {family} {action} output", inp,
                       like="w4b-wire-cli-envelope-gateway-status-admit", out={"type": "curator-cli-envelope/2"})
            path = ("data", "items", 0, "unexpected") if many else ("data", "unexpected")
            _wire(c, ok, f"cli-{family}-{action}-unknown", f"Reject unknown {family} {action} output fields", path, "x")
    # Every model journal operation requires the model lock in tier order.
    parent = "sec-d3p2-schema-store-meta-and-journal-multi-lock-admit"
    for op in ("model_install", "model_remove", "model_gc"):
        sample = c.inputs(parent)
        sample["doc"].update(operation=op, lock_keys=["trust.lock", "catalogs/base.lock", "gateways/public.lock",
                                                       "local-model.lock", "store.lock", "generation.lock"])
        good = c.add("journal-" + op.replace("_", "-"), "Acquire all required locks in canonical order for " + op,
                     sample, like=parent, rules=["CR-LOCK-008"], out={"type": "curator-journal/2"})
        _wire(c, good, "journal-missing-" + op.replace("_", "-"), "The model lock is mandatory for " + op,
              ("lock_keys",), ["store.lock"])
    for n, locks in enumerate((["store.lock", "local-model.lock"], ["gateways/x.lock", "catalogs/y.lock", "local-model.lock"],
                               ["scope-profile-con.ext.lock", "local-model.lock"], ["gateways/nul.lock", "local-model.lock"])):
        _wire(c, good, f"journal-unsafe-lock-{n}", "Reject inconsistent lock rank or reserved device stem", ("lock_keys",), locks)
    claims = "sec-d9-w4-wv-claims-two-shared-admit"
    second = c.inputs(claims)["doc"]["claims"][1]["workspace_file_id"]
    _wire(c, claims, "claim-boot-mixed", "Claim index identities belong to one boot",
          ("claims", 1, "workspace_file_id"), {**second, "boot_id": "different"})
    # Show that a range result above the old lock bound can be written and replayed.
    for size in (65, 256, 257):
        version = "1.0.0-" + "a" * (size - 6)
        lock_id = "sec-d8-wire-lock-local-source-pin-and-by-requirer-admit"
        lock = c.inputs(lock_id)
        lock["doc"]["entries"][0]["version"] = version
        lock["doc"].pop("lock_digest")
        lock["doc"]["lock_digest"] = digest("curator-lock-digest/2", lock["doc"])
        c.add(f"lock-semver-{size}", f"Lock SemVer checks the {size}-character boundary", lock,
              like=lock_id, error="WIRE_MEMBER" if size > 256 else None, out={"type": "curator-lock/2"} if size <= 256 else None)
        if size <= 256:
            cid = "sec-d6-dep-resolve-empty-root-dir-admit"
            res = c.inputs(cid)
            tag = "v" + version
            res["roots"][0].pop("tag")
            res["roots"][0]["range"] = "=1.0.0-" + "a" * (size - 6) if size < 256 else version
            oid = "1" * 40
            res["sources"]["git:s1"]["tags"] = {tag: oid}
            c.add(f"resolve-semver-{size}", f"Select a representable {size}-character release", res,
                  like=cid, out={"entries": [{"commit": oid, "dir": "", "kind": "skill", "name": "root-skill",
                                              "requirers": [], "source_id": "git:s1", "mode": "full", "version": version}]})


def _coverage(c: _Cases) -> None:
    # The capability is synthetic. Hash the ASCII token, never its trailing LF.
    text = "0123456789abcdef" * 4
    frame = text.encode("ascii") + b"\n"
    info = {"owner_only": True, "private_parent": True, "no_follow": True, "regular": True, "nlink": 1}
    for channel, fields in (("fd", {"admin_token_fd": 3, "fd_readonly": True, "fd_disjoint": True}),
                            ("file", {"admin_token_file": info})):
        data = {"op": "admin_token_bootstrap", "role": "session-host/1" if channel == "fd" else "credential-broker/1",
                "frame_hex": frame.hex(), "eof": True, **fields}
        good = c.add("bootstrap-" + channel, "Read exactly 65 bytes from --admin-token-" + channel, data,
                     runner="provider_gate", rules=["CR-PROV-008", "CR-PROV-009"],
                     out={"admin_token_sha256": _sha(frame[:-1])})
        for n, bad in enumerate((frame[:-1], frame + b"\n", frame.upper(), frame[:-1] + b"\r", frame[:-1] + b"\0")):
            c.add(f"bootstrap-{channel}-frame-{n}", "Reject wrong length, case or terminator on --admin-token-" + channel,
                  {**data, "frame_hex": bad.hex()}, like=good, error="PROVIDER_PROTOCOL_ERROR")
        c.add(f"bootstrap-{channel}-eof", "Reject incomplete EOF evidence on --admin-token-" + channel,
              {**data, "eof": False}, like=good, error="PROVIDER_PROTOCOL_ERROR")
        bad_fields = ([{"admin_token_fd": 2}, {"admin_token_fd": True}, {"fd_readonly": False}, {"fd_disjoint": False}]
                      if channel == "fd" else [{"admin_token_file": {**info, k: v}} for k, v in (
                          ("private_parent", False), ("no_follow", False), ("regular", False), ("owner_only", False),
                          ("nlink", 2), ("nlink", True))])
        for n, bad in enumerate(bad_fields):
            c.add(f"bootstrap-{channel}-custody-{n}", "Incomplete custody cannot authorize daemon startup",
                  {**data, **bad}, like=good, error="PROVIDER_PROTOCOL_ERROR")
    c.add("bootstrap-two", "Exactly one bootstrap channel may be selected", {**data, "admin_token_fd": 3},
          like=good, error="WIRE_MEMBER")
    darwin = "sec-d9-w3-session-host-scm-rights-darwin-peertoken-admit"
    c.add("darwin-truncated-rights", "Reject truncated ancillary data despite valid macOS peer credentials",
          {**c.inputs(darwin), "msg_ctrunc": True}, like=darwin, error="PROVIDER_PROTOCOL_ERROR")
    go = "build-go-admit-audited-vendor-xsys-asm-g12-c01"
    for key in ("allows_unsafe", "allows_asm"):
        bad = c.inputs(go)
        bad["vendored_packages"][0][key] = False
        c.add("vendor-" + key.replace("_", "-"), "A narrower package permission cannot be overridden by the audited pin",
              bad, like=go, error="ARTIFACT_POLICY_DENIED")
    # A cryptographically valid, empty entry checkpoint cannot carry a nonempty inclusion proof.
    empty = c.inputs("sec-d9-w1-vtt-entry-ckpt-empty-batch-wrong-root-refused")
    ec = empty["ticket"]["release_inclusion_proof"]["entry_checkpoint"]
    tag = hashlib.sha256(b"seallink-batch-empty/1").digest()
    ec["batch_root"] = _sha(tag * 2)
    ec.pop("witness_signatures")
    msg = _tagged("curator-registry-checkpoint/2", ec)
    ec["witness_signatures"] = [{"key_id": "wit-empty", "alg": "p256", "sig": pqc.p256_sign_prehash(23, msg).hex()}]
    empty.update(min_suite="transitional", enabled_modules=["core", "legacy-ecc-v1", "registry-service-v1"])
    empty["trust_anchors"].append({"key_id": "wit-empty", "alg": "p256", "roles": ["registry_witness"],
                                   "pubkey": pqc.p256_pubkey_from_priv(23).hex()})
    c.add("entry-checkpoint-zero", "An empty signed batch cannot prove inclusion, even with the canonical empty root",
          empty, like="sec-d9-w1-vtt-base-valid-admit", error="TICKET_PROOF_INVALID")



def _controls(c: _Cases) -> None:
    # Distinct selectors must have a positive witness of their own.
    for op in ("status", "read-tail", "events", "describe", "stop", "keys", "send", "deliver", "attach"):
        inp = {"op": "session_host_op", "host_op": op, "session_exists": True, "owner": "operator",
               "frozen_capabilities": ["keys/1"]}
        c.add("host-" + op, "An authorized host operation reaches " + op, inp, runner="provider_gate",
              rules=["CR-PROV-008"], out={"idempotent_replay": False, "argv_exact": True})
    c.add("model-huggingface", "A pinned model transfer uses the same host checks as HTTPS",
          {"op": "model_fetcher", "fetcher": "huggingface", "target_url": "https://models.example/file",
           "allowed_model_hosts": ["models.example"]}, like="w4b-mfet-https-admit", out={"fetcher_admitted": True})
    c.add("model-trusted-extension", "An explicitly trusted external plugin may implement a new fetcher",
          {"op": "model_fetcher", "fetcher": "custom-fetch", "external_plugin": True, "binary_trusted": True,
           "allowed_model_fetchers": ["custom-fetch"]}, like="w4b-mfet-https-admit", out={"fetcher_admitted": True})
    # A nested record in a ticket does not replace a top-level wire witness.
    ticket = c.inputs("sec-d6-verify-trust-ticket-entry-ckpt-empty-head-revoked-notary-admit")["ticket"]
    for name, typ, doc in (("ticket", "curator-trust-ticket/2", ticket),
                           ("revocation", "curator-registry-log-revocation/2", ticket["state_records"][0])):
        c.add("wire-direct-" + name, "Top-level " + name + " validates under the registry module",
              {"doc": doc, "enabled_modules": ["core", "registry-service-v1"]}, runner="wire_validate",
              module="registry-service-v1", rules=["PR-REGS-002"], out={"type": typ})



def _boundaries(c: _Cases) -> None:
    # Raw strings preserve both surrogate boundaries without invalid UTF-8
    # in the vector container. Foreign JSON uses RFC 8785, wire JSON is restricted.
    json_ok = "sec-d4-digest-entry-value-json-golden"
    for n, raw in enumerate((r'"\ud800"', r'"\udfff"', r'{"\ud800":1}', r'{"\udfff":2}', r'{"x":["\udc00"]}')):
        c.add(f"entry-surrogate-{n}", "Lone surrogate in a foreign string or key",
              {"kind": "entry_value", "syntax": "json", "json_text": raw}, like=json_ok, error="WIRE_STRING")
    for n, raw in enumerate(('{"a":1,"a":2}', 'NaN', 'Infinity', '{"x":')):
        c.add(f"entry-non-json-{n}", "Reject duplicate members, invalid numbers and incomplete foreign JSON",
              {"kind": "entry_value", "syntax": "json", "json_text": raw}, like=json_ok, error="WIRE_JSON")
    for n, raw in enumerate((r'{"\ud800\udc00":0,"\ue000":false}', r'"\ud7ff\ue000"', '[0,1e20,1e21,1e-6,1e-7]')):
        c.add(f"entry-boundary-{n}", "Canonicalize valid foreign scalars and ES6 notation boundaries",
              {"kind": "entry_value", "syntax": "json", "json_text": raw}, like=json_ok)
    plain = "sec-d9-w2-wire-skill-description-plain-lt-amp-admit"
    doc = c.inputs(plain)["doc"]
    encoded = _canonical(doc)
    for delta in (-1, 0):
        c.add("wire-cap-" + ("exact" if delta == 0 else "over"), "Ingress size is inclusive",
              {"raw_hex": encoded.hex(), "max_ingress_bytes": len(encoded) + delta}, like=plain,
              error="WIRE_SIZE" if delta else None)
    c.add("wire-cap-invalid", "An invalid ingress limit cannot be coerced to a number",
          {"doc": doc, "max_ingress_bytes": False}, like=plain, error="WIRE_MEMBER")
    for n, raw in enumerate((b"\xff", b'{"n":NaN}', b"[]", b"\xef\xbb\xbf{}")):
        c.add(f"strict-json-{n}", "Invalid UTF-8, constants, root or BOM are JSON failures",
              {"raw_hex": raw.hex()}, like=plain, error="WIRE_JSON")
    for n, raw in enumerate(('{"x":9007199254740992}', '{"x":12345678901234567890}', '{"x":123456789012345678901}')):
        c.add(f"strict-number-{n}", "Oversize decimal integer reaches the number gate",
              {"raw_text": raw}, like=plain, error="WIRE_NUMBER")
    _wire(c, plain, "wire-recursive-proto", "Noncritical extensions cannot conceal prototype pollution",
          ("extensions",), {"non_critical": {"vendor.example/key": {"nested": [{"__proto__": 0}]}}})
    for n, arg in enumerate((r"sha256\a\bin\tool.exe", r"sha256\abc", r"invalid")):
        _wire(c, "d11-descriptor-generation-binary", f"descriptor-locator-{n}", "A store locator includes a complete digest",
              ("store_rel_path",), arg)
    desc = c.inputs("d11-descriptor-generation-script-worker")["doc"]
    for n, rel in enumerate(("bin\\entry.py", "scripts\\entry.ps1")):
        _wire(c, "d11-descriptor-generation-script-worker", f"descriptor-script-{n}", "Use a sealed, non-shell script entry",
              ("fixed_argv", len(desc["fixed_argv"]) - 1), "${CURATOR_STORE_ROOT}\\sha256\\" + "a" * 64 + "\\" + rel)
    name = "sec-d7-launcher-project-bin-windows-verbatim-golden"
    for n, path in enumerate(("C:\\APP~1\\tool", "C:\\work.\\a", "C:\\Windows\\Temp\\a", "C:\\NUL.txt\\tool", "C:\\safe\\A~2.DIR")):
        c.add(f"win-segment-{n}", "Reject short names, device paths and nonprivate manager roots",
              {**c.inputs(name), "manager_home": path}, like=name, error="TREE_UNSAFE")
    # Module gates for either binding, active even on embedded LaunchSpecs.
    for parent in ("w4b-wire-launch-spec-gateway-admit", "w4b-wire-spawn-embedded-gateway-admit"):
        for field in ("gateway_route_bindings", "gateway_proxy_auth_binding"):
            inp = c.inputs(parent)
            embedded = "payload" in inp["doc"]
            ls = inp["doc"]["payload"]["launch_spec"] if embedded else inp["doc"]
            ls.pop(field)
            if embedded:
                inp["doc"] = _request(inp["doc"])
            inp["enabled_modules"].remove("network-gateway-v1")
            slug = f"{'spawn' if embedded else 'standalone'}-{field.replace('_','-')}"
            c.add("module-" + slug, "Either gateway member needs the owning module", inp, like=parent, error="MODULE_UNSUPPORTED")
            inp["enabled_modules"].append("network-gateway-v1")
            ls = inp["doc"]["payload"]["launch_spec"] if embedded else inp["doc"]
            ls["effective_policy"]["network_route"] = "direct"
            if embedded:
                inp["doc"] = _request(inp["doc"])
            c.add("direct-" + slug, "Either gateway member conflicts with the direct route", inp, like=parent, error="WIRE_MEMBER")
    _wire(c, "w4b-wire-launch-spec-gateway-admit", "proxy-case-duplicate", "Proxy names form a case-insensitive set",
          ("gateway_proxy_auth_binding", "proxy_env_vars"), ["HTTP_PROXY", "http_proxy"])
    _wire(c, "w4b-wire-mf-fetch-admit", "fetch-quota-equality", "Accept the exact declared byte quota",
          ("payload", "max_bytes_quota"), sum(x["bytes"] for x in c.inputs("w4b-wire-mf-fetch-admit")["doc"]["payload"]["expected_files"]), None)
    _wire(c, "w4b-wire-ngw-acquire-resp-uds-admit", "acquire-uds-limit", "UTF-8 socket length 96 is admissible",
          ("payload", "uds_socket_path"), "/" + "x" * 95, None)
    _wire(c, "w4b-wire-ngw-acquire-resp-uds-admit", "acquire-uds-over", "Unicode socket name exceeds the byte budget",
          ("payload", "uds_socket_path"), "/" + "é" * 48)
    _wire(c, "w4b-wire-mf-fetch-admit", "hf-ceiling", "An implicit hub host cannot bypass the empty ceiling",
          ("payload",), {**c.inputs("w4b-wire-mf-fetch-admit")["doc"]["payload"], "fetcher": "huggingface",
                         "source": {"fetcher": "huggingface", "repo": "org/repo", "revision": "1" * 40, "file": "x"},
                         "allowed_model_hosts": []}, "TRANSPORT_ENDPOINT_DENIED")
    _wire(c, "sec-d9-w2-wire-skillfile-mcp-pkg-scoped-pinned-admit", "mcp-package-runner",
          "The package grammar does not authorize an implicit runner",
          ("mcp", 0, "server", "package_ref"), "npx@1.0")
    _wire(c, "sec-d9-b4-w3-lock-mcp-endpoint-and-pkg-valid-admit", "mcp-lock-runner",
          "A pinned package cannot use a dynamic installer", ("entries", 1, "mcp_pin", "package_ref"), "npx@1.0")
    for n, rules in enumerate(([{"kind": "inline", "args": "not-an-array"}], [{"kind": "inline", "args": [0]}],
                               [{"kind": "inline", "command": ""}], [{"kind": "inline", "command": 1}])):
        c.add(f"inline-structure-{n}", "Inline command and argument types precede ownership",
              {"op": "mcp_gate", "action": "validate_entries", "mcp_entries": [{"name": "s", "server": rules[0]}]},
              like="sec-d7-mcp-gate-validate-entries-admit", error="WIRE_MEMBER")
    # Negative runtime structure is checked even without a surrounding wire schema.
    for n, updates in enumerate(({"system_gateway_aliases": "a"}, {"system_gateway_aliases": [42]},
                                 {"allowed_gateway_origins": "x"}, {"allowed_gateway_origins": ["https://127.0.0.1"]},
                                 {"posture": "weak"})):
        c.add(f"slot-shape-{n}", "Invalid aliases, ceiling or posture fail before resolution",
              {"op": "network_gateway", "action": "slot_resolve", **updates},
              like="w4b-ngtw-slot-system-locked-admit", error="WIRE_MEMBER")
    for n, args in enumerate((["--mlock"] * 32, ["--mlock"] * 33, ["--no-mmap", 0], "--mlock")):
        c.add(f"tuning-arity-{n}", "Only a bounded array of tuning tokens is admissible",
              {"op": "network_gateway", "action": "local_model", "operator_extra_args": args},
              like="w4b-ngtw-lm-admit", error="POLICY_WIDENING_FORBIDDEN" if n else None)
    for n, update in enumerate(({"attached_endpoint": "http://127.0.0.1/x"}, {"lifecycle_mode": "attached"})):
        c.add(f"attached-missing-{n}", "An attached mode or explicit endpoint requires a valid origin",
              {"op": "network_gateway", "action": "local_model", **update},
              like="w4b-ngtw-lm-attached-admit", error="TRANSPORT_ENDPOINT_DENIED")
    mf = "w4b-mfet-https-admit"
    for n, (updates, code) in enumerate((
        ({"staged_files": [dict(c.inputs(mf)["expected_files"][0], rel_path=7)]}, "TREE_UNSAFE"),
        ({"staged_files": [dict(c.inputs(mf)["expected_files"][0], rel_path=".DS_Store")]}, "TREE_UNSAFE"),
        ({"staged_files": [dict(c.inputs(mf)["expected_files"][0], extra=0)]}, "WIRE_MEMBER"),
        ({"staged_files": 42}, "WIRE_MEMBER"), ({"max_bytes_quota": 0}, "WIRE_MEMBER"),
        ({"max_bytes_quota": 1 << 53}, "WIRE_MEMBER"), ({"staged_files": []}, "WIRE_MEMBER"),
    )):
        value = {**c.inputs(mf), **updates}
        if updates.get("staged_files") == []:
            del value["expected_files"]
        c.add(f"model-stage-guard-{n}", "Check runtime staging shape and safe quantitative bounds",
              value, like=mf, error=code)
    for token in (1, (1 << 53) - 1):
        c.add(f"model-quota-{token}", "Quota endpoints are inclusive",
              {"op": "model_fetcher", "fetcher": "https", "max_bytes_quota": token, "target_url": "https://models.example"},
              like=mf, out={"fetcher_admitted": True})
    go = "build-go-admit-audited-vendor-xsys-asm-g12-c01"
    for n, bad in enumerate(({"allows_unsafe": 0}, {"allows_asm": "true"}, {})):
        val = c.inputs(go)
        if bad:
            val["vendored_packages"][0].update(bad)
        else:
            val["vendored_packages"] *= 2
        c.add(f"vendor-shape-{n}", "Per-package restrictions are unique and strictly boolean", val, like=go, error="WIRE_MEMBER")
    gk = "sec-d10-w5-b47-gk-ss-single-pk-anchor-admit"
    wq = "sec-d5-witness-quorum-distinct-lineages-admit"
    for n, entries in enumerate(([False], [{"key_id": ""}], [{"key_id": 2}])):
        c.add(f"witness-shape-{n}", "Reject malformed evidence before witness counting",
              {**c.inputs(wq), "witness_signatures": entries}, like=wq, error="CRYPTO_KEY_INVALID")
    for n, entries in enumerate((False, ["pass"], [{"verdict": "pass", "key_id": 1}], [{"verdict": "pass", "key_id": ""}])):
        c.add(f"gatekeeper-shape-{n}", "Explicit anchors require named notaries in an array",
              {**c.inputs(gk), "notary_verdicts": entries}, like=gk, error="WIRE_MEMBER" if n == 0 else "CRYPTO_KEY_INVALID")
    for n, bad in enumerate(({"sigs": []}, {"threshold_policy": {}}, {"alg": "p384"})):
        val = c.inputs(gk)
        val["notary_verdicts"][0].update(bad)
        c.add(f"gatekeeper-ambiguous-{n}", "Threshold evidence has one representation and one pinned algorithm",
              val, like=gk, error="CRYPTO_KEY_INVALID")
    for n, sig in enumerate((17, "")):
        val = c.inputs(gk)
        val["notary_verdicts"][0]["signature_set"]["sigs"][0]["sig"] = sig
        c.add(f"gatekeeper-indexed-sig-{n}", "A supplied signature must be a nonempty string",
              val, like=gk, error="CRYPTO_KEY_INVALID")
    # Distinct opaque policy hashes only reveal the negation alias when opened.
    val = c.inputs(wq)
    alg = "p256+ml-dsa-65"
    for n, d in enumerate((7, pqc.P256_N - 7)):
        pub = _b64(pqc.p256_pubkey_from_priv(d) + bytes([n]) * 1952)
        pol = {"alg": alg, "m": 1, "pks": [pub]}
        val["trust_anchors"][n] = {"key_id": f"w{n+1}", "roles": ["registry_witness"], "policy_sha256": _sha(_canonical(pol))}
        val["witness_signatures"][n]["signature_set"] = {"policy": pol, "sigs": [{"i": 0}]}
    c.add("witness-policy-negation", "Opposite NIST points in separately pinned policies cannot form a quorum",
          val, like=wq, error="CRYPTO_KEY_INVALID")
    # Separately pinned notary policies also fail closed when they alias via point negation.
    gk_neg = {"op": "gatekeeper_eval", "notary_quorum": 2, "trust_anchors": [], "notary_verdicts": []}
    for n, d in enumerate((7, pqc.P256_N - 7)):
        pub = _b64(pqc.p256_pubkey_from_priv(d) + bytes([n + 3]) * 1952)
        pol = {"alg": alg, "m": 1, "pks": [pub]}
        gk_neg["trust_anchors"].append({"key_id": f"n{n+1}", "roles": ["notary"], "policy_sha256": _sha(_canonical(pol))})
        gk_neg["notary_verdicts"].append({"key_id": f"n{n+1}", "verdict": "pass", "signature_set": {"policy": pol, "sigs": [{"i": 0}]}})
    c.add("gatekeeper-policy-negation", "Opposite NIST points in separately pinned notary policies cannot form a quorum",
          gk_neg, like=gk, error="CRYPTO_KEY_INVALID")
    # Malformed trust_anchors must fail closed with CRYPTO_KEY_INVALID rather than a quorum shortfall.
    ed_pk = pqc.ed25519_pubkey_from_seed(b"\x11" * 32).hex()
    good_anc = {"key_id": "n1", "alg": "ed25519", "pubkey": ed_pk, "roles": ["notary"]}
    gk_pass = {"op": "gatekeeper_eval", "quorum": 1, "notary_verdicts": [{"key_id": "n1", "verdict": "pass"}]}
    good_w = {"key_id": "w1", "alg": "ed25519", "pubkey": ed_pk, "roles": ["registry_witness"]}
    wq_pass = {"op": "witness_quorum", "witness_threshold": 1, "witness_signatures": [{"key_id": "w1", "valid": True}]}
    c.add("gk-bad-anchors-not-list", "Reject non-array trust anchors before inline fallback",
          {**gk_pass, "trust_anchors": "bad"}, like=gk, error="CRYPTO_KEY_INVALID")
    bad_anchors = (
        ("item-not-obj", [123]),
        ("empty-kid", [{**good_w, "key_id": ""}]),
        ("roles-not-list", [{**good_w, "roles": "registry_witness"}]),
        ("git-role-conflict", [{**good_w, "roles": ["git_maintainer", "git_commit_signer"]}]),
        ("mutex-trust-roles", [{**good_w, "roles": ["registry_witness", "release_issuer"]}]),
        ("nb-not-int", [{**good_w, "not_before_unix": "1"}]),
        ("na-not-int", [{**good_w, "not_after_unix": "1"}]),
        ("rev-not-int", [{**good_w, "revoked_at_unix": "1"}]),
        ("neither-pk-nor-pol", [{"key_id": "w1", "roles": ["registry_witness"]}]),
        ("alg-not-str", [{**good_w, "alg": 7}]),
        ("pk-not-str", [{**good_w, "pubkey": 7}]),
        ("bad-pol-hex", [{"key_id": "w1", "roles": ["registry_witness"], "policy_sha256": "zz" * 32}]),
        ("pol-non-pq-alg", [{"key_id": "w1", "roles": ["registry_witness"], "alg": "ed25519", "policy_sha256": "aa" * 32}]),
        ("dangling-supersedes", [{**good_w, "supersedes_key_id": "missing"}]),
    )
    for label, anchors_val in bad_anchors:
        c.add("wq-bad-anchors-" + label, "Reject malformed trust anchors before witness quorum (" + label + ")",
              {**wq_pass, "trust_anchors": anchors_val}, like=wq, error="CRYPTO_KEY_INVALID")
    # Canonical key-material decoding & cross-algorithm decomposition on anchors.
    rsa_valid = ("80" + "00" * 382 + "03")
    rsa_even = ("80" + "00" * 382 + "02")
    c.add("gk-rsa-anchor-valid", "A valid 3072-bit odd RSA anchor admits in gatekeeper evaluation",
          {**gk_pass, "trust_anchors": [{"key_id": "n1", "alg": "rsa-pss-3072", "pubkey": rsa_valid, "roles": ["notary"]}]},
          like=gk, out={"passes": 1, "gatekeeper_admitted": True})
    m65_raw = pqc.b64url_decode_strict(PQC_KATS["ml-dsa-65"]["pubkey"], 1952)
    m44_raw = pqc.b64url_decode_strict(PQC_KATS["ml-dsa-44"]["pubkey"], 1312)
    assert m65_raw is not None and m44_raw is not None
    hyb_pk = _b64(pqc.p256_pubkey_from_priv(11) + m65_raw)
    ssh_pk = _b64(m44_raw + bytes.fromhex(ed_pk))
    pk_defects = (
        ("ed-short", [{"key_id": "n1", "alg": "ed25519", "pubkey": "aa" * 16, "roles": ["notary"]}]),
        ("ed-small-order", [{"key_id": "n1", "alg": "ed25519", "pubkey": "01" + "00" * 31, "roles": ["notary"]}]),
        ("hyb-short", [{"key_id": "n1", "alg": "p256+ml-dsa-65", "pubkey": _b64(b"\x02" * 64), "roles": ["notary"]}]),
        ("hyb-off-curve", [{"key_id": "n1", "alg": "p256+ml-dsa-65", "pubkey": _b64(b"\x02" + b"\xff" * 32 + m65_raw), "roles": ["notary"]}]),
        ("ssh-short", [{"key_id": "n1", "alg": "ssh-mldsa44-ed25519", "pubkey": _b64(b"\x00" * 64), "roles": ["notary"]}]),
        ("ssh-small-order", [{"key_id": "n1", "alg": "ssh-mldsa44-ed25519", "pubkey": _b64(m44_raw + b"\x01" + b"\x00" * 31), "roles": ["notary"]}]),
        ("rsa-short", [{"key_id": "n1", "alg": "rsa-pss-3072", "pubkey": "80" * 32, "roles": ["notary"]}]),
        ("rsa-even", [{"key_id": "n1", "alg": "rsa-pss-3072", "pubkey": rsa_even, "roles": ["notary"]}]),
        ("alias-mldsa65-hyb", [
            {"key_id": "n1", "alg": "ml-dsa-65", "pubkey": PQC_KATS["ml-dsa-65"]["pubkey"], "roles": ["notary"]},
            {"key_id": "n2", "alg": "p256+ml-dsa-65", "pubkey": hyb_pk, "roles": ["notary"]},
        ]),
        ("alias-mldsa44-ssh", [
            {"key_id": "n1", "alg": "ml-dsa-44", "pubkey": PQC_KATS["ml-dsa-44"]["pubkey"], "roles": ["notary"]},
            {"key_id": "n2", "alg": "ssh-mldsa44-ed25519", "pubkey": ssh_pk, "roles": ["notary"]},
        ]),
    )
    for label, anchors_val in pk_defects:
        c.add("gk-pk-" + label, "Anchor key-material validation rejects " + label,
              {**gk_pass, "trust_anchors": anchors_val}, like=gk, error="CRYPTO_KEY_INVALID")
    # Quorum preverified material checks: XOR, mismatch, empty, missing alg.
    ed_pk2 = pqc.ed25519_pubkey_from_seed(b"\x22" * 32).hex()
    for label, verdict_entry, use_anchors in (
        ("pk-and-pol", {"key_id": "n1", "verdict": "pass", "alg": "ed25519", "pubkey": ed_pk, "policy_sha256": "aa" * 32}, False),
        ("pk-empty", {"key_id": "n1", "verdict": "pass", "alg": "ed25519", "pubkey": ""}, False),
        ("pk-no-alg", {"key_id": "n1", "verdict": "pass", "pubkey": ed_pk}, False),
        ("pk-mismatch-anchor", {"key_id": "n1", "verdict": "pass", "alg": "ed25519", "pubkey": ed_pk2}, True),
    ):
        case_inp = {"op": "gatekeeper_eval", "quorum": 1, "notary_verdicts": [verdict_entry]}
        if use_anchors:
            case_inp["trust_anchors"] = [good_anc]
        c.add("gk-quorum-" + label, "Quorum evidence rejects " + label, case_inp, like=gk, error="CRYPTO_KEY_INVALID")
    # Provider response wire semantics: admit verdict requires admit admission; probe response is distinct from fetch.
    tv_ok = "sec-d5-schema-trust-verifier-signed-git-registry-omits-log-fields-admit"
    _wire(c, tv_ok, "tv-admit-with-refuse-admission", "An admitted trust-verifier response cannot carry admission refuse",
          ("payload", "admission"), "refuse")
    mf_probe_resp = copy.deepcopy(c.inputs("d11-model-response"))
    mf_probe_resp["doc"].update(operation="probe", payload={
        "fetcher": "https", "available": True, "requires_containment": False, "supported_schemes": ["https"],
    })
    c.add("model-probe-response", "A model-fetcher probe response validates without fetch inventory fields",
          mf_probe_resp, like="d11-model-response", out={"type": "curator-provider-envelope/2"})


def build_draft11_cases(case: Callable, earlier: list[dict[str, Any]]) -> list[dict[str, Any]]:
    c = _Cases(case, earlier)
    _controls(c)
    _trust(c)
    _models(c)
    _gateway(c)
    _launch(c)
    _launchers(c)
    _legacy(c)
    _wire_types(c)
    _state(c)
    _coverage(c)
    _boundaries(c)
    return c.cases
