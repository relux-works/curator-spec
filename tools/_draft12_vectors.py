"""Draft 12 final micro-hardening regression and boundary witnesses (D12-01..D12-09).

Strictly zero-oracle: never imports curator_verifier or unicodedata.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import struct
from typing import Any, Callable

import curator_pqc as pqc
from _pqc_kats import DRAFT12_KATS, PQC_KATS


def _canonical(value: Any) -> bytes:
    """Canonical JCS bytes for ASCII-key fixtures."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _request(doc: dict[str, Any]) -> dict[str, Any]:
    doc = copy.deepcopy(doc)
    preimage = {"operation": doc["operation"], "payload": doc["payload"]}
    doc.setdefault("binding", {})["request_digest"] = "sha256:" + _sha(_canonical(preimage))
    return doc


def _with_lock_digest(doc: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(doc)
    body = {k: v for k, v in out.items() if k != "lock_digest"}
    out["lock_digest"] = "sha256:" + _sha(b"curator-lock-digest/2\x00" + _canonical(body))
    return out


class _Cases:
    def __init__(self, build: Callable, earlier: list[dict[str, Any]]):
        self.build = build
        self.index = {c["case_id"]: c for c in earlier}
        self.cases: list[dict[str, Any]] = []

    def inputs(self, cid: str) -> dict[str, Any]:
        return copy.deepcopy(self.index[cid]["inputs"])

    def add(
        self,
        slug: str,
        desc: str,
        inp: dict[str, Any],
        *,
        like: str | None = None,
        runner: str | None = None,
        module: str | None = None,
        rules: list[str] | None = None,
        error: str | None = None,
        out: dict[str, Any] | None = None,
    ) -> str:
        source = self.index[like] if like else {}
        expected: dict[str, Any] = {"verdict": "refuse" if error else "admit", "refusal_code": error}
        if out is not None:
            expected["outputs"] = out
        cid = "d12-" + slug
        assert cid not in self.index, f"duplicate case_id {cid}"
        assert not error or like, f"refusal {cid} missing positive control"
        item = self.build(
            cid,
            runner or source["runner"],
            desc,
            copy.deepcopy(inp),
            expected,
            module=module or source.get("module", "core"),
            rule_ids=rules or source["rule_ids"],
            positive_control_id=like if error else None,
        )
        self.index[cid] = item
        self.cases.append(item)
        return cid


def _d12_01_magnet(c: _Cases) -> None:
    """D12-01: Closed magnet: parameter allowlist {xt, tr, dn, xl} on catalog and fetch request."""
    cat_base = "w4b-wire-catalog-admit"
    mf_base = "w4b-wire-mf-fetch-admit"
    tr = "https%3A%2F%2Fmodels.corp.example%2Fannounce"
    btih_b32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    btmh_hex = "1220" + "aa" * 32

    def _cat_mag(mag: str) -> dict[str, Any]:
        inp = c.inputs(cat_base)
        inp["doc"]["models"]["qwen3-coder-32b"]["artifacts"]["q4_k_m"]["sources"] = [
            {"fetcher": "bittorrent", "magnet": mag}
        ]
        return inp

    def _mf_mag(mag: str) -> dict[str, Any]:
        inp = c.inputs(mf_base)
        inp["doc"]["payload"]["fetcher"] = "bittorrent"
        inp["doc"]["payload"]["source"] = {"fetcher": "bittorrent", "magnet": mag}
        inp["doc"] = _request(inp["doc"])
        return inp

    cat_ok = c.add(
        "magnet-cat-b32-dn-xl-tr-admit",
        "D12-01: Catalog magnet with Base32 btih and closed {dn, xl, tr} allowlist admits",
        _cat_mag(f"magnet:?xt=urn:btih:{btih_b32}&dn=demo-model&xl=4096&tr={tr}"),
        like=cat_base,
    )
    c.add(
        "magnet-cat-btmh-admit",
        "D12-01: Catalog magnet with btmh:1220<hex64> and allowed HTTPS tracker admits",
        _cat_mag(f"magnet:?xt=urn:btmh:{btmh_hex}&tr={tr}"),
        like=cat_base,
    )
    mf_ok = c.add(
        "magnet-mf-b32-dn-xl-tr-admit",
        "D12-01: ModelFetcherFetchRequest magnet with Base32 btih and {dn, xl, tr} admits",
        _mf_mag(f"magnet:?xt=urn:btih:{btih_b32}&dn=demo-model&xl=4096&tr={tr}"),
        like=mf_base,
    )
    # Missing tracker despite valid dn/xl still refuses TRANSPORT_ENDPOINT_DENIED
    no_tr = f"magnet:?xt=urn:btih:{btih_b32}&dn=demo-model&xl=4096"
    c.add(
        "magnet-cat-no-tr-refused",
        "D12-01: Catalog magnet carrying only dn/xl without HTTPS tracker refuses TRANSPORT_ENDPOINT_DENIED",
        _cat_mag(no_tr),
        like=cat_ok,
        error="TRANSPORT_ENDPOINT_DENIED",
    )
    c.add(
        "magnet-mf-no-tr-refused",
        "D12-01: ModelFetcherFetchRequest magnet carrying only dn/xl without HTTPS tracker refuses TRANSPORT_ENDPOINT_DENIED",
        _mf_mag(no_tr),
        like=mf_ok,
        error="TRANSPORT_ENDPOINT_DENIED",
    )
    # Forbidden BEP 19/9/peer/indexed/percent-encoded parameter keys refused on BOTH catalog and fetch request
    bad_params = (
        ("ws-ssrf", f"magnet:?xt=urn:btih:{'aa'*20}&tr={tr}&ws=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F"),
        ("as-bep19", f"magnet:?xt=urn:btih:{'aa'*20}&tr={tr}&as=https%3A%2F%2Fmodels.corp.example%2Fm.gguf"),
        ("xs-bep9", f"magnet:?xt=urn:btih:{'aa'*20}&tr={tr}&xs=http%3A%2F%2F127.0.0.1%2Fx.torrent"),
        ("xpe-peer", f"magnet:?xt=urn:btih:{'aa'*20}&tr={tr}&x.pe=127.0.0.1:6881"),
        ("tr0-indexed", f"magnet:?xt=urn:btih:{'aa'*20}&tr.0={tr}"),
        ("pct-key-tr", f"magnet:?xt=urn:btih:{'aa'*20}&%74r=https%3A%2F%2F169.254.169.254%2Fa"),
    )
    for slug, mag in bad_params:
        c.add(
            f"magnet-cat-{slug}-refused",
            f"D12-01: Catalog magnet refuses forbidden parameter ({slug})",
            _cat_mag(mag),
            like=cat_ok,
            error="WIRE_MEMBER",
        )
        c.add(
            f"magnet-mf-{slug}-refused",
            f"D12-01: ModelFetcherFetchRequest magnet refuses forbidden parameter ({slug})",
            _mf_mag(mag),
            like=mf_ok,
            error="WIRE_MEMBER",
        )


def _d12_02_psl_and_idna(c: _Cases) -> None:
    """D12-02: PSL wildcard parents, strict leading-dot ancestors, and IDNA2008 A-label validation."""
    cfg_base = "w4b-wire-config-sys-network-knobs-admit"
    gw_base = "w4b-wire-gateway-profile-admit"

    def _cfg_hosts(rules: list[str]) -> dict[str, Any]:
        inp = c.inputs(cfg_base)
        inp["doc"]["knobs"]["network"]["allowed_model_hosts"] = rules
        return inp

    def _gw_hosts(rules: list[str]) -> dict[str, Any]:
        inp = c.inputs(gw_base)
        inp["doc"]["connect_relay"]["login_allowed_hosts"] = rules
        return inp

    # Positive controls: bare strict-ancestor (non-wildcard) 'on.aws', PSL exception 'city.kawasaki.jp', concrete 3-label host
    cfg_ok = c.add(
        "psl-cfg-exact-and-exception-admit",
        "D12-02: Exact non-wildcard host on.aws, PSL exception city.kawasaki.jp, and concrete host admit",
        _cfg_hosts(["on.aws", "city.kawasaki.jp", "app.my-svc.run.app"]),
        like=cfg_base,
    )
    gw_ok = c.add(
        "psl-gw-concrete-host-admit",
        "D12-02: Concrete host under multi-tenant PSL rule admits in gateway connect_relay",
        _gw_hosts(["platform.claude.com", "app.my-svc.run.app"]),
        like=gw_base,
    )

    # Punycode encodings generated deterministically without unicodedata
    fullwidth_dot_alabel = "xn--" + "a\uff0eb".encode("punycode").decode("ascii") + ".com"
    bidi_rlo_alabel = "xn--" + "a\u202eb".encode("punycode").decode("ascii") + ".com"
    nfd_alabel = "xn--" + "e\u0301".encode("punycode").decode("ascii") + ".com"

    bad_rules = (
        ("wc-parent-dot-ec2", ".compute.amazonaws.com"),
        ("wc-parent-bare-ec2", "compute.amazonaws.com"),
        ("wc-parent-dot-kawasaki", ".kawasaki.jp"),
        ("wc-parent-bare-kawasaki", "kawasaki.jp"),
        ("wc-parent-dot-nom-br", ".nom.br"),
        ("wc-parent-dot-azurecontainer", ".azurecontainer.io"),
        ("ancestor-dot-run-app", ".run.app"),
        ("ancestor-dot-on-aws", ".on.aws"),
        ("ancestor-dot-cognito", ".amazoncognito.com"),
        ("ancestor-dot-databricks", ".databricksapps.com"),
        ("punycode-overflow", "xn--999999999.com"),
        ("punycode-dot-overflow", ".xn--999999999.com"),
        ("punycode-fullwidth-dot", fullwidth_dot_alabel),
        ("punycode-bidi-rlo", bidi_rlo_alabel),
        ("punycode-nfd", nfd_alabel),
    )
    for slug, rule in bad_rules:
        c.add(
            f"psl-cfg-{slug}-refused",
            f"D12-02: System config allowed_model_hosts rejects {slug}",
            _cfg_hosts([rule]),
            like=cfg_ok,
            error="WIRE_MEMBER",
        )
    # Also verify gateway profile connect_relay rejects wildcard parents, strict ancestors, and bad A-labels
    for slug, rule in (
        ("wc-ec2", ".compute.amazonaws.com"),
        ("ancestor-run-app", ".run.app"),
        ("ancestor-on-aws", ".on.aws"),
        ("punycode-rlo", bidi_rlo_alabel),
    ):
        c.add(
            f"psl-gw-{slug}-refused",
            f"D12-02: Gateway profile connect_relay rejects {slug}",
            _gw_hosts([rule]),
            like=gw_ok,
            error="WIRE_MEMBER",
        )


def _merkle_root_and_paths(
    leaves_payloads: list[bytes], leaf_tag: str, node_tag: str
) -> tuple[str, list[list[str]]]:
    leaves = [pqc.h_tag(leaf_tag, lp) for lp in leaves_payloads]

    def _root(arr: list[bytes]) -> bytes:
        if len(arr) == 1:
            return arr[0]
        k = 1
        while (k << 1) < len(arr):
            k <<= 1
        return pqc.h_tag(node_tag, _root(arr[:k]) + _root(arr[k:]))

    def _path(m: int, arr: list[bytes]) -> list[str]:
        if len(arr) == 1:
            return []
        k = 1
        while (k << 1) < len(arr):
            k <<= 1
        if m < k:
            return _path(m, arr[:k]) + [_root(arr[k:]).hex()]
        return _path(m - k, arr[k:]) + [_root(arr[:k]).hex()]

    return _root(leaves).hex(), [_path(i, leaves) for i in range(len(leaves))]


def _smt_empty_root() -> str:
    cur = pqc.h_tag("seallink-smt-empty/1", b"")
    for _ in range(256):
        cur = pqc.h_tag("seallink-smt-node/1", cur + cur)
    return cur.hex()


def _d12_03_crypto_and_notary(c: _Cases) -> None:
    """D12-03 & NIT-5: Point validation without digest_hex, _quorum_materials, notary dedup, and hybrid ticket negation."""
    legacy = {"min_suite": "transitional", "enabled_modules": ["core", "legacy-ecc-v1"]}
    warn = ["CRYPTO_CLASSICAL_LEGACY_WARNING"]
    p256_ok_pk = pqc.p256_pubkey_from_priv(11).hex()
    p384_ok_pk = pqc.p384_pubkey_from_priv(11).hex()
    ed_ok_pk = pqc.ed25519_pubkey_from_seed(b"\x33" * 32).hex()

    # D11-HIGH-03: run_crypto_policy WITHOUT digest_hex validates curve points & non-small-order Ed25519
    p256_nodig_ok = c.add(
        "crypto-p256-nodigest-admit",
        "D12-03: Valid compressed P-256 pubkey admits without digest_hex",
        {**legacy, "alg": "p256", "pubkey": p256_ok_pk},
        runner="crypto_policy",
        module="legacy-ecc-v1",
        rules=["CR-WIRE-007"],
        out={"alg": "p256", "suite_tier": "transitional", "warnings": warn},
    )
    p384_nodig_ok = c.add(
        "crypto-p384-nodigest-admit",
        "D12-03: Valid compressed P-384 pubkey admits without digest_hex",
        {**legacy, "alg": "p384", "pubkey": p384_ok_pk},
        runner="crypto_policy",
        module="legacy-ecc-v1",
        rules=["CR-WIRE-007"],
        out={"alg": "p384", "suite_tier": "transitional", "warnings": warn},
    )
    ed_nodig_ok = c.add(
        "crypto-ed25519-nodigest-admit",
        "D12-03: Valid non-small-order Ed25519 pubkey admits without digest_hex",
        {**legacy, "alg": "ed25519", "pubkey": ed_ok_pk},
        runner="crypto_policy",
        module="legacy-ecc-v1",
        rules=["CR-WIRE-007"],
        out={"alg": "ed25519", "suite_tier": "transitional", "warnings": warn},
    )

    p256_p_pk = (b"\x02" + pqc.P256_P.to_bytes(32, "big")).hex()
    p384_p_pk = (b"\x02" + pqc.P384_P.to_bytes(48, "big")).hex()
    for slug, alg, bad_pk, ctrl in (
        ("p256-prefix04-nodigest", "p256", "04" + p256_ok_pk[2:], p256_nodig_ok),
        ("p256-x-eq-p-nodigest", "p256", p256_p_pk, p256_nodig_ok),
        ("p256-offcurve-nodigest", "p256", "02" + "ff" * 32, p256_nodig_ok),
        ("p384-prefix04-nodigest", "p384", "04" + p384_ok_pk[2:], p384_nodig_ok),
        ("p384-x-eq-p-nodigest", "p384", p384_p_pk, p384_nodig_ok),
        ("p384-offcurve-nodigest", "p384", "02" + "ff" * 48, p384_nodig_ok),
        ("ed25519-zero-order4-nodigest", "ed25519", "00" * 32, ed_nodig_ok),
        ("ed25519-identity-nodigest", "ed25519", "01" + "00" * 31, ed_nodig_ok),
    ):
        c.add(
            f"crypto-{slug}-refused",
            f"D12-03: {alg} rejects invalid key material without digest_hex ({slug})",
            {**legacy, "alg": alg, "pubkey": bad_pk},
            like=ctrl,
            error="CRYPTO_KEY_INVALID",
        )

    # Direct crypto verification boundary cases hitting curator_pqc.py (x==P256_P, P384 prefix/x==P384_P, Ed25519 S==L, bad ssh-ed25519 sig)
    p384_kat = "sec-d5-legacy-p384-real-kat-admit"
    ed_kat = "sec-d6-legacy-ed25519-real-kat-admit"
    ssh_ed_kat = "sec-d6-legacy-ssh-ed25519-real-kat-admit"
    p256_sig_ok = pqc.p256_sign_prehash(11, b"\x55" * 32).hex()
    p256_dig_ok = c.add(
        "pqc-p256-valid-admit",
        "D12-09: Valid P-256 signature control for x==P256_P boundary",
        {**legacy, "alg": "p256", "pubkey": p256_ok_pk, "sig": p256_sig_ok, "digest_hex": "55" * 32},
        runner="crypto_policy",
        module="legacy-ecc-v1",
        rules=["CR-WIRE-007"],
        out={"alg": "p256", "suite_tier": "transitional", "warnings": warn},
    )
    c.add(
        "pqc-p256-x-eq-p-refused",
        "D12-09: P-256 decompress rejects x == P256_P",
        {**legacy, "alg": "p256", "pubkey": p256_p_pk, "sig": p256_sig_ok, "digest_hex": "55" * 32},
        like=p256_dig_ok,
        error="CRYPTO_KEY_INVALID",
    )
    p384_bad_pref = c.inputs(p384_kat)
    p384_bad_pref["pubkey"] = "04" + p384_bad_pref["pubkey"][2:]
    c.add(
        "pqc-p384-prefix04-refused",
        "D12-09: P-384 decompress rejects uncompressed 0x04 prefix",
        p384_bad_pref,
        like=p384_kat,
        error="CRYPTO_KEY_INVALID",
    )
    p384_xeq = c.inputs(p384_kat)
    p384_xeq["pubkey"] = p384_p_pk
    c.add(
        "pqc-p384-x-eq-p-refused",
        "D12-09: P-384 decompress rejects x == P384_P",
        p384_xeq,
        like=p384_kat,
        error="CRYPTO_KEY_INVALID",
    )
    ed_s_eq_l = c.inputs(ed_kat)
    ed_s_eq_l["sig"] = ed_s_eq_l["sig"][:64] + pqc.ED_L.to_bytes(32, "little").hex()
    c.add(
        "pqc-ed25519-s-eq-l-refused",
        "D12-09: Ed25519 strict verify rejects scalar S == L",
        ed_s_eq_l,
        like=ed_kat,
        error="CRYPTO_SIGNATURE_INVALID",
    )
    ssh_ed_bad = c.inputs(ssh_ed_kat)
    flip = "00" if ssh_ed_bad["sig"][:2] != "00" else "ff"
    ssh_ed_bad["sig"] = flip + ssh_ed_bad["sig"][2:]
    c.add(
        "pqc-ssh-ed25519-bad-sig-refused",
        "D12-09: Non-Git ssh-ed25519 refuses corrupted signature",
        ssh_ed_bad,
        like=ssh_ed_kat,
        error="CRYPTO_SIGNATURE_INVALID",
    )

    # D11-MED-03: _quorum_materials rejects policy_sha256 on single-key anchor or non-64-hex policy_sha256
    gk_base = "sec-d10-w5-b47-gk-ss-single-pk-anchor-admit"
    wq_base = "sec-d5-witness-quorum-distinct-lineages-admit"
    good_anc = {"key_id": "n1", "alg": "ed25519", "pubkey": ed_ok_pk, "roles": ["notary"]}
    pol_hex = "ab" * 32
    pol_anc = {"key_id": "n1", "policy_sha256": pol_hex, "roles": ["notary"]}
    gk_pol_ok = c.add(
        "quorum-gk-policy-sha256-admit",
        "D12-03: Inline gatekeeper verdict admits valid 64-hex policy_sha256",
        {
            "op": "gatekeeper_eval",
            "quorum": 1,
            "notary_verdicts": [{"key_id": "n1", "verdict": "pass", "policy_sha256": pol_hex}],
        },
        like=gk_base,
        out={"passes": 1, "gatekeeper_admitted": True},
    )
    c.add(
        "quorum-gk-policy-on-pubkey-anchor-refused",
        "D12-03: Single-key notary anchor rejects contradictory verdict policy_sha256",
        {
            "op": "gatekeeper_eval",
            "quorum": 1,
            "trust_anchors": [good_anc],
            "notary_verdicts": [{"key_id": "n1", "verdict": "pass", "policy_sha256": pol_hex}],
        },
        like=gk_pol_ok,
        error="CRYPTO_KEY_INVALID",
    )
    c.add(
        "quorum-gk-nonhex-policy-refused",
        "D12-03: Gatekeeper verdict rejects non-64-hex policy_sha256",
        {
            "op": "gatekeeper_eval",
            "quorum": 1,
            "trust_anchors": [pol_anc],
            "notary_verdicts": [{"key_id": "n1", "verdict": "pass", "policy_sha256": "zz" * 32}],
        },
        like=gk_pol_ok,
        error="CRYPTO_KEY_INVALID",
    )
    c.add(
        "quorum-gk-inline-nonhex-policy-refused",
        "D12-03: Inline gatekeeper verdict without trust_anchors rejects malformed policy_sha256",
        {
            "op": "gatekeeper_eval",
            "quorum": 1,
            "notary_verdicts": [{"key_id": "n1", "verdict": "pass", "policy_sha256": "aa" * 31}],
        },
        like=gk_pol_ok,
        error="CRYPTO_KEY_INVALID",
    )
    c.add(
        "quorum-wq-policy-on-pubkey-anchor-refused",
        "D12-03: Single-key witness anchor rejects contradictory entry policy_sha256",
        {
            "op": "witness_quorum",
            "witness_threshold": 1,
            "trust_anchors": [{"key_id": "w1", "alg": "ed25519", "pubkey": ed_ok_pk, "roles": ["registry_witness"]}],
            "witness_signatures": [{"key_id": "w1", "policy_sha256": pol_hex}],
        },
        like=wq_base,
        error="CRYPTO_KEY_INVALID",
    )

    # D11-LOW-03: Duplicate pass verdicts from SAME p256+ml-dsa-65 notary deduplicate cleanly (no false CRYPTO_KEY_INVALID)
    m65_raw = pqc.b64url_decode_strict(PQC_KATS["ml-dsa-65"]["pubkey"], 1952)
    assert m65_raw is not None
    hyb_n1 = _b64(pqc.p256_pubkey_from_priv(19) + m65_raw)
    hyb_pub = _b64(pqc.p256_pubkey_from_priv(11) + b"\x11" * 1952)
    hyb_pub_neg = _b64(pqc.p256_pubkey_from_priv(pqc.P256_N - 11) + b"\x22" * 1952)
    gk_dup_ok = c.add(
        "gk-hyb-same-notary-dup-dedup-admit",
        "D12-03: Duplicate pass verdicts from same p256+ml-dsa-65 notary deduplicate to passes=1",
        {
            "op": "gatekeeper_eval",
            "quorum": 1,
            "publisher_key_id": "pub-1",
            "trust_anchors": [
                {"key_id": "pub-1", "alg": "p256+ml-dsa-65", "pubkey": hyb_pub, "roles": ["release_issuer"]},
                {"key_id": "n1", "alg": "p256+ml-dsa-65", "pubkey": hyb_n1, "roles": ["notary"]},
            ],
            "notary_verdicts": [
                {"key_id": "n1", "verdict": "pass"},
                {"key_id": "n1", "verdict": "pass"},
            ],
        },
        like=gk_base,
        out={"passes": 1, "gatekeeper_admitted": True},
    )
    c.add(
        "gk-hyb-same-notary-dup-quorum2-refused",
        "D12-03: Duplicate pass verdicts from same p256+ml-dsa-65 notary fail quorum=2 with CRYPTO_SIGNATURE_INVALID (not CRYPTO_KEY_INVALID)",
        {
            "op": "gatekeeper_eval",
            "quorum": 2,
            "publisher_key_id": "pub-1",
            "trust_anchors": [
                {"key_id": "pub-1", "alg": "p256+ml-dsa-65", "pubkey": hyb_pub, "roles": ["release_issuer"]},
                {"key_id": "n1", "alg": "p256+ml-dsa-65", "pubkey": hyb_n1, "roles": ["notary"]},
            ],
            "notary_verdicts": [
                {"key_id": "n1", "verdict": "pass"},
                {"key_id": "n1", "verdict": "pass"},
            ],
        },
        like=gk_dup_ok,
        error="CRYPTO_SIGNATURE_INVALID",
    )
    c.add(
        "gk-hyb-notary-negates-publisher-refused",
        "D12-03: Gatekeeper refuses p256+ml-dsa-65 notary whose P-256 point negates publisher",
        {
            "op": "gatekeeper_eval",
            "quorum": 1,
            "publisher_key_id": "pub-1",
            "trust_anchors": [
                {"key_id": "pub-1", "alg": "p256+ml-dsa-65", "pubkey": hyb_pub, "roles": ["release_issuer"]},
                {"key_id": "n-neg", "alg": "p256+ml-dsa-65", "pubkey": hyb_pub_neg, "roles": ["notary"]},
            ],
            "notary_verdicts": [{"key_id": "n-neg", "verdict": "pass"}],
        },
        like=gk_dup_ok,
        error="CRYPTO_KEY_INVALID",
    )

    # End-to-end verify_trust_ticket with real p256+ml-dsa-65 signatures (kills NIT-5 & proves D11-LOW-03 end-to-end!)
    log_id = "11" * 32
    art = {"digest": "22" * 32, "scheme": "sha256"}
    target_sha256 = pqc.h_tag("seallink-artifact-id/1", _canonical(art)).hex()
    k = DRAFT12_KATS

    def _hyb_env(payload: dict[str, Any], pk_b64: str, sig_b64: str) -> dict[str, Any]:
        return {
            "payload": payload,
            "signatures": {
                "policy": {"alg": "p256+ml-dsa-65", "m": 1, "pks": [pk_b64]},
                "sigs": [{"i": 0, "sig": sig_b64}],
            },
        }

    rel_env = _hyb_env(
        {
            "type": "curator-registry-release/2",
            "log_id": log_id,
            "release_id": "33" * 32,
            "publisher_key_id": "rel-hyb",
            "version": "1.0.0",
            "issued_at_unix": 1765000000,
            "artifact": art,
        },
        k["rel_pk"],
        k["rel_sig"],
    )

    def _not_env(act_hex: str, kid: str, pk_b64: str, sig_b64: str) -> dict[str, Any]:
        return _hyb_env(
            {
                "type": "curator-registry-notary/2",
                "log_id": log_id,
                "act_id": act_hex,
                "notary_key_id": kid,
                "target_sha256": target_sha256,
                "issued_at_unix": 1765000010,
                "claims": [{"claim_id": "build-repro", "verdict": "pass"}],
            },
            pk_b64,
            sig_b64,
        )

    not1a_env = _not_env("44" * 32, "not-hyb-1", k["not1_pk"], k["not1a_sig"])
    not1b_env = _not_env("55" * 32, "not-hyb-1", k["not1_pk"], k["not1b_sig"])
    not_pneg_env = _not_env("66" * 32, "not-hyb-pneg", k["not_pneg_pk"], k["not_pneg_sig"])
    not_nneg_env = _not_env("77" * 32, "not-hyb-nneg", k["not_nneg_pk"], k["not_nneg_sig"])

    all_envs = [rel_env, not1a_env, not1b_env, not_pneg_env, not_nneg_env]
    batch_payloads = [pqc.h_tag("seallink-log-entry/1", b"\x01" + hashlib.sha256(_canonical(e)).digest()) for e in all_envs]
    batch_root, batch_paths = _merkle_root_and_paths(batch_payloads, "seallink-merkle-leaf/1", "seallink-merkle-node/1")
    denials_root = _smt_empty_root()
    state_body = {
        "batch_root": batch_root,
        "batch_size": len(all_envs),
        "checkpoint_seq": 1,
        "denials_root": denials_root,
        "issued_at_unix": 1765000020,
        "log_id": log_id,
        "revocation_state_seq": 0,
        "tree_size": 1,
    }
    ckpt_state_id = pqc.h_tag("curator-checkpoint-state-id/2", _canonical(state_body))
    checkpoints_root, _ = _merkle_root_and_paths(
        [struct.pack(">Q", 1) + ckpt_state_id], "seallink-log-ckpt-leaf/1", "seallink-log-ckpt-node/1"
    )
    checkpoint = {
        **state_body,
        "type": "curator-registry-checkpoint/2",
        "checkpoints_root": checkpoints_root,
        "witness_signatures": [{"key_id": "wit-hyb", "alg": "ml-dsa-65", "sig": k["wit_sig"]}],
    }

    def _inc_proof(idx: int) -> dict[str, Any]:
        return {
            "batch_proof": {"tree_domain": "batch", "tree_size": len(all_envs), "leaf_index": idx, "audit_path": batch_paths[idx]},
            "checkpoint_proof": {"tree_domain": "checkpoints", "tree_size": 1, "leaf_index": 0, "audit_path": []},
        }

    def _absent_dp(dk: str) -> dict[str, Any]:
        return {"denial_key": dk, "state": "absent", "bitmap_hex": "00" * 32, "siblings": []}

    def _cred_id(env: dict[str, Any]) -> str:
        return _sha(_canonical(env["signatures"]["policy"]))

    def _make_ticket_inp(
        not_specs: list[tuple[int, dict[str, Any]]],
        anchors: list[dict[str, Any]],
        *,
        notary_quorum: int = 1,
    ) -> tuple[dict[str, Any], int]:
        dks: list[str] = [
            f"target:{target_sha256}|*",
            f"rel:{rel_env['payload']['release_id']}|*",
            f"cred:{_cred_id(rel_env)}|*",
        ]
        seen_dk = set(dks)
        for _, nenv in not_specs:
            for dk in (f"act:{nenv['payload']['act_id']}|*", f"cred:{_cred_id(nenv)}|*"):
                if dk not in seen_dk:
                    seen_dk.add(dk)
                    dks.append(dk)
        t_inp = {
            "op": "verify_trust_ticket",
            "now_utc": 1765000030,
            "expected_target_sha256": target_sha256,
            "notary_quorum": notary_quorum,
            "trust_anchors": anchors,
            "ticket": {
                "type": "curator-trust-ticket/2",
                "anchor_mode": "https-witness",
                "target_sha256": target_sha256,
                "checkpoint": checkpoint,
                "release": rel_env,
                "release_inclusion_proof": _inc_proof(0),
                "notarizations": [nenv for _, nenv in not_specs],
                "notarization_inclusion_proofs": [_inc_proof(idx) for idx, _ in not_specs],
                "state_records": [],
                "denial_proofs": [_absent_dp(dk) for dk in dks],
            },
        }
        return t_inp, len(dks)

    anc_rel = {"key_id": "rel-hyb", "alg": "p256+ml-dsa-65", "pubkey": k["rel_pk"], "log_id": log_id, "roles": ["release_issuer"]}
    anc_wit = {"key_id": "wit-hyb", "alg": "ml-dsa-65", "pubkey": k["wit_pk"], "log_id": log_id, "roles": ["registry_witness"]}
    anc_n1 = {"key_id": "not-hyb-1", "alg": "p256+ml-dsa-65", "pubkey": k["not1_pk"], "log_id": log_id, "roles": ["notary"]}
    anc_pneg = {"key_id": "not-hyb-pneg", "alg": "p256+ml-dsa-65", "pubkey": k["not_pneg_pk"], "log_id": log_id, "roles": ["notary"]}
    anc_nneg = {"key_id": "not-hyb-nneg", "alg": "p256+ml-dsa-65", "pubkey": k["not_nneg_pk"], "log_id": log_id, "roles": ["notary"]}

    vt_base = "sec-d6-verify-trust-ticket-fresh-mldsa65-admit"
    t1_inp, t1_dks = _make_ticket_inp([(1, not1a_env)], [anc_rel, anc_wit, anc_n1])
    vt_ok = c.add(
        "ticket-hyb-notary-admit",
        "D12-03: End-to-end verify_trust_ticket with live p256+ml-dsa-65 release and notary admits",
        t1_inp,
        like=vt_base,
        out={
            "checkpoint_seq": 1,
            "checkpoint_state_id": ckpt_state_id.hex(),
            "denial_proofs_verified": t1_dks,
            "gatekeeper_admitted": True,
            "log_id": log_id,
            "passes": 1,
            "target_sha256": target_sha256,
            "tree_size": 1,
            "verified_witnesses": 1,
        },
    )
    t_dup_inp, t_dup_dks = _make_ticket_inp([(1, not1a_env), (2, not1b_env)], [anc_rel, anc_wit, anc_n1], notary_quorum=1)
    c.add(
        "ticket-hyb-same-notary-dup-dedup-admit",
        "D12-03: verify_trust_ticket deduplicates two pass verdicts from same p256+ml-dsa-65 notary cleanly",
        t_dup_inp,
        like=vt_ok,
        out={
            "checkpoint_seq": 1,
            "checkpoint_state_id": ckpt_state_id.hex(),
            "denial_proofs_verified": t_dup_dks,
            "gatekeeper_admitted": True,
            "log_id": log_id,
            "passes": 1,
            "target_sha256": target_sha256,
            "tree_size": 1,
            "verified_witnesses": 1,
        },
    )
    t_dup_q2, _ = _make_ticket_inp([(1, not1a_env), (2, not1b_env)], [anc_rel, anc_wit, anc_n1], notary_quorum=2)
    c.add(
        "ticket-hyb-same-notary-dup-quorum2-refused",
        "D12-03: Duplicate pass verdicts from same p256+ml-dsa-65 notary refuse CRYPTO_SIGNATURE_INVALID under quorum=2",
        t_dup_q2,
        like=vt_ok,
        error="CRYPTO_SIGNATURE_INVALID",
    )
    anc_rel_pol = {"key_id": "rel-hyb", "alg": "p256+ml-dsa-65", "policy_sha256": _cred_id(rel_env), "log_id": log_id, "roles": ["release_issuer"]}
    anc_n1_pol = {"key_id": "not-hyb-1", "alg": "p256+ml-dsa-65", "policy_sha256": _cred_id(not1a_env), "log_id": log_id, "roles": ["notary"]}
    anc_pneg_pol = {"key_id": "not-hyb-pneg", "alg": "p256+ml-dsa-65", "policy_sha256": _cred_id(not_pneg_env), "log_id": log_id, "roles": ["notary"]}
    anc_nneg_pol = {"key_id": "not-hyb-nneg", "alg": "p256+ml-dsa-65", "policy_sha256": _cred_id(not_nneg_env), "log_id": log_id, "roles": ["notary"]}
    t_pneg, _ = _make_ticket_inp([(3, not_pneg_env)], [anc_rel_pol, anc_wit, anc_pneg_pol])
    c.add(
        "ticket-hyb-notary-negates-publisher-refused",
        "D12-03 / NIT-5: verify_trust_ticket refuses policy-pinned p256+ml-dsa-65 notary colliding with publisher via NIST point negation at Step 10",
        t_pneg,
        like=vt_ok,
        error="CRYPTO_KEY_INVALID",
    )
    t_nneg, _ = _make_ticket_inp([(1, not1a_env), (4, not_nneg_env)], [anc_rel_pol, anc_wit, anc_n1_pol, anc_nneg_pol])
    c.add(
        "ticket-hyb-notary-negates-notary-refused",
        "D12-03 / NIT-5: verify_trust_ticket refuses second policy-pinned p256+ml-dsa-65 notary colliding with first notary via NIST point negation at Step 10",
        t_nneg,
        like=vt_ok,
        error="CRYPTO_KEY_INVALID",
    )


def _d12_04_model_fetcher(c: _Cases) -> None:
    """D12-04: model-fetcher/1 host ceiling (huggingface + custom fetchers) and cancel staging_dir."""
    mf_base = "w4b-wire-mf-fetch-admit"

    def _mf_req(fetcher: str, source: dict[str, Any], hosts: list[str] | None, roots: list[str] | None = None) -> dict[str, Any]:
        inp = c.inputs(mf_base)
        pl = inp["doc"]["payload"]
        pl["fetcher"] = fetcher
        pl["source"] = source
        if hosts is None:
            pl.pop("allowed_model_hosts", None)
        else:
            pl["allowed_model_hosts"] = hosts
        if roots is not None:
            pl["local_file_allowed_roots"] = roots
        inp["doc"] = _request(inp["doc"])
        return inp

    hf_src = {"fetcher": "huggingface", "repo": "org/model", "revision": "a" * 40, "file": "model.gguf"}
    hf_ok = c.add(
        "mf-wire-hf-allowed-host-admit",
        "D12-04: ModelFetcherFetchRequest huggingface admits when huggingface.co is subsumed by allowed_model_hosts",
        _mf_req("huggingface", hf_src, ["huggingface.co"]),
        like=mf_base,
    )
    c.add(
        "mf-wire-hf-ceiling-mismatch-refused",
        "D12-04: ModelFetcherFetchRequest huggingface refuses non-empty allowed_model_hosts excluding huggingface.co",
        _mf_req("huggingface", hf_src, ["models.corp.example"]),
        like=hf_ok,
        error="TRANSPORT_ENDPOINT_DENIED",
    )
    c.add(
        "mf-wire-hf-empty-hosts-refused",
        "D12-04: ModelFetcherFetchRequest huggingface refuses empty allowed_model_hosts",
        _mf_req("huggingface", hf_src, []),
        like=hf_ok,
        error="TRANSPORT_ENDPOINT_DENIED",
    )
    # Custom fetcher on wire
    custom_src = {"fetcher": "corp-s3"}
    custom_ok = c.add(
        "mf-wire-custom-fetcher-nonempty-hosts-admit",
        "D12-04: ModelFetcherFetchRequest custom fetcher admits with non-empty allowed_model_hosts",
        _mf_req("corp-s3", custom_src, ["models.corp.example"]),
        like=mf_base,
    )
    c.add(
        "mf-wire-custom-fetcher-empty-hosts-refused",
        "D12-04: ModelFetcherFetchRequest custom fetcher without local path refuses allowed_model_hosts=[]",
        _mf_req("corp-s3", custom_src, []),
        like=custom_ok,
        error="TRANSPORT_ENDPOINT_DENIED",
    )
    # local_file still admits with allowed_model_hosts=[] when path is under local_file_allowed_roots
    c.add(
        "mf-wire-local-file-empty-hosts-admit",
        "D12-04: ModelFetcherFetchRequest local_file under allowed root admits even when allowed_model_hosts=[]",
        _mf_req("local_file", {"fetcher": "local_file", "path": "/opt/models/m.gguf"}, [], ["/opt/models"]),
        like=mf_base,
    )
    # Runtime profile_gate model_fetcher for custom fetcher with allowed_model_hosts=[] and hardened posture
    ext_base = "d11-model-trusted-extension"
    c.add(
        "mf-runtime-custom-empty-hosts-refused",
        "D12-04: Runtime model_fetcher refuses custom fetcher omitting target_url when allowed_model_hosts=[]",
        {**c.inputs(ext_base), "allowed_model_hosts": []},
        like=ext_base,
        error="TRANSPORT_ENDPOINT_DENIED",
    )
    c.add(
        "mf-runtime-custom-hardened-default-empty-refused",
        "D12-04: Runtime model_fetcher refuses custom fetcher omitting target_url under hardened posture",
        {**c.inputs(ext_base), "posture": "hardened", "containment_available": True},
        like=ext_base,
        error="TRANSPORT_ENDPOINT_DENIED",
    )
    # ModelFetcherCancelRequest staging_dir hygiene (D11-HIGH-05)
    def _mf_cancel(staging_dir: str) -> dict[str, Any]:
        doc = {
            "type": "curator-provider-envelope/2",
            "role": "model-fetcher/1",
            "provider_id": "bundled-mf",
            "direction": "request",
            "operation": "cancel",
            "operation_id": "c" * 32,
            "deadline_ms": 10000,
            "payload": {"operation_id": "c" * 32, "staging_dir": staging_dir},
        }
        return {"doc": _request(doc), "enabled_modules": ["core", "model-fetcher-v1"]}

    cancel_ok = c.add(
        "mf-cancel-valid-staging-admit",
        "D12-04: ModelFetcherCancelRequest with private absolute staging_dir admits",
        _mf_cancel("/var/curator/models/.staging/tx1"),
        like=mf_base,
    )
    for slug, bad_dir in (
        ("traversal", "../../../etc"),
        ("shared-tmp", "/tmp/evil"),
        ("var-tmp", "/var/tmp/evil"),
        ("root-slash", "/"),
    ):
        c.add(
            f"mf-cancel-bad-staging-{slug}-refused",
            f"D12-04: ModelFetcherCancelRequest refuses unsafe staging_dir ({slug})",
            _mf_cancel(bad_dir),
            like=cancel_ok,
            error="WIRE_MEMBER",
        )


def _d12_07_wire_and_schemas(c: _Cases) -> None:
    """D12-07: AcquireResponse file_0600 + uds-http allOf, CliData* oneOf, LocalTransport service_tls, non-llama extra_args."""
    acq_base = "w4b-wire-ngw-acquire-resp-uds-admit"
    acq_priv = c.inputs(acq_base)
    acq_priv["doc"]["payload"]["secret_channel_descriptors"] = [
        {"purpose": "combined_ca_bundle", "channel": "file_0600", "handle_or_ref": "/var/run/curator/cap1"},
        {"purpose": "reverse_proxy_cap1", "channel": "inherited_fd", "handle_or_ref": "3"},
    ]
    acq_ok = c.add(
        "ngw-acq-file0600-private-admit",
        "D12-07: NetworkGatewayAcquireResponse admits private file_0600 secret channel path",
        acq_priv,
        like=acq_base,
    )
    acq_tmp = copy.deepcopy(acq_priv)
    acq_tmp["doc"]["payload"]["secret_channel_descriptors"][0]["handle_or_ref"] = "/tmp/cap1"
    c.add(
        "ngw-acq-file0600-tmp-refused",
        "D12-07: NetworkGatewayAcquireResponse refuses file_0600 secret channel in /tmp",
        acq_tmp,
        like=acq_ok,
        error="WIRE_MEMBER",
    )
    acq_no_uds = c.inputs(acq_base)
    acq_no_uds["doc"]["payload"].pop("uds_socket_path")
    c.add(
        "ngw-acq-uds-missing-socket-refused",
        "D12-07: NetworkGatewayAcquireResponse with data_plane_mode=uds-http requires uds_socket_path",
        acq_no_uds,
        like=acq_base,
        error="WIRE_MEMBER",
    )
    acq_uds_proxy = c.inputs(acq_base)
    acq_uds_proxy["doc"]["payload"]["reverse_proxy_url"] = "http://127.0.0.1:8080"
    c.add(
        "ngw-acq-uds-with-reverse-proxy-refused",
        "D12-07: NetworkGatewayAcquireResponse with data_plane_mode=uds-http forbids reverse_proxy_url",
        acq_uds_proxy,
        like=acq_base,
        error="WIRE_MEMBER",
    )

    # CliDataCatalog, CliDataGateway, CliDataLocalModel mixed {"items": [], "<id>": ...} refusal
    cli_base = "w4b-wire-cli-envelope-gateway-status-admit"
    for slug, verb, id_key, id_val in (
        ("catalog", "catalog status", "catalog_id", "corp"),
        ("gateway", "gateway status", "gateway_id", "corp-llm"),
        ("local-model", "local-model status", "model_profile_id", "qwen3-q4"),
    ):
        good = c.inputs(cli_base)
        good["doc"]["verb"] = verb
        good["doc"]["data"] = {id_key: id_val}
        if verb == "gateway status":
            good["doc"]["data"].update({"running": False, "custody_tier": "tier0_ephemeral_memory", "available_capabilities": {"containment_tiers": ["tier0_uncontained"], "custody_tiers": ["tier0_ephemeral_memory"]}})
        ctrl = c.add(
            f"cli-{slug}-single-admit",
            f"D12-07: Closed {verb} envelope carrying {id_key} admits",
            good,
            like=cli_base,
        )
        mixed = copy.deepcopy(good)
        mixed["doc"]["data"]["items"] = []
        c.add(
            f"cli-{slug}-mixed-items-refused",
            f"D12-07: Closed {verb} envelope refuses mixed items + {id_key}",
            mixed,
            like=ctrl,
            error="WIRE_MEMBER",
        )

    # LocalTransport service_tls parity in curator-gateway-profile/2
    gw_base = "w4b-wire-gateway-profile-admit"
    for slug, mode, bind_host, good_tls, bad_tls in (
        ("https-eph", "loopback-https-ephemeral", "127.0.0.1", True, False),
        ("http-cap", "loopback-http-header-cap", "127.0.0.1", False, True),
        ("uds", "uds-http", "uds", False, True),
        ("vsock", "vsock-http", "vsock", False, True),
    ):
        g = c.inputs(gw_base)
        g["doc"]["local_transport"] = {"mode": mode, "bind_host": bind_host, "service_tls": good_tls}
        ctrl = c.add(
            f"gw-transport-{slug}-tls-admit",
            f"D12-07: LocalTransport {mode} admits service_tls={str(good_tls).lower()}",
            g,
            like=gw_base,
        )
        b = copy.deepcopy(g)
        b["doc"]["local_transport"]["service_tls"] = bad_tls
        c.add(
            f"gw-transport-{slug}-bad-tls-refused",
            f"D12-07: LocalTransport {mode} refuses service_tls={str(bad_tls).lower()}",
            b,
            like=ctrl,
            error="WIRE_MEMBER",
        )

    # Non-llama.cpp curator-local-model-profile/2 forbids non-empty operator_extra_args
    lm_base = "w4b-wire-local-model-profile-admit"
    mlx_good = c.inputs(lm_base)
    mlx_good["doc"]["engine"] = "mlx-lm"
    mlx_good["doc"]["runtime_params"]["operator_extra_args"] = []
    mlx_ok = c.add(
        "lm-mlx-empty-extra-args-admit",
        "D12-07: Non-llama.cpp local model profile admits empty operator_extra_args",
        mlx_good,
        like=lm_base,
    )
    mlx_bad = copy.deepcopy(mlx_good)
    mlx_bad["doc"]["runtime_params"]["operator_extra_args"] = ["--mlock"]
    c.add(
        "lm-mlx-nonempty-extra-args-refused",
        "D12-07: Non-llama.cpp local model profile refuses non-empty operator_extra_args",
        mlx_bad,
        like=mlx_ok,
        error="POLICY_WIDENING_FORBIDDEN",
    )


def _d12_08_env_aliases_and_depth(c: _Cases) -> None:
    """D12-08: CLAUDE_CODE_OAUTH_TOKEN env_secret_vars parity, gateway_policies alias disjointness, json_text depth 64."""
    pass_base = "sec-d3-passthrough-arity1-eq-admit"
    oauth_ok = c.add(
        "env-secret-claude-oauth-allowlisted-admit",
        "D12-08: CLAUDE_CODE_OAUTH_TOKEN admits in env_secret_vars when explicitly allowlisted",
        {
            "op": "gateway_and_passthrough",
            "env_secret_vars": ["CLAUDE_CODE_OAUTH_TOKEN"],
            "allowlisted_env_secret_vars": ["CLAUDE_CODE_OAUTH_TOKEN"],
        },
        like=pass_base,
        out={"route_and_args_admitted": True},
    )
    c.add(
        "env-secret-claude-oauth-unlisted-refused",
        "D12-08: CLAUDE_CODE_OAUTH_TOKEN in env_secret_vars refuses QUALIFICATION_REQUIRED when not allowlisted",
        {
            "op": "gateway_and_passthrough",
            "env_secret_vars": ["CLAUDE_CODE_OAUTH_TOKEN"],
            "allowlisted_env_secret_vars": ["OPENAI_API_KEY"],
        },
        like=oauth_ok,
        error="QUALIFICATION_REQUIRED",
    )
    c.add(
        "env-secret-custom-allowlisted-admit",
        "D12-08: Non-reserved secret var MY_SECRET_KEY admits in env_secret_vars when allowlisted",
        {
            "op": "gateway_and_passthrough",
            "env_secret_vars": ["MY_SECRET_KEY"],
            "allowlisted_env_secret_vars": ["MY_SECRET_KEY"],
        },
        like=pass_base,
        out={"route_and_args_admitted": True},
    )
    c.add(
        "env-secret-claude-noncred-refused",
        "D12-08: Non-credential CLAUDE_* variable remains banned even in allowlisted env_secret_vars",
        {
            "op": "gateway_and_passthrough",
            "env_secret_vars": ["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"],
            "allowlisted_env_secret_vars": ["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"],
        },
        like=oauth_ok,
        error="ENV_RESERVED_NAME",
    )
    c.add(
        "env-secret-curator-core-refused",
        "D12-08: Core-synthesized CURATOR_HOME remains banned in env_secret_vars",
        {
            "op": "gateway_and_passthrough",
            "env_secret_vars": ["CURATOR_HOME"],
            "allowlisted_env_secret_vars": ["CURATOR_HOME"],
        },
        like=oauth_ok,
        error="ENV_RESERVED_NAME",
    )
    # Confirm CLAUDE_CODE_OAUTH_TOKEN stays strictly banned on non-secret surfaces
    rr_base = "sec-d7-wire-run-request-valid-golden"
    rr_bad = c.inputs(rr_base)
    rr_bad["doc"]["env"] = {"CLAUDE_CODE_OAUTH_TOKEN": "tok"}
    c.add(
        "run-req-claude-oauth-env-refused",
        "D12-08: CLAUDE_CODE_OAUTH_TOKEN remains banned on curator-run-request/2 env surface",
        rr_bad,
        like=rr_base,
        error="ENV_RESERVED_NAME",
    )
    ld_base = "w4b-wire-launch-defaults-admit"
    ld_bad = c.inputs(ld_base)
    first_adapter = next(iter(ld_bad["doc"]["defaults"]))
    ld_bad["doc"]["defaults"][first_adapter]["env"] = {"CLAUDE_CODE_OAUTH_TOKEN": "tok"}
    c.add(
        "launch-defaults-claude-oauth-env-refused",
        "D12-08: CLAUDE_CODE_OAUTH_TOKEN remains banned on curator-launch-defaults/2 env surface",
        ld_bad,
        like=ld_base,
        error="ENV_RESERVED_NAME",
    )
    cfg_base = "w4b-wire-config-sys-network-knobs-admit"
    cfg_pass_bad = c.inputs(cfg_base)
    cfg_pass_bad["doc"]["knobs"]["env"] = {"passthrough_allowlist": ["CLAUDE_CODE_OAUTH_TOKEN"]}
    c.add(
        "cfg-sys-passthrough-claude-oauth-refused",
        "D12-08: CLAUDE_CODE_OAUTH_TOKEN remains banned in knobs.env.passthrough_allowlist",
        cfg_pass_bad,
        like=cfg_base,
        error="ENV_RESERVED_NAME",
    )

    # gateway_policies alias pairwise disjointness in curator-config-system/2
    gp_good = c.inputs(cfg_base)
    gp_good["doc"]["gateway_policies"] = {
        "gw-a": {"aliases": ["alpha"]},
        "gw-b": {"aliases": ["beta"]},
    }
    gp_ok = c.add(
        "cfg-sys-gw-policies-disjoint-admit",
        "D12-08: Disjoint gateway_policies keys and aliases admit",
        gp_good,
        like=cfg_base,
    )
    for slug, policies in (
        ("dup-alias", {"gw-a": {"aliases": ["shared"]}, "gw-b": {"aliases": ["shared"]}}),
        ("alias-hits-other-key", {"gw-a": {"aliases": ["gw-b"]}, "gw-b": {"aliases": []}}),
        ("alias-hits-self-key", {"gw-a": {"aliases": ["gw-a"]}}),
    ):
        bad = c.inputs(cfg_base)
        bad["doc"]["gateway_policies"] = policies
        c.add(
            f"cfg-sys-gw-policies-{slug}-refused",
            f"D12-08: gateway_policies rejects alias collision ({slug})",
            bad,
            like=gp_ok,
            error="WIRE_MEMBER",
        )

    # digest_compute entry_value json_text MAX_JSON_DEPTH = 64
    ev_base = "sec-d4-digest-entry-value-json-golden"
    d64 = "[" * 64 + "1" + "]" * 64
    d65 = "[" * 65 + "1" + "]" * 65
    ev_ok = c.add(
        "entry-value-json-text-depth64-admit",
        "D12-08: digest_compute entry_value json_text admits nesting depth 64",
        {"kind": "entry_value", "syntax": "json", "json_text": d64},
        like=ev_base,
        out={"digest": "sha256:" + _sha(b"curator-entry-value/2\x00json\x00" + d64.encode("ascii"))},
    )
    c.add(
        "entry-value-json-text-depth65-refused",
        "D12-08: digest_compute entry_value json_text refuses nesting depth 65 with WIRE_SIZE",
        {"kind": "entry_value", "syntax": "json", "json_text": d65},
        like=ev_ok,
        error="WIRE_SIZE",
    )


def _d12_09_pqc_sshsig_and_boundaries(c: _Cases) -> None:
    """D12-09: Targeted curator_pqc.py SSHSIG + boundary/boolop/logic/refusal-return mutation killers."""
    # --- 1. curator_pqc.py: extract_git_armored_sshsig & parse_sshsig_armor ---
    tag_base = "sec-d8-git-sshsig-tag-ssh-ed25519-admit-warns"
    commit_base = "sec-d8-git-sshsig-commit-ssh-ed25519-admit-warns"

    def _tag_with_armor(armor: str, *, header_override: str | None = None) -> dict[str, Any]:
        inp = c.inputs(tag_base)
        hdr = header_override or (
            "object 0123456789abcdef0123456789abcdef01234567\n"
            "type commit\n"
            "tag v2.0.0-draft.14\n"
            "tagger Curator Spec <spec@curator.example> 1767225600 +0000\n\n"
            "signed tag\n"
        )
        inp["git_object_utf8"] = hdr + armor
        return inp

    def _armor_from_wire(wire: bytes) -> str:
        b64_s = base64.b64encode(wire).decode("ascii")
        return f"-----BEGIN SSH SIGNATURE-----\n{b64_s}\n-----END SSH SIGNATURE-----\n"

    def _ssh_str(b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + b

    pk_blob_ok = _ssh_str(b"ssh-ed25519") + _ssh_str(b"\x11" * 32)
    wire_trunc_sig_type = (
        b"SSHSIG" + struct.pack(">I", 1) + _ssh_str(pk_blob_ok)
        + _ssh_str(b"git") + _ssh_str(b"") + _ssh_str(b"sha512") + _ssh_str(b"")
    )
    wire_trunc_raw_sig = (
        b"SSHSIG" + struct.pack(">I", 1) + _ssh_str(pk_blob_ok)
        + _ssh_str(b"git") + _ssh_str(b"") + _ssh_str(b"sha512") + _ssh_str(_ssh_str(b"ssh-ed25519"))
    )
    wire_trailing_sig = (
        b"SSHSIG" + struct.pack(">I", 1) + _ssh_str(pk_blob_ok)
        + _ssh_str(b"git") + _ssh_str(b"") + _ssh_str(b"sha512")
        + _ssh_str(_ssh_str(b"ssh-ed25519") + _ssh_str(b"\x22" * 64) + b"\x00")
    )
    for slug, inp in (
        ("armor-2line", _tag_with_armor("-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n")),
        ("armor-space-in-b64", _tag_with_armor("-----BEGIN SSH SIGNATURE-----\nU1NI U0lH\n-----END SSH SIGNATURE-----\n")),
        ("armor-unaligned-b64", _tag_with_armor("-----BEGIN SSH SIGNATURE-----\nAAA\n-----END SSH SIGNATURE-----\n")),
        ("armor-wire-exact-10b", _tag_with_armor(_armor_from_wire(b"SSHSIG\x00\x00\x00\x01"))),
        ("armor-trunc-sig-type", _tag_with_armor(_armor_from_wire(wire_trunc_sig_type))),
        ("armor-trunc-raw-sig", _tag_with_armor(_armor_from_wire(wire_trunc_raw_sig))),
        ("armor-trailing-sig-bytes", _tag_with_armor(_armor_from_wire(wire_trailing_sig))),
        (
            "tag-empty-name",
            _tag_with_armor(
                _armor_from_wire(wire_trunc_sig_type),
                header_override=(
                    "object 0123456789abcdef0123456789abcdef01234567\n"
                    "type commit\n"
                    "tag \n"
                    "tagger Curator Spec <spec@curator.example> 1767225600 +0000\n\n"
                    "msg\n"
                ),
            ),
        ),
        (
            "tag-empty-tagger",
            _tag_with_armor(
                _armor_from_wire(wire_trunc_sig_type),
                header_override=(
                    "object 0123456789abcdef0123456789abcdef01234567\n"
                    "type commit\n"
                    "tag v1\n"
                    "tagger \n\n"
                    "msg\n"
                ),
            ),
        ),
        ("tag-cr-in-armor", _tag_with_armor("-----BEGIN SSH SIGNATURE-----\r\nU1NIU0lH\n-----END SSH SIGNATURE-----\n")),
    ):
        c.add(
            f"pqc-sshsig-{slug}-refused",
            f"D12-09: Git SSHSIG parser refuses {slug}",
            inp,
            like=tag_base,
            error="CRYPTO_SIGNATURE_INVALID",
        )
    # Tag with NUL inside armor and commit with NUL in headers / missing gpgsig (using git_object_b64 for NUL safety)
    tag_nul = c.inputs(tag_base)
    tag_nul_bytes = tag_nul.pop("git_object_utf8").encode("utf-8").replace(b"-----END ", b"\x00-----END ")
    tag_nul["git_object_b64"] = base64.b64encode(tag_nul_bytes).decode("ascii")
    c.add(
        "pqc-sshsig-tag-nul-armor-refused",
        "D12-09: Git SSHSIG tag parser refuses NUL byte inside armor",
        tag_nul,
        like=tag_base,
        error="CRYPTO_SIGNATURE_INVALID",
    )
    cm_no_sig = c.inputs(commit_base)
    cm_no_sig["git_object_utf8"] = (
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"
        "author Curator Spec <spec@curator.example> 1767225600 +0000\n"
        "committer Curator Spec <spec@curator.example> 1767225600 +0000\n\n"
        "unsigned commit\n"
    )
    c.add(
        "pqc-sshsig-commit-no-gpgsig-refused",
        "D12-09: Git SSHSIG commit parser refuses commit without gpgsig header",
        cm_no_sig,
        like=commit_base,
        error="CRYPTO_SIGNATURE_INVALID",
    )
    cm_nul = c.inputs(commit_base)
    cm_nul_bytes = cm_nul.pop("git_object_utf8").encode("utf-8").replace(b"author ", b"author \x00")
    cm_nul["git_object_b64"] = base64.b64encode(cm_nul_bytes).decode("ascii")
    c.add(
        "pqc-sshsig-commit-nul-hdr-refused",
        "D12-09: Git SSHSIG commit parser refuses NUL byte in headers",
        cm_nul,
        like=commit_base,
        error="CRYPTO_SIGNATURE_INVALID",
    )

    # --- 2. _valid_ymd leap years & _validate_toml_ast ---
    toml_base = "sec-d5-digest-entry-value-toml-rich-tagged-ast-golden"

    def _toml_ast_inp(node: dict[str, Any]) -> dict[str, Any]:
        return {"kind": "entry_value", "syntax": "toml", "toml_ast": node}

    for slug, dt_val in (("2024", "2024-02-29"), ("2000", "2000-02-29")):
        node = {"toml_type": "local_date", "value": dt_val}
        c.add(
            f"toml-leap-{slug}-admit",
            f"D12-09: TOML local_date admits leap day {dt_val}",
            _toml_ast_inp(node),
            like=toml_base,
            out={"digest": "sha256:" + _sha(b"curator-entry-value/2\x00toml\x00" + _canonical(node))},
        )
    for slug, node, err in (
        ("leap-1900", {"toml_type": "local_date", "value": "1900-02-29"}, "WIRE_MEMBER"),
        ("leap-2023", {"toml_type": "local_date", "value": "2023-02-29"}, "WIRE_MEMBER"),
        ("bool-nonbool", {"toml_type": "bool", "value": "true"}, "WIRE_MEMBER"),
        ("int-20digits", {"toml_type": "int", "value": "1" + "0" * 19}, "WIRE_NUMBER"),
        ("float-noncanon", {"toml_type": "float", "value": "1.0"}, "WIRE_NUMBER"),
        ("float-space", {"toml_type": "float", "value": " 1"}, "WIRE_NUMBER"),
        ("ldt-bad-date", {"toml_type": "local_datetime", "value": "2023-02-29T12:00:00"}, "WIRE_MEMBER"),
        ("ldt-bad-time", {"toml_type": "local_datetime", "value": "2024-02-29T24:00:00"}, "WIRE_MEMBER"),
        ("lt-bad-time", {"toml_type": "local_time", "value": "24:00:00"}, "WIRE_MEMBER"),
    ):
        c.add(
            f"toml-ast-{slug}-refused",
            f"D12-09: TOML AST validator refuses {slug}",
            _toml_ast_inp(node),
            like=toml_base,
            error=err,
        )

    # --- 3. _has_ctrl_or_bidi, _check_string_hygiene, _has_build_env_control_chars, _validate_win_path_hygiene, _ascii_upper ---
    jcs_base = "sec-go-py-jcs-html-chars-unescaped"
    for slug, ch in (("c1-80", "\u0080"), ("c1-9f", "\u009f")):
        c.add(
            f"jcs-hygiene-{slug}-refused",
            f"D12-09: JCS string hygiene refuses C1 boundary {slug}",
            {"doc": {"k": "a" + ch + "b"}},
            like=jcs_base,
            error="WIRE_STRING",
        )
    lr_win = "sec-d7-launcher-project-bin-windows-verbatim-golden"
    for slug, field, val in (
        ("ctrl-01", "manager_home", "C:\\Curator\x01"),
        ("c1-80", "manager_home", "C:\\Curator\u0080"),
        ("c1-9f", "manager_home", "C:\\Curator\u009f"),
        ("del-7f", "manager_home", "C:\\Curator\x7f"),
        ("bidi-rlo", "manager_home", "C:\\Curator\u202e"),
        ("short-drive", "manager_home", "C:"),
        ("rel-colon", "rel_posix_path", "bin/a:b.exe"),
    ):
        li = c.inputs(lr_win)
        li[field] = val
        c.add(
            f"win-path-{slug}-refused",
            f"D12-09: Windows path hygiene refuses {slug}",
            li,
            like=lr_win,
            error="TREE_UNSAFE",
        )
    # _has_ctrl_or_bidi POSIX path (launcher_render Linux manager_home)
    lr_posix = "sec-d7-launcher-project-bin-posix-quote-escape-golden"
    for slug, ch in (("ctrl-01", "\x01"), ("c1-80", "\u0080"), ("c1-9f", "\u009f"), ("bidi-rlo", "\u202e")):
        pi = c.inputs(lr_posix)
        pi["manager_home"] = "/opt/curator" + ch
        c.add(
            f"posix-ctrl-bidi-{slug}-refused",
            f"D12-09: POSIX launcher_render manager_home refuses control or bidi character {slug}",
            pi,
            like=lr_posix,
            error="TREE_UNSAFE",
        )
    # _has_build_env_control_chars boundary \x7f / \x9f (on optional GOOS so required GOPROXY stays valid)
    bgo_base = "build-go-admit-audited-vendor-xsys-asm-g12-c01"
    for slug, ch in (("del-7f", "\x7f"), ("c1-80", "\u0080"), ("c1-9f", "\u009f")):
        bi = c.inputs(bgo_base)
        bi["build_env"] = {**bi["build_env"], "GOOS": "linux" + ch}
        c.add(
            f"build-go-env-{slug}-refused",
            f"D12-09: build_go refuses {slug} in optional build_env value",
            bi,
            like=bgo_base,
            error="ARTIFACT_POLICY_DENIED",
        )
    # _is_valid_mcp_package_ref space boundary on BOTH curator-skillfile/2 and curator-lock/2
    sf_ok_inp = {
        "enabled_modules": ["core", "mcp-v1"],
        "doc": {
            "type": "curator-skillfile/2",
            "sources": {},
            "skills": [],
            "mcp": [
                {
                    "name": "m1",
                    "auth": {"mode": "none"},
                    "exposure_class": "read_only",
                    "server": {"kind": "package", "runtime_pin": "uv_wheel", "package_ref": "pkg@1.0.0"},
                }
            ],
        },
    }
    sf_ctrl = c.add(
        "skillfile-mcp-pkg-valid-admit",
        "D12-09: Skillfile MCP package_ref without whitespace admits",
        sf_ok_inp,
        runner="wire_validate",
        module="mcp-v1",
        rules=["PR-MCPV-003"],
    )
    sf_bad_inp = copy.deepcopy(sf_ok_inp)
    sf_bad_inp["doc"]["mcp"][0]["server"]["package_ref"] = "pkg 1.0.0"
    c.add(
        "skillfile-mcp-pkg-space-refused",
        "D12-09: Skillfile MCP package_ref with space refuses WIRE_MEMBER",
        sf_bad_inp,
        like=sf_ctrl,
        error="WIRE_MEMBER",
    )
    lk_base = "sec-d7-wire-lock-mcp-endpoint-omits-tree-digest-admit"
    lk_bad = c.inputs(lk_base)
    lk_bad["doc"]["entries"][0]["mcp_pin"] = {
        "server_kind": "package",
        "runtime_pin": "uv_wheel",
        "package_ref": "pkg 1.0.0",
    }
    lk_bad["doc"] = _with_lock_digest(lk_bad["doc"])
    c.add(
        "lock-mcp-pkg-space-refused",
        "D12-09: curator-lock/2 mcp_pin package_ref with space refuses WIRE_MEMBER",
        lk_bad,
        like=lk_base,
        error="WIRE_MEMBER",
    )
    # _ascii_upper 'a'/'z' boundary via gateway_and_passthrough caller_override_env
    gw_pass_ok = c.add(
        "ascii-upper-boundary-admit",
        "D12-09: ASCII upper conversion handles boundary letters a and z cleanly",
        {
            "op": "gateway_and_passthrough",
            "network_route": "gateway",
            "route_qualified": True,
            "witness_present": True,
            "required_env_pairs": ["AZ_REQUIRED=1"],
            "caller_override_env": ["BY_OTHER=1"],
        },
        like="sec-d3-passthrough-arity1-eq-admit",
        out={"route_and_args_admitted": True},
    )
    c.add(
        "ascii-upper-az-collision-refused",
        "D12-09: ASCII case-insensitive override check matches lowercase a and z boundaries",
        {
            "op": "gateway_and_passthrough",
            "network_route": "gateway",
            "route_qualified": True,
            "witness_present": True,
            "required_env_pairs": ["AZ_REQUIRED=1"],
            "caller_override_env": ["az_required=2"],
        },
        like=gw_pass_ok,
        error="NETWORK_ROUTE_CONFLICT",
    )

    # --- 4. SemVer range tokenizer & comparator boundaries (dependency_resolve) ---
    dep_base = "sec-d6-dep-resolve-greedy-and-self-monorepo-admit"

    def _dep_case(rng: str, versions: list[str]) -> dict[str, Any]:
        commits = {}
        tags = {}
        for idx, ver in enumerate(versions, start=1):
            oid = f"{idx:040x}"
            commits[oid] = {"skills/a": {"name": "a", "version": ver, "dependencies": []}}
            tags[f"v{ver}"] = oid
        return {
            "roots": [{"source_id": "git:r1", "dir": "skills/a", "name": "a", "mode": "runtime", "range": rng}],
            "sources": {"git:r1": {"commits": commits, "tags": tags}},
        }

    # Range control character boundaries (\x1f, \x7f, \x9f)
    for slug, ch in (("1f", "\x1f"), ("7f", "\x7f"), ("9f", "\u009f")):
        c.add(
            f"semver-range-ctrl-{slug}-refused",
            f"D12-09: SemVer range tokenizer refuses control char {slug}",
            _dep_case("^1.0.0" + ch, ["1.0.0"]),
            like=dep_base,
            error="MANIFEST_INVALID",
        )
    # Exact comparator boundaries
    for slug, rng, versions, want_ver in (
        ("lt-pre-exact", "<1.0.0-beta.2", ["1.0.0-beta.1", "1.0.0-beta.2"], "1.0.0-beta.1"),
        ("lte-partial-1", "<=1", ["1.9.9", "2.0.0"], "1.9.9"),
        ("gt-exact", ">1.0.0", ["1.0.0", "1.0.1"], "1.0.1"),
        ("caret-001", "^0.0.1", ["0.0.1", "0.0.2"], "0.0.1"),
        ("caret-00-partial", "^0.0", ["0.0.5", "0.1.0"], "0.0.5"),
        ("bare-1-lower", "1", ["0.9.9", "1.0.0"], "1.0.0"),
        ("bare-12-lower", "1.2", ["1.1.9", "1.2.0"], "1.2.0"),
    ):
        oid = f"{versions.index(want_ver) + 1:040x}"
        c.add(
            f"semver-cmp-{slug}-admit",
            f"D12-09: SemVer comparator boundary {rng} selects {want_ver}",
            _dep_case(rng, versions),
            like=dep_base,
            out={
                "entries": [
                    {
                        "commit": oid,
                        "dir": "skills/a",
                        "kind": "skill",
                        "mode": "runtime",
                        "name": "a",
                        "requirers": [],
                        "source_id": "git:r1",
                        "version": want_ver,
                    }
                ]
            },
        )
    # Boundary non-matches for >1.0.0 (only 1.0.0) and <1.0.0-beta.2 (only 1.0.0-beta.2)
    c.add(
        "semver-cmp-gt-equal-refused",
        "D12-09: SemVer comparator >1.0.0 excludes exact 1.0.0",
        _dep_case(">1.0.0", ["1.0.0"]),
        like=dep_base,
        error="SCOPE_RESOLUTION_CONFLICT",
        out={"reason": "no_matching_version", "requirers": ["root"], "resource": "a"},
    )
    c.add(
        "semver-cmp-lt-pre-equal-refused",
        "D12-09: SemVer comparator <1.0.0-beta.2 excludes exact 1.0.0-beta.2",
        _dep_case("<1.0.0-beta.2", ["1.0.0-beta.2"]),
        like=dep_base,
        error="SCOPE_RESOLUTION_CONFLICT",
        out={"reason": "no_matching_version", "requirers": ["root"], "resource": "a"},
    )

    # --- 5. run_policy_eval boundaries ---
    pe_base = "sec-d4-policy-compose-knobs-superset-only-admit"
    c.add(
        "pe-int-knob-max-admit",
        "D12-09: Integer knob store.verify_level admits exact max=4 and equal ascending value",
        {"op": "compose_knobs", "address": ["store", "verify_level"], "higher": 4, "lower": 4, "lower_is_cli": True},
        like=pe_base,
        out={"effective": 4, "overridden": False},
    )
    c.add(
        "pe-int-knob-min-admit",
        "D12-09: Integer knob store.verify_level admits exact min=1",
        {"op": "compose_knobs", "address": ["store", "verify_level"], "higher": 1, "lower": 1, "lower_is_cli": False},
        like=pe_base,
        out={"effective": 1, "overridden": False},
    )
    c.add(
        "pe-false-wins-true-to-false-admit",
        "D12-09: false_wins knob admits narrowing from higher=true to lower=false",
        {"op": "compose_knobs", "address": ["network", "allow_local_models"], "higher": True, "lower": False, "lower_is_cli": True},
        like=pe_base,
        out={"effective": False, "overridden": False},
    )
    rb_base = "sec-b11-checkpoint-growth-same-revocation-seq-admit"
    rb_eq_up = {
        "op": "revocation_rollback",
        "witness_signed": True,
        "persisted_checkpoint_seq": 10,
        "observed_checkpoint_seq": 11,
        "persisted_tree_size": 10,
        "observed_tree_size": 10,
        "persisted_revocation_seq": 4,
        "observed_revocation_seq": 4,
    }
    c.add(
        "pe-rb-ckpt-up-same-ts-closes",
        "D12-09: revocation_rollback detects Axis 3 equivocation when o_ckpt > p_ckpt and o_ts == p_ts",
        rb_eq_up,
        like=rb_base,
        error="TRUST_LOG_COMPROMISED",
    )
    c.cases[-1]["expected"]["verdict"] = "close"
    rb_eq_dn = {**rb_eq_up, "persisted_checkpoint_seq": 11, "observed_checkpoint_seq": 10}
    c.add(
        "pe-rb-ckpt-dn-same-ts-closes",
        "D12-09: revocation_rollback detects Axis 3 equivocation when o_ckpt < p_ckpt and o_ts == p_ts",
        rb_eq_dn,
        like=rb_base,
        error="TRUST_LOG_COMPROMISED",
    )
    c.cases[-1]["expected"]["verdict"] = "close"

    # --- 6. run_home_launch_gate boundaries ---
    hl_base = "sec-d5-lease-bounded-ttl-admit"
    for slug, extra in (
        ("empty-prev-digest", {"previous_request_digest": "", "request_digest": "", "existing_lease_launch_id": "lid-1", "launch_id": "lid-1"}),
        ("empty-launch-id", {"previous_request_digest": "sha256:" + "a" * 64, "request_digest": "sha256:" + "a" * 64, "existing_lease_launch_id": "", "launch_id": ""}),
    ):
        c.add(
            f"hl-spawn-retry-{slug}-refused",
            f"D12-09: Lost-spawn retry refuses empty identifiers ({slug})",
            {
                "op": "lease_and_exec",
                "existing_lease_phase": "start_requested",
                "spawn_retry_exact_match": True,
                "host_admin_authenticated": True,
                **extra,
            },
            like=hl_base,
            error="LEASE_RECONCILE_REQUIRED",
        )
    max_u53 = 9007199254740991
    c.add(
        "hl-consumed-max-u53-admit",
        "D12-09: ConsumedLaunches entry admits issued_at_unix == MAX_UINT53",
        {
            "op": "lease_and_exec",
            "now_utc": max_u53,
            "pruned_before_unix": max_u53 - 10,
            "issued_at_unix": max_u53,
            "expires_at_unix": max_u53,
            "consumed_entries": [{"launch_id": "old-1", "issued_at_unix": max_u53}],
            "launch_id": "new-1",
            "fencing_token": max_u53,
        },
        like=hl_base,
        out={"fencing_token": max_u53, "transition": "start_requested"},
    )

    # --- 7. run_cli_contract_gate boundaries ---
    cl_base = "sec-d5-claims-derive-and-shared-shared-admit"
    u128_max = str((1 << 128) - 1)
    u128_over = str(1 << 128)
    cl_max = c.inputs(cl_base)
    cl_max["incoming"]["fencing_token"] = max_u53
    cl_max["incoming"]["workspace_file_id"]["volume_id"] = u128_max
    cl_max["existing_claims"][0]["workspace_file_id"]["volume_id"] = u128_max
    c.add(
        "cli-claims-u53-u128-max-admit",
        "D12-09: claims_check admits fencing_token == MAX_UINT53 and volume_id == 2^128-1",
        cl_max,
        like=cl_base,
        out={"conflict": False, "sorted_keys": [f"file_id:linux:{u128_max}:881234", f"file_id:linux:{u128_max}:881234"]},
    )
    cl_cr_over = {
        "op": "claims_check",
        "action": "check_conflict",
        "existing_claims": [],
        "incoming": {
            "key_kind": "parent_leaf",
            "mode": "exclusive",
            "parent_dir_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "100"},
            "leaf_hex": "aa" * 32,
            "created_root_key": f"file_id:linux:2049:{u128_over}",
        },
    }
    c.add(
        "cli-claims-created-root-u128-over-refused",
        "D12-09: claims_check refuses created_root_key file_id == 2^128",
        cl_cr_over,
        like=cl_base,
        error="WIRE_MEMBER",
    )
    rk_base = "sec-d5-claims-rekey-parent-leaf-atomic-admit"
    rk_over = c.inputs(rk_base)
    rk_over["parent_leaf_key"] = f"parent_leaf:linux:2049:{u128_over}:deadbeef01234567"
    c.add(
        "cli-rekey-parent-u128-over-refused",
        "D12-09: rekey_parent_leaf refuses parent_leaf_key file_id == 2^128",
        rk_over,
        like=rk_base,
        error="WIRE_MEMBER",
    )
    c.add(
        "cli-resolve-target-2char-drive-admit",
        "D12-09: resolve_run_target classifies exact 2-char Windows drive 'C:' as path syntax",
        {"op": "project_and_resume_parse", "action": "resolve_run_target", "target": "C:"},
        like="sec-d5-cli-path-slash-target-admit",
        out={"path": "C:", "resolution_kind": "path"},
    )

    # --- 8. _v1_derive_module_id boundaries ('a', 'z', '0', '9') ---
    v1_base = "sec-d4-v1-translate-agent-context-bom-and-self-golden"
    c.add(
        "v1-derive-module-id-az09-admit",
        "D12-09: v1_translate module ID derivation preserves boundary characters a, z, 0, 9",
        {
            "enabled_modules": ["core", "v1-compat-v1"],
            "legacy_kind": "agent-context",
            "raw_doc": {
                "schema_version": 2,
                "name": "ctx",
                "modules": [{"path": "docs/a_z09.md"}],
            },
        },
        like=v1_base,
    )


def _d12_09_second_wave(c: _Cases) -> None:
    """D12-09: Second targeted wave of PQC SSHSIG, boundary, logic, and boolop witnesses."""
    # --- A. Real-signed ssh-ed25519 Git tag cases for parse_sshsig_armor & extract_git_armored_sshsig ---
    seed = b"\x42" * 32
    pk_ed = pqc.ed25519_pubkey_from_seed(seed)

    def _sign_git_tag(unsigned_tag: str, *, unwrap_one_line: bool = False) -> tuple[str, str]:
        m_bytes = unsigned_tag.encode("utf-8")
        p_sha512 = hashlib.sha512(m_bytes).digest()
        pre = pqc.sshsig_ed25519_preimage_from_sha512("git", p_sha512)
        sig = pqc.ed25519_sign_strict(seed, pre)
        armor = pqc.build_git_sshsig_armor("ssh-ed25519", pk_ed, sig, namespace="git")
        if unwrap_one_line:
            lines = armor.rstrip("\n").split("\n")
            armor = f"{lines[0]}\n{''.join(lines[1:-1])}\n{lines[-1]}\n"
        return unsigned_tag + armor, p_sha512.hex()

    tag_base = "sec-d8-git-sshsig-tag-ssh-ed25519-admit-warns"
    valid_hdr = (
        "object 0123456789abcdef0123456789abcdef01234567\n"
        "type commit\n"
        "tag v2.0.0-d12\n"
        "tagger Curator Spec <spec@curator.example> 1767225600 +0000\n\n"
        "single line armor\n"
    )
    one_line_obj, one_line_sha = _sign_git_tag(valid_hdr, unwrap_one_line=True)
    one_line_ok = c.add(
        "pqc-sshsig-tag-3line-armor-admit",
        "D12-09: Valid Git SSHSIG tag with 1-line base64 body (3 armor lines total) admits",
        {
            "alg": "ssh-ed25519",
            "min_suite": "transitional",
            "enabled_modules": ["core", "legacy-ecc-v1"],
            "domain_prefix": "git",
            "git_object_kind": "tag",
            "git_object_utf8": one_line_obj,
            "anchor_pubkey": pk_ed.hex(),
        },
        like=tag_base,
        out={
            "alg": "ssh-ed25519",
            "git_object_kind": "tag",
            "payload_sha512_hex": one_line_sha,
            "suite_tier": "transitional",
            "warnings": ["CRYPTO_CLASSICAL_LEGACY_WARNING"],
        },
    )
    for slug, bad_hdr in (
        (
            "signed-empty-tag-name",
            "object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag \ntagger Curator <a@b.c> 1 +0000\n\nm\n",
        ),
        (
            "signed-empty-tagger",
            "object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1\ntagger \n\nm\n",
        ),
    ):
        bad_obj, _ = _sign_git_tag(bad_hdr)
        c.add(
            f"pqc-sshsig-{slug}-refused",
            f"D12-09: Cryptographically signed Git tag refuses empty header ({slug})",
            {
                "alg": "ssh-ed25519",
                "min_suite": "transitional",
                "enabled_modules": ["core", "legacy-ecc-v1"],
                "domain_prefix": "git",
                "git_object_kind": "tag",
                "git_object_utf8": bad_obj,
                "anchor_pubkey": pk_ed.hex(),
            },
            like=one_line_ok,
            error="CRYPTO_SIGNATURE_INVALID",
        )

    # --- B. wire_validate max_ingress_bytes == 1 (L1962 boundary + boolop) ---
    c.add(
        "wv-max-ingress-bytes-1-refused",
        "D12-09: wire_validate accepts max_ingress_bytes == 1 as valid bound and refuses oversize with WIRE_SIZE",
        {"doc": {"type": "curator-skill/2", "name": "s", "version": "1.0.0"}, "max_ingress_bytes": 1},
        like="wire-admit-min-spec-version-exact-200",
        error="WIRE_SIZE",
    )

    # --- C. Hangul SBASE U+AC00 NFC boundary (_u151_decomp_cp L188[0]) & .DS_Store (_is_ignorable_os_file L4922) ---
    dt_base = "tree-admit-exact-file-and-byte-limits"
    c.add(
        "tree-hangul-sbase-admit",
        "D12-09: dir_tree_digest handles exact Hangul SBASE U+AC00 cleanly",
        {"alg": "sha256", "entries": [{"path": "\uac00.txt", "content": "x"}]},
        like=dt_base,
    )
    c.add(
        "tree-ignore-ds-store-admit",
        "D12-09: dir_tree_digest ignores .DS_Store from ignorable-os-files registry",
        {"alg": "sha256", "entries": [{"path": "a.txt", "content": "x"}, {"path": ".DS_Store", "content": "junk"}]},
        like=dt_base,
    )

    # --- D. git_resolve_and_delta tag space 0x20 (L7298) ---
    gr_base = "sec-med06-semver-prerelease-numeric-ordering"
    gr_sp = c.inputs(gr_base)
    gr_sp["constraint"] = {"tag": "v1.0 0"}
    gr_sp["repo_tags"] = {"v1.0 0": "a" * 40}
    c.add(
        "git-resolve-tag-space-refused",
        "D12-09: git_resolve_and_delta refuses tag name containing ASCII space 0x20",
        gr_sp,
        like=gr_base,
        error="MANIFEST_INVALID",
    )

    # --- E. SemVer comparator logic & boolop (^1, ^0.1.0, prerelease mismatch) ---
    dep_base = "sec-d6-dep-resolve-greedy-and-self-monorepo-admit"

    def _dep_one(rng: str, versions: list[str]) -> dict[str, Any]:
        commits = {f"{i:040x}": {"skills/a": {"name": "a", "version": v, "dependencies": []}} for i, v in enumerate(versions, 1)}
        tags = {f"v{v}": f"{i:040x}" for i, v in enumerate(versions, 1)}
        return {
            "roots": [{"source_id": "git:r1", "dir": "skills/a", "name": "a", "mode": "runtime", "range": rng}],
            "sources": {"git:r1": {"commits": commits, "tags": tags}},
        }

    for slug, rng, vers, want in (
        ("caret-1-partial", "^1", ["1.2.3", "2.0.0"], "1.2.3"),
        ("caret-010-minor", "^0.1.0", ["0.1.5", "0.2.0"], "0.1.5"),
    ):
        c.add(
            f"semver-{slug}-admit",
            f"D12-09: SemVer comparator {rng} selects {want}",
            _dep_one(rng, vers),
            like=dep_base,
            out={
                "entries": [
                    {
                        "commit": f"{vers.index(want) + 1:040x}",
                        "dir": "skills/a",
                        "kind": "skill",
                        "mode": "runtime",
                        "name": "a",
                        "requirers": [],
                        "source_id": "git:r1",
                        "version": want,
                    }
                ]
            },
        )
    c.add(
        "semver-prerelease-tuple-mismatch-refused",
        "D12-09: Compound prerelease comparator refuses prerelease on different major.minor.patch tuple",
        _dep_one(">=1.0.0-alpha.1 <2.0.0", ["1.0.1-alpha.1"]),
        like=dep_base,
        error="SCOPE_RESOLUTION_CONFLICT",
        out={"reason": "no_matching_version", "requirers": ["root"], "resource": "a"},
    )

    # --- F. Public IPv6 SSRF admit (_is_ssrf_blocked_ip L6834) ---
    hr_base = "http-redirect-admit-exact-9-hops-boundary"
    c.add(
        "http-public-ipv6-admit",
        "D12-09: Public global-unicast IPv6 destination admits through SSRF filter",
        {"initial_url": "https://[2606:4700:4700::1111]/pkg", "hops": []},
        like=hr_base,
        out={"final_credentials_sent": True, "hop_credentials_sent": []},
    )

    # --- G. verdict_compose read_only pending_readonly vs pending_close (L8720) ---
    vc_base = "sec-d6-verdict-compose-admit-only"
    c.add(
        "vc-readonly-pending-readonly-refused",
        "D12-09: verdict_compose emits pending_readonly obligation status when read_only=true",
        {"checks": [{"verdict": "close", "refusal_code": "TRUST_LOG_COMPROMISED"}], "read_only": True},
        like=vc_base,
        error="TRUST_LOG_COMPROMISED",
        out={"obligation_status": "pending_readonly", "obligations_count": 1, "secondary_refusal_code": None},
    )
    c.cases[-1]["expected"]["verdict"] = "pending_close"
    c.add(
        "vc-writable-pending-close-refused",
        "D12-09: verdict_compose emits pending_close obligation status when read_only=false and not committed",
        {"checks": [{"verdict": "pending_close", "refusal_code": "TRUST_LOG_COMPROMISED"}], "read_only": False},
        like=vc_base,
        error="TRUST_LOG_COMPROMISED",
        out={"obligation_status": "pending_close", "obligations_count": 1, "secondary_refusal_code": None},
    )
    c.cases[-1]["expected"]["verdict"] = "pending_close"

    # --- H. policy_eval: all-4 crypto families, system_policy_layer defaults, revocation_rollback partial fields ---
    pe_base = "sec-d4-policy-compose-knobs-superset-only-admit"
    c.add(
        "pe-all4-crypto-families-admit",
        "D12-09: compose_knobs admits exact full set of all 4 VALID_CRYPTO_FAMILIES",
        {
            "op": "compose_knobs",
            "address": ["crypto", "allowed_crypto_families"],
            "higher": ["lattice", "hash", "hybrid", "classical"],
            "lower": ["lattice", "hash", "hybrid", "classical"],
            "lower_is_cli": False,
        },
        like=pe_base,
        out={"effective": ["classical", "hash", "hybrid", "lattice"], "overridden": False},
    )
    spl_base = "sec-crit04-policy-unconditional-monotone-machine-overridden"
    c.add(
        "pe-spl-standard-native-bypass-admit",
        "D12-09: system_policy_layer standard posture with native mapping admits bypass without qualification",
        {
            "op": "system_policy_layer",
            "system_posture": "standard",
            "permissions_mapping": "native",
            "machine_permissions_level": "bypass",
        },
        like=spl_base,
        out={"effective_permissions_level": "bypass", "origin": "machine", "overridden_layers": []},
    )
    c.add(
        "pe-spl-hardened-strict-gateway-admit",
        "D12-09: system_policy_layer hardened posture defaults route=gateway and admits strict network policy",
        {
            "op": "system_policy_layer",
            "system_posture": "hardened",
            "network_policy": "strict",
        },
        like=spl_base,
        out={"effective_permissions_level": "prompt", "origin": "builtin", "overridden_layers": []},
    )
    rb_base = "sec-b11-checkpoint-growth-same-revocation-seq-admit"
    c.add(
        "pe-rb-partial-ts-croot-den-admit",
        "D12-09: revocation_rollback with only persisted tree_size/roots set (observed omitted) admits cleanly",
        {
            "op": "revocation_rollback",
            "witness_signed": True,
            "persisted_checkpoint_seq": 10,
            "observed_checkpoint_seq": 11,
            "persisted_revocation_seq": 4,
            "observed_revocation_seq": 5,
            "persisted_tree_size": 10,
            "persisted_checkpoints_root": "aa" * 32,
            "persisted_denials_root": "bb" * 32,
            "persisted_batch_root": "cc" * 32,
        },
        like=rb_base,
        out={"new_checkpoint_seq": 11, "new_hwm_seq": 5},
    )

    # --- I. _ascii_star_glob_match zero-width * boundary (L9257), projection double <available_skills> (L9558/9589/9640), journal dup lock_keys (L10677) ---
    c.add(
        "glob-zero-width-star-admit",
        "D12-09: ASCII star glob matching admits exact zero-width star match MYAPP_END against MYAPP_*END",
        {
            "op": "compose_knobs",
            "address": ["env", "integration_allowlist"],
            "higher": ["MYAPP_*END"],
            "lower": ["MYAPP_END"],
            "lower_is_cli": True,
        },
        like=pe_base,
        out={"effective": ["MYAPP_END"], "overridden": False},
    )
    pp_base = "sec-d9-w2-wire-projection-xml-escaped-all5-admit"
    pp_dup = c.inputs(pp_base)
    pp_dup["doc"]["writes"][0]["content_utf8"] = "<available_skills></available_skills><available_skills></available_skills>"
    c.add(
        "proj-double-avail-skills-refused",
        "D12-09: Projection XML validator refuses two <available_skills> blocks",
        pp_dup,
        like=pp_base,
        error="WIRE_MEMBER",
    )
    jr_base = "sec-d3p2-schema-store-meta-and-journal-multi-lock-admit"
    jr_dup = c.inputs(jr_base)
    jr_dup["doc"]["lock_keys"] = ["store.lock", "store.lock"]
    c.add(
        "journal-dup-lock-keys-refused",
        "D12-09: curator-journal/2 refuses duplicate lock_keys",
        jr_dup,
        like=jr_base,
        error="WIRE_MEMBER",
    )

    # --- J. _descriptor_paths_valid bad tool SafeName (L9344, L9347) & URL underscore authority (_check_url_ssrf_w3 L9440) ---
    d_gw = c.inputs("d11-descriptor-generation-wheel")
    d_gw["doc"]["fixed_argv"][-1] = "${GEN_DIR}\\tool-libs\\BAD_TOOL\\entrypoint.py"
    c.add(
        "desc-gen-wheel-bad-tool-name-refused",
        "D12-09: generation_wheel descriptor refuses non-SafeName tool segment",
        d_gw,
        like="d11-descriptor-generation-wheel",
        error="WIRE_MEMBER",
    )
    d_pw = c.inputs("d11-descriptor-project-bin-wheel")
    d_pw["doc"]["fixed_argv"][-1] = d_pw["doc"]["fixed_argv"][-1].replace("\\tool-libs\\", "\\tool-libs\\BAD_TOOL\\").replace("\\entrypoint.py", "\\entrypoint.py")
    segs = d_pw["doc"]["fixed_argv"][-1].split("\\")
    tl_i = segs.index("tool-libs")
    segs[tl_i + 1] = "BAD_TOOL"
    d_pw["doc"]["fixed_argv"][-1] = "\\".join(segs[: tl_i + 2] + ["entrypoint.py"])
    c.add(
        "desc-proj-wheel-bad-tool-name-refused",
        "D12-09: project_bin_wheel descriptor refuses non-SafeName tool segment",
        d_pw,
        like="d11-descriptor-project-bin-wheel",
        error="WIRE_MEMBER",
    )
    mf_u = c.inputs("w4b-wire-mf-fetch-admit")
    mf_u["doc"]["payload"]["source"]["url"] = "https://bad_host.corp.example/m.gguf"
    mf_u["doc"] = _request(mf_u["doc"])
    c.add(
        "url-underscore-authority-refused",
        "D12-09: Wire HTTPS URL SSRF validation refuses underscore in URL authority",
        mf_u,
        like="w4b-wire-mf-fetch-admit",
        error="WIRE_MEMBER",
    )

    # --- K. run_cli_contract_gate claims_check & rekey_parent_leaf exact boundaries (L12019, L12022, L12157, L12262, L12299, L12185/L12211/L12228-L12247) ---
    cl_base = "sec-d5-claims-derive-and-shared-shared-admit"
    u128_over = str(1 << 128)
    max_u53 = 9007199254740991
    cl_vover = c.inputs(cl_base)
    cl_vover["incoming"]["workspace_file_id"]["volume_id"] = u128_over
    c.add(
        "cli-claims-vol-u128-over-refused",
        "D12-09: claims_check refuses volume_id == 2^128",
        cl_vover,
        like=cl_base,
        error="WIRE_MEMBER",
    )
    # Non-conflicting existing parent_leaf + file_id (tests L12228/12229/12232/12246/12247!)
    cl_pair = {
        "op": "claims_check",
        "action": "check_conflict",
        "existing_claims": [
            {
                "key_kind": "parent_leaf",
                "mode": "exclusive",
                "lease_id": "a" * 32,
                "fencing_token": 1,
                "parent_dir_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "100"},
                "leaf_hex": "aa" * 32,
                "created_root_key": "file_id:linux:2049:501",
            },
            {
                "key_kind": "file_id",
                "mode": "exclusive",
                "lease_id": "b" * 32,
                "fencing_token": 1,
                "workspace_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "502"},
            },
        ],
        "incoming": {
            "key_kind": "file_id",
            "mode": "exclusive",
            "lease_id": "c" * 32,
            "fencing_token": 1,
            "workspace_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "503"},
        },
    }
    c.add(
        "cli-claims-disjoint-parent-and-file-admit",
        "D12-09: claims_check admits disjoint exclusive parent_leaf and file_id claims",
        cl_pair,
        like=cl_base,
        out={
            "conflict": False,
            "sorted_keys": [
                "file_id:linux:2049:502",
                "file_id:linux:2049:503",
                f"parent_leaf:linux:2049:100:{'aa'*32}",
            ],
            "sorted_lease_ids": ["b" * 32, "c" * 32, "a" * 32],
        },
    )
    rk_base = "sec-d5-claims-rekey-parent-leaf-atomic-admit"
    rk_u53 = c.inputs(rk_base)
    rk_u53["fencing_token"] = max_u53
    rk_u53["existing_claims"][0]["fencing_token"] = max_u53
    c.add(
        "cli-rekey-max-u53-fencing-admit",
        "D12-09: rekey_parent_leaf admits existing claim fencing_token == MAX_UINT53",
        rk_u53,
        like=rk_base,
        out={"rekeyed_key": "file_id:linux:2049:881234", "sorted_keys": ["file_id:linux:2049:881234"]},
    )
    rk_vover = c.inputs(rk_base)
    rk_vover["parent_leaf_key"] = f"parent_leaf:linux:{u128_over}:881000:deadbeef01234567"
    c.add(
        "cli-rekey-parent-vol-u128-over-refused",
        "D12-09: rekey_parent_leaf refuses parent_leaf_key volume_id == 2^128",
        rk_vover,
        like=rk_base,
        error="WIRE_MEMBER",
    )

    # --- L. Go //go:embed _go_path_match_segment & _go_embed_seg_matches_dotgit + 0-byte file + space in replace/embed ---
    bgo_base = "build-go-admit-audited-vendor-xsys-asm-g12-c01"
    bgo_zero = c.inputs(bgo_base)
    bgo_zero["scan_files"] = [*bgo_zero["scan_files"], {"path": "empty.txt", "sha256": _sha(b""), "size": 0}]
    c.add(
        "bgo-zero-byte-file-admit",
        "D12-09: build_go admits 0-byte source file cleanly",
        bgo_zero,
        like=bgo_base,
    )
    bgo_embed_ok = c.inputs(bgo_base)
    bgo_embed_ok["go_embeds"] = ["assets/[a-z]*.txt"]
    c.add(
        "bgo-embed-charclass-safe-admit",
        "D12-09: build_go admits safe character-class //go:embed pattern",
        bgo_embed_ok,
        like=bgo_base,
    )
    for slug, emb_list, err in (
        ("space", ["assets/a b.txt"], "SCOPE_SOURCE_INVALID"),
        ("trailing-bs", ["assets/foo\\"], "SCOPE_SOURCE_INVALID"),
        ("empty-bracket", ["assets/[]"], "SCOPE_SOURCE_INVALID"),
        ("unclosed-bs", ["assets/[\\"], "SCOPE_SOURCE_INVALID"),
        ("unclosed-range-bs", ["assets/[a-\\"], "SCOPE_SOURCE_INVALID"),
        ("unclosed-range-end", ["assets/[a-z"], "SCOPE_SOURCE_INVALID"),
        ("upper-dotgit", [".GIT"], "SCOPE_SOURCE_INVALID"),
    ):
        be = c.inputs(bgo_base)
        be["go_embeds"] = emb_list
        c.add(
            f"bgo-embed-{slug}-refused",
            f"D12-09: build_go refuses malformed or .git //go:embed ({slug})",
            be,
            like=bgo_base,
            error=err,
        )
    bgo_rep_sp = c.inputs(bgo_base)
    bgo_rep_sp["go_mod_replaces"] = ["local/a b"]
    c.add(
        "bgo-replace-space-refused",
        "D12-09: build_go refuses space (0x20) in go_mod_replaces",
        bgo_rep_sp,
        like=bgo_base,
        error="SCOPE_SOURCE_INVALID",
    )

    # --- M. OSC frame CAN/SUB + BOM (L14028, L14044), model_fetcher custom with/without target_url (L14291) ---
    osc_base = "osc-7501-admit-exact-4096-byte-boundary"
    c.add(
        "osc-7501-can-abort-refused",
        "D12-09: osc_frame refuses ASCII CAN (0x18) VT500 abort byte",
        {"op": "osc_frame", "osc_kind": "7501", "frame": "\x1b]7501;e30=\x18\x07"},
        like=osc_base,
        error="OSC_FRAME_INVALID",
    )
    bom_b64 = base64.b64encode(b"\xef\xbb\xbf{}").decode("ascii")
    c.add(
        "osc-7501-utf8-bom-refused",
        "D12-09: osc_frame refuses valid base64 payload beginning with UTF-8 BOM",
        {"op": "osc_frame", "osc_kind": "7501", "frame": f"\x1b]7501;{bom_b64}\x07"},
        like=osc_base,
        error="OSC_FRAME_INVALID",
    )
    c.add(
        "mf-runtime-custom-with-url-admit",
        "D12-09: Runtime model_fetcher custom fetcher with valid target_url admits",
        {
            **c.inputs("d11-model-trusted-extension"),
            "target_url": "https://models.corp.example/m.gguf",
            "allowed_model_hosts": ["models.corp.example"],
        },
        like="d11-model-trusted-extension",
        out={"fetcher_admitted": True},
    )
    c.add(
        "mf-runtime-custom-bad-url-refused",
        "D12-09: Runtime model_fetcher custom fetcher with disallowed target_url refuses TRANSPORT_ENDPOINT_DENIED",
        {
            **c.inputs("d11-model-trusted-extension"),
            "target_url": "https://evil.example/m.gguf",
            "allowed_model_hosts": ["models.corp.example"],
        },
        like="d11-model-trusted-extension",
        error="TRANSPORT_ENDPOINT_DENIED",
    )

    # --- N. smt256_verify checkpoint_revocation_state_seq == 0 (L14649) & cred_role != notary (L14721) ---
    smt_abs = "registry-smt256-absent-admits"
    s0 = c.inputs(smt_abs)
    s0["checkpoint_revocation_state_seq"] = 0
    c.add(
        "smt256-ckpt-rev-seq-zero-admit",
        "D12-09: smt256_verify admits checkpoint_revocation_state_seq == 0",
        s0,
        like=smt_abs,
    )
    smt_act = "sec-d5-smt256-revoked-notary-act-disqualifies-without-bricking-artifact"
    cred_dk = "cred:" + "77" * 32 + "|*"
    sr_addr = "88" * 32
    k_bytes = hashlib.sha256(cred_dk.encode("utf-8")).digest()
    leaf = pqc.h_tag("seallink-smt-leaf/1", k_bytes + bytes.fromhex(sr_addr))
    cur = leaf
    empty = pqc.h_tag("seallink-smt-empty/1", b"")
    for depth in range(255, -1, -1):
        bit = (k_bytes[depth >> 3] >> (7 - (depth & 7))) & 1
        cur = pqc.h_tag("seallink-smt-node/1", (empty + cur) if bit else (cur + empty))
        empty = pqc.h_tag("seallink-smt-node/1", empty + empty)
    cred_root = cur.hex()
    c.add(
        "smt256-revoked-issuer-cred-closes",
        "D12-09: smt256_verify revokes cred: denial key with cred_role=release_issuer as closing TRUST_REVOKED_PERMANENT",
        {
            "op": "smt256_verify",
            "denial_key": cred_dk,
            "state": "included",
            "state_record_kind": "revocation",
            "state_record_content_addr": sr_addr,
            "state_seq": 1,
            "cred_role": "release_issuer",
            "bitmap_hex": "00" * 32,
            "siblings": [],
            "expected_denials_root": cred_root,
        },
        like=smt_act,
        error="TRUST_REVOKED_PERMANENT",
    )
    c.cases[-1]["expected"]["verdict"] = "close"

    # --- O. v1_translate typed build dep with type=='build' (L4228) & target='.' ---
    v1_sk = "sec-d7-v1-translate-agent-skill-schema8-go-repo-golden"
    c.add(
        "v1-go-repo-typed-build-dot-admit",
        "D12-09: v1_translate go-repository-v1 typed build entry with target='.' falls back to repositories/<repo_key>",
        {
            "enabled_modules": ["core", "v1-compat-v1", "build-go-v1"],
            "legacy_kind": "agent-skill",
            "raw_doc": {
                "schema_version": 8,
                "name": "s",
                "version": "1.0.0",
                "build_repositories": {"r1": {"url": "https://github.com/org/r1.git", "tag": "v1.0.0"}},
                "dependencies": {
                    "builds": [
                        {"type": "build", "driver": "go-repository-v1", "command": "mybin", "repository": "r1", "target": "."}
                    ]
                },
            },
        },
        like=v1_sk,
        module="v1-compat-v1",
    )


def _d12_09_third_wave(c: _Cases) -> None:
    """D12-09: Third targeted wave of high-yield boundary, logic, and boolop witnesses."""
    dt_base = "tree-admit-exact-file-and-byte-limits"
    # 1. _validate_rel_path_segments leading slash only (L4880)
    c.add(
        "tree-leading-slash-refused",
        "D12-09: dir_tree_digest refuses leading slash path",
        {"alg": "sha256", "entries": [{"path": "/a.txt", "content": "x"}]},
        like=dt_base,
        error="TREE_UNSAFE",
    )
    # 2. _ascii_star_glob_match exact zero-width star (L9257) via env_secret_vars AWS_ vs AWS_*
    c.add(
        "env-secret-aws-exact-prefix-refused",
        "D12-09: ASCII star glob matching refuses exact zero-width prefix match AWS_ against AWS_*",
        {
            "op": "gateway_and_passthrough",
            "env_secret_vars": ["AWS_"],
            "allowlisted_env_secret_vars": ["AWS_"],
        },
        like="d12-env-secret-custom-allowlisted-admit",
        error="ENV_RESERVED_NAME",
    )
    # 3. _ascii_star_globs_overlap non-overlapping interior wildcard pattern
    cfg_base = "w4b-wire-config-sys-network-knobs-admit"
    cfg_sr_star = c.inputs(cfg_base)
    cfg_sr_star["doc"]["knobs"]["env"] = {"integration_allowlist": ["MYAPP_*_Z"]}
    c.add(
        "cfg-integ-myapp-star-z-admit",
        "D12-09: Integration allowlist wildcard overlap check admits interior wildcard MYAPP_*_Z disjoint from denylist",
        cfg_sr_star,
        like=cfg_base,
    )
    # 5. _validate_projection_xml_escaping L9640 (block write with 0 <available_skills> blocks)
    pp_base = "sec-d9-w2-wire-projection-xml-escaped-all5-admit"
    pp_no_xml = c.inputs(pp_base)
    pp_no_xml["doc"]["writes"][0]["write_class"] = "block"
    pp_no_xml["doc"]["writes"][0]["content_utf8"] = "plain markdown without xml"
    c.add(
        "proj-block-missing-avail-skills-refused",
        "D12-09: Projection block write without <available_skills> refuses WIRE_MEMBER",
        pp_no_xml,
        like=pp_base,
        error="WIRE_MEMBER",
    )
    # 6. run_cli_contract_gate claims_check & rekey_parent_leaf (L12247 x3 logic, L12228 boolop, L12358-62 x3 logic)
    cl_base = "sec-d5-claims-derive-and-shared-shared-admit"
    c.add(
        "cli-claims-inc-parent-hits-ex-file-refused",
        "D12-09: claims_check refuses incoming parent_leaf whose created_root_key collides with existing file_id",
        {
            "op": "claims_check",
            "action": "check_conflict",
            "existing_claims": [
                {
                    "key_kind": "file_id",
                    "mode": "exclusive",
                    "lease_id": "a" * 32,
                    "fencing_token": 1,
                    "workspace_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "501"},
                }
            ],
            "incoming": {
                "key_kind": "parent_leaf",
                "mode": "exclusive",
                "lease_id": "b" * 32,
                "fencing_token": 1,
                "parent_dir_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "100"},
                "leaf_hex": "aa" * 32,
                "created_root_key": "file_id:linux:2049:501",
            },
        },
        like=cl_base,
        error="LEASE_CONFLICT",
    )
    c.add(
        "cli-claims-ex-file-then-parent-collision-refused",
        "D12-09: claims_check refuses existing file_id followed by existing parent_leaf sharing created_root_key",
        {
            "op": "claims_check",
            "action": "check_conflict",
            "existing_claims": [
                {
                    "key_kind": "file_id",
                    "mode": "exclusive",
                    "lease_id": "a" * 32,
                    "fencing_token": 1,
                    "workspace_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "501"},
                },
                {
                    "key_kind": "parent_leaf",
                    "mode": "exclusive",
                    "lease_id": "b" * 32,
                    "fencing_token": 1,
                    "parent_dir_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "100"},
                    "leaf_hex": "aa" * 32,
                    "created_root_key": "file_id:linux:2049:501",
                },
            ],
            "incoming": {
                "key_kind": "file_id",
                "mode": "exclusive",
                "lease_id": "c" * 32,
                "fencing_token": 1,
                "workspace_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "999"},
            },
        },
        like=cl_base,
        error="WIRE_MEMBER",
    )
    rk_base = "sec-d5-claims-rekey-parent-leaf-atomic-admit"
    rk_dup_pp = c.inputs(rk_base)
    rk_dup_pp["existing_claims"] = [
        {
            "key_kind": "parent_leaf",
            "mode": "exclusive",
            "lease_id": "a" * 32,
            "fencing_token": 1,
            "key": "parent_leaf:linux:2049:881000:deadbeef01234567",
            "created_root_key": "file_id:linux:2049:501",
        },
        {
            "key_kind": "parent_leaf",
            "mode": "exclusive",
            "lease_id": "b" * 32,
            "fencing_token": 1,
            "key": "parent_leaf:linux:2049:881000:feedface01234567",
            "created_root_key": "file_id:linux:2049:501",
        },
    ]
    c.add(
        "cli-rekey-dup-existing-parent-created-refused",
        "D12-09: rekey_parent_leaf refuses two existing parent_leaf claims sharing created_root_key",
        rk_dup_pp,
        like=rk_base,
        error="WIRE_MEMBER",
    )
    # 7. revocation_rollback same ckpt/rev with only persisted roots set (kills L9145, L9146, L9148)
    rb_base = "sec-b11-checkpoint-growth-same-revocation-seq-admit"
    c.add(
        "pe-rb-same-seq-partial-roots-admit",
        "D12-09: revocation_rollback with equal ckpt/rev and only persisted roots set admits cleanly",
        {
            "op": "revocation_rollback",
            "witness_signed": True,
            "persisted_checkpoint_seq": 10,
            "observed_checkpoint_seq": 10,
            "persisted_revocation_seq": 4,
            "observed_revocation_seq": 4,
            "persisted_checkpoints_root": "aa" * 32,
            "persisted_denials_root": "bb" * 32,
            "persisted_batch_root": "cc" * 32,
        },
        like=rb_base,
        out={"new_checkpoint_seq": 10, "new_hwm_seq": 4},
    )
    # 8. compose_knobs string knob empty string (kills L8955)
    pe_base = "sec-d4-policy-compose-knobs-superset-only-admit"
    c.add(
        "pe-string-knob-empty-refused",
        "D12-09: compose_knobs rejects empty string for string knob session.default_host",
        {"op": "compose_knobs", "address": ["session", "default_host"], "higher": "local", "lower": "", "lower_is_cli": False},
        like=pe_base,
        error="CONFIG_KNOB_UNKNOWN",
    )
    # 9. repo_cache_key: mixed hex/dec host, pure-ASCII Punycode, query-only URL, 1-char SCP host (L2355, L2377, L2451, L2537)
    rck_ok = c.add(
        "rck-valid-git-admit",
        "D12-09: repo_cache_key admits canonical HTTPS Git URL",
        {"endpoint": "https://git.example/org/repo.git"},
        runner="repo_cache_key",
        rules=["CR-WIRE-005"],
    )
    for slug, bad_url in (
        ("mixed-hex-dec-host", "https://0x7f.1/org/repo"),
        ("ascii-punycode-host", "https://xn--a.example/org/repo"),
        ("query-only-path", "https://git.example/org/repo?x=1"),
        ("scp-1char-host", "git@a:org/repo"),
    ):
        c.add(
            f"rck-{slug}-refused",
            f"D12-09: repo_cache_key refuses {slug}",
            {"endpoint": bad_url},
            like=rck_ok,
            error="SCOPE_SOURCE_INVALID",
        )
    # 10. v1_translate forbidden MCP command-only & stdio kind & unknown command type with entry (L3460, L3466, L4219)
    v1_sk = "sec-d3p2-v1-translate-skill-schema10-golden"
    for slug, raw_doc, err in (
        (
            "mcp-cmd-only",
            {"schema_version": 9, "name": "s", "version": "1.0.0", "dependencies": {"mcp": [{"name": "m1", "command": "node"}]}},
            "MANIFEST_INVALID",
        ),
        (
            "mcp-stdio-kind",
            {"schema_version": 9, "name": "s", "version": "1.0.0", "dependencies": {"mcp": [{"name": "m1", "server": {"kind": "stdio"}}]}},
            "MANIFEST_INVALID",
        ),
        (
            "cmd-unknown-type-with-entry",
            {"schema_version": 10, "name": "s", "version": "1.0.0", "commands": {"mycmd": {"type": "other", "entry": "scripts/a.py", "runtime": "python3"}}},
            "MANIFEST_INVALID",
        ),
    ):
        c.add(
            f"v1-{slug}-refused",
            f"D12-09: v1_translate refuses {slug}",
            {"enabled_modules": ["core", "v1-compat-v1", "mcp-v1", "script-worker-v1"], "legacy_kind": "agent-skill", "raw_doc": raw_doc},
            like=v1_sk,
            module="v1-compat-v1",
            error=err,
        )
    # 11. no_proxy_match: URL @-only, no_proxy *-only, no_proxy leading .. (kills L6786, L7042, L7055)
    np_ok = c.add(
        "noproxy-valid-admit",
        "D12-09: no_proxy_match matches suffix rule cleanly",
        {"target_url": "https://api.corp.example/v1", "no_proxy": ".corp.example"},
        runner="no_proxy_match",
        rules=["CR-WIRE-005"],
        out={"bypass_proxy": True, "matched_rule": ".corp.example"},
    )
    c.add(
        "noproxy-url-userinfo-at-refused",
        "D12-09: no_proxy_match refuses target_url containing @ userinfo",
        {"target_url": "https://user@api.corp.example/v1", "no_proxy": ".corp.example"},
        like=np_ok,
        error="SCOPE_SOURCE_INVALID",
    )
    c.add(
        "noproxy-wildcard-star-refused",
        "D12-09: no_proxy_match refuses wildcard item containing *",
        {"target_url": "https://api.corp.example/v1", "no_proxy": "*.corp.example"},
        like=np_ok,
        error="CONFIG_KNOB_UNKNOWN",
    )
    c.add(
        "noproxy-double-dot-refused",
        "D12-09: no_proxy_match refuses item with double leading dot ..corp.example",
        {"target_url": "https://api.corp.example/v1", "no_proxy": "..corp.example"},
        like=np_ok,
        error="CONFIG_KNOB_UNKNOWN",
    )
    # 13. SemVer range '||' operator refused (kills L7174)
    dep_base = "sec-d6-dep-resolve-greedy-and-self-monorepo-admit"
    c.add(
        "semver-range-or-op-refused",
        "D12-09: SemVer range tokenizer refuses '||' disjunction operator",
        {
            "roots": [{"source_id": "git:r1", "dir": "skills/a", "name": "a", "mode": "runtime", "range": "^1.0.0 || ^2.0.0"}],
            "sources": {"git:r1": {"commits": {"1" * 40: {"skills/a": {"name": "a", "version": "1.0.0", "dependencies": []}}}, "tags": {"v1.0.0": "1" * 40}}},
        },
        like=dep_base,
        error="MANIFEST_INVALID",
    )
    # 14. Windows path hygiene: UNC prefix & exact /tmp (kills L9295, L9300 boolop + logic)
    lr_win = "sec-d7-launcher-project-bin-windows-verbatim-golden"
    for slug, val in (("unc-prefix", "\\\\server\\share\\cur"), ("exact-tmp", "/tmp")):
        li = c.inputs(lr_win)
        li["manager_home"] = val
        c.add(
            f"win-path-{slug}-refused",
            f"D12-09: Windows path hygiene refuses {slug}",
            li,
            like=lr_win,
            error="TREE_UNSAFE",
        )
    # 15. build_go //go:embed dotless i (U+0131 -> simple_upper == '.GIT', casefold != '.git') (kills L12654)
    bgo_base = "build-go-admit-audited-vendor-xsys-asm-g12-c01"
    bgo_di = c.inputs(bgo_base)
    bgo_di["go_embeds"] = [".g\u0131t"]
    c.add(
        "bgo-embed-dotless-i-dotgit-refused",
        "D12-09: build_go //go:embed refuses Turkish dotless-i .g\\u0131t whose simple uppercase is .GIT",
        bgo_di,
        like=bgo_base,
        error="SCOPE_SOURCE_INVALID",
    )
    # 16. Provider non-acquire/non-resolve responses (kills L10204, L10234)
    c.add(
        "ngw-release-resp-admit",
        "D12-09: network-gateway/1 release response admits cleanly without acquire-only checks",
        {
            "enabled_modules": ["core", "network-gateway-v1"],
            "doc": {
                "type": "curator-provider-envelope/2",
                "role": "network-gateway/1",
                "provider_id": "bundled-gw",
                "direction": "response",
                "operation": "release",
                "operation_id": "c" * 32,
                "verdict": "admit",
                "payload": {"released": True, "remaining_holders": 0},
            },
        },
        like="w4b-wire-ngw-acquire-resp-uds-admit",
    )
    c.add(
        "cb-prepare-lease-resp-admit",
        "D12-09: credential-broker/1 prepare-lease response admits cleanly",
        {
            "enabled_modules": ["core"],
            "doc": {
                "type": "curator-provider-envelope/2",
                "role": "credential-broker/1",
                "provider_id": "bundled-cb",
                "direction": "response",
                "operation": "prepare-lease",
                "operation_id": "c" * 32,
                "verdict": "admit",
                "payload": {"channel": "inherited_fd", "handle_or_path": "3"},
            },
        },
        runner="wire_validate",
        rules=["CR-PROV-001"],
    )
    # 17. gateway_and_passthrough provider_argv without binary_path (kills L11623)
    c.add(
        "hl-prov-args-no-bin-admit",
        "D12-09: gateway_and_passthrough admits qualified provider_argv without binary_path",
        {
            "op": "gateway_and_passthrough",
            "provider_argv": ["--permission-mode", "default"],
            "qualified_provider_flags": [{"flag": "--permission-mode", "arity": 1, "value_pattern": "^(default|plan)$"}],
        },
        like="sec-d5-passthrough-qualified-provider-argv-admit",
        out={"route_and_args_admitted": True},
    )


def _d12_09_fourth_wave(c: _Cases) -> None:
    """D12-09: Fourth targeted wave closing remaining boolop/boundary/logic mutants cleanly."""
    # 1. max_ingress_bytes == 0 -> WIRE_MEMBER (kills run_wire_validate:L1962 Or->And)
    c.add(
        "wv-max-ingress-bytes-0-refused",
        "D12-09: wire_validate refuses max_ingress_bytes == 0 with WIRE_MEMBER",
        {"doc": {"type": "curator-skill/2", "name": "s", "version": "1.0.0"}, "max_ingress_bytes": 0},
        like="wire-admit-min-spec-version-exact-200",
        error="WIRE_MEMBER",
    )
    # 2. _validate_ascii_a_label_host L2355 (1.0x7f) & L2377 (xn--a-.example)
    rck_ok = "d12-rck-valid-git-admit"
    c.add(
        "rck-dec-then-hex-host-refused",
        "D12-09: repo_cache_key refuses mixed decimal+hex numeric host 1.0x7f",
        {"endpoint": "https://1.0x7f/org/repo"},
        like=rck_ok,
        error="SCOPE_SOURCE_INVALID",
    )
    c.add(
        "rck-punycode-ascii-decode-refused",
        "D12-09: repo_cache_key refuses xn--a-.example decoding to pure ASCII",
        {"endpoint": "https://xn--a-.example/org/repo"},
        like=rck_ok,
        error="SCOPE_SOURCE_INVALID",
    )
    # 3. _is_valid_artifact_identity L1765 (bool True vs int 1 in fixed_params)
    ati_ok = c.add(
        "ati-fsverity-fixed-params-admit",
        "D12-09: artifact_target_id admits fsverity-sha256 with exact int fixed_params",
        {
            "artifact_identity": {
                "scheme": "fsverity-sha256",
                "digest": "a" * 64,
                "params": {"version": 1, "hash_alg": "sha256", "block_size": 4096, "salt_hex": ""},
            }
        },
        runner="artifact_target_id",
        rules=["CR-WIRE-005"],
    )
    c.add(
        "ati-fsverity-bool-as-int-param-refused",
        "D12-09: artifact_target_id refuses boolean true for integer fixed_params.version == 1",
        {
            "artifact_identity": {
                "scheme": "fsverity-sha256",
                "digest": "a" * 64,
                "params": {"version": True, "hash_alg": "sha256", "block_size": 4096, "salt_hex": ""},
            }
        },
        like=ati_ok,
        error="WIRE_MEMBER",
    )
    # 4. _validate_rel_path_segments L4883[b0] (Icon\r refused when allow_icon_cr_leaf=False on dependency_resolve)
    dep_base = "sec-d6-dep-resolve-greedy-and-self-monorepo-admit"
    c.add(
        "dep-resolve-dir-icon-cr-refused",
        "D12-09: dependency_resolve rejects macOS Icon\\r directory when allow_icon_cr_leaf is false",
        {
            "roots": [{"source_id": "git:r1", "dir": "Icon\r", "name": "a", "mode": "runtime", "revision": "1" * 40}],
            "sources": {"git:r1": {"commits": {"1" * 40: {"Icon\r": {"name": "a", "version": "1.0.0", "dependencies": []}}}, "tags": {}}},
        },
        like=dep_base,
        error="SCOPE_SOURCE_INVALID",
    )
    # 6. _has_leaked_transport_proxy_env L6899 (non-proxy env var admits in git_resolve_and_delta)
    gr_base = "sec-med06-semver-prerelease-numeric-ordering"
    gr_env = c.inputs(gr_base)
    gr_env["transport_child_env"] = {"SAFE_CURATOR_TEST": "1"}
    c.add(
        "git-resolve-safe-env-admit",
        "D12-09: git_resolve_and_delta admits non-proxy environment variable cleanly",
        gr_env,
        like=gr_base,
        out={
            "confirm_triggered": False,
            "delta_status": "unchanged",
            "manifest_mode": "manifestless",
            "resolved_commit": "a" * 40,
        },
    )
    # 7. run_dependency_resolve L7561 (tag_prefix not matched by tag) + L7664/L7673 (diamond DAG)
    dep_base = "sec-d6-dep-resolve-greedy-and-self-monorepo-admit"
    c.add(
        "dep-resolve-tag-prefix-unmatched-admit",
        "D12-09: dependency_resolve with tag_prefix preserves unprefixed tag semver extraction",
        {
            "roots": [{"source_id": "git:r1", "dir": "skills/a", "name": "a", "mode": "runtime", "tag": "v1.0.0", "tag_prefix": "pkg/"}],
            "sources": {"git:r1": {"commits": {"1" * 40: {"skills/a": {"name": "a", "version": "1.0.0", "dependencies": []}}}, "tags": {"v1.0.0": "1" * 40}}},
        },
        like=dep_base,
        out={
            "entries": [
                {
                    "commit": "1" * 40,
                    "dir": "skills/a",
                    "kind": "skill",
                    "mode": "runtime",
                    "name": "a",
                    "requirers": [],
                    "source_id": "git:r1",
                    "version": "1.0.0",
                }
            ]
        },
    )
    oid1 = "1" * 40
    c.add(
        "dep-resolve-diamond-dag-admit",
        "D12-09: dependency_resolve resolves acyclic diamond graph A->{B,C}->D cleanly",
        {
            "roots": [{"source_id": "git:r1", "dir": "skills/a", "name": "a", "mode": "runtime", "revision": oid1}],
            "sources": {
                "git:r1": {
                    "commits": {
                        oid1: {
                            "skills/a": {
                                "name": "a",
                                "version": "1.0.0",
                                "dependencies": [
                                    {"source": "self", "dir": "skills/b", "name": "b", "mode": "runtime"},
                                    {"source": "self", "dir": "skills/c", "name": "c", "mode": "runtime"},
                                ],
                            },
                            "skills/b": {
                                "name": "b",
                                "version": "1.0.0",
                                "dependencies": [{"source": "self", "dir": "skills/d", "name": "d", "mode": "runtime"}],
                            },
                            "skills/c": {
                                "name": "c",
                                "version": "1.0.0",
                                "dependencies": [{"source": "self", "dir": "skills/d", "name": "d", "mode": "runtime"}],
                            },
                            "skills/d": {"name": "d", "version": "1.0.0", "dependencies": []},
                        }
                    },
                    "tags": {},
                }
            },
        },
        like=dep_base,
        out={
            "entries": [
                {"commit": oid1, "dir": "skills/a", "kind": "skill", "mode": "runtime", "name": "a", "requirers": [], "source_id": "git:r1", "version": None},
                {"commit": oid1, "dir": "skills/b", "kind": "skill", "mode": "runtime", "name": "b", "requirers": ["a"], "source_id": "git:r1", "version": None},
                {"commit": oid1, "dir": "skills/c", "kind": "skill", "mode": "runtime", "name": "c", "requirers": ["a"], "source_id": "git:r1", "version": None},
                {"commit": oid1, "dir": "skills/d", "kind": "skill", "mode": "runtime", "name": "d", "requirers": ["b", "c"], "source_id": "git:r1", "version": None},
            ]
        },
    )
    # 8. _validate_w3_wire_semantics L10830 (allowlisted_native_tail dict without value_pattern)
    qr_base = "w4b-wire-qual-local-model-argv-only-admit"
    qr_no_pat = c.inputs(qr_base)
    qr_no_pat["doc"]["allowlisted_native_tail"] = [{"flag": "--model", "arity": 1}]
    c.add(
        "qual-rec-tail-dict-no-pattern-admit",
        "D12-09: curator-qualification-record/2 admits allowlisted_native_tail object without value_pattern",
        qr_no_pat,
        like=qr_base,
    )
    # 9. run_crash_recover L8182[b1] (s_idx == 1 and sop == 'create')
    cr_ms = "sec-d4-recover-multistep-post-linearization-rolls-forward"
    c.add(
        "crash-recover-step1-create-admit",
        "D12-09: crash_recover handles multi-step create at step index 1 cleanly",
        {
            "linearization_step_index": 0,
            "steps": [
                {"committed": True, "op": "replace", "staging_file_id_matches": True, "target_equals_staging": True},
                {"committed": False, "op": "create", "preimage_matches": True, "staging_intact": True, "target_present": False},
            ],
        },
        like=cr_ms,
        out={"action": "roll_forward_remaining_steps", "journal_retained": False},
    )


def _d12_09_fifth_wave(c: _Cases) -> None:
    """D12-09: Fifth sniper wave closing remaining PQC SSHSIG and boolop/logic survivors."""
    # --- 1. curator_pqc SSHSIG armor & commit header boolop witnesses ---
    seed = b"\x43" * 32
    pk_ed = pqc.ed25519_pubkey_from_seed(seed)
    tag_base = "d12-pqc-sshsig-tag-3line-armor-admit"
    tag_hdr = (
        "object 0123456789abcdef0123456789abcdef01234567\n"
        "type commit\n"
        "tag v2.0.0-d12-w5\n"
        "tagger Curator Spec <spec@curator.example> 1767225600 +0000\n\n"
        "wave 5 sshsig\n"
    )
    tag_sha512 = hashlib.sha512(tag_hdr.encode("utf-8")).digest()
    tag_sig = pqc.ed25519_sign_strict(seed, pqc.sshsig_ed25519_preimage_from_sha512("git", tag_sha512))
    tag_armor = pqc.build_git_sshsig_armor("ssh-ed25519", pk_ed, tag_sig, namespace="git")
    armor_lines = tag_armor.rstrip("\n").split("\n")

    # L1151 Or->And: valid BEGIN, >= 3 lines, wrong END marker
    bad_end_armor = "\n".join(armor_lines[:-1] + ["-----END PGP SIGNATURE-----"]) + "\n"
    c.add(
        "pqc-sshsig-tag-wrong-end-marker-refused",
        "D12-09: SSHSIG armor refuses mismatched END marker even with valid BEGIN and >= 3 lines",
        {
            "alg": "ssh-ed25519",
            "min_suite": "transitional",
            "enabled_modules": ["core", "legacy-ecc-v1"],
            "domain_prefix": "git",
            "git_object_kind": "tag",
            "git_object_utf8": tag_hdr + bad_end_armor,
            "anchor_pubkey": pk_ed.hex(),
        },
        like=tag_base,
        error="CRYPTO_SIGNATURE_INVALID",
    )
    # L1154 Or->And: empty blank line inside base64 body of real signed armor
    blank_line_armor = "\n".join([armor_lines[0], armor_lines[1], "", *armor_lines[2:]]) + "\n"
    c.add(
        "pqc-sshsig-tag-blank-b64-line-refused",
        "D12-09: SSHSIG armor refuses blank line inside base64 payload",
        {
            "alg": "ssh-ed25519",
            "min_suite": "transitional",
            "enabled_modules": ["core", "legacy-ecc-v1"],
            "domain_prefix": "git",
            "git_object_kind": "tag",
            "git_object_utf8": tag_hdr + blank_line_armor,
            "anchor_pubkey": pk_ed.hex(),
        },
        like=tag_base,
        error="CRYPTO_SIGNATURE_INVALID",
    )
    # L1165 Or->And: valid length >= 10 wire blob with bad magic b"XSHSIG" instead of b"SSHSIG"
    orig_wire = base64.b64decode("".join(armor_lines[1:-1]))
    bad_magic_b64 = base64.b64encode(b"X" + orig_wire[1:]).decode("ascii")
    bad_magic_wrapped = [bad_magic_b64[i : i + 70] for i in range(0, len(bad_magic_b64), 70)]
    bad_magic_armor = "\n".join([armor_lines[0], *bad_magic_wrapped, armor_lines[-1]]) + "\n"
    c.add(
        "pqc-sshsig-tag-bad-magic-refused",
        "D12-09: SSHSIG armor refuses wire blob with length >= 10 but corrupted SSHSIG magic",
        {
            "alg": "ssh-ed25519",
            "min_suite": "transitional",
            "enabled_modules": ["core", "legacy-ecc-v1"],
            "domain_prefix": "git",
            "git_object_kind": "tag",
            "git_object_utf8": tag_hdr + bad_magic_armor,
            "anchor_pubkey": pk_ed.hex(),
        },
        like=tag_base,
        error="CRYPTO_SIGNATURE_INVALID",
    )
    # L1254 Or->And: signed Git commit containing CR (\r) in header (without NUL)
    commit_unsigned = (
        "tree 0123456789abcdef0123456789abcdef01234567\n"
        "author Curator\rSpec <spec@curator.example> 1767225600 +0000\n"
        "committer Curator Spec <spec@curator.example> 1767225600 +0000\n\n"
        "cr header commit\n"
    )
    c_sha512 = hashlib.sha512(commit_unsigned.encode("utf-8")).digest()
    c_sig = pqc.ed25519_sign_strict(seed, pqc.sshsig_ed25519_preimage_from_sha512("git", c_sha512))
    c_armor = pqc.build_git_sshsig_armor("ssh-ed25519", pk_ed, c_sig, namespace="git").rstrip("\n")
    c_alines = c_armor.split("\n")
    gpgsig_hdr = "gpgsig " + c_alines[0] + "\n" + "".join(" " + ln + "\n" for ln in c_alines[1:])
    commit_hdrs, commit_body = commit_unsigned.split("\n\n", 1)
    commit_signed_cr = commit_hdrs + "\n" + gpgsig_hdr + "\n" + commit_body
    c.add(
        "pqc-sshsig-commit-cr-header-refused",
        "D12-09: Git commit SSHSIG extraction refuses CR inside signed commit headers",
        {
            "alg": "ssh-ed25519",
            "min_suite": "transitional",
            "enabled_modules": ["core", "legacy-ecc-v1"],
            "domain_prefix": "git",
            "git_object_kind": "commit",
            "git_object_utf8": commit_signed_cr,
            "anchor_pubkey": pk_ed.hex(),
        },
        like="sec-d8-git-sshsig-commit-ssh-ed25519-admit-warns",
        error="CRYPTO_SIGNATURE_INVALID",
    )

    # --- 2. _validate_ascii_host_and_port L2290 Or->And (IPv6 % scope ID) ---
    c.add(
        "http-ipv6-scope-percent-refused",
        "D12-09: HTTP redirect URL refuses IPv6 zone-ID percent delimiter in host",
        {"initial_url": "https://[2606:4700:4700::1111%25eth0]/pkg", "hops": []},
        like="http-redirect-admit-exact-9-hops-boundary",
        error="SCOPE_SOURCE_INVALID",
    )

    # --- 3. run_trust_proof_gate L15156, L14900 & _resolve_anchor_lineages L5282 ---
    vt_lf_pay = c.inputs("d12-ticket-hyb-notary-admit")
    vt_lf_pay["ticket"]["release"]["payload"]["version"] = "1.0.0\n"
    c.add(
        "ticket-release-payload-lf-refused",
        "D12-09: verify_trust_ticket refuses LF in non-notary release payload with WIRE_STRING",
        vt_lf_pay,
        like="d12-ticket-hyb-notary-admit",
        error="WIRE_STRING",
    )
    gk_empty_kid = {
        "op": "gatekeeper_eval",
        "quorum": 1,
        "notary_verdicts": [{"key_id": "", "verdict": "pass"}],
    }
    c.add(
        "gk-empty-verdict-key-id-refused",
        "D12-09: gatekeeper_eval refuses empty string verdict key_id without trust_anchors (CRYPTO_KEY_INVALID)",
        gk_empty_kid,
        like="d12-gk-hyb-same-notary-dup-dedup-admit",
        error="CRYPTO_KEY_INVALID",
    )
    gk_bad_alg = c.inputs("d12-gk-hyb-same-notary-dup-dedup-admit")
    gk_bad_alg["trust_anchors"][1] = {
        "key_id": "n1",
        "policy_sha256": "aa" * 32,
        "alg": "bogus-alg",
        "roles": ["notary"],
    }
    c.add(
        "gk-anchor-policy-unknown-alg-refused",
        "D12-09: Policy-pinned trust anchor refuses unrecognized alg string with CRYPTO_KEY_INVALID",
        gk_bad_alg,
        like="d12-gk-hyb-same-notary-dup-dedup-admit",
        error="CRYPTO_KEY_INVALID",
    )

    # --- 4. run_v1_translate L4219[b0], L4228 ---
    v1_sk = "sec-d3p2-v1-translate-skill-clean-no-warnings-golden"
    c.add(
        "v1-translate-build-explicit-type-admit",
        "D12-09: v1_translate admits explicit type=build entry in builds array",
        {
            "enabled_modules": ["core", "v1-compat-v1", "build-go-v1"],
            "legacy_kind": "agent-skill",
            "raw_doc": {
                "schema_version": 3,
                "name": "build-only-skill",
                "version": "1.0.0",
                "builds": [{"type": "build", "driver": "go-v1", "command": "mytool", "source_dir": "cmd/a", "package_target": "./cmd/a"}],
            },
        },
        like=v1_sk,
    )
    c.add(
        "v1-translate-untyped-script-path-admit",
        "D12-09: v1_translate admits untyped legacy command script specifying path key",
        {
            "enabled_modules": ["core", "v1-compat-v1", "script-worker-v1"],
            "legacy_kind": "agent-skill",
            "raw_doc": {
                "schema_version": 3,
                "name": "path-script-skill",
                "version": "1.0.0",
                "commands": {"run": {"path": "scripts/run.py", "runtime": "python3-v1"}},
            },
        },
        like=v1_sk,
    )

    # --- 5. _validate_projection_xml_escaping L9613 And->Or ---
    pp_base = "sec-b05-projection-plan-tree-link-generation-rel-path-valid"
    pp_dbl = {
        "doc": {
            "type": "curator-projection-plan/2",
            "runtime_id": "claude-code",
            "provider_id": "claude-code",
            "lock_digest": "sha256:" + "a" * 64,
            "effective_context_digest": "sha256:" + "a" * 64,
            "harness_owned_paths": ["projects"],
            "third_party_hook_paths": [],
            "native_surface_interactions": [{"surface": "CLAUDE.md", "interaction": "merges", "rewrites_live": True}],
            "writes": [
                {
                    "rel_path": "CLAUDE.md",
                    "write_class": "whole_file",
                    "syntax": "raw",
                    "content_digest": "sha256:" + "a" * 64,
                    "content_utf8": "<available_skills>",
                }
            ],
        }
    }
    c.add(
        "proj-plan-unclosed-available-skills-refused",
        "D12-09: curator-projection-plan/2 refuses unclosed single <available_skills> XML block",
        pp_dbl,
        like=pp_base,
        error="WIRE_MEMBER",
    )

    # --- 6. run_cli_contract_gate L12198[b1] ---
    cl_base = "sec-d5-claims-derive-and-shared-shared-admit"
    c.add(
        "cli-claims-existing-parent-leaf-disjoint-file-admit",
        "D12-09: claims_check admits existing file_id followed by disjoint exclusive parent_leaf claim",
        {
            "op": "claims_check",
            "action": "check_conflict",
            "existing_claims": [
                {
                    "key_kind": "file_id",
                    "mode": "shared",
                    "workspace_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "300"},
                },
                {
                    "key_kind": "parent_leaf",
                    "mode": "exclusive",
                    "parent_dir_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "100"},
                    "leaf_hex": "aa" * 32,
                    "created_root_key": "file_id:linux:2049:200",
                },
            ],
            "incoming": {
                "key_kind": "file_id",
                "mode": "shared",
                "workspace_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "300"},
            },
        },
        like=cl_base,
        out={
            "conflict": False,
            "sorted_keys": [
                "file_id:linux:2049:300",
                "file_id:linux:2049:300",
                "parent_leaf:linux:2049:100:" + "aa" * 32,
            ],
        },
    )

    # --- 7. run_policy_eval L9030 And->Or ---
    c.add(
        "pe-disposable-glob-suffix-mismatch-refused",
        "D12-09: compose_knobs subset_of_system_patterns refuses glob matching prefix but widening suffix",
        {
            "op": "compose_knobs",
            "address": ["workspace", "disposable_patterns"],
            "higher": ["dist/build-*.tmp"],
            "lower": ["dist/build-*.bak"],
            "lower_is_cli": True,
        },
        like="sec-d4-policy-compose-knobs-superset-only-admit",
        error="POLICY_WIDENING_FORBIDDEN",
    )

    # --- 8. Final sniper boolop witnesses (L2290, L12582, L9319, L1558, L2537[b2]) ---
    c.add(
        "noproxy-ipv6-scope-percent-refused",
        "D12-09: no_proxy_match refuses IPv6 zone-ID percent delimiter in target_host",
        {"no_proxy": "example.com", "target_host": "2606:4700:4700::1111%eth0", "target_port": 443},
        like="sec-d6-no-proxy-exact-apex-match-admit",
        error="SCOPE_SOURCE_INVALID",
    )
    bg_empty_cls = c.inputs("sec-build-go-embed-traversal-refused")
    bg_empty_cls["go_embeds"] = ["foo[]bar"]
    c.add(
        "go-vendor-embed-empty-char-class-refused",
        "D12-09: build_go refuses malformed empty [] character class in go:embed pattern",
        bg_empty_cls,
        like="build-go-admit-audited-vendor-xsys-asm-g12-c01",
        error="SCOPE_SOURCE_INVALID",
    )
    gw_con = c.inputs("d11-descriptor-generation-wheel")
    gw_con["doc"]["fixed_argv"][-1] = "${GEN_DIR}\\tool-libs\\con\\entrypoint.py"
    c.add(
        "launch-desc-gen-wheel-con-tool-refused",
        "D12-09: curator-launch-descriptor/1 generation_wheel refuses Windows reserved device name con as tool",
        gw_con,
        like="d11-descriptor-generation-wheel",
        error="WIRE_MEMBER",
    )
    dep_base = "sec-d6-dep-resolve-greedy-and-self-monorepo-admit"
    c.add(
        "semver-prerelease-alpha-vs-beta-admit",
        "D12-09: SemVer prerelease lexical ordering selects 1.0.0-beta over 1.0.0-alpha",
        {
            "roots": [{"source_id": "git:r1", "dir": "skills/a", "name": "a", "mode": "runtime", "range": ">=1.0.0-alpha"}],
            "sources": {
                "git:r1": {
                    "commits": {
                        "1" * 40: {"skills/a": {"name": "a", "version": "1.0.0-alpha", "dependencies": []}},
                        "2" * 40: {"skills/a": {"name": "a", "version": "1.0.0-beta", "dependencies": []}},
                    },
                    "tags": {"v1.0.0-alpha": "1" * 40, "v1.0.0-beta": "2" * 40},
                }
            },
        },
        like=dep_base,
        out={
            "entries": [
                {
                    "commit": "2" * 40,
                    "dir": "skills/a",
                    "kind": "skill",
                    "mode": "runtime",
                    "name": "a",
                    "requirers": [],
                    "source_id": "git:r1",
                    "version": "1.0.0-beta",
                }
            ]
        },
    )


def build_draft12_cases(build: Callable, earlier: list[dict[str, Any]]) -> list[dict[str, Any]]:
    c = _Cases(build, earlier)
    _d12_01_magnet(c)
    _d12_02_psl_and_idna(c)
    _d12_03_crypto_and_notary(c)
    _d12_04_model_fetcher(c)
    _d12_07_wire_and_schemas(c)
    _d12_08_env_aliases_and_depth(c)
    _d12_09_pqc_sshsig_and_boundaries(c)
    _d12_09_second_wave(c)
    _d12_09_third_wave(c)
    _d12_09_fourth_wave(c)
    _d12_09_fifth_wave(c)
    return c.cases
