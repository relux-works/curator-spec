#!/usr/bin/env python3
"""Curator v2 Fail-Closed RC.1 Multi-Implementation Evidence Gate (CONFORMANCE.md §4, P-6, W1.5).

Verifies an RC.1 release-candidate evidence bundle binding:
  - full `tools/speclint.py` lint pass & schema `$id` parity across the full schema inventory,
  - closed Draft 2020-12 `schemas/curator-rc1-evidence.schema.json` validation,
  - live recomputed `normative_tree_sha256` (excluding `profiles/drafts/`),
  - live recomputed `vectors_tree_sha256`,
  - live recomputed per-class `canonical_ndjson_sha256` from `tools/curator_verifier.py --emit-ndjson`,
  - independent implementations (explicit live classes, separate unfiltered reference)
    passing 100% of claimed-class vectors with identical `canonical_ndjson_sha256` and passing all
    differential + relay scenarios,
  - closed skip-class registry (NEVER accepts `"fail"`, `"unknown"`, `"incomplete"`, or unlisted skips),
  - REAL cryptographic verification via `tools/curator_pqc.py` across all 7 Core MTI Post-Quantum
    algorithms (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`,
    `p256+ml-dsa-65`, and mandatory OpenSSH >= 10.6 `ssh-mldsa44-ed25519`), strict unpadded base64url,
    pinned `{signer_id: {"alg": ..., "pubkey": ...}}` pin set.
  - SHA-1 `repo_commit_locator` is treated strictly as an informational locator, NEVER a security root.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import curator_pqc as pqc  # noqa: E402
import curator_verifier as cv  # noqa: E402
import speclint  # noqa: E402
from differential_matrix import (  # noqa: E402
    LIVE_CLASSES, check_matrix, exercise_matrix, expected_applicable_variants, pair_digest_sha256,
)

CLOSED_SKIP_CLASSES = frozenset({"os_darwin_only", "os_windows_only", "hardware_fido_absent"})
VALID_IMPL_CLASSES = frozenset(LIVE_CLASSES)
SAFE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9_-])?\Z")
PQC_NON_SSH_ALGS = frozenset({
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-192s",
    "p256+ml-dsa-65",
})
ALL_MTI_PQ_ALGS = PQC_NON_SSH_ALGS | {"ssh-mldsa44-ed25519"}
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
REPO_LOCATOR_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}\Z")
ALLOWED_EVIDENCE_KEYS = frozenset({
    "type",
    "version",
    "repo_commit_locator",
    "normative_tree_sha256",
    "vectors_tree_sha256",
    "canonical_ndjson_sha256",
    "differential_digest_sha256",
    "differential_pair_runs",
    "implementations",
    "attestations",
})
ALLOWED_IMPL_KEYS = frozenset({
    "status",
    "conformance_class",
    "canonical_ndjson_sha256",
    "declared_modules",
    "platforms",
    "revision",
    "crossover_relay_status",
    "platform_skips",
})
ALLOWED_ATTESTATION_KEYS = frozenset({"signer_id", "alg", "sig"})


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"forbidden non-RFC8259 JSON constant: {token!r}")


def _load_json_no_dups(path: Path) -> Any:
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_json_constant,
    )


def _has_lf_or_tab(node: Any) -> bool:
    if isinstance(node, str):
        return "\n" in node or "\t" in node
    if isinstance(node, dict):
        return any(_has_lf_or_tab(k) or _has_lf_or_tab(v) for k, v in node.items())
    if isinstance(node, list):
        return any(_has_lf_or_tab(x) for x in node)
    return False


def parse_strict_evidence_bytes(raw: bytes | str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse RC1 evidence strictly via SPEC-01 (no duplicate keys, no floats, no NaN, no null, no LF/TAB in strings)."""
    parsed, err = cv._parse_strict_json(raw, forbid_null=True)
    if err is not None or parsed is None:
        return parsed, err
    if _has_lf_or_tab(parsed):
        return None, "WIRE_STRING"
    return parsed, None


def verify_schema_ids(root: Path, spec_base_url: str) -> list[str]:
    """Verify every schemas/*.schema.json $id matches exact <spec_base_url>/schemas/<filename> (W1.5)."""
    errs: list[str] = []
    schemas_dir = root / "schemas"
    if not schemas_dir.is_dir():
        return ["missing schemas/ directory"]
    clean = spec_base_url.rstrip("/")
    schema_files = sorted(schemas_dir.glob("*.schema.json"))
    try:
        minimum = _load_json_no_dups(root / "conformance" / "floor.json")["floors"]["min_schemas"]
    except (OSError, ValueError, KeyError, TypeError):
        return ["missing or invalid conformance/floor.json schema floor"]
    if type(minimum) is not int or minimum < 1:
        return ["min_schemas must be a positive integer"]
    if len(schema_files) < minimum:
        errs.append(f"expected at least {minimum} schema files under schemas/ (found {len(schema_files)})")
    for sp in schema_files:
        try:
            doc = _load_json_no_dups(sp)
        except Exception as exc:
            errs.append(f"schemas/{sp.name}: invalid JSON ({exc})")
            continue
        expected_id = f"{clean}/schemas/{sp.name}"
        if doc.get("$id") != expected_id:
            errs.append(f"schemas/{sp.name}: $id={doc.get('$id')!r} != expected {expected_id!r}")
    return errs


def validate_rc1_release_config(
    cfg: dict[str, Any],
    rules: dict[str, dict[str, str]] | None = None,
) -> list[str]:
    """Enforce DEC-01/DEC-12/W1.5 release readiness in non-self-test RC.1 gate mode.

    Always loads live normative rules when `rules` is None so RC.1 can never pass
    while any Core normative rule remains open/deferred/TBD.
    """
    effective_rules = speclint.load_normative_rules(ROOT) if rules is None else rules
    errs = speclint.validate_release_config(cfg, rules=effective_rules)
    if cfg.get("status") == "draft":
        errs.append(
            f"RC.1 gate refuses draft status (version={cfg.get('version')!r}, status='draft') (DEC-01)"
        )
    return errs


def _has_null(node: Any) -> bool:
    if node is None:
        return True
    if isinstance(node, dict):
        return any(_has_null(v) for v in node.values())
    if isinstance(node, list):
        return any(_has_null(x) for x in node)
    return False


def _jcs_bytes(obj: Any) -> bytes:
    return cv.jcs_encode(obj).encode("utf-8")


def _evidence_digest(evidence: dict[str, Any]) -> bytes:
    body = {k: v for k, v in evidence.items() if k != "attestations"}
    return pqc.h_tag512("curator-rc1-evidence/2", _jcs_bytes(body))


def compute_vectors_tree_sha256(root: Path = ROOT) -> str:
    h = hashlib.sha256()
    for p in sorted((root / "vectors").glob("*.json")):
        rel = p.relative_to(root).as_posix()
        h.update(rel.encode("utf-8") + b"\x00" + hashlib.sha256(p.read_bytes()).hexdigest().encode("ascii") + b"\n")
    return h.hexdigest()


def compute_canonical_ndjson_sha256(
    root: Path = ROOT,
    conformance_class: str | None = None,
    suite_paths: list[Path] | None = None,
) -> str:
    cmd = [sys.executable, "-B", str(root / "tools" / "curator_verifier.py"), "--emit-ndjson"]
    if conformance_class in ("core-store", "core-launch"):
        cmd.extend(["--class", conformance_class])
    if suite_paths:
        cmd.extend(str(p) for p in suite_paths)
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        check=True,
        capture_output=True,
    )
    return hashlib.sha256(proc.stdout).hexdigest()


def evaluate_rc1_evidence(
    evidence: dict[str, Any],
    *,
    expected_version: str,
    expected_normative_sha: str,
    expected_vectors_sha: str,
    expected_ndjson_sha: str,
    expected_ndjson_by_class: dict[str, str] | None = None,
    min_diff_scenarios: int = 1,
    pinned_signers: dict[str, dict[str, str]] | None = None,
) -> list[str]:
    """Return list of fail-closed errors (empty list == ADMIT)."""
    errors: list[str] = []

    if not isinstance(evidence, dict):
        return ["evidence root must be a JSON object"]
    if _has_null(evidence):
        errors.append("forbidden null value in signed curator-rc1-evidence/2 bundle")
    if _has_lf_or_tab(evidence):
        errors.append("forbidden LF/TAB control character inside curator-rc1-evidence/2 string")
    extra_top = sorted(set(evidence.keys()) - ALLOWED_EVIDENCE_KEYS)
    if extra_top:
        errors.append(f"unexpected top-level evidence keys (closed set): {extra_top!r}")
    try:
        _jcs_bytes(evidence)
    except ValueError as exc:
        errors.append(f"evidence fails strict SPEC-01 JCS canonicalization ({exc})")
        return errors

    if type(min_diff_scenarios) is not int:
        errors.append(f"invalid min_diff_scenarios {min_diff_scenarios!r} (must be exact int)")
        effective_min_diff = 1
    else:
        effective_min_diff = max(1, min_diff_scenarios)

    if evidence.get("type") != "curator-rc1-evidence/2":
        errors.append(f"invalid evidence type {evidence.get('type')!r}")
    if not isinstance(expected_version, str) or not expected_version or evidence.get("version") != expected_version:
        errors.append(f"evidence version {evidence.get('version')!r} != expected {expected_version!r}")

    rcl = evidence.get("repo_commit_locator")
    if not isinstance(rcl, str) or not REPO_LOCATOR_RE.match(rcl):
        errors.append(
            f"missing or malformed repo_commit_locator {rcl!r} (must be non-empty string matching ^[A-Za-z0-9._:/-]{{1,128}}$)"
        )

    norm_sha = evidence.get("normative_tree_sha256")
    if not isinstance(norm_sha, str) or not HEX64_RE.match(norm_sha) or norm_sha != expected_normative_sha:
        errors.append("normative_tree_sha256 mismatch with current normative corpus")
    vec_sha = evidence.get("vectors_tree_sha256")
    if not isinstance(vec_sha, str) or not HEX64_RE.match(vec_sha) or vec_sha != expected_vectors_sha:
        errors.append("vectors_tree_sha256 mismatch with current vectors/*.json")
    ndjson_sha = evidence.get("canonical_ndjson_sha256")
    if not isinstance(ndjson_sha, str) or not HEX64_RE.match(ndjson_sha) or ndjson_sha != expected_ndjson_sha:
        errors.append("canonical_ndjson_sha256 mismatch with reference verifier")
    diff_sha = evidence.get("differential_digest_sha256")
    if not isinstance(diff_sha, str) or not HEX64_RE.match(diff_sha) or diff_sha == "0" * 64:
        errors.append("missing, zero, or malformed differential_digest_sha256 (must be non-zero 64 lowercase hex)")

    impls = evidence.get("implementations")
    if not isinstance(impls, dict) or not impls:
        errors.append("missing implementations map")
        return errors

    if len(impls) < 2:
        errors.append(
            f"RC.1 requires at least 2 independent implementations (got {len(impls)}) (DEC-20)"
        )
    if len(impls) > 16:
        errors.append(
            f"RC.1 implementations map exceeds maxProperties=16 (got {len(impls)})"
        )

    class_ndjson_map: dict[str, str] = dict(expected_ndjson_by_class or {})
    class_ndjson_map.setdefault("all", expected_ndjson_sha)

    # Validate EVERY entry in evidence["implementations"] (language-neutral per DEC-20)
    for impl_name, entry in sorted(impls.items()):
        if not isinstance(impl_name, str) or not SAFE_NAME_RE.match(impl_name):
            errors.append(f"{impl_name!r}: invalid implementation SafeName")
        if not isinstance(entry, dict):
            errors.append(f"{impl_name}: malformed implementation entry (must be object)")
            continue
        extra_impl = sorted(set(entry.keys()) - ALLOWED_IMPL_KEYS)
        if extra_impl:
            errors.append(f"{impl_name}: unexpected implementation entry keys (closed set): {extra_impl!r}")
        if entry.get("status") != "pass":
            errors.append(f"{impl_name}: status={entry.get('status')!r} (must be 'pass'; fail/unknown/incomplete refused)")

        if "conformance_class" not in entry:
            errors.append(f"{impl_name}: missing required conformance_class (must be 'core-store' or 'core-launch')")
            impl_cls = None
        else:
            impl_cls = entry["conformance_class"]
            if not isinstance(impl_cls, str) or impl_cls not in VALID_IMPL_CLASSES:
                errors.append(f"{impl_name}: invalid conformance_class {impl_cls!r}")
                impl_cls = None

        if impl_cls is not None:
            cls_expected = class_ndjson_map.get(impl_cls)
            entry_ndjson = entry.get("canonical_ndjson_sha256")
            if cls_expected is None:
                errors.append(f"{impl_name}: no reference canonical_ndjson_sha256 available for class {impl_cls!r}")
            elif not isinstance(entry_ndjson, str) or not HEX64_RE.match(entry_ndjson) or entry_ndjson != cls_expected:
                errors.append(f"{impl_name}: canonical_ndjson_sha256 diverges from reference verifier for class {impl_cls!r}")

        if entry.get("crossover_relay_status") != "pass":
            errors.append(f"{impl_name}: crossover_relay_status={entry.get('crossover_relay_status')!r} != 'pass'")

        skips = entry.get("platform_skips", [])
        if not isinstance(skips, list):
            errors.append(f"{impl_name}: platform_skips must be a list (got {type(skips).__name__})")
        else:
            if len(skips) > 8:
                errors.append(f"{impl_name}: platform_skips exceeds maxItems=8 (got {len(skips)})")
            bad_skip = False
            for skip in skips:
                if not isinstance(skip, str) or skip not in CLOSED_SKIP_CLASSES:
                    errors.append(f"{impl_name}: unregistered skip class {skip!r} (outside closed skip registry)")
                    bad_skip = True
            if not bad_skip and len(skips) != len(set(skips)):
                errors.append(f"{impl_name}: duplicate entries in platform_skips are forbidden")

    # The independent full reference digest is mandatory even for mixed classes.
    # The release floor is aggregate. A candidate never supplies its own count.
    errors.extend(check_matrix(impls, evidence.get("differential_pair_runs"), effective_min_diff))

    if not isinstance(pinned_signers, dict) or not pinned_signers:
        errors.append("missing mandatory non-empty pinned_signers map (fail-closed)")
        return errors

    atts = evidence.get("attestations")
    if not isinstance(atts, list) or not atts:
        errors.append("missing detached implementer attestations")
        return errors

    digest_64b = _evidence_digest(evidence)
    verified_algs: set[str] = set()
    seen_signers: set[str] = set()

    for a in atts:
        if not isinstance(a, dict):
            errors.append("malformed attestation entry")
            continue
        if set(a.keys()) != ALLOWED_ATTESTATION_KEYS:
            errors.append(f"attestation entry must contain ONLY closed keys {sorted(ALLOWED_ATTESTATION_KEYS)!r} (got {sorted(a.keys())!r})")
            continue
        sid = a.get("signer_id")
        alg = a.get("alg")
        sig_b64 = a.get("sig")
        if not isinstance(sid, str) or not sid or not isinstance(alg, str) or not isinstance(sig_b64, str):
            errors.append("malformed attestation entry (requires signer_id, alg, sig base64url)")
            continue
        if sid in seen_signers:
            errors.append(f"duplicate attestation from signer {sid!r}")
            continue
        seen_signers.add(sid)
        if alg not in ALL_MTI_PQ_ALGS:
            errors.append(f"attestation {sid!r}: unsupported/non-MTI algorithm {alg!r}")
            continue
        pin = pinned_signers.get(sid)
        if not isinstance(pin, dict) or not isinstance(pin.get("alg"), str) or not isinstance(pin.get("pubkey"), str):
            errors.append(f"attestation signer {sid!r} is NOT in pinned implementer-signers pin set")
            continue
        if pin["alg"] != alg:
            errors.append(f"attestation signer {sid!r} alg {alg!r} != pinned alg {pin['alg']!r}")
            continue
        ok, err = pqc.verify_encoded_signature(
            alg,
            pin["pubkey"],
            sig_b64,
            digest_64b,
            encoding="base64url",
            domain_prefix="curator-v2",
        )
        if not ok:
            errors.append(f"attestation {sid!r} ({alg}): cryptographic verification failed ({err})")
            continue
        verified_algs.add(alg)

    if not (verified_algs & PQC_NON_SSH_ALGS):
        errors.append("missing verified PQC attestation (ml-dsa-44/65/87, slh-dsa-sha2-128s/192s, or p256+ml-dsa-65)")
    if "ssh-mldsa44-ed25519" not in verified_algs:
        errors.append("missing verified OpenSSH 10.6+ hybrid attestation (ssh-mldsa44-ed25519)")

    return errors


def _flip_b64url_bit(s: str) -> str:
    raw = bytearray(pqc.b64url_decode_strict(s))
    raw[0] ^= 0x01
    return pqc.b64url_encode(bytes(raw))


def run_self_test() -> int:
    cfg = _load_json_no_dups(ROOT / "spec-config.json")
    floor = _load_json_no_dups(ROOT / "conformance" / "floor.json")
    live_norm = speclint.compute_normative_tree_sha256(cfg)
    live_vec = compute_vectors_tree_sha256(ROOT)
    # Exercise live per-class NDJSON computation via curator_verifier.py --emit-ndjson (fail-closed check=True)
    probe_suites = [
        ROOT / "vectors" / "wire-jcs-and-hashes.json",
        ROOT / "vectors" / "homes-leases-and-run.json",
    ]
    live_ndjson = compute_canonical_ndjson_sha256(ROOT, None, suite_paths=probe_suites)
    live_store = compute_canonical_ndjson_sha256(ROOT, "core-store", suite_paths=probe_suites)
    live_launch = compute_canonical_ndjson_sha256(ROOT, "core-launch", suite_paths=probe_suites)
    for label, digest in (
        ("normative", live_norm),
        ("vectors", live_vec),
        ("ndjson-all", live_ndjson),
        ("ndjson-core-store", live_store),
        ("ndjson-core-launch", live_launch),
    ):
        if not HEX64_RE.match(digest):
            print(f"RC1 self-test FAILED: live {label} hash invalid: {digest!r}", file=sys.stderr)
            return 1
    if live_store == live_launch:
        print("RC1 self-test FAILED: probe core-store and core-launch hashes unexpectedly identical", file=sys.stderr)
        return 1
    min_diff = max(1, int(floor.get("floors", {}).get("min_differential_scenarios", 15)))

    # Strict SPEC-01 JSON parsing tests (no duplicate keys, no floats, no NaN, no null, no LF/TAB in strings)
    strict_bad_inputs = [
        ("duplicate_key", '{"type":"curator-rc1-evidence/2","type":"curator-rc1-evidence/2"}', "WIRE_DUPLICATE"),
        ("float_value", '{"differential_scenarios_passed":15.0}', "WIRE_NUMBER"),
        ("nan_value", '{"differential_scenarios_passed":NaN}', "WIRE_JSON"),
        ("null_value", '{"extra":null}', "WIRE_MEMBER"),
        ("lf_in_evidence_string", '{"type":"curator-rc1-evidence/2","version":"2.0.0-rc.1\\n"}', "WIRE_STRING"),
        ("tab_in_evidence_string", '{"type":"curator-rc1-evidence/2","version":"2.0.0-rc.1\\t"}', "WIRE_STRING"),
    ]
    for label, raw_txt, exp_code in strict_bad_inputs:
        parsed, perr = parse_strict_evidence_bytes(raw_txt)
        if parsed is not None or perr != exp_code:
            print(f"RC1 self-test FAILED: strict parse {label} expected {exp_code}, got ({parsed!r}, {perr!r})", file=sys.stderr)
            return 1

    # DEC-01 / DEC-12 / DEC-28 release-config guard self-tests:
    # non-draft status/version, HTTPS non-reserved URL, zero external SealLink tag pin, 0 open Core rules
    valid_rc1_cfg: dict[str, Any] = {
        "protocol": "Curator",
        "version": "2.0.0-rc.1",
        "status": "rc",
        "spec_base_url": "https://spec.curator-protocol.dev/spec/v2",
        "domain_status": "finalized",
        "normative_trees": list(speclint.CANONICAL_NORMATIVE_TREES),
        "excluded_non_normative": list(speclint.CANONICAL_EXCLUDED_NON_NORMATIVE),
    }
    rc1_ok_errs = validate_rc1_release_config(valid_rc1_cfg, rules={})
    if rc1_ok_errs:
        print(f"RC1 self-test FAILED: valid rc1 config rejected: {rc1_ok_errs}", file=sys.stderr)
        return 1
    # Verify default rules=None ALWAYS loads live repo rules (and rejects RC1 while CR-WIRE-001 is open)
    live_rules = speclint.load_normative_rules(ROOT)
    live_open_core = [rid for rid, meta in live_rules.items() if meta.get("state") == "open" and meta.get("doc", "").startswith("spec/")]
    if live_open_core and not validate_rc1_release_config(valid_rc1_cfg):
        print(f"RC1 self-test FAILED: validate_rc1_release_config(rules=None) failed to reject open live Core rules {live_open_core}", file=sys.stderr)
        return 1
    dec01_bad_cfgs: list[tuple[str, dict[str, Any], dict[str, dict[str, str]] | None]] = [
        ("rc1_with_draft_status", {**valid_rc1_cfg, "version": "2.0.0-rc.1", "status": "draft"}, {}),
        ("draft_with_rc_status", {**valid_rc1_cfg, "version": "2.0.0-draft.8", "status": "rc"}, {}),
        ("rc_status_with_final_version", {**valid_rc1_cfg, "version": "2.0.0", "status": "rc"}, {}),
        ("final_status_with_rc_version", {**valid_rc1_cfg, "version": "2.0.0-rc.1", "status": "final"}, {}),
        ("rc_zero_version", {**valid_rc1_cfg, "version": "2.0.0-rc.0", "status": "rc"}, {}),
        ("leading_zero_draft_ver", {**valid_rc1_cfg, "version": "2.0.0-draft.01", "status": "draft"}, {}),
        ("tampered_normative_trees", {**valid_rc1_cfg, "normative_trees": ["profiles"]}, {}),
        ("tampered_excluded_non_normative", {**valid_rc1_cfg, "excluded_non_normative": ["profiles/drafts", "spec"]}, {}),
        ("omitted_normative_trees", {k: v for k, v in valid_rc1_cfg.items() if k != "normative_trees"}, {}),
        ("omitted_excluded_non_normative", {k: v for k, v in valid_rc1_cfg.items() if k != "excluded_non_normative"}, {}),
        ("uppercase_https_scheme", {**valid_rc1_cfg, "spec_base_url": "HTTPS://spec.curator-protocol.dev/spec/v2"}, {}),
        ("onion_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.onion/spec/v2"}, {}),
        ("alt_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.alt/spec/v2"}, {}),
        ("home_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.home/spec/v2"}, {}),
        ("corp_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.corp/spec/v2"}, {}),
        ("lan_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.lan/spec/v2"}, {}),
        ("placeholder_domain_in_rc1", {**valid_rc1_cfg, "domain_status": "placeholder-pending-oq-001"}, {}),
        ("tbd_domain_status_in_rc1", {**valid_rc1_cfg, "domain_status": "TBD"}, {}),
        ("example_tld_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://curator.example/spec/v2"}, {}),
        ("http_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "http://spec.curator-protocol.dev/spec/v2"}, {}),
        ("example_com_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://example.com/spec/v2"}, {}),
        ("sub_example_org_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://spec.example.org/spec/v2"}, {}),
        ("test_tld_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://curator.test/spec/v2"}, {}),
        ("localhost_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://localhost/spec/v2"}, {}),
        ("ip_literal_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://127.0.0.1/spec/v2"}, {}),
        ("shorthand_ip_127_1_url", {**valid_rc1_cfg, "spec_base_url": "https://127.1/spec/v2"}, {}),
        ("octal_ip_url", {**valid_rc1_cfg, "spec_base_url": "https://0177.0.0.1/spec/v2"}, {}),
        ("hex_ip_url", {**valid_rc1_cfg, "spec_base_url": "https://0x7f.0.0.1/spec/v2"}, {}),
        ("port_url", {**valid_rc1_cfg, "spec_base_url": "https://spec.curator-protocol.dev:8443/spec/v2"}, {}),
        ("query_url", {**valid_rc1_cfg, "spec_base_url": "https://spec.curator-protocol.dev/spec/v2?x=1"}, {}),
        ("fragment_url", {**valid_rc1_cfg, "spec_base_url": "https://spec.curator-protocol.dev/spec/v2#frag"}, {}),
        ("cyrillic_homograph_url", {**valid_rc1_cfg, "spec_base_url": "https://cur\u0430tor.dev/spec/v2"}, {}),
        ("local_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.local/spec/v2"}, {}),
        ("internal_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.internal/spec/v2"}, {}),
        ("home_arpa_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.home.arpa/spec/v2"}, {}),
        ("localhost_localdomain_url", {**valid_rc1_cfg, "spec_base_url": "https://localhost.localdomain/spec/v2"}, {}),
        ("open_core_rule_in_rc1", valid_rc1_cfg, {"CR-WIRE-001": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "open"}}),
        ("spec10_open_core_rule", valid_rc1_cfg, {"CR-WIRE-1000": {"doc": "spec/SPEC-10-future.md", "state": "open"}}),
        ("deferred_core_rule", valid_rc1_cfg, {"CR-WIRE-099": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "deferred"}}),
        ("tbd_core_rule", valid_rc1_cfg, {"CR-WIRE-099": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "tbd"}}),
        ("open_questions_core_row", valid_rc1_cfg, {"CR-WIRE-001": {"doc": "OPEN-QUESTIONS.md", "state": "open"}}),
    ]
    for label, bcfg, brules in dec01_bad_cfgs:
        r_errs = validate_rc1_release_config(bcfg, rules=brules)
        if not r_errs:
            print(f"RC1 self-test FAILED: DEC-01/DEC-12 fail-open on {label}", file=sys.stderr)
            return 1
    if not validate_rc1_release_config(cfg):
        print("RC.1 self-test FAILED: validate_rc1_release_config failed to reject current draft spec-config.json", file=sys.stderr)
        return 1
    # Verify speclint.validate_release_config unconditionally refuses omitted normative_trees / excluded_non_normative even on draft configs
    for omit_key in ("normative_trees", "excluded_non_normative"):
        omit_draft_cfg = {k: v for k, v in cfg.items() if k != omit_key}
        if not speclint.validate_release_config(omit_draft_cfg, rules={}):
            print(f"RC.1 self-test FAILED: speclint.validate_release_config accepted omitted {omit_key!r} on draft config", file=sys.stderr)
            return 1

    # Verify live schema $id parity and negative schema $id mismatch detection (W1.5)
    live_id_errs = verify_schema_ids(ROOT, cfg["spec_base_url"])
    if live_id_errs:
        print(f"RC.1 self-test FAILED: live schema $id check failed: {live_id_errs}", file=sys.stderr)
        return 1
    if not verify_schema_ids(ROOT, "https://wrong.example/spec/v2"):
        print("RC.1 self-test FAILED: verify_schema_ids failed to reject mismatched spec_base_url", file=sys.stderr)
        return 1

    # Verify load_normative_rules catches SPEC-10 open/pending/draft/case-insensitive rules,
    # non-CR-* OPEN-QUESTIONS rows, and duplicate-key JSON rejection (W1.5 SCH-H4-F1/H5-F1)
    import tempfile
    with tempfile.TemporaryDirectory(prefix="curator-rc1-rules-") as td_r:
        td_p = Path(td_r)
        (td_p / "spec").mkdir()
        (td_p / "spec" / "SPEC-10-ext.md").write_text(
            "### Rule (`CR-WIRE-1000`, `decided`)\n### Dup (`CR-WIRE-1000`, `Open`)\n",
            encoding="utf-8",
        )
        loaded_tmp = speclint.load_normative_rules(td_p)
        if not validate_rc1_release_config(valid_rc1_cfg, rules=loaded_tmp):
            print("RC.1 self-test FAILED: SPEC-10 4-digit duplicate decided-then-Open rule not caught", file=sys.stderr)
            return 1
        for bad_st in ("pending", "draft", "Pending", "DRAFT"):
            (td_p / "spec" / "SPEC-10-ext.md").write_text(
                f"### Rule (`CR-WIRE-1001`, `{bad_st}`)\n",
                encoding="utf-8",
            )
            if not validate_rc1_release_config(valid_rc1_cfg, rules=speclint.load_normative_rules(td_p)):
                print(f"RC.1 self-test FAILED: backticked {bad_st!r} rule not caught", file=sys.stderr)
                return 1
        (td_p / "spec" / "SPEC-10-ext.md").unlink()
        (td_p / "OPEN-QUESTIONS.md").write_text(
            "| ID | Rule ID | Scope | Status | Question |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| `OQ-999` | `TBD` | Global | `pending` | Non-CR open blocker |\n",
            encoding="utf-8",
        )
        if not validate_rc1_release_config(valid_rc1_cfg, rules=speclint.load_normative_rules(td_p)):
            print("RC.1 self-test FAILED: non-CR-* pending OPEN-QUESTIONS.md row not caught", file=sys.stderr)
            return 1
        merged_oq = speclint._merge_open_questions_rules(
            td_p,
            {"CR-WIRE-001": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "decided"}},
        )
        if not speclint.validate_release_config(valid_rc1_cfg, rules=merged_oq):
            print("RC.1 self-test FAILED: speclint._merge_open_questions_rules did not catch standalone non-CR-* OPEN-QUESTIONS.md row", file=sys.stderr)
            return 1
        (td_p / "OPEN-QUESTIONS.md").write_text(
            "| ID | Rule ID | Scope | Status | Question |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| OQ-998 | CR-WIRE-001 | Core | `draft` | Still draft in OPEN-QUESTIONS |\n",
            encoding="utf-8",
        )
        merged_oq2 = speclint._merge_open_questions_rules(
            td_p,
            {"CR-WIRE-001": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "decided"}},
        )
        if not speclint.validate_release_config(valid_rc1_cfg, rules=merged_oq2):
            print("RC.1 self-test FAILED: OPEN-QUESTIONS.md draft row failed to override decided SPEC rule", file=sys.stderr)
            return 1
        dup_cfg_path = td_p / "dup-config.json"
        dup_cfg_path.write_text('{"version":"2.0.0-rc.1","version":"2.0.0-draft.8"}', encoding="utf-8")
        try:
            _load_json_no_dups(dup_cfg_path)
            print("RC.1 self-test FAILED: duplicate JSON key in config was not rejected", file=sys.stderr)
            return 1
        except ValueError:
            pass
        try:
            speclint.load_json(dup_cfg_path)
            print("RC.1 self-test FAILED: speclint.load_json did not reject duplicate JSON key", file=sys.stderr)
            return 1
        except ValueError:
            pass

    from _pqc_kats import DRAFT14_EVIDENCE as good, DRAFT14_EVIDENCE_PINS as test_pins
    try:
        print("RC.1 matrix self-test:", exercise_matrix(min_diff))
    except ValueError as exc:
        print(f"RC.1 matrix self-test FAILED: {exc}", file=sys.stderr)
        return 1
    m87_sig, ssh_sig = (a["sig"] for a in good["attestations"])

    # Verify strict parser AND closed Draft 2020-12 schema accept canonical serialization of valid bundle
    parsed_good, parse_err = parse_strict_evidence_bytes(_jcs_bytes(good))
    if parse_err is not None or parsed_good != good:
        print(f"RC1 self-test FAILED: strict parse rejected valid bundle ({parse_err})", file=sys.stderr)
        return 1
    ctx = cv.SpecContext(ROOT)
    rc1_schema_val = cv.jsonschema.Draft202012Validator(
        ctx.schemas["curator-rc1-evidence.schema.json"], registry=ctx.schema_registry
    )
    rc1_schema_errs = list(rc1_schema_val.iter_errors(good))
    if rc1_schema_errs:
        print(f"RC1 self-test FAILED: valid bundle fails curator-rc1-evidence.schema.json: {rc1_schema_errs[0].message}", file=sys.stderr)
        return 1

    class_hashes = {
        "all": "11" * 32,
        "core-store": "44" * 32,
        "core-launch": "55" * 32,
    }

    errs = evaluate_rc1_evidence(
        good,
        expected_version=good["version"],
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        expected_ndjson_by_class=class_hashes,
        min_diff_scenarios=min_diff,
        pinned_signers=test_pins,
    )
    if errs:
        print(f"RC1 self-test FAILED on real-PQC valid bundle: {errs}", file=sys.stderr)
        return 1

    dummy_m87 = pqc.b64url_encode(b"\xaa" * 4627)
    bad_cases: list[tuple[str, dict[str, Any], int]] = [
        ("stale_normative_sha", {**good, "normative_tree_sha256": "ff" * 32}, min_diff),
        ("ndjson_mismatch", {**good, "canonical_ndjson_sha256": "ee" * 32}, min_diff),
        ("version_mismatch", {**good, "version": "2.0.0-draft.999"}, min_diff),
        ("null_member", {**good, "extra_null": None}, min_diff),
        (
            "non_required_impl_fail",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "rust-core": {
                        "status": "fail",
                        "conformance_class": "core-launch",
                        "canonical_ndjson_sha256": "55" * 32,
                        "differential_scenarios_passed": min_diff,
                        "crossover_relay_status": "pass",
                        "platform_skips": [],
                    },
                },
            },
            min_diff,
        ),
        (
            "unknown_impl_status",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-go": {**good["implementations"]["curator-go"], "status": "unknown"},
                },
            },
            min_diff,
        ),
        (
            "unregistered_skip_class",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-py": {**good["implementations"]["curator-py"], "platform_skips": ["flaky_ci"]},
                },
            },
            min_diff,
        ),
        (
            "platform_skips_not_list",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-py": {**good["implementations"]["curator-py"], "platform_skips": "os_darwin_only"},
                },
            },
            min_diff,
        ),
        (
            "bool_diff_scenarios",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-py": {**good["implementations"]["curator-py"], "differential_scenarios_passed": True},
                },
            },
            1,
        ),
        (
            "float_diff_scenarios",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-py": {**good["implementations"]["curator-py"], "differential_scenarios_passed": 15.0},
                },
            },
            min_diff,
        ),
        (
            "str_diff_scenarios",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-py": {**good["implementations"]["curator-py"], "differential_scenarios_passed": "15"},
                },
            },
            min_diff,
        ),
        (
            "zero_diff_scenarios_even_if_min_zero",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-py": {**good["implementations"]["curator-py"], "differential_scenarios_passed": 0},
                },
            },
            0,
        ),
        (
            "trailing_newline_diff_digest",
            {**good, "differential_digest_sha256": ("aa" * 32) + "\n"},
            min_diff,
        ),
        (
            "per_class_ndjson_mismatch",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-py": {
                        **good["implementations"]["curator-py"],
                        "conformance_class": "core-store",
                        "canonical_ndjson_sha256": "11" * 32,  # wrong: should be class_hashes["core-store"] == "44"*32
                    },
                },
            },
            min_diff,
        ),
        (
            "duplicate_platform_skips",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-go": {
                        **good["implementations"]["curator-go"],
                        "platform_skips": ["os_darwin_only", "os_darwin_only"],
                    },
                },
            },
            min_diff,
        ),
        (
            "unknown_conformance_class",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-py": {
                        **good["implementations"]["curator-py"],
                        "conformance_class": "minimal-subset",
                    },
                },
            },
            min_diff,
        ),
        ("single_impl_only", {**good, "implementations": {"curator-go": good["implementations"]["curator-go"]}}, min_diff),
        ("missing_pqc_attestation", {**good, "attestations": [good["attestations"][1]]}, min_diff),
        ("m87_one_bit_flip", {**good, "attestations": [{"signer_id": "fixture-pqc", "alg": "ml-dsa-87", "sig": _flip_b64url_bit(m87_sig)}, good["attestations"][1]]}, min_diff),
        ("ssh_one_bit_flip", {**good, "attestations": [good["attestations"][0], {"signer_id": "fixture-ssh", "alg": "ssh-mldsa44-ed25519", "sig": _flip_b64url_bit(ssh_sig)}]}, min_diff),
        ("dummy_bytes_m87_sig", {**good, "attestations": [{"signer_id": "fixture-pqc", "alg": "ml-dsa-87", "sig": dummy_m87}, good["attestations"][1]]}, min_diff),
        ("unpinned_signer_id", {**good, "attestations": [{"signer_id": "rogue-signer", "alg": "ml-dsa-87", "sig": m87_sig}, good["attestations"][1]]}, min_diff),
        ("non_hex_diff_digest", {**good, "differential_digest_sha256": "zz" * 32}, min_diff),
        ("all_zero_diff_digest", {**good, "differential_digest_sha256": "00" * 32}, min_diff),
        (
            "reference_scope_as_live_class",
            {**good, "implementations": {
                **good["implementations"],
                "curator-py": {**good["implementations"]["curator-py"], "conformance_class": "all"},
            }},
            min_diff,
        ),
        (
            "extra_unsigned_attestation_key",
            {
                **good,
                "attestations": [
                    {**good["attestations"][0], "unsigned_note": "smuggled"},
                    good["attestations"][1],
                ],
            },
            min_diff,
        ),
        ("extra_top_level_evidence_key", {**good, "extra_unverified": "x"}, min_diff),
        (
            "extra_impl_entry_key",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-go": {**good["implementations"]["curator-go"], "extra_flag": True},
                },
            },
            min_diff,
        ),
        ("lf_in_repo_commit_locator", {**good, "repo_commit_locator": ("00" * 20) + "\n"}, min_diff),
        ("missing_repo_commit_locator", {k: v for k, v in good.items() if k != "repo_commit_locator"}, min_diff),
        ("empty_repo_commit_locator", {**good, "repo_commit_locator": ""}, min_diff),
        ("int_repo_commit_locator", {**good, "repo_commit_locator": 12345}, min_diff),
        ("bad_chars_repo_commit_locator", {**good, "repo_commit_locator": "main; rm -rf /"}, min_diff),
        (
            "missing_conformance_class",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "curator-go": {k: v for k, v in good["implementations"]["curator-go"].items() if k != "conformance_class"},
                },
            },
            min_diff,
        ),
    ]
    for name, bad, md in bad_cases:
        berrs = evaluate_rc1_evidence(
            bad,
            expected_version=good["version"],
            expected_normative_sha="22" * 32,
            expected_vectors_sha="33" * 32,
            expected_ndjson_sha="11" * 32,
            expected_ndjson_by_class=class_hashes,
            min_diff_scenarios=md,
            pinned_signers=test_pins,
        )
        if not berrs:
            print(f"RC1 self-test FAILED: fail-open on negative case {name}", file=sys.stderr)
            return 1

    # Re-label a valid matrix. With matching pair digests only the old envelope
    # signatures must now fail. This also exercises language-neutral names.
    lang_neutral_bundle = copy.deepcopy(good)
    ln_impls = lang_neutral_bundle["implementations"]
    ln_impls["swift-curator"] = ln_impls.pop("curator-go")
    for pair in lang_neutral_bundle["differential_pair_runs"]:
        if pair["impl_a"] == "curator-go":
            pair["impl_a"] = "swift-curator"
        pair["pair_digest_sha256"] = pair_digest_sha256(pair)
    ln_schema_errs = list(rc1_schema_val.iter_errors(lang_neutral_bundle))
    if ln_schema_errs:
        print(
            f"RC1 self-test FAILED: language-neutral bundle rejected by schema: {ln_schema_errs[0].message}",
            file=sys.stderr,
        )
        return 1
    ln_errs = evaluate_rc1_evidence(
        lang_neutral_bundle,
        expected_version=good["version"],
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        expected_ndjson_by_class=class_hashes,
        min_diff_scenarios=min_diff,
        pinned_signers=test_pins,
    )
    ln_non_sig_errs = [e for e in ln_errs if "cryptographic verification failed" not in e and "missing verified" not in e]
    if ln_non_sig_errs or sum("cryptographic verification failed" in e for e in ln_errs) != 2:
        print(
            f"RC1 self-test FAILED: language-neutral bundle produced unexpected errors: {ln_non_sig_errs}",
            file=sys.stderr,
        )
        return 1

    one_impl_bundle = {
        **good,
        "implementations": {
            "rust-curator": lang_neutral_bundle["implementations"]["rust-curator"],
        },
    }
    if not list(rc1_schema_val.iter_errors(one_impl_bundle)):
        print("RC1 self-test FAILED: 1-impl bundle was not rejected by curator-rc1-evidence.schema.json", file=sys.stderr)
        return 1
    one_impl_errs = evaluate_rc1_evidence(
        one_impl_bundle,
        expected_version=good["version"],
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        expected_ndjson_by_class=class_hashes,
        min_diff_scenarios=min_diff,
        pinned_signers=test_pins,
    )
    if not any("at least 2 independent implementations" in e for e in one_impl_errs):
        print(f"RC1 self-test FAILED: 1-impl bundle missing explicit < 2 impl refusal: {one_impl_errs}", file=sys.stderr)
        return 1

    # A structurally valid pair-only edit with a fresh pair digest is still
    # covered by BOTH top-level signatures.
    changed = copy.deepcopy(good)
    pair = changed["differential_pair_runs"][0]
    pair["pair_id"] = "alpha-edited"
    pair["pair_digest_sha256"] = pair_digest_sha256(pair)
    changed_errors = evaluate_rc1_evidence(
        changed, expected_version=good["version"], expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32, expected_ndjson_sha="11" * 32,
        expected_ndjson_by_class=class_hashes, min_diff_scenarios=min_diff, pinned_signers=test_pins,
    )
    if sum("cryptographic verification failed" in e for e in changed_errors) != 2:
        print("RC.1 self-test FAILED: pair-only edit escaped signatures", file=sys.stderr)
        return 1

    if not evaluate_rc1_evidence(
        good,
        expected_version=good["version"],
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        expected_ndjson_by_class=class_hashes,
        min_diff_scenarios=min_diff,
        pinned_signers=None,
    ):
        print("RC1 self-test FAILED: fail-open when pinned_signers is omitted", file=sys.stderr)
        return 1

    print(
        f"verify_rc1_gate --self-test OK: 1 real-crypto (ML-DSA-87 + ssh-mldsa44-ed25519) admit + "
        f"{len(strict_bad_inputs)} strict-JSON refusals + {len(bad_cases) + 1} fail-closed refusals verified "
        f"(live normative={live_norm[:16]}..., probe ndjson={live_ndjson[:16]}...)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Fail-Closed RC1 Evidence Gate")
    parser.add_argument("--evidence", type=Path, help="Path to RC1 evidence JSON file")
    parser.add_argument("--pinned-signers", type=Path, help="Path to JSON mapping {signer_id: {alg, pubkey}} (required with --evidence)")
    parser.add_argument("--self-test", action="store_true", help="Run built-in real-PQC admit + fail-closed self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.evidence:
        print("ERROR: specify --evidence <path> --pinned-signers <path> or --self-test", file=sys.stderr)
        return 2
    if not args.pinned_signers:
        print("RC1 REFUSE: --pinned-signers <path> is required (fail-closed)", file=sys.stderr)
        return 1

    try:
        cfg = _load_json_no_dups(ROOT / "spec-config.json")
        floor = _load_json_no_dups(ROOT / "conformance" / "floor.json")
    except Exception as exc:
        print(f"RC.1 REFUSE: invalid spec-config.json or conformance/floor.json ({exc})", file=sys.stderr)
        return 1

    # DEC-01 / W1.5: non-self-test RC.1 gate MUST refuse draft status, an unresolved canonical URI,
    # speclint failures (including --check-graph & DEC-24 fail-closed jsonschema), schema $id drift, and Draft 2020-12 schema violations!
    cfg_errs = validate_rc1_release_config(cfg)
    if cfg_errs:
        for e in cfg_errs:
            print(f"RC.1 REFUSE: {e}", file=sys.stderr)
        return 1

    id_errs = verify_schema_ids(ROOT, cfg.get("spec_base_url", ""))
    if id_errs:
        for e in id_errs:
            print(f"RC.1 REFUSE: {e}", file=sys.stderr)
        return 1

    if speclint.lint(check_graph=True) != 0:
        print("RC.1 REFUSE: tools/speclint.py --check-graph lint failed", file=sys.stderr)
        return 1

    evidence, ev_err = parse_strict_evidence_bytes(args.evidence.read_bytes())
    if ev_err is not None or evidence is None:
        print(f"RC.1 REFUSE: evidence fails strict SPEC-01 JSON parsing ({ev_err})", file=sys.stderr)
        return 1

    ctx = cv.SpecContext(ROOT)
    rc1_schema_val = cv.jsonschema.Draft202012Validator(
        ctx.schemas["curator-rc1-evidence.schema.json"], registry=ctx.schema_registry
    )
    schema_errs = sorted(rc1_schema_val.iter_errors(evidence), key=lambda e: list(e.path))
    if schema_errs:
        for se in schema_errs:
            print(f"RC.1 REFUSE: curator-rc1-evidence.schema.json violation: {se.message}", file=sys.stderr)
        return 1

    pinned, pin_err = cv._parse_strict_json(args.pinned_signers.read_bytes(), forbid_null=True)
    if pin_err is not None or pinned is None:
        print(f"RC.1 REFUSE: pinned-signers fails strict SPEC-01 JSON parsing ({pin_err})", file=sys.stderr)
        return 1

    expected_ndjson_all = compute_canonical_ndjson_sha256(ROOT)
    expected_ndjson_by_class = {
        "all": expected_ndjson_all,
        "core-store": compute_canonical_ndjson_sha256(ROOT, "core-store"),
        "core-launch": compute_canonical_ndjson_sha256(ROOT, "core-launch"),
    }
    raw_min_diff = floor.get("floors", {}).get("min_differential_scenarios", 15)
    min_diff = max(1, raw_min_diff) if type(raw_min_diff) is int else 15

    errs = evaluate_rc1_evidence(
        evidence,
        expected_version=cfg["version"],
        expected_normative_sha=speclint.compute_normative_tree_sha256(cfg),
        expected_vectors_sha=compute_vectors_tree_sha256(ROOT),
        expected_ndjson_sha=expected_ndjson_all,
        expected_ndjson_by_class=expected_ndjson_by_class,
        min_diff_scenarios=min_diff,
        pinned_signers=pinned,
    )
    if errs:
        for e in errs:
            print(f"RC.1 REFUSE: {e}", file=sys.stderr)
        return 1
    print("verify_rc1_gate OK: RC.1 evidence cryptographically admitted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
