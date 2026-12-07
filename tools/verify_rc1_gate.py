#!/usr/bin/env python3
"""Curator v2 Fail-Closed RC1 Dual-Implementation Evidence Gate (CONFORMANCE.md §4, P-6).

Verifies an RC1 release-candidate evidence bundle binding:
  - live recomputed `normative_tree_sha256` (excluding `profiles/drafts/`),
  - live recomputed `vectors_tree_sha256`,
  - live recomputed `canonical_ndjson_sha256` from `tools/curator_verifier.py --emit-ndjson`,
  - both independent implementations (`go-curator` and `python-cocoaskills`) passing 100% of
    vectors with identical `canonical_ndjson_sha256` and passing all differential + relay scenarios,
  - closed skip-class registry (NEVER accepts `"fail"`, `"unknown"`, `"incomplete"`, or unlisted skips),
  - PQC (`ml-dsa-87`/`slh-dsa-shake-256s`) + SSH (`ssh-mldsa44-ed25519`) signer attestations.
  - SHA-1 `repo_commit` is treated strictly as an informational locator, NEVER a security root.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import speclint  # noqa: E402

REQUIRED_IMPLS = ("go-curator", "python-cocoaskills")
CLOSED_SKIP_CLASSES = frozenset({"os_darwin_only", "os_windows_only", "hardware_fido_absent"})
PQC_SIGN_ALGS = frozenset({"ml-dsa-87", "ml-dsa-65", "slh-dsa-shake-256s"})
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_LOWER_RE = re.compile(r"^[0-9a-f]+$")


def _load_alg_sig_bytes(root: Path = ROOT) -> dict[str, int]:
    doc = json.loads((root / "registry" / "crypto-algorithms.json").read_text(encoding="utf-8"))
    out: dict[str, int] = {}
    for a in doc.get("algorithms", []):
        if isinstance(a.get("sig_bytes"), int):
            out[a["id"]] = a["sig_bytes"]
    return out


def compute_vectors_tree_sha256(root: Path = ROOT) -> str:
    h = hashlib.sha256()
    for p in sorted((root / "vectors").glob("*.json")):
        rel = p.relative_to(root).as_posix()
        h.update(rel.encode("utf-8") + b"\x00" + hashlib.sha256(p.read_bytes()).hexdigest().encode("ascii") + b"\n")
    return h.hexdigest()


def compute_canonical_ndjson_sha256(root: Path = ROOT) -> str:
    proc = subprocess.run(
        [sys.executable, str(root / "tools" / "curator_verifier.py"), "--emit-ndjson"],
        cwd=str(root),
        check=True,
        capture_output=True,
    )
    return hashlib.sha256(proc.stdout).hexdigest()


def evaluate_rc1_evidence(
    evidence: dict[str, Any],
    *,
    expected_normative_sha: str,
    expected_vectors_sha: str,
    expected_ndjson_sha: str,
    min_diff_scenarios: int,
    pinned_signers: dict[str, str] | None = None,
    alg_sig_bytes: dict[str, int] | None = None,
) -> list[str]:
    """Return list of fail-closed errors (empty list == ADMIT)."""
    errors: list[str] = []
    sig_lengths = alg_sig_bytes if alg_sig_bytes is not None else _load_alg_sig_bytes(ROOT)

    if evidence.get("type") != "curator-rc1-evidence/2":
        errors.append(f"invalid evidence type {evidence.get('type')!r}")
    if evidence.get("normative_tree_sha256") != expected_normative_sha:
        errors.append("normative_tree_sha256 mismatch with current normative corpus")
    if evidence.get("vectors_tree_sha256") != expected_vectors_sha:
        errors.append("vectors_tree_sha256 mismatch with current vectors/*.json")
    if evidence.get("canonical_ndjson_sha256") != expected_ndjson_sha:
        errors.append("canonical_ndjson_sha256 mismatch with reference verifier")
    diff_sha = evidence.get("differential_digest_sha256")
    if not isinstance(diff_sha, str) or not HEX64_RE.match(diff_sha):
        errors.append("missing or malformed differential_digest_sha256 (must be 64 lowercase hex)")

    # Independent dual-implementation check
    impls = evidence.get("implementations")
    if not isinstance(impls, dict):
        errors.append("missing implementations map")
        return errors

    for req_impl in REQUIRED_IMPLS:
        entry = impls.get(req_impl)
        if not isinstance(entry, dict):
            errors.append(f"missing required independent implementation evidence: {req_impl}")
            continue
        if entry.get("status") != "pass":
            errors.append(f"{req_impl}: status={entry.get('status')!r} (must be 'pass'; fail/unknown/incomplete refused)")
        if entry.get("canonical_ndjson_sha256") != expected_ndjson_sha:
            errors.append(f"{req_impl}: canonical_ndjson_sha256 diverges from reference verifier")
        if int(entry.get("differential_scenarios_passed", 0)) < min_diff_scenarios:
            errors.append(
                f"{req_impl}: differential_scenarios_passed={entry.get('differential_scenarios_passed')} < {min_diff_scenarios}"
            )
        if entry.get("crossover_relay_status") != "pass":
            errors.append(f"{req_impl}: crossover_relay_status={entry.get('crossover_relay_status')!r} != 'pass'")
        for skip in entry.get("platform_skips", []):
            if skip not in CLOSED_SKIP_CLASSES:
                errors.append(f"{req_impl}: unregistered skip class {skip!r} (outside closed skip registry)")

    # PQC + SSH detached attestations required, with exact hex length & mandatory pinned signer verification (HIGH-09)
    if not isinstance(pinned_signers, dict) or not pinned_signers:
        errors.append("missing mandatory non-empty pinned_signers map (fail-closed)")
    atts = evidence.get("attestations")
    if not isinstance(atts, list) or not atts:
        errors.append("missing detached implementer attestations")
    else:
        algs = {a.get("alg") for a in atts if isinstance(a, dict)}
        if not (algs & PQC_SIGN_ALGS):
            errors.append("missing mandatory PQC attestation (ml-dsa-87 / ml-dsa-65 / slh-dsa-shake-256s)")
        if "ssh-mldsa44-ed25519" not in algs:
            errors.append("missing mandatory OpenSSH 10.6+ hybrid attestation (ssh-mldsa44-ed25519)")
        seen_signers: set[str] = set()
        for a in atts:
            if not isinstance(a, dict):
                errors.append("malformed attestation entry")
                continue
            sid = a.get("signer_id")
            alg = a.get("alg")
            sig_hex = a.get("sig_hex")
            if not isinstance(sid, str) or not sid or not isinstance(alg, str) or not isinstance(sig_hex, str):
                errors.append("malformed attestation entry")
                continue
            if sid in seen_signers:
                errors.append(f"duplicate attestation from signer {sid!r}")
            seen_signers.add(sid)
            if not HEX_LOWER_RE.match(sig_hex) or (len(sig_hex) % 2) != 0:
                errors.append(f"attestation {sid!r}: sig_hex is not valid lowercase hex")
            elif all(ch == "0" for ch in sig_hex):
                errors.append(f"attestation {sid!r}: all-zero dummy signature forbidden")
            else:
                req_bytes = sig_lengths.get(alg)
                if req_bytes is not None and len(sig_hex) != req_bytes * 2:
                    errors.append(
                        f"attestation {sid!r} ({alg}): sig_hex length {len(sig_hex)//2} B != required {req_bytes} B"
                    )
                elif req_bytes is None and len(sig_hex) < 128:
                    errors.append(f"attestation {sid!r} ({alg}): sig_hex shorter than minimum 64 bytes")
            if isinstance(pinned_signers, dict) and pinned_signers:
                if sid not in pinned_signers:
                    errors.append(f"attestation signer {sid!r} is NOT in pinned implementer-signers pin set")
                elif pinned_signers[sid] != alg:
                    errors.append(f"attestation signer {sid!r} alg {alg!r} != pinned alg {pinned_signers[sid]!r}")

    return errors


def run_self_test() -> int:
    cfg = json.loads((ROOT / "spec-config.json").read_text(encoding="utf-8"))
    floor = json.loads((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))
    sig_lengths = _load_alg_sig_bytes(ROOT)
    norm_sha = speclint.compute_normative_tree_sha256(cfg)
    vec_sha = compute_vectors_tree_sha256(ROOT)
    ndjson_sha = compute_canonical_ndjson_sha256(ROOT)
    min_diff = max(1, int(floor.get("floors", {}).get("min_differential_scenarios", 10)))

    test_pins = {
        "relux-release-pqc": "ml-dsa-87",
        "relux-release-ssh": "ssh-mldsa44-ed25519",
    }
    pqc_sig_hex = "aa" * sig_lengths["ml-dsa-87"]
    ssh_sig_hex = "bb" * sig_lengths.get("ssh-mldsa44-ed25519", 2484)

    good: dict[str, Any] = {
        "type": "curator-rc1-evidence/2",
        "version": cfg["version"],
        "repo_commit_locator": "0" * 40,
        "normative_tree_sha256": norm_sha,
        "vectors_tree_sha256": vec_sha,
        "canonical_ndjson_sha256": ndjson_sha,
        "differential_digest_sha256": "a" * 64,
        "implementations": {
            "go-curator": {
                "status": "pass",
                "canonical_ndjson_sha256": ndjson_sha,
                "differential_scenarios_passed": min_diff,
                "crossover_relay_status": "pass",
                "platform_skips": ["os_darwin_only"],
            },
            "python-cocoaskills": {
                "status": "pass",
                "canonical_ndjson_sha256": ndjson_sha,
                "differential_scenarios_passed": min_diff,
                "crossover_relay_status": "pass",
                "platform_skips": [],
            },
        },
        "attestations": [
            {"signer_id": "relux-release-pqc", "alg": "ml-dsa-87", "sig_hex": pqc_sig_hex},
            {"signer_id": "relux-release-ssh", "alg": "ssh-mldsa44-ed25519", "sig_hex": ssh_sig_hex},
        ],
    }

    errs = evaluate_rc1_evidence(
        good,
        expected_normative_sha=norm_sha,
        expected_vectors_sha=vec_sha,
        expected_ndjson_sha=ndjson_sha,
        min_diff_scenarios=min_diff,
        pinned_signers=test_pins,
        alg_sig_bytes=sig_lengths,
    )
    if errs:
        print(f"RC1 self-test FAILED on valid bundle: {errs}", file=sys.stderr)
        return 1

    # 9 mandatory fail-closed negative tests (incl. wrong sig byte length, bogus hex, unpinned signer per HIGH-09)
    bad_cases: list[tuple[str, dict[str, Any]]] = [
        ("stale_normative_sha", {**good, "normative_tree_sha256": "f" * 64}),
        ("ndjson_mismatch", {**good, "canonical_ndjson_sha256": "e" * 64}),
        (
            "unknown_impl_status",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "go-curator": {**good["implementations"]["go-curator"], "status": "unknown"},
                },
            },
        ),
        (
            "unregistered_skip_class",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "python-cocoaskills": {**good["implementations"]["python-cocoaskills"], "platform_skips": ["flaky_ci"]},
                },
            },
        ),
        ("single_impl_only", {**good, "implementations": {"go-curator": good["implementations"]["go-curator"]}}),
        ("missing_pqc_attestation", {**good, "attestations": [{"signer_id": "relux-release-ssh", "alg": "ssh-mldsa44-ed25519", "sig_hex": ssh_sig_hex}]}),
        ("truncated_pqc_sig_length", {**good, "attestations": [{"signer_id": "relux-release-pqc", "alg": "ml-dsa-87", "sig_hex": "aa" * 64}, good["attestations"][1]]}),
        ("all_zero_dummy_sig", {**good, "attestations": [{"signer_id": "relux-release-pqc", "alg": "ml-dsa-87", "sig_hex": "00" * sig_lengths["ml-dsa-87"]}, good["attestations"][1]]}),
        ("unpinned_signer_id", {**good, "attestations": [{"signer_id": "rogue-signer", "alg": "ml-dsa-87", "sig_hex": pqc_sig_hex}, good["attestations"][1]]}),
        ("non_hex_diff_digest", {**good, "differential_digest_sha256": "z" * 64}),
    ]
    for name, bad in bad_cases:
        berrs = evaluate_rc1_evidence(
            bad,
            expected_normative_sha=norm_sha,
            expected_vectors_sha=vec_sha,
            expected_ndjson_sha=ndjson_sha,
            min_diff_scenarios=min_diff,
            pinned_signers=test_pins,
            alg_sig_bytes=sig_lengths,
        )
        if not berrs:
            print(f"RC1 self-test FAILED: fail-open on negative case {name}", file=sys.stderr)
            return 1

    if not evaluate_rc1_evidence(
        good,
        expected_normative_sha=norm_sha,
        expected_vectors_sha=vec_sha,
        expected_ndjson_sha=ndjson_sha,
        min_diff_scenarios=min_diff,
        pinned_signers=None,
        alg_sig_bytes=sig_lengths,
    ):
        print("RC1 self-test FAILED: fail-open when pinned_signers is omitted", file=sys.stderr)
        return 1

    print(
        f"verify_rc1_gate --self-test OK: 1 valid admit + {len(bad_cases) + 1} fail-closed refusals verified "
        f"(normative={norm_sha[:16]}..., ndjson={ndjson_sha[:16]}...)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Fail-Closed RC1 Evidence Gate")
    parser.add_argument("--evidence", type=Path, help="Path to RC1 evidence JSON file")
    parser.add_argument("--pinned-signers", type=Path, help="Path to JSON mapping {signer_id: alg} (required with --evidence)")
    parser.add_argument("--self-test", action="store_true", help="Run built-in admit + fail-closed self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.evidence:
        print("ERROR: specify --evidence <path> --pinned-signers <path> or --self-test", file=sys.stderr)
        return 2
    if not args.pinned_signers:
        print("RC1 REFUSE: --pinned-signers <path> is required (fail-closed)", file=sys.stderr)
        return 1

    cfg = json.loads((ROOT / "spec-config.json").read_text(encoding="utf-8"))
    floor = json.loads((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))
    evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
    pinned = json.loads(args.pinned_signers.read_text(encoding="utf-8"))
    errs = evaluate_rc1_evidence(
        evidence,
        expected_normative_sha=speclint.compute_normative_tree_sha256(cfg),
        expected_vectors_sha=compute_vectors_tree_sha256(ROOT),
        expected_ndjson_sha=compute_canonical_ndjson_sha256(ROOT),
        min_diff_scenarios=int(floor.get("floors", {}).get("min_differential_scenarios", 10)),
        pinned_signers=pinned if isinstance(pinned, dict) else None,
    )
    if errs:
        for e in errs:
            print(f"RC1 REFUSE: {e}", file=sys.stderr)
        return 1
    print("verify_rc1_gate OK: RC1 evidence admitted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
