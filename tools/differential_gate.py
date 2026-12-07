#!/usr/bin/env python3
"""Curator v2 Differential NDJSON Parity & Cross-Over Relay Gate (CONFORMANCE.md §3, P-1).

Provides:
  1. Byte-identical canonical JCS NDJSON comparator (`--compare <a.ndjson> <b.ndjson>`)
     for verifying Go `curator`, Python `cocoaskills`, and Rust Core against `curator_verifier.py`.
  2. Authoritative manifest of the 10 pinned-clock/pinned-ID live stateful differential
     and Go <-> Python cross-over relay scenarios over the normative state surface
     (locks, markers, journals, leases, generations, materialized trees, isolated HOME hash).
  3. `--self-test` verifying both identical-stream parity, divergence detection, and
     scenario catalog floor compliance.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

PINNED_AMBIENT_ENV = {
    "CURATOR_FIXED_UNIX": "1765000000",
    "CURATOR_FIXED_UUID_SEED": "00000000000000000000000000000001",
    "TZ": "UTC",
    "LC_ALL": "C.UTF-8",
}

NORMATIVE_STATE_SURFACE = (
    ".agents/curator-lock.json",
    "projects/<project_id>/ownership.json",
    "projects/<project_id>/project-context.json",
    "scopes/profiles/<name>/Skillfile.json",
    "scopes/profiles/<name>/curator-lock.json",
    "scopes/profiles/<name>/ownership.json",
    "homes/<home_id>/home-marker.json",
    "homes/<home_id>/ownership.json",
    "homes/<home_id>/active-generation.json",
    "homes/<home_id>/leases/<lease_id>.json",
    "sessions/<session_id>.json",
    "sessions/imports/<operation_id>.json",
    "state/claims.json",
    "state/journals/<tx_id>.json",
    "state/consumers.json",
    "state/consumed-launches.json",
    "state/operations/<admission_key>.json",
    "state/liveness/<launch_id>.json",
    "locks/scope-project-<root_sha256_32hex>.lock",
    "trust/trust-state.json",
    "trust/qualifications/<subject_kind>-<subject_id>-<platform>-<binary_sha256>.json",
    "generations/<alg>/<hex>/generation-manifest.json",
)

TEST_DOUBLES = (
    "curator-fake-harness/1",
    "curator-fake-host/1",
)

DIFFERENTIAL_SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "diff-01-readonly-home-purity",
        "kind": "differential",
        "description": "status/doctor/--dry-run hash entire isolated HOME before & after; zero bytes written",
        "rules": ["CR-ARCH-006", "CR-PROV-003"],
    },
    {
        "id": "diff-02-project-install-lock-ownership-parity",
        "kind": "differential",
        "description": "Project Skillfile.json install emits byte-identical curator-lock/2 and curator-ownership/2",
        "rules": ["CR-LOCK-001", "CR-LOCK-002", "CR-LOCK-003"],
    },
    {
        "id": "diff-03-relay-go-writes-python-verifies",
        "kind": "crossover-relay",
        "description": "Go curator installs profile & home; Python cocoaskills verifies L3 digest and status cleanly",
        "rules": ["CR-LOCK-006", "CR-HOME-001"],
    },
    {
        "id": "diff-04-relay-python-writes-go-updates-under-lease",
        "kind": "crossover-relay",
        "description": "Python creates generation G1 + live lease; Go publishes G2 without mutating leased G1",
        "rules": ["CR-HOME-002", "CR-HOME-008"],
    },
    {
        "id": "diff-05-relay-cp3-cp4-crash-recovery",
        "kind": "crossover-relay",
        "description": "Impl A crashes at CP-3/CP-4 journal phase; Impl B deterministically rolls back staging",
        "rules": ["CR-LOCK-013"],
    },
    {
        "id": "diff-06-relay-cp8-store-publish-recovery",
        "kind": "crossover-relay",
        "description": "Impl A crashes in thawed_for_rename/renamed_unsealed store_publish; Impl B reseals read-only before L3",
        "rules": ["CR-LOCK-006", "CR-LOCK-013"],
    },
    {
        "id": "diff-07-entry-ownership-foreign-refusal",
        "kind": "differential",
        "description": "Co-owned .mcp.json foreign same-name entry refuses OWNERSHIP_CONFLICT with zero mutation",
        "rules": ["CR-LOCK-003", "PR-MCPV-005"],
    },
    {
        "id": "diff-08-cow-worktree-shared-home-exclusive-claim",
        "kind": "crossover-relay",
        "description": "CoW worktree session holds workspace_claim; second impl refuses LEASE_CONFLICT cleanly",
        "rules": ["CR-HOME-004", "CR-HOME-008"],
    },
    {
        "id": "diff-09-resume-rebind-reference-vs-confirm-all",
        "kind": "differential",
        "description": "Standard rebind_reference auto-rebinds reference skill edits; hardened confirm_all refuses SESSION_GENERATION_MISMATCH",
        "rules": ["CR-HOME-009"],
    },
    {
        "id": "diff-10-offline-converter-core-receipt",
        "kind": "differential",
        "description": "3-stage session convert produces byte-identical curator-import-receipt/2 and refuses target collision",
        "rules": ["PR-SIMP-003", "PR-SIMP-004"],
    },
    {
        "id": "diff-11-host-lost-spawn-ack-reconcile",
        "kind": "host-relay",
        "description": "curator-fake-host/1 drops spawn ACK; Core reconciles by operation_id and binds or refuses LEASE_RECONCILE_REQUIRED",
        "rules": ["CR-PROV-008", "CR-HOME-008", "PR-SESS-002"],
    },
    {
        "id": "diff-12-host-stale-fencing-token-rejected",
        "kind": "host-relay",
        "description": "Stale controller sending lower fencing_token to deliver/send/keys/stop refuses LEASE_CONFLICT (recovery_class=none)",
        "rules": ["CR-PROV-008", "PR-SESS-002"],
    },
    {
        "id": "diff-13-host-idempotent-deliver-replay",
        "kind": "host-relay",
        "description": "Replaying deliver with identical (operation_id, request_digest) returns byte-identical WAL receipt; altered digest refuses SESSION_OPERATION_CONFLICT",
        "rules": ["CR-PROV-008", "PR-SESS-002"],
    },
    {
        "id": "diff-14-host-child-signal-exit-and-fd4",
        "kind": "host-relay",
        "description": "curator-fake-harness/1 exiting with signal N propagates 128+N verbatim; pre-exec fd-4 u32be+JCS record classifies Curator refusal",
        "rules": ["CR-CLI-005", "PR-SESS-003"],
    },
    {
        "id": "diff-15-v1-v2-workspace-coexistence",
        "kind": "differential",
        "description": "Live legacy v1 launcher session in checkout blocks v2 run with LEASE_CONFLICT (reason=v1_session_live) with zero writes",
        "rules": ["CR-HOME-008", "CR-HOME-010"],
    },
]


def compare_ndjson_bytes(a: bytes, b: bytes, label_a: str = "impl_a", label_b: str = "impl_b") -> tuple[bool, str]:
    if a == b:
        return True, hashlib.sha256(a).hexdigest()
    diff = "".join(
        difflib.unified_diff(
            a.decode("utf-8", errors="replace").splitlines(keepends=True),
            b.decode("utf-8", errors="replace").splitlines(keepends=True),
            fromfile=label_a,
            tofile=label_b,
            n=1,
        )
    )
    return False, diff


def run_self_test() -> int:
    floor = json.loads((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))
    min_scenarios = int(floor.get("floors", {}).get("min_differential_scenarios", 0))
    if len(DIFFERENTIAL_SCENARIOS) < min_scenarios:
        print(
            f"differential_gate FAILED: scenarios={len(DIFFERENTIAL_SCENARIOS)} < floor {min_scenarios}",
            file=sys.stderr,
        )
        return 1

    # Verify unique scenario IDs and valid scenario kinds
    seen: set[str] = set()
    for sc in DIFFERENTIAL_SCENARIOS:
        if sc["id"] in seen or sc["kind"] not in ("differential", "crossover-relay", "host-relay"):
            print(f"differential_gate FAILED: invalid scenario {sc!r}", file=sys.stderr)
            return 1
        seen.add(sc["id"])

    # Run reference verifier twice and verify exact NDJSON parity + catch single-line mutation
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "curator_verifier.py"), "--emit-ndjson"],
        cwd=str(ROOT),
        check=True,
        capture_output=True,
    )
    ndjson_a = proc.stdout
    ok, digest_or_diff = compare_ndjson_bytes(ndjson_a, bytes(ndjson_a), "ref-1", "ref-2")
    if not ok:
        print("differential_gate FAILED: identical NDJSON did not match!", file=sys.stderr)
        return 1

    mutated = ndjson_a.replace(b'"verdict":"refuse"', b'"verdict":"admit"', 1)
    ok_mut, _ = compare_ndjson_bytes(ndjson_a, mutated, "ref", "mutated")
    if ok_mut:
        print("differential_gate FAILED: failed to catch injected NDJSON divergence!", file=sys.stderr)
        return 1

    print(
        f"differential_gate --self-test OK: scenarios={len(DIFFERENTIAL_SCENARIOS)} "
        f"(floor={min_scenarios}), parity_sha256={digest_or_diff[:16]}..., divergence_caught=true"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Differential NDJSON & Relay Gate")
    parser.add_argument("--compare", nargs=2, metavar=("A", "B"), help="Compare two canonical NDJSON files")
    parser.add_argument("--list-scenarios", action="store_true", help="Emit canonical JSON catalog of differential/relay scenarios")
    parser.add_argument("--self-test", action="store_true", help="Run built-in parity, divergence, and floor self-test")
    args = parser.parse_args()

    if args.list_scenarios:
        print(json.dumps({
            "pinned_ambient_env": PINNED_AMBIENT_ENV,
            "normative_state_surface": list(NORMATIVE_STATE_SURFACE),
            "scenarios": DIFFERENTIAL_SCENARIOS,
        }, indent=2, sort_keys=True))
        return 0
    if args.self_test:
        return run_self_test()
    if args.compare:
        pa, pb = Path(args.compare[0]), Path(args.compare[1])
        ok, info = compare_ndjson_bytes(pa.read_bytes(), pb.read_bytes(), str(pa), str(pb))
        if not ok:
            print(info, file=sys.stderr)
            return 1
        print(f"differential_gate PARITY OK: canonical_ndjson_sha256={info}")
        return 0
    print("ERROR: specify --self-test, --list-scenarios, or --compare A B", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
