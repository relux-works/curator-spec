"""Deterministic 2.0.0-draft.10 Wave 3 Conformance & Regression Vectors.

Covers:
  - HIGH-8 (F-C2-03): Stale selected_meta on downward re-selection (monorepo dir switch + fork source switch)
  - D9-01 / N-3: Strict ASCII 0x20-only SemVer range tokenization
  - D9-02 / XC-04 / N-15: Real skill "root" in curator-lock/2 requirers[], "con" ban in by_requirer
  - D9-03: Resolver -> lock serialization golden (root range + self revision + mixed range+revision)
  - D9-04 / N-4: Explicit SemVer numeric component <= uint64::MAX boundary
  - DEC-27 & D9-N3: Native Windows PE trampoline launchers + POSIX PYTHONPYCACHEPREFIX absolute-path guard
  - A-W03: dir_tree_digest unknown entry key rejection
  - DEC-29 & Real Curator v1 Compat (D5-5, D9-08, A-W05, N-8): Pure Curator v1_translate full-shape coverage
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable

import curator_verifier as cv

ROOT = Path(__file__).resolve().parent.parent


def _with_lock_digest(doc: dict[str, Any]) -> dict[str, Any]:
    out = dict(doc)
    body = {k: v for k, v in out.items() if k != "lock_digest"}
    out["lock_digest"] = "sha256:" + hashlib.sha256(
        b"curator-lock-digest/2\x00" + cv.jcs_encode(body).encode("utf-8")
    ).hexdigest()
    return out


def build_draft10_w3_security_cases(
    ctx: cv.SpecContext,
    case_fn: Callable[..., dict[str, Any]],
    *,
    d_a: str,
    d_b: str,
    h_a: str,
    h_b: str,
    h_bin: str,
    proj_id: str,
    valid_core_lock: dict[str, Any],
) -> list[dict[str, Any]]:
    del h_bin, valid_core_lock
    cases: list[dict[str, Any]] = []

    live_pc_doc = json.loads((ROOT / "data" / "protected-commands.json").read_text(encoding="utf-8"))
    live_pc_cmds = live_pc_doc["commands"]
    live_pc_digest = cv.run_digest_compute(
        ctx,
        {
            "kind": "protected_commands",
            "inventory_version": live_pc_doc["inventory_version"],
            "commands": live_pc_cmds,
            "reserved_prefixes": live_pc_doc["reserved_prefixes"],
            "windows_executable_suffixes": live_pc_doc["windows_executable_suffixes"],
        },
    )["outputs"]["digest"]

    src1 = "git:" + ("a" * 32)
    src2 = "git:" + ("b" * 32)
    c1 = "1" * 40
    c2 = "2" * 40
    root_h32 = "c" * 32
    tramp_pin = "sha256:" + ("7" * 64)
    tramp_bad = "sha256:" + ("8" * 64)

    # =========================================================================
    # 1. HIGH-8 (F-C2-03): Stale selected_meta on downward re-selection
    # =========================================================================
    cases.extend([
        case_fn(
            "sec-d10-w3-dep-resolve-downward-reselect-same-meta-admit",
            "dependency_resolve",
            "Draft.10 W3 (HIGH-8 control): Downward re-selection keeping identical (kind, source_id, dir) on surviving child admits cleanly",
            {
                "roots": [
                    {"name": "a", "source_id": src1, "dir": "skills/a", "range": ">=1.0.0"},
                    {"name": "z", "source_id": src1, "dir": "skills/z", "tag": "v1.0.0"},
                ],
                "sources": {
                    src1: {
                        "tags": {"v1.0.0": c1, "v2.0.0": c2},
                        "commits": {
                            c2: {
                                "skills/a": {
                                    "name": "a",
                                    "dependencies": [{"name": "helper", "source": src1, "dir": "skills/dir1", "tag": "v1.0.0"}],
                                },
                            },
                            c1: {
                                "skills/a": {
                                    "name": "a",
                                    "dependencies": [{"name": "helper", "source": src1, "dir": "skills/dir1", "tag": "v1.0.0"}],
                                },
                                "skills/dir1": {"name": "helper", "dependencies": []},
                                "skills/z": {
                                    "name": "z",
                                    "dependencies": [{"name": "a", "source": src1, "dir": "skills/a", "range": "<2.0.0"}],
                                },
                            },
                        },
                    },
                },
            },
            {"verdict": "admit", "refusal_code": None},
            rule_ids=["CR-MNFT-008"],
        ),
        case_fn(
            "sec-d10-w3-dep-resolve-reselect-monorepo-dir-switch-refused",
            "dependency_resolve",
            "Draft.10 W3 (HIGH-8 / F-C2-03): Downward re-selection switching surviving child monorepo dir1 -> dir2 with same (oid, semver) refuses backtracking_required",
            {
                "roots": [
                    {"name": "a", "source_id": src1, "dir": "skills/a", "range": ">=1.0.0"},
                    {"name": "z", "source_id": src1, "dir": "skills/z", "tag": "v1.0.0"},
                ],
                "sources": {
                    src1: {
                        "tags": {"v1.0.0": c1, "v2.0.0": c2},
                        "commits": {
                            c2: {
                                "skills/a": {
                                    "name": "a",
                                    "dependencies": [{"name": "helper", "source": src1, "dir": "skills/dir1", "tag": "v1.0.0"}],
                                },
                            },
                            c1: {
                                "skills/a": {
                                    "name": "a",
                                    "dependencies": [{"name": "helper", "source": src1, "dir": "skills/dir2", "tag": "v1.0.0"}],
                                },
                                "skills/dir1": {"name": "helper", "dependencies": []},
                                "skills/dir2": {
                                    "name": "helper",
                                    "dependencies": [{"name": "extra", "source": src1, "dir": "skills/extra", "tag": "v1.0.0"}],
                                },
                                "skills/extra": {"name": "extra", "dependencies": []},
                                "skills/z": {
                                    "name": "z",
                                    "dependencies": [{"name": "a", "source": src1, "dir": "skills/a", "range": "<2.0.0"}],
                                },
                            },
                        },
                    },
                },
            },
            {
                "verdict": "refuse",
                "refusal_code": "SCOPE_RESOLUTION_CONFLICT",
                "outputs": {"reason": "backtracking_required", "resource": "helper", "requirers": ["a"]},
            },
            rule_ids=["CR-MNFT-008"],
            positive_control_id="sec-d10-w3-dep-resolve-downward-reselect-same-meta-admit",
        ),
        case_fn(
            "sec-d10-w3-dep-resolve-reselect-fork-source-switch-refused",
            "dependency_resolve",
            "Draft.10 W3 (HIGH-8 / F-C2-03): Downward re-selection switching surviving child fork git:s1 -> git:s2 with same (oid, semver) refuses backtracking_required",
            {
                "roots": [
                    {"name": "a", "source_id": src1, "dir": "skills/a", "range": ">=1.0.0"},
                    {"name": "z", "source_id": src1, "dir": "skills/z", "tag": "v1.0.0"},
                ],
                "sources": {
                    src1: {
                        "tags": {"v1.0.0": c1, "v2.0.0": c2},
                        "commits": {
                            c2: {
                                "skills/a": {
                                    "name": "a",
                                    "dependencies": [{"name": "helper", "source": src1, "dir": "skills/helper", "tag": "v1.0.0"}],
                                },
                            },
                            c1: {
                                "skills/a": {
                                    "name": "a",
                                    "dependencies": [{"name": "helper", "source": src2, "dir": "skills/helper", "tag": "v1.0.0"}],
                                },
                                "skills/helper": {"name": "helper", "dependencies": []},
                                "skills/z": {
                                    "name": "z",
                                    "dependencies": [{"name": "a", "source": src1, "dir": "skills/a", "range": "<2.0.0"}],
                                },
                            },
                        },
                    },
                    src2: {
                        "tags": {"v1.0.0": c1},
                        "commits": {
                            c1: {
                                "skills/helper": {"name": "helper", "dependencies": []},
                            },
                        },
                    },
                },
            },
            {
                "verdict": "refuse",
                "refusal_code": "SCOPE_RESOLUTION_CONFLICT",
                "outputs": {"reason": "backtracking_required", "resource": "helper", "requirers": ["a"]},
            },
            rule_ids=["CR-MNFT-008"],
            positive_control_id="sec-d10-w3-dep-resolve-downward-reselect-same-meta-admit",
        ),
    ])

    # =========================================================================
    # 2. D9-01 / N-3: Strict ASCII 0x20-only SemVer range tokenization
    # =========================================================================
    def _range_case(rng: str) -> dict[str, Any]:
        return {
            "roots": [{"name": "pkg", "source_id": src1, "dir": "skills/pkg", "range": rng}],
            "sources": {
                src1: {
                    "tags": {"v1.2.0": c1},
                    "commits": {c1: {"skills/pkg": {"name": "pkg", "dependencies": []}}},
                },
            },
        }

    cases.extend([
        case_fn(
            "sec-d10-w3-semver-range-multi-ascii-space-admit",
            "dependency_resolve",
            "Draft.10 W3 (D9-01 / N-3): Compound SemVer range separated by multiple ASCII SP (0x20) tokens admits",
            _range_case(">=1.0.0  <2.0.0"),
            {"verdict": "admit", "refusal_code": None},
            rule_ids=["CR-MNFT-008"],
        ),
        case_fn(
            "sec-d10-w3-semver-range-leading-space-refused",
            "dependency_resolve",
            "Draft.10 W3 (D9-01 / N-3): SemVer range with leading ASCII space ' ^1.0.0' refuses MANIFEST_INVALID",
            _range_case(" ^1.0.0"),
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID"},
            rule_ids=["CR-MNFT-008"],
            positive_control_id="sec-d10-w3-semver-range-multi-ascii-space-admit",
        ),
        case_fn(
            "sec-d10-w3-semver-range-trailing-space-refused",
            "dependency_resolve",
            "Draft.10 W3 (D9-01 / N-3): SemVer range with trailing ASCII space '^1.0.0 ' refuses MANIFEST_INVALID",
            _range_case("^1.0.0 "),
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID"},
            rule_ids=["CR-MNFT-008"],
            positive_control_id="sec-d10-w3-semver-range-multi-ascii-space-admit",
        ),
        case_fn(
            "sec-d10-w3-semver-range-tab-separator-refused",
            "dependency_resolve",
            "Draft.10 W3 (D9-01 / N-3): SemVer range using ASCII TAB (0x09) separator refuses MANIFEST_INVALID",
            _range_case(">=1.0.0\t<2.0.0"),
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID"},
            rule_ids=["CR-MNFT-008"],
            positive_control_id="sec-d10-w3-semver-range-multi-ascii-space-admit",
        ),
        case_fn(
            "sec-d10-w3-semver-range-nbsp-separator-refused",
            "dependency_resolve",
            "Draft.10 W3 (D9-01 / N-3): SemVer range using Unicode NBSP (U+00A0) separator refuses MANIFEST_INVALID",
            _range_case(">=1.0.0\u00a0<2.0.0"),
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID"},
            rule_ids=["CR-MNFT-008"],
            positive_control_id="sec-d10-w3-semver-range-multi-ascii-space-admit",
        ),
        case_fn(
            "sec-d10-w3-semver-range-lf-separator-refused",
            "dependency_resolve",
            "Draft.10 W3 (D9-01 / N-3): SemVer range using ASCII LF (0x0A) separator refuses MANIFEST_INVALID",
            _range_case(">=1.0.0\n<2.0.0"),
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID"},
            rule_ids=["CR-MNFT-008"],
            positive_control_id="sec-d10-w3-semver-range-multi-ascii-space-admit",
        ),
    ])

    # =========================================================================
    # 3. D9-02 / XC-04 / N-15 & D9-03: Lock requirers[], by_requirer & serialization
    # =========================================================================
    lock_real_root_requirer = _with_lock_digest({
        "type": "curator-lock/2",
        "spec_version": "2.0.0",
        "scope": "project",
        "lock_digest": d_a,
        "protected_commands_pin": {"version": "2.0.0", "digest": live_pc_digest},
        "entries": [
            {
                "resource_id": {"scope": "project", "kind": "skill", "source_id": src1, "dir": "skills/helper", "name": "helper"},
                "manifest_mode": "manifest",
                "mode": "full",
                "requested": {"range": "^1.0.0"},
                "requirers": ["root"],
                "source_pin": {"endpoint": "https://git.example/org/skills.git", "commit_locator": c1},
                "tree_digest": d_b,
                "version": "1.2.0",
            },
        ],
    })
    lock_con_by_requirer = _with_lock_digest({
        "type": "curator-lock/2",
        "spec_version": "2.0.0",
        "scope": "project",
        "lock_digest": d_a,
        "protected_commands_pin": {"version": "2.0.0", "digest": live_pc_digest},
        "entries": [
            {
                "resource_id": {"scope": "project", "kind": "skill", "source_id": src1, "dir": "skills/helper", "name": "helper"},
                "manifest_mode": "manifest",
                "mode": "full",
                "requested": {"by_requirer": {"$root": {"range": "^1.0.0"}, "con": {"revision": c1}}},
                "requirers": ["app"],
                "source_pin": {"endpoint": "https://git.example/org/skills.git", "commit_locator": c1},
                "tree_digest": d_b,
                "version": "1.2.0",
            },
        ],
    })
    lock_d9_03_mixed = _with_lock_digest({
        "type": "curator-lock/2",
        "spec_version": "2.0.0",
        "scope": "project",
        "lock_digest": d_a,
        "protected_commands_pin": {"version": "2.0.0", "digest": live_pc_digest},
        "entries": [
            {
                "resource_id": {"scope": "project", "kind": "skill", "source_id": src1, "dir": "skills/app", "name": "app"},
                "manifest_mode": "manifest",
                "mode": "runtime",
                "requested": {"range": "^1.0.0"},
                "requirers": [],
                "source_pin": {"endpoint": "https://git.example/org/skills.git", "commit_locator": c2},
                "tree_digest": d_b,
                "version": "1.2.0",
            },
            {
                "resource_id": {"scope": "project", "kind": "skill", "source_id": src1, "dir": "skills/helper", "name": "helper"},
                "manifest_mode": "manifest",
                "mode": "full",
                "requested": {"revision": c2},
                "requirers": ["app"],
                "source_pin": {"endpoint": "https://git.example/org/skills.git", "commit_locator": c2},
                "tree_digest": d_b,
            },
            {
                "resource_id": {"scope": "project", "kind": "skill", "source_id": src1, "dir": "skills/shared", "name": "shared"},
                "manifest_mode": "manifest",
                "mode": "full",
                "requested": {"by_requirer": {"$root": {"range": "^1.0.0"}, "app": {"revision": c2}}},
                "requirers": ["app"],
                "source_pin": {"endpoint": "https://git.example/org/skills.git", "commit_locator": c2},
                "tree_digest": d_b,
                "version": "1.2.0",
            },
        ],
    })

    cases.extend([
        case_fn(
            "sec-d10-w3-wire-lock-requirers-real-skill-root-admit",
            "wire_validate",
            "Draft.10 W3 (D9-02 / N-15): curator-lock/2 admits real skill literally named 'root' in requirers[] without cross-entry referential check",
            {"doc": lock_real_root_requirer},
            {"verdict": "admit", "refusal_code": None, "outputs": {"type": "curator-lock/2"}},
            conformance_class="core-store",
            rule_ids=["CR-LOCK-002"],
        ),
        case_fn(
            "sec-d10-w3-wire-lock-by-requirer-win-reserved-con-refused",
            "wire_validate",
            "Draft.10 W3 (XC-04): curator-lock/2 requested.by_requirer rejects Windows reserved SafeName 'con' with WIRE_MEMBER",
            {"doc": lock_con_by_requirer},
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            conformance_class="core-store",
            rule_ids=["CR-LOCK-002"],
            positive_control_id="sec-d10-w3-wire-lock-serialization-mixed-range-revision-golden",
        ),
        case_fn(
            "sec-d10-w3-wire-lock-serialization-mixed-range-revision-golden",
            "wire_validate",
            "Draft.10 W3 (D9-03): Canonical pretty-JCS curator-lock/2 serialization golden covering root range (version + requirers:[]), self revision (omits version), and mixed range+revision (emits version + by_requirer)",
            {"raw_text": cv.jcs_pretty_encode(lock_d9_03_mixed) + "\n", "require_canonical": True},
            {"verdict": "admit", "refusal_code": None, "outputs": {"type": "curator-lock/2"}},
            conformance_class="core-store",
            rule_ids=["CR-WIRE-002", "CR-LOCK-001", "CR-LOCK-002"],
        ),
    ])

    # =========================================================================
    # 4. D9-04 / N-4: Explicit SemVer uint64::MAX numeric component bounds
    # =========================================================================
    u64_max = "18446744073709551615"
    u64_over = "18446744073709551616"
    cases.extend([
        case_fn(
            "sec-d10-w3-semver-u64-max-range-admit",
            "dependency_resolve",
            "Draft.10 W3 (D9-04 / N-4): SemVer range & tag at exact uint64::MAX major (18446744073709551615.0.0) admits",
            {
                "roots": [{"name": "pkg", "source_id": src1, "dir": "skills/pkg", "range": f"^{u64_max}.0.0"}],
                "sources": {
                    src1: {
                        "tags": {f"v{u64_max}.0.0": c1},
                        "commits": {c1: {"skills/pkg": {"name": "pkg", "dependencies": []}}},
                    },
                },
            },
            {"verdict": "admit", "refusal_code": None},
            rule_ids=["CR-MNFT-008"],
        ),
        case_fn(
            "sec-d10-w3-semver-u64-overflow-major-range-refused",
            "dependency_resolve",
            "Draft.10 W3 (D9-04 / N-4): SemVer range with major = uint64::MAX + 1 (18446744073709551616.0.0) refuses MANIFEST_INVALID",
            {
                "roots": [{"name": "pkg", "source_id": src1, "dir": "skills/pkg", "range": f"^{u64_over}.0.0"}],
                "sources": {
                    src1: {
                        "tags": {f"v{u64_max}.0.0": c1},
                        "commits": {c1: {"skills/pkg": {"name": "pkg", "dependencies": []}}},
                    },
                },
            },
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID"},
            rule_ids=["CR-MNFT-008"],
            positive_control_id="sec-d10-w3-semver-u64-max-range-admit",
        ),
        case_fn(
            "sec-d10-w3-semver-u64-overflow-prerelease-range-refused",
            "dependency_resolve",
            "Draft.10 W3 (D9-04 / N-4): SemVer range with numeric prerelease identifier = uint64::MAX + 1 refuses MANIFEST_INVALID",
            {
                "roots": [{"name": "pkg", "source_id": src1, "dir": "skills/pkg", "range": f">=1.0.0-{u64_over}"}],
                "sources": {
                    src1: {
                        "tags": {f"v1.0.0-{u64_max}": c1},
                        "commits": {c1: {"skills/pkg": {"name": "pkg", "dependencies": []}}},
                    },
                },
            },
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID"},
            rule_ids=["CR-MNFT-008"],
            positive_control_id="sec-d10-w3-semver-u64-max-range-admit",
        ),
        case_fn(
            "sec-d10-w3-wire-skill-semver-u64-max-admit",
            "wire_validate",
            "Draft.10 W3 (D9-04 / N-4): curator-skill/2 version at exact uint64::MAX (18446744073709551615.0.0) admits",
            {"doc": {"type": "curator-skill/2", "name": "max-ver", "version": f"{u64_max}.0.0"}},
            {"verdict": "admit", "refusal_code": None, "outputs": {"type": "curator-skill/2"}},
            rule_ids=["CR-WIRE-002"],
        ),
        case_fn(
            "sec-d10-w3-wire-skill-semver-u64-overflow-refused",
            "wire_validate",
            "Draft.10 W3 (D9-04 / N-4): curator-skill/2 version exceeding uint64::MAX (18446744073709551616.0.0) refuses WIRE_MEMBER",
            {"doc": {"type": "curator-skill/2", "name": "over-ver", "version": f"{u64_over}.0.0"}},
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-WIRE-002"],
            positive_control_id="sec-d10-w3-wire-skill-semver-u64-max-admit",
        ),
    ])

    # =========================================================================
    # 5. DEC-27 (Windows PE Trampoline Launcher) & D9-N3 (POSIX PYTHONPYCACHEPREFIX)
    # =========================================================================
    cases.extend([
        case_fn(
            "sec-d10-w3-launcher-win-standard-cmd-format-refused",
            "profile_gate",
            "Draft.10 W3 (DEC-27): Legacy Windows .cmd batch launcher_format is unconditionally refused in standard posture (kills BatBadBut / CVE-2024-24576)",
            {
                "op": "launcher_render",
                "kind": "generation_binary",
                "platform": "windows",
                "posture": "standard",
                "launcher_format": "cmd",
                "alg": "sha256",
                "hex": h_a,
                "rel_posix_path": "bin/mytool.exe",
            },
            {"verdict": "refuse", "refusal_code": "ARTIFACT_POLICY_DENIED"},
            conformance_class="core-launch",
            platforms=["windows"],
            rule_ids=["CR-HOME-002", "CR-LOCK-006"],
            positive_control_id="sec-d10-w3-launcher-win-hardened-pe-trampoline-gen-binary-golden",
        ),
        case_fn(
            "sec-d10-w3-launcher-win-hardened-pe-trampoline-gen-binary-golden",
            "profile_gate",
            "Draft.10 W3 (DEC-27): Hardened Windows generation_binary PE trampoline (.exe + .curator-launch.json) with matching pinned trampoline_sha256 admits CreateProcessW descriptor",
            {
                "op": "launcher_render",
                "kind": "generation_binary",
                "platform": "windows",
                "posture": "hardened",
                "trampoline_sha256": tramp_pin,
                "observed_trampoline_sha256": tramp_pin,
                "alg": "sha256",
                "hex": h_a,
                "rel_posix_path": "bin/mytool.exe",
            },
            {
                "verdict": "admit",
                "refusal_code": None,
                "outputs": {
                    "launcher_format": "pe_trampoline",
                    "trampoline_binary_ext": ".exe",
                    "descriptor_ext": ".curator-launch.json",
                    "exec_mode": "create_process_w",
                    "trampoline_sha256": tramp_pin,
                    "mode": "0444",
                    "line_ending": "none",
                    "host_independent": True,
                },
            },
            conformance_class="core-launch",
            platforms=["windows"],
            rule_ids=["CR-HOME-002", "CR-LOCK-006"],
        ),
        case_fn(
            "sec-d10-w3-launcher-win-hardened-pe-trampoline-gen-wheel-golden",
            "profile_gate",
            "Draft.10 W3 (DEC-27): Hardened Windows generation_wheel PE trampoline emits sealed descriptor + entrypoint.py without cmd.exe",
            {
                "op": "launcher_render",
                "kind": "generation_wheel",
                "platform": "windows",
                "posture": "hardened",
                "trampoline_sha256": tramp_pin,
                "observed_trampoline_sha256": tramp_pin,
                "tool": "ruff-cli",
                "module_name": "ruff.cli",
                "attr_name": "main",
            },
            {
                "verdict": "admit",
                "refusal_code": None,
                "outputs": {
                    "launcher_format": "pe_trampoline",
                    "exec_mode": "create_process_w",
                    "trampoline_sha256": tramp_pin,
                    "host_independent": True,
                },
            },
            module="tool-provisioning-v1",
            platforms=["windows"],
            rule_ids=["PR-TOOL-004"],
        ),
        case_fn(
            "sec-d10-w3-launcher-win-hardened-pe-trampoline-gen-sw-golden",
            "profile_gate",
            "Draft.10 W3 (DEC-27): Hardened Windows generation_script_worker PE trampoline emits sealed CreateProcessW descriptor with -E -s -S -B -P",
            {
                "op": "launcher_render",
                "kind": "generation_script_worker",
                "platform": "windows",
                "posture": "hardened",
                "trampoline_sha256": tramp_pin,
                "observed_trampoline_sha256": tramp_pin,
                "alg": "sha256",
                "hex": h_a,
                "entry_rel_posix": "scripts/run.py",
            },
            {
                "verdict": "admit",
                "refusal_code": None,
                "outputs": {
                    "launcher_format": "pe_trampoline",
                    "exec_mode": "create_process_w",
                    "trampoline_sha256": tramp_pin,
                    "host_independent": True,
                },
            },
            module="script-worker-v1",
            platforms=["windows"],
            rule_ids=["PR-SCRP-002"],
        ),
        case_fn(
            "sec-d10-w3-launcher-win-hardened-missing-trampoline-sha-refused",
            "profile_gate",
            "Draft.10 W3 (DEC-27): Hardened Windows PE trampoline omitting pinned trampoline_sha256 refuses ARTIFACT_POLICY_DENIED",
            {
                "op": "launcher_render",
                "kind": "generation_binary",
                "platform": "windows",
                "posture": "hardened",
                "alg": "sha256",
                "hex": h_a,
                "rel_posix_path": "bin/mytool.exe",
            },
            {"verdict": "refuse", "refusal_code": "ARTIFACT_POLICY_DENIED"},
            conformance_class="core-launch",
            platforms=["windows"],
            rule_ids=["CR-HOME-002", "CR-LOCK-006"],
            positive_control_id="sec-d10-w3-launcher-win-hardened-pe-trampoline-gen-binary-golden",
        ),
        case_fn(
            "sec-d10-w3-launcher-win-trampoline-digest-mismatch-refused",
            "profile_gate",
            "Draft.10 W3 (DEC-27): Windows PE trampoline with observed_trampoline_sha256 != trampoline_sha256 refuses CRYPTO_DIGEST_MISMATCH",
            {
                "op": "launcher_render",
                "kind": "generation_binary",
                "platform": "windows",
                "posture": "hardened",
                "trampoline_sha256": tramp_pin,
                "observed_trampoline_sha256": tramp_bad,
                "alg": "sha256",
                "hex": h_a,
                "rel_posix_path": "bin/mytool.exe",
            },
            {"verdict": "refuse", "refusal_code": "CRYPTO_DIGEST_MISMATCH"},
            conformance_class="core-launch",
            platforms=["windows"],
            rule_ids=["CR-HOME-002", "CR-LOCK-006"],
            positive_control_id="sec-d10-w3-launcher-win-hardened-pe-trampoline-gen-binary-golden",
        ),
        case_fn(
            "sec-d10-w3-launcher-posix-pycache-prefix-absolute-admit",
            "profile_gate",
            "Draft.10 W3 (D9-N3): POSIX generation_wheel with absolute pythonpycacheprefix admits and embeds leading-'/' PYTHONPYCACHEPREFIX case guard",
            {
                "op": "launcher_render",
                "kind": "generation_wheel",
                "platform": "linux",
                "tool": "ruff-cli",
                "pythonpycacheprefix": "/srv/curator/tmp/pyc",
            },
            {"verdict": "admit", "refusal_code": None},
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-004"],
        ),
        case_fn(
            "sec-d10-w3-launcher-posix-pycache-prefix-relative-refused",
            "profile_gate",
            "Draft.10 W3 (D9-N3): POSIX generation_wheel rejects relative pythonpycacheprefix 'rel/pyc' with TREE_UNSAFE",
            {
                "op": "launcher_render",
                "kind": "generation_wheel",
                "platform": "linux",
                "tool": "ruff-cli",
                "pythonpycacheprefix": "rel/pyc",
            },
            {"verdict": "refuse", "refusal_code": "TREE_UNSAFE"},
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-004"],
            positive_control_id="sec-d10-w3-launcher-posix-pycache-prefix-absolute-admit",
        ),
        case_fn(
            "sec-d10-w3-launcher-posix-sw-pycache-prefix-relative-refused",
            "profile_gate",
            "Draft.10 W3 (D9-N3): POSIX generation_script_worker rejects relative pythonpycacheprefix '../pyc' with TREE_UNSAFE",
            {
                "op": "launcher_render",
                "kind": "generation_script_worker",
                "platform": "linux",
                "alg": "sha256",
                "hex": h_a,
                "entry_rel_posix": "scripts/run.py",
                "pythonpycacheprefix": "../pyc",
            },
            {"verdict": "refuse", "refusal_code": "TREE_UNSAFE"},
            module="script-worker-v1",
            rule_ids=["PR-SCRP-002"],
            positive_control_id="sec-d9-w3-launcher-generation-script-worker-posix-dash-golden",
        ),
    ])

    # =========================================================================
    # 6. A-W03: dir_tree_digest rejects unknown entry keys
    # =========================================================================
    cases.extend([
        case_fn(
            "sec-d10-w3-dir-tree-unknown-key-content-utf8-refused",
            "dir_tree_digest",
            "Draft.10 W3 (A-W03): dir_tree_digest refuses unregistered entry key 'content_utf8' with WIRE_MEMBER",
            {"entries": [{"path": "hello.txt", "kind": "file", "content_utf8": "hello"}]},
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-WIRE-004"],
            positive_control_id="sec-d9-b2-nfc-equal-ccc-admit",
        ),
        case_fn(
            "sec-d10-w3-dir-tree-unknown-key-mode-refused",
            "dir_tree_digest",
            "Draft.10 W3 (A-W03): dir_tree_digest refuses unregistered entry key 'mode' with WIRE_MEMBER",
            {"entries": [{"path": "hello.txt", "kind": "file", "mode": "0644", "content": "hello"}]},
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-WIRE-004"],
            positive_control_id="sec-d9-b2-nfc-equal-ccc-admit",
        ),
    ])

    # =========================================================================
    # 7. DEC-29 & Real Curator v1 Compat (v1-compat-v1, D5-5, D9-08, A-W05, N-8)
    # =========================================================================
    cases.extend([
        case_fn(
            "sec-d10-w3-v1-translate-unknown-legacy-kind-refused",
            "v1_translate",
            "Draft.10 W3 (DEC-29): Unregistered legacy_kind outside {agent-skill, skillfile, agent-context, agents-runtime} refuses WIRE_MEMBER",
            {
                "legacy_kind": "legacy-unknown-skill",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {"schema_version": 8, "name": "demo", "version": "1.0.0"},
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
            positive_control_id="sec-d10-w3-v1-translate-real-agent-skill-full-shape-golden",
        ),
        case_fn(
            "sec-d10-w3-v1-translate-real-agent-skill-full-shape-golden",
            "v1_translate",
            "Draft.10 W3 (DEC-29 / D5-5 / D9-08 / A-W05 / N-8): Real Curator v1 agent-skill with object+hex locked_commit, filesystem='home-config', directory='.', dual commands+dependencies.commands (skill + empty-hint system), and dependencies.mcp_servers translates cleanly",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "build-go-v1", "mcp-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "real-v1-skill",
                    "version": "1.3.0",
                    "capabilities": {"network": "none", "filesystem": "home-config"},
                    "build_repositories": {
                        "repo_sha1_obj": {
                            "url": "https://git.example/org/tool1.git",
                            "locked_commit": {"object_format": "sha1", "hex": "a" * 40},
                        },
                        "repo_sha256_obj": {
                            "url": "https://git.example/org/tool2.git",
                            "locked_commit": {"object_format": "sha256", "hex": h_b},
                        },
                        "repo_raw_hex": {
                            "url": "https://git.example/org/tool3.git",
                            "locked_commit": "b" * 40,
                        },
                    },
                    "commands": {
                        "mygo": {
                            "driver": "go-repository-v1",
                            "repository": "repo_sha1_obj",
                            "source_dir": "cmd/mygo",
                            "package_target": "./cmd/mygo",
                        },
                    },
                    "dependencies": {
                        "skills": {
                            "rootpkg": {
                                "git": "https://git.example/org/rootpkg.git",
                                "directory": ".",
                                "range": "^1.0.0",
                            },
                        },
                        "commands": [
                            {"type": "system", "command": "jq", "hint": ""},
                            {"type": "skill", "name": "helper-cmd", "skill": "rootpkg"},
                        ],
                        "mcp_servers": [
                            {"name": "docs-mcp", "transport": "streamable_http", "hint": "install docs-mcp", "required_in": ["runtime"]},
                        ],
                    },
                },
            },
            {"verdict": "admit", "refusal_code": None},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
        ),
        case_fn(
            "sec-d10-w3-v1-translate-locked-commit-sha1-wrong-len-refused",
            "v1_translate",
            "Draft.10 W3 (D5-5): build_repositories.<name>.locked_commit object with object_format='sha1' and 64-hex refuses MANIFEST_INVALID",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "bad-commit",
                    "version": "1.0.0",
                    "build_repositories": {
                        "toolrepo": {
                            "url": "https://git.example/org/tool.git",
                            "locked_commit": {"object_format": "sha1", "hex": h_a},
                        },
                    },
                },
            },
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID"},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
            positive_control_id="sec-d10-w3-v1-translate-real-agent-skill-full-shape-golden",
        ),
        case_fn(
            "sec-d10-w3-v1-translate-dual-commands-shell-script-refused",
            "v1_translate",
            "Draft.10 W3 (DEC-11 / D9-08): Top-level commands shell script alongside non-empty dependencies.commands still refuses MANIFEST_INVALID (v1_shell_script_unsupported)",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "script-worker-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "dual-sh",
                    "version": "1.0.0",
                    "commands": {"badsh": {"type": "script", "entry": "scripts/run.sh"}},
                    "dependencies": {"commands": [{"type": "system", "command": "jq"}]},
                },
            },
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID", "outputs": {"reason": "v1_shell_script_unsupported"}},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
            positive_control_id="sec-d10-w3-v1-translate-real-agent-skill-full-shape-golden",
        ),
        case_fn(
            "sec-d10-w3-v1-translate-empty-script-interpreter-clear-reason-refused",
            "v1_translate",
            "Draft.10 W3 (N-8): Script command with empty interpreter='' refuses MANIFEST_INVALID with reason='v1_script_interpreter_missing' (not v1_shell_script_unsupported)",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "script-worker-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "empty-interp",
                    "version": "1.0.0",
                    "commands": {"pyrun": {"type": "script", "interpreter": "", "entry": "scripts/run.py"}},
                },
            },
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID", "outputs": {"reason": "v1_script_interpreter_missing"}},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
            positive_control_id="sec-d10-w3-v1-translate-real-agent-skill-full-shape-golden",
        ),
        case_fn(
            "sec-d10-w3-v1-translate-dependencies-unknown-key-refused",
            "v1_translate",
            "Draft.10 W3 (SPEC-02 §3.4): Unregistered key inside dependencies{} refuses MANIFEST_INVALID (closed dependencies key set)",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "bad-deps-key",
                    "version": "1.0.0",
                    "dependencies": {"unknown_group": []},
                },
            },
            {"verdict": "refuse", "refusal_code": "MANIFEST_INVALID"},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
            positive_control_id="sec-d10-w3-v1-translate-real-agent-skill-full-shape-golden",
        ),
        case_fn(
            "sec-d10-w3-v1-translate-skillfile-v1-no-source-default-golden",
            "v1_translate",
            "Draft.10 W3 (D9-08): Legacy Skillfile schema 1 skill entry omitting source resolves against sources.default",
            {
                "legacy_kind": "skillfile",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 1,
                    "sources": {"default": {"url": "https://git.example/org/skills.git"}},
                    "skills": [{"name": "alpha", "directory": ".", "tag": "v1.0.0"}],
                },
            },
            {"verdict": "admit", "refusal_code": None},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
        ),
        case_fn(
            "sec-d10-w3-v1-translate-skillfile-v1-source-and-git-matching-golden",
            "v1_translate",
            "Draft.10 W3 (D9-08): Legacy Skillfile schema 1 carrying both source and matching git URL translates cleanly",
            {
                "legacy_kind": "skillfile",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 1,
                    "sources": {"main": {"url": "https://git.example/org/skills.git"}},
                    "skills": [
                        {
                            "name": "alpha",
                            "source": "main",
                            "git": "https://git.example/org/skills.git",
                            "directory": "skills/alpha",
                            "range": "^1.0.0",
                        },
                    ],
                },
            },
            {"verdict": "admit", "refusal_code": None},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
        ),
        case_fn(
            "sec-d10-w3-v1-translate-skillfile-v1-source-and-git-conflict-refused",
            "v1_translate",
            "Draft.10 W3 (D9-08): Legacy Skillfile schema 1 carrying conflicting source URL and git URL refuses SCOPE_SOURCE_INVALID",
            {
                "legacy_kind": "skillfile",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 1,
                    "sources": {"main": {"url": "https://git.example/org/skills.git"}},
                    "skills": [
                        {
                            "name": "alpha",
                            "source": "main",
                            "git": "https://git.example/org/other.git",
                            "tag": "v1.0.0",
                        },
                    ],
                },
            },
            {"verdict": "refuse", "refusal_code": "SCOPE_SOURCE_INVALID"},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
            positive_control_id="sec-d10-w3-v1-translate-skillfile-v1-source-and-git-matching-golden",
        ),
        case_fn(
            "sec-d10-w3-v1-translate-agent-context-minimal-golden",
            "v1_translate",
            "Draft.10 W3 (D9-08): Minimal legacy agent-context.json {name, schema_version, version} translates cleanly with default CONTEXT.md entry",
            {
                "legacy_kind": "agent-context",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {"schema_version": 1, "name": "minimal-ctx", "version": "1.0.0"},
            },
            {"verdict": "admit", "refusal_code": None},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
        ),
        case_fn(
            "sec-d10-w3-v1-translate-agent-context-requires-mcp-git-pkg-golden",
            "v1_translate",
            "Draft.10 W3 (D9-08 / A-W05): Legacy agent-context.json requires.mcp Git package ref {directory, git, range} translates deterministically",
            {
                "legacy_kind": "agent-context",
                "enabled_modules": ["core", "v1-compat-v1", "mcp-v1"],
                "raw_doc": {
                    "schema_version": 1,
                    "name": "mcp-pkg-ctx",
                    "version": "1.0.0",
                    "requires": {
                        "mcp": {
                            "docs-srv": {
                                "git": "https://git.example/org/mcp-docs.git",
                                "directory": ".",
                                "range": "^2.0.0",
                            },
                        },
                    },
                },
            },
            {"verdict": "admit", "refusal_code": None},
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-007"],
        ),
    ])

    return cases
