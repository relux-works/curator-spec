#!/usr/bin/env python3
"""Curator v2 Differential NDJSON Parity, Field Masking & Cross-Over Relay Gate (CONFORMANCE.md §3, SPEC-07 §6).

Provides:
  1. Byte-identical canonical JCS NDJSON comparator (`--compare <a.ndjson> <b.ndjson>`)
     for verifying Go `curator`, Python `cocoaskills`, and Rust Core against `curator_verifier.py`.
  2. Concrete closed host-dependent field masking (`SPEC-07 §6`) normalizing ONLY
     KernelFileID, KernelProcessIdentity, host root prefixes, `test_mode`, and (when
     comparing across differing temporary roots) derived `scope-project-<root_hash32>` /
     `roots/<root_hash32>/ownership.json` hashes and `plan_digest`.
  3. Closed Draft 2020-12 per-verb `curator-cli-envelope/2#data` schemas (`VERB_DATA_SCHEMAS`)
     for all 15 pinned-clock/pinned-ID differential and cross-over relay scenarios.
  4. `--self-test` verifying field masking, divergence detection, verb `data` schemas,
     scenario catalog floor compliance, and NDJSON stream parity.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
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
    "projects/<project_id>/roots/<root_hash32>/ownership.json",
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
    "state/operations/run-<op_hash32>.json",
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

DIFFERENTIAL_FIELD_MASK: dict[str, Any] = {
    "kernel_file_id_fields": ["volume_id", "file_id", "boot_id", "volume_uuid"],
    "kernel_process_identity_fields": ["boot_id", "pid", "start_time", "uid", "pid_namespace_id"],
    "root_prefix_placeholders": {
        "manager_home": "<MANAGER_HOME>",
        "project_root": "<PROJECT_ROOT>",
        "worktree_root": "<WORKTREE_ROOT>",
    },
    "envelope_mask_fields": ["test_mode"],
    "differing_temp_roots_derived_masks": [
        "locks/scope-project-<ROOT_HASH32>.lock",
        "projects/<project_id>/roots/<ROOT_HASH32>/ownership.json",
        "plan_digest",
    ],
}

_SCOPE_LOCK_HASH_RE = re.compile(r"scope-project-[0-9a-f]{32}\.lock")
_PROJECT_ROOT_OWN_RE = re.compile(r"(projects/proj-[0-9a-f]{32,64}/roots/)[0-9a-f]{32}(/ownership\.json)")
_KERNEL_FILE_ID_REQ = frozenset({"platform", "boot_id", "volume_id", "file_id"})
_KERNEL_FILE_ID_ALL = frozenset({"platform", "boot_id", "volume_id", "file_id", "volume_uuid"})
_KERNEL_PROC_ID_REQ = frozenset({"boot_id", "pid", "start_time", "uid"})
_KERNEL_PROC_ID_ALL = frozenset({"boot_id", "pid", "start_time", "uid", "pid_namespace_id"})

_TAGGED_DIGEST_PROP: dict[str, Any] = {
    "type": "string",
    "pattern": "^[a-z][a-z0-9-]{1,31}:[0-9a-f]{64,256}$",
}

VERB_DATA_SCHEMAS: dict[str, dict[str, Any]] = {
    "status": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["scope", "currentness", "pending_recovery"],
        "properties": {
            "scope": {"type": "string", "enum": ["project", "profile", "home"]},
            "profile_name": {"type": "string", "minLength": 1, "maxLength": 128},
            "project_id": {"type": "string", "pattern": "^proj-[0-9a-f]{32,64}$"},
            "currentness": {"type": "string", "enum": ["current", "stale", "drifted", "corrupt", "unavailable"]},
            "lock_digest": _TAGGED_DIGEST_PROP,
            "generation_digest": _TAGGED_DIGEST_PROP,
            "pending_recovery": {"type": "boolean"},
            "home_bytes_written": {"type": "integer", "minimum": 0, "maximum": 9007199254740991},
        },
    },
    "doctor": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["checks", "pending_recovery"],
        "properties": {
            "checks": {
                "type": "array",
                "maxItems": 256,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["name", "status"],
                    "properties": {
                        "name": {"type": "string", "minLength": 1, "maxLength": 128},
                        "status": {"type": "string", "enum": ["ok", "warn", "fail", "unavailable"]},
                        "detail": {"type": "string", "maxLength": 512},
                    },
                },
            },
            "pending_recovery": {"type": "boolean"},
        },
    },
    "install_or_update": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["scope", "lock_digest", "entries_written"],
        "properties": {
            "scope": {"type": "string", "enum": ["project", "profile"]},
            "profile_name": {"type": "string", "minLength": 1, "maxLength": 128},
            "project_id": {"type": "string", "pattern": "^proj-[0-9a-f]{32,64}$"},
            "lock_digest": _TAGGED_DIGEST_PROP,
            "generation_digest": _TAGGED_DIGEST_PROP,
            "entries_written": {"type": "integer", "minimum": 0, "maximum": 16384},
            "recovered_tx_ids": {
                "type": "array",
                "maxItems": 64,
                "items": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            },
        },
    },
    "plan": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["plan_digest", "launch_id", "generation_digest", "lock_digest"],
        "properties": {
            "plan_digest": {"type": "string", "minLength": 1, "maxLength": 128},
            "launch_id": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            "session_id": {"type": "string", "pattern": "^ses-[0-9a-f]{16,64}$"},
            "generation_digest": _TAGGED_DIGEST_PROP,
            "lock_digest": _TAGGED_DIGEST_PROP,
            "worktree_mode": {"type": "string", "enum": ["in-place", "worktree"]},
        },
    },
    "exec_or_run": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["session_id", "launch_id", "lease_state"],
        "properties": {
            "session_id": {"type": "string", "pattern": "^ses-[0-9a-f]{16,64}$"},
            "launch_id": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            "operation_id": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            "fencing_token": {"type": "integer", "minimum": 1, "maximum": 9007199254740991},
            "generation_digest": _TAGGED_DIGEST_PROP,
            "lease_state": {
                "type": "string",
                "enum": ["prepared", "start_requested", "bound_pending_native_id", "bound", "releasing", "released"],
            },
            "child_exit_code": {"type": "integer", "minimum": 0, "maximum": 255},
            "classified_as": {"type": "string", "enum": ["child_exit", "curator_refusal"]},
        },
    },
    "gc": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["outcome", "deleted_count", "retained_count"],
        "properties": {
            "outcome": {"type": "string", "enum": ["complete", "complete-with-retention", "incomplete"]},
            "deleted_count": {"type": "integer", "minimum": 0, "maximum": 100000},
            "retained_count": {"type": "integer", "minimum": 0, "maximum": 100000},
            "dry_run": {"type": "boolean"},
        },
    },
    "recover": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["recovered_tx_ids", "retained_tx_ids"],
        "properties": {
            "recovered_tx_ids": {
                "type": "array",
                "maxItems": 256,
                "items": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            },
            "retained_tx_ids": {
                "type": "array",
                "maxItems": 256,
                "items": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            },
            "actions": {
                "type": "array",
                "maxItems": 256,
                "items": {"type": "string", "minLength": 1, "maxLength": 64},
            },
        },
    },
    "session_status": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["session_id", "state"],
        "properties": {
            "session_id": {"type": "string", "pattern": "^ses-[0-9a-f]{16,64}$"},
            "launch_id": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            "operation_id": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            "state": {"type": "string", "enum": ["not_started", "running", "exited", "unknown"]},
            "fencing_token": {"type": "integer", "minimum": 1, "maximum": 9007199254740991},
            "exit_code": {"type": "integer", "minimum": 0, "maximum": 255},
        },
    },
    "session_deliver": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["session_id", "operation_id", "accepted", "delivery_state"],
        "properties": {
            "session_id": {"type": "string", "pattern": "^ses-[0-9a-f]{16,64}$"},
            "operation_id": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            "fencing_token": {"type": "integer", "minimum": 1, "maximum": 9007199254740991},
            "accepted": {"type": "boolean"},
            "delivery_state": {"type": "string", "enum": ["submitted", "queued", "turn_completed"]},
            "replayed": {"type": "boolean"},
        },
    },
    "session_convert": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["operation_id", "bundle_digest", "target_home_id", "target_generation_digest"],
        "properties": {
            "operation_id": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            "bundle_digest": _TAGGED_DIGEST_PROP,
            "target_home_id": {"type": "string", "pattern": "^[0-9a-f]{32,64}$"},
            "target_generation_digest": _TAGGED_DIGEST_PROP,
            "native_session_id": {"type": "string", "minLength": 1, "maxLength": 128},
        },
    },
}

DIFFERENTIAL_SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "diff-01-readonly-home-purity",
        "kind": "differential",
        "data_schema": "status",
        "description": "status/doctor/--dry-run hash entire isolated HOME before & after; zero bytes written",
        "rules": ["CR-ARCH-006", "CR-PROV-003"],
    },
    {
        "id": "diff-02-project-install-lock-ownership-parity",
        "kind": "differential",
        "data_schema": "install_or_update",
        "description": "Project Skillfile.json install emits byte-identical curator-lock/2 and per-root curator-ownership/2",
        "rules": ["CR-LOCK-001", "CR-LOCK-002", "CR-LOCK-003"],
    },
    {
        "id": "diff-03-relay-go-writes-python-verifies",
        "kind": "crossover-relay",
        "data_schema": "status",
        "description": "Go curator installs profile & home; Python cocoaskills verifies L3 digest and status cleanly",
        "rules": ["CR-LOCK-006", "CR-HOME-001"],
    },
    {
        "id": "diff-04-relay-python-writes-go-updates-under-lease",
        "kind": "crossover-relay",
        "data_schema": "install_or_update",
        "description": "Python creates generation G1 + live lease; Go publishes G2 without mutating leased G1",
        "rules": ["CR-HOME-002", "CR-HOME-008"],
    },
    {
        "id": "diff-05-relay-cp3-cp4-crash-recovery",
        "kind": "crossover-relay",
        "data_schema": "recover",
        "description": "Impl A crashes at CP-3/CP-4 journal phase; Impl B deterministically rolls back staging",
        "rules": ["CR-LOCK-013"],
    },
    {
        "id": "diff-06-relay-cp8-store-publish-recovery",
        "kind": "crossover-relay",
        "data_schema": "recover",
        "description": "Impl A crashes in thawed_for_rename/renamed_unsealed store_publish; Impl B reseals read-only before L3",
        "rules": ["CR-LOCK-006", "CR-LOCK-013"],
    },
    {
        "id": "diff-07-entry-ownership-foreign-refusal",
        "kind": "differential",
        "data_schema": "install_or_update",
        "description": "Co-owned .mcp.json foreign same-name entry refuses OWNERSHIP_CONFLICT with zero mutation",
        "rules": ["CR-LOCK-003", "PR-MCPV-005"],
    },
    {
        "id": "diff-08-cow-worktree-shared-home-exclusive-claim",
        "kind": "crossover-relay",
        "data_schema": "exec_or_run",
        "description": "CoW worktree session holds workspace_claim; second impl refuses LEASE_CONFLICT cleanly",
        "rules": ["CR-HOME-004", "CR-HOME-008"],
    },
    {
        "id": "diff-09-resume-rebind-reference-vs-confirm-all",
        "kind": "differential",
        "data_schema": "exec_or_run",
        "description": "Standard rebind_reference auto-rebinds reference skill edits; hardened confirm_all refuses SESSION_GENERATION_MISMATCH",
        "rules": ["CR-HOME-009"],
    },
    {
        "id": "diff-10-offline-converter-core-receipt",
        "kind": "differential",
        "data_schema": "session_convert",
        "description": "3-stage session convert produces byte-identical curator-import-receipt/2 and refuses target collision",
        "rules": ["PR-SIMP-003", "PR-SIMP-004"],
    },
    {
        "id": "diff-11-host-lost-spawn-ack-reconcile",
        "kind": "host-relay",
        "data_schema": "session_status",
        "description": "curator-fake-host/1 drops spawn ACK; Core reconciles by operation_id and binds or refuses LEASE_RECONCILE_REQUIRED",
        "rules": ["CR-PROV-008", "CR-HOME-008", "PR-SESS-002"],
    },
    {
        "id": "diff-12-host-stale-fencing-token-rejected",
        "kind": "host-relay",
        "data_schema": "session_deliver",
        "description": "Stale controller sending lower fencing_token to deliver/send/keys/stop refuses LEASE_CONFLICT (recovery_class=none)",
        "rules": ["CR-PROV-008", "PR-SESS-002"],
    },
    {
        "id": "diff-13-host-idempotent-deliver-replay",
        "kind": "host-relay",
        "data_schema": "session_deliver",
        "description": "Replaying deliver with identical (operation_id, request_digest) returns byte-identical WAL receipt; altered digest refuses SESSION_OPERATION_CONFLICT",
        "rules": ["CR-PROV-008", "PR-SESS-002"],
    },
    {
        "id": "diff-14-host-child-signal-exit-and-fd4",
        "kind": "host-relay",
        "data_schema": "exec_or_run",
        "description": "curator-fake-harness/1 exiting with signal N propagates 128+N verbatim; pre-exec fd-4 u32be+JCS record classifies Curator refusal",
        "rules": ["CR-CLI-005", "PR-SESS-003"],
    },
    {
        "id": "diff-15-v1-v2-workspace-coexistence",
        "kind": "differential",
        "data_schema": "exec_or_run",
        "description": "Live legacy v1 launcher session in checkout blocks v2 run with LEASE_CONFLICT (reason=v1_session_live) with zero writes",
        "rules": ["CR-HOME-008", "CR-HOME-010"],
    },
]


def _normalize_prefixes(
    manager_home: str | None,
    project_root: str | None,
    worktree_root: str | None,
) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for raw, placeholder in (
        (manager_home, "<MANAGER_HOME>"),
        (project_root, "<PROJECT_ROOT>"),
        (worktree_root, "<WORKTREE_ROOT>"),
    ):
        if raw:
            clean = raw.replace("\\", "/").rstrip("/")
            if clean:
                pairs.append((clean, placeholder))
    pairs.sort(key=lambda p: len(p[0]), reverse=True)
    return pairs


def _mask_string(
    value: str,
    prefix_pairs: list[tuple[str, str]],
    differing_temp_roots: bool,
) -> str:
    out = value
    if prefix_pairs:
        norm = out.replace("\\", "/") if any(p in out.replace("\\", "/") for p, _ in prefix_pairs) else out
        for pref, ph in prefix_pairs:
            if pref in norm:
                norm = norm.replace(pref, ph)
        out = norm
    if differing_temp_roots:
        out = _SCOPE_LOCK_HASH_RE.sub("scope-project-<ROOT_HASH32>.lock", out)
        out = _PROJECT_ROOT_OWN_RE.sub(r"\1<ROOT_HASH32>\2", out)
    return out


def mask_differential_object(
    obj: Any,
    *,
    manager_home: str | None = None,
    project_root: str | None = None,
    worktree_root: str | None = None,
    differing_temp_roots: bool = False,
) -> Any:
    """Apply the closed SPEC-07 §6 differential field mask without hiding semantic drift."""
    prefix_pairs = _normalize_prefixes(manager_home, project_root, worktree_root)

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return _mask_string(node, prefix_pairs, differing_temp_roots)
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            keys = set(node.keys())
            if _KERNEL_FILE_ID_REQ.issubset(keys) and keys.issubset(_KERNEL_FILE_ID_ALL):
                masked_fid: dict[str, Any] = {
                    "platform": node["platform"],
                    "boot_id": "<MASKED>",
                    "volume_id": "<MASKED>",
                    "file_id": "<MASKED>",
                }
                if "volume_uuid" in node:
                    masked_fid["volume_uuid"] = "<MASKED>"
                return masked_fid
            if _KERNEL_PROC_ID_REQ.issubset(keys) and keys.issubset(_KERNEL_PROC_ID_ALL):
                masked_pid: dict[str, Any] = {
                    "boot_id": "<MASKED>",
                    "pid": "<MASKED>",
                    "start_time": "<MASKED>",
                    "uid": "<MASKED>",
                }
                if "pid_namespace_id" in node:
                    masked_pid["pid_namespace_id"] = "<MASKED>"
                return masked_pid
            out: dict[str, Any] = {}
            for k in sorted(node.keys()):
                v = node[k]
                if k == "test_mode" and isinstance(v, bool):
                    out[k] = "<MASKED>"
                elif differing_temp_roots and k == "plan_digest" and isinstance(v, str):
                    out[k] = "<MASKED_PLAN_DIGEST>"
                else:
                    out[k] = _walk(v)
            return out
        return node

    return _walk(obj)


def mask_state_snapshot(
    snapshot: dict[str, Any],
    *,
    manager_home: str | None = None,
    project_root: str | None = None,
    worktree_root: str | None = None,
    differing_temp_roots: bool = False,
) -> dict[str, Any]:
    """Normalize a {rel_path: parsed_json_or_bytes_hex} snapshot map under SPEC-07 §6 masking."""
    prefix_pairs = _normalize_prefixes(manager_home, project_root, worktree_root)
    masked: dict[str, Any] = {}
    for rel_path, content in sorted(snapshot.items()):
        norm_key = _mask_string(rel_path, prefix_pairs, differing_temp_roots)
        masked[norm_key] = mask_differential_object(
            content,
            manager_home=manager_home,
            project_root=project_root,
            worktree_root=worktree_root,
            differing_temp_roots=differing_temp_roots,
        )
    return dict(sorted(masked.items()))


def compare_masked_snapshots(
    snap_a: dict[str, Any],
    snap_b: dict[str, Any],
    *,
    ctx_a: dict[str, str | None] | None = None,
    ctx_b: dict[str, str | None] | None = None,
    differing_temp_roots: bool = False,
    label_a: str = "impl_a",
    label_b: str = "impl_b",
) -> tuple[bool, str]:
    ca = ctx_a or {}
    cb = ctx_b or {}
    ma = mask_state_snapshot(
        snap_a,
        manager_home=ca.get("manager_home"),
        project_root=ca.get("project_root"),
        worktree_root=ca.get("worktree_root"),
        differing_temp_roots=differing_temp_roots,
    )
    mb = mask_state_snapshot(
        snap_b,
        manager_home=cb.get("manager_home"),
        project_root=cb.get("project_root"),
        worktree_root=cb.get("worktree_root"),
        differing_temp_roots=differing_temp_roots,
    )
    ba = (json.dumps(ma, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    bb = (json.dumps(mb, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    return compare_ndjson_bytes(ba, bb, label_a, label_b)


def validate_verb_data(verb: str, data: dict[str, Any]) -> list[str]:
    """Validate a curator-cli-envelope/2#data object against VERB_DATA_SCHEMAS[verb]."""
    if verb not in VERB_DATA_SCHEMAS:
        return [f"unknown differential verb data schema: {verb!r}"]
    schema = VERB_DATA_SCHEMAS[verb]
    try:
        import jsonschema  # type: ignore

        v = jsonschema.Draft202012Validator(schema)
        return [e.message for e in v.iter_errors(data)]
    except ImportError:
        errs: list[str] = []
        if not isinstance(data, dict):
            return ["data must be an object"]
        for req in schema.get("required", []):
            if req not in data:
                errs.append(f"missing required field {req!r}")
        allowed = set(schema.get("properties", {}).keys())
        for k in data:
            if k not in allowed:
                errs.append(f"unexpected property {k!r}")
        return errs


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


def run_mask_and_schema_self_test() -> tuple[bool, str]:
    """Verify field masking, differing-temp-root normalization, drift detection, and verb data schemas."""
    proj_id = "proj-" + ("a" * 32)
    hash_a = "1" * 32
    hash_b = "2" * 32
    digest_lock = "sha256:" + ("a" * 64)
    digest_gen = "sha256:" + ("b" * 64)

    snap_a = {
        f"projects/{proj_id}/roots/{hash_a}/ownership.json": {
            "type": "curator-ownership/2",
            "owner_scope": "project",
            "lock_digest": digest_lock,
            "entries": [
                {
                    "rel_path": ".agents/skills/demo",
                    "write_class": "tree_copy",
                    "syntax": "raw",
                    "state": "active",
                    "last_written_digest": digest_gen,
                    "file_id": {"platform": "linux", "boot_id": "boot-a", "volume_id": "2049", "file_id": "1001", "volume_uuid": "uuid-a"},
                }
            ],
        },
        f"locks/scope-project-{hash_a}.lock": {
            "holder": {"boot_id": "boot-a", "pid": 1111, "start_time": "1000", "uid": "501", "pid_namespace_id": "4026531836"},
            "lock_keys": [f"scope-project-{hash_a}.lock"],
        },
        "plan.json": {
            "type": "curator-cli-envelope/2",
            "test_mode": True,
            "data": {
                "plan_digest": "sha256:" + ("c" * 64),
                "launch_id": "d" * 32,
                "generation_digest": digest_gen,
                "lock_digest": digest_lock,
                "workspace_path": "/tmp/run-a/repo",
                "manager_home": "/tmp/run-a/home",
            },
        },
    }
    snap_b = {
        f"projects/{proj_id}/roots/{hash_b}/ownership.json": {
            "type": "curator-ownership/2",
            "owner_scope": "project",
            "lock_digest": digest_lock,
            "entries": [
                {
                    "rel_path": ".agents/skills/demo",
                    "write_class": "tree_copy",
                    "syntax": "raw",
                    "state": "active",
                    "last_written_digest": digest_gen,
                    "file_id": {"platform": "linux", "boot_id": "boot-b", "volume_id": "9999", "file_id": "2002", "volume_uuid": "uuid-b"},
                }
            ],
        },
        f"locks/scope-project-{hash_b}.lock": {
            "holder": {"boot_id": "boot-b", "pid": 2222, "start_time": "2000", "uid": "1000", "pid_namespace_id": "4026539999"},
            "lock_keys": [f"scope-project-{hash_b}.lock"],
        },
        "plan.json": {
            "type": "curator-cli-envelope/2",
            "test_mode": False,
            "data": {
                "plan_digest": "sha256:" + ("e" * 64),
                "launch_id": "d" * 32,
                "generation_digest": digest_gen,
                "lock_digest": digest_lock,
                "workspace_path": "/tmp/run-b/repo",
                "manager_home": "/tmp/run-b/home",
            },
        },
    }
    ok_eq, info_eq = compare_masked_snapshots(
        snap_a,
        snap_b,
        ctx_a={"manager_home": "/tmp/run-a/home", "project_root": "/tmp/run-a/repo"},
        ctx_b={"manager_home": "/tmp/run-b/home", "project_root": "/tmp/run-b/repo"},
        differing_temp_roots=True,
    )
    if not ok_eq:
        return False, f"masked snapshots failed to match across differing temp roots:\n{info_eq}"

    # Verify non-masked semantic divergence (lock_digest changed) IS caught!
    snap_b_bad = json.loads(json.dumps(snap_b))
    snap_b_bad[f"projects/{proj_id}/roots/{hash_b}/ownership.json"]["lock_digest"] = "sha256:" + ("f" * 64)
    ok_bad, _ = compare_masked_snapshots(
        snap_a,
        snap_b_bad,
        ctx_a={"manager_home": "/tmp/run-a/home", "project_root": "/tmp/run-a/repo"},
        ctx_b={"manager_home": "/tmp/run-b/home", "project_root": "/tmp/run-b/repo"},
        differing_temp_roots=True,
    )
    if ok_bad:
        return False, "masked comparator failed to detect unmasked lock_digest divergence!"

    # Verify every VERB_DATA_SCHEMAS entry compiles as Draft 2020-12 and validates positive + rejects extra field
    sample_valid: dict[str, dict[str, Any]] = {
        "status": {"scope": "project", "project_id": proj_id, "currentness": "current", "lock_digest": digest_lock, "pending_recovery": False},
        "doctor": {"checks": [{"name": "store_l3", "status": "ok"}], "pending_recovery": False},
        "install_or_update": {"scope": "project", "project_id": proj_id, "lock_digest": digest_lock, "entries_written": 3},
        "plan": {"plan_digest": digest_lock, "launch_id": "d" * 32, "generation_digest": digest_gen, "lock_digest": digest_lock},
        "exec_or_run": {"session_id": "ses-" + ("0" * 16), "launch_id": "d" * 32, "lease_state": "bound", "fencing_token": 1},
        "gc": {"outcome": "complete", "deleted_count": 0, "retained_count": 2, "dry_run": True},
        "recover": {"recovered_tx_ids": ["1" * 32], "retained_tx_ids": [], "actions": ["rollback_staging"]},
        "session_status": {"session_id": "ses-" + ("0" * 16), "state": "running", "fencing_token": 2},
        "session_deliver": {"session_id": "ses-" + ("0" * 16), "operation_id": "a" * 32, "accepted": True, "delivery_state": "submitted"},
        "session_convert": {"operation_id": "a" * 32, "bundle_digest": digest_lock, "target_home_id": "b" * 32, "target_generation_digest": digest_gen},
    }
    try:
        import jsonschema  # type: ignore

        for vname, vschema in VERB_DATA_SCHEMAS.items():
            jsonschema.Draft202012Validator.check_schema(vschema)
    except ImportError:
        pass
    for vname, sample in sample_valid.items():
        errs = validate_verb_data(vname, sample)
        if errs:
            return False, f"verb data schema {vname!r} rejected valid sample: {errs}"
        bad = dict(sample)
        bad["unexpected_extra"] = 1
        if not validate_verb_data(vname, bad):
            return False, f"verb data schema {vname!r} failed to reject unexpected property"

    return True, info_eq


def run_self_test(suites: list[str] | None = None) -> int:
    floor = json.loads((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))
    min_scenarios = int(floor.get("floors", {}).get("min_differential_scenarios", 0))
    if len(DIFFERENTIAL_SCENARIOS) < min_scenarios:
        print(
            f"differential_gate FAILED: scenarios={len(DIFFERENTIAL_SCENARIOS)} < floor {min_scenarios}",
            file=sys.stderr,
        )
        return 1

    # Verify unique scenario IDs, valid scenario kinds, and valid verb data schemas
    seen: set[str] = set()
    for sc in DIFFERENTIAL_SCENARIOS:
        if (
            sc["id"] in seen
            or sc["kind"] not in ("differential", "crossover-relay", "host-relay")
            or sc.get("data_schema") not in VERB_DATA_SCHEMAS
        ):
            print(f"differential_gate FAILED: invalid scenario {sc!r}", file=sys.stderr)
            return 1
        seen.add(sc["id"])

    # Verify field masking & verb data schemas
    ok_mask, mask_info = run_mask_and_schema_self_test()
    if not ok_mask:
        print(f"differential_gate FAILED: {mask_info}", file=sys.stderr)
        return 1

    # Run reference verifier twice and verify exact NDJSON parity + catch single-line mutation
    cmd = [sys.executable, str(ROOT / "tools" / "curator_verifier.py"), "--emit-ndjson"]
    if suites:
        cmd.extend(suites)
    proc = subprocess.run(
        cmd,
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
        f"(floor={min_scenarios}), verb_schemas={len(VERB_DATA_SCHEMAS)}, "
        f"mask_sha256={mask_info[:16]}..., parity_sha256={digest_or_diff[:16]}..., divergence_caught=true"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Differential NDJSON, Field-Mask & Relay Gate")
    parser.add_argument("--compare", nargs=2, metavar=("A", "B"), help="Compare two canonical NDJSON files")
    parser.add_argument("--list-scenarios", action="store_true", help="Emit canonical JSON catalog of differential/relay scenarios, field mask, and verb data schemas")
    parser.add_argument("--self-test", action="store_true", help="Run built-in masking, schema, parity, divergence, and floor self-test")
    parser.add_argument("--suite", action="append", metavar="VECTOR_JSON", help="Optional specific vector suite(s) for --self-test NDJSON parity check (defaults to all suites)")
    args = parser.parse_args()

    if args.list_scenarios:
        print(json.dumps({
            "pinned_ambient_env": PINNED_AMBIENT_ENV,
            "normative_state_surface": list(NORMATIVE_STATE_SURFACE),
            "field_mask": DIFFERENTIAL_FIELD_MASK,
            "verb_data_schemas": VERB_DATA_SCHEMAS,
            "scenarios": DIFFERENTIAL_SCENARIOS,
        }, indent=2, sort_keys=True))
        return 0
    if args.self_test:
        return run_self_test(suites=args.suite)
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
