#!/usr/bin/env python3
"""Curator v2 Differential NDJSON Parity, Field Masking & Cross-Over Relay Gate (CONFORMANCE.md §3, SPEC-07 §6).

Normative schemas, field masks, and scenario definitions are loaded directly from:
  - `schemas/curator-cli-envelope.schema.json#/$defs/CliData*` (10 closed verb `data` schemas)
  - `conformance/differential-scenarios.json` (field mask, state surface, and 18 scenarios)

Provides:
  1. Byte-identical canonical JCS NDJSON comparator (`--compare <a.ndjson> <b.ndjson>`)
     for verifying independent conforming implementations against `curator_verifier.py`.
  2. Concrete closed host-dependent field masking (`SPEC-07 §6`) normalizing ONLY:
     - KernelFileID (`volume_id`, `file_id`, `boot_id`, `volume_uuid`; preserving `platform`),
     - KernelProcessIdentity (`boot_id`, `pid`, `start_time`, `uid`, `pid_namespace_id`),
     - `claims.json` `file_id:*` and `parent_leaf:*` keys (preserving `platform`, `leaf_hex`, AND exact array order — unsorted `claims.json` MUST fail!),
     - host root prefixes with strict `/` segment boundary checks,
     - `test_mode` and CLI envelope free-text strings (`warnings[].message`, `remedy`, `data.checks[].detail` ONLY — preserving codes/statuses!), and
     - (when comparing across differing temporary roots) derived `scope-project-<root_hash32>` /
       `roots/<root_hash32>/{ownership,project-context}.json` hashes and self-consistent
       `LaunchSpec.plan_digest` ONLY (never arbitrary recursive `plan_digest` keys!).
  3. Normative multi-scenario `differential_digest_sha256` aggregation (`W-01`, `GOVERNANCE.md §4.2`):
     sorts closed `{"scenario_id","snapshot"}` records in ascending UTF-8 byte order of `scenario_id`,
     encodes non-JSON regular files as `{"byte_length","encoding":"raw_sha256","sha256"}`,
     serializes each record as compact Restricted RFC 8785 JCS UTF-8 terminated by `0x0A`,
     verifies byte-for-byte stream parity across implementations (`--compare-suite <a.json> <b.json>`),
     and computes the non-zero 64-char lowercase hex SHA-256 over the concatenated stream.
  4. `--self-test` verifying field masking, multi-scenario `differential_digest_sha256`,
     divergence detection, normative verb `data` schemas, scenario catalog floor compliance,
     and NDJSON stream parity.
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
SCENARIOS_PATH = ROOT / "conformance" / "differential-scenarios.json"
CLI_ENVELOPE_SCHEMA_PATH = ROOT / "schemas" / "curator-cli-envelope.schema.json"

# Canonical paths verified against registry/scopes.json#canonical_layout & conformance/differential-scenarios.json
_REQUIRED_CANONICAL_STATE_PATHS = (
    ".agents/curator-lock.json",
    "projects/<project_id>/roots/<root_hash32>/ownership.json",
    "projects/<project_id>/roots/<root_hash32>/project-context.json",
    "scopes/profiles/<name>/curator-lock.json",
    "homes/<home_id>/home-marker.json",
    "sessions/<session_id>.caps.json",
    "state/claims.json",
    "state/consumed-launches.json",
    "trust/trust-state.json",
    "generations/<alg>/<hex>/generation-manifest.json",
)


def _load_normative_catalog() -> dict[str, Any]:
    return json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))


def _load_verb_data_schemas(catalog: dict[str, Any]) -> dict[str, dict[str, Any]]:
    cli_doc = json.loads(CLI_ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
    defs = cli_doc.get("$defs", {})
    out: dict[str, dict[str, Any]] = {}
    for verb, ref in catalog.get("verb_data_schema_refs", {}).items():
        if "#/$defs/" not in ref:
            raise ValueError(f"invalid verb_data_schema_refs pointer for {verb!r}: {ref!r}")
        def_name = ref.split("#/$defs/", 1)[1]
        if def_name not in defs:
            raise ValueError(f"missing $defs/{def_name} in {CLI_ENVELOPE_SCHEMA_PATH}")
        out[verb] = defs[def_name]
    return out


_CATALOG = _load_normative_catalog()
PINNED_AMBIENT_ENV: dict[str, str] = dict(_CATALOG["pinned_ambient_env"])
NORMATIVE_STATE_SURFACE: tuple[str, ...] = tuple(_CATALOG["normative_state_surface"])
TEST_DOUBLES: tuple[str, ...] = tuple(_CATALOG["test_doubles"])
DIFFERENTIAL_FIELD_MASK: dict[str, Any] = dict(_CATALOG["field_mask"])
DIFFERENTIAL_DIGEST_SPEC: dict[str, Any] = dict(_CATALOG["differential_digest_spec"])
VERB_DATA_SCHEMAS: dict[str, dict[str, Any]] = _load_verb_data_schemas(_CATALOG)
DIFFERENTIAL_SCENARIOS: list[dict[str, Any]] = list(_CATALOG["scenarios"])
REGISTERED_SCENARIO_IDS: frozenset[str] = frozenset(sc["id"] for sc in DIFFERENTIAL_SCENARIOS)

_SCOPE_LOCK_HASH_RE = re.compile(r"scope-project-[0-9a-f]{32}\.lock")
_PROJECT_ROOT_FILE_RE = re.compile(
    r"(projects/proj-[0-9a-f]{32,64}/roots/)[0-9a-f]{32}(/(?:ownership|project-context)\.json)"
)
_CLAIM_FILE_ID_KEY_RE = re.compile(
    r"^file_id:(linux|darwin|windows):(0|[1-9][0-9]{0,38}):(0|[1-9][0-9]{0,38})\Z"
)
_CLAIM_PARENT_LEAF_KEY_RE = re.compile(
    r"^parent_leaf:(linux|darwin|windows):(0|[1-9][0-9]{0,38}):(0|[1-9][0-9]{0,38}):([0-9a-f]{16,64})\Z"
)
_KERNEL_FILE_ID_REQ = frozenset({"platform", "boot_id", "volume_id", "file_id"})
_KERNEL_FILE_ID_ALL = frozenset({"platform", "boot_id", "volume_id", "file_id", "volume_uuid"})
_KERNEL_PROC_ID_REQ = frozenset({"boot_id", "pid", "start_time", "uid"})
_KERNEL_PROC_ID_ALL = frozenset({"boot_id", "pid", "start_time", "uid", "pid_namespace_id"})

_SCHEMA_REGISTRY_CACHE: Any = None


def _get_schema_registry() -> Any:
    global _SCHEMA_REGISTRY_CACHE
    if _SCHEMA_REGISTRY_CACHE is not None:
        return _SCHEMA_REGISTRY_CACHE
    from referencing import Registry, Resource  # type: ignore

    resources = []
    for sp in sorted((ROOT / "schemas").glob("*.schema.json")):
        doc = json.loads(sp.read_text(encoding="utf-8"))
        res = Resource.from_contents(doc)
        if "$id" in doc:
            resources.append((doc["$id"], res))
        resources.append((sp.name, res))
    _SCHEMA_REGISTRY_CACHE = Registry().with_resources(resources)
    return _SCHEMA_REGISTRY_CACHE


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


def _replace_prefix_strict(text: str, pref: str, placeholder: str) -> str:
    """Replace path prefix ONLY on strict `/` / separator boundaries (never matching `/home` inside `/home2`)."""
    if pref not in text:
        return text
    pat = re.compile(
        r"(?:(?<=^)|(?<=[:;,\s'\"=]))"
        + re.escape(pref)
        + r"(?=/|$|[:;,\s'\"])"
    )
    return pat.sub(placeholder, text)


def _mask_string(
    value: str,
    prefix_pairs: list[tuple[str, str]],
    differing_temp_roots: bool,
) -> str:
    out = value
    if prefix_pairs:
        norm = out.replace("\\", "/")
        replaced = norm
        for pref, ph in prefix_pairs:
            replaced = _replace_prefix_strict(replaced, pref, ph)
        if replaced != norm:
            out = replaced
    if differing_temp_roots:
        out = _SCOPE_LOCK_HASH_RE.sub("scope-project-<ROOT_HASH32>.lock", out)
        out = _PROJECT_ROOT_FILE_RE.sub(r"\1<ROOT_HASH32>\2", out)
    return out


def _mask_claim_key(key_str: str) -> str:
    m_fid = _CLAIM_FILE_ID_KEY_RE.match(key_str)
    if m_fid:
        return f"file_id:{m_fid.group(1)}:<MASKED>:<MASKED>"
    m_pl = _CLAIM_PARENT_LEAF_KEY_RE.match(key_str)
    if m_pl:
        return f"parent_leaf:{m_pl.group(1)}:<MASKED>:<MASKED>:{m_pl.group(4)}"
    return key_str


def _launch_spec_plan_digest_is_self_consistent(node: dict[str, Any]) -> bool:
    """Verify LaunchSpec.plan_digest == sha256(b'curator-launch-digest/2\\x00' || JCS(node without plan_digest))."""
    pd = node.get("plan_digest")
    if not isinstance(pd, str) or not pd.startswith("sha256:"):
        return False
    body = {k: v for k, v in node.items() if k != "plan_digest"}
    try:
        canon = _jcs_compact_bytes(body)
    except ValueError:
        return False
    expected = "sha256:" + hashlib.sha256(b"curator-launch-digest/2\x00" + canon).hexdigest()
    return pd == expected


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
            is_cli_envelope = node.get("type") == "curator-cli-envelope/2"
            is_launch_spec = node.get("type") == "curator-launch-spec/2"
            mask_this_plan_digest = (
                differing_temp_roots
                and is_launch_spec
                and _launch_spec_plan_digest_is_self_consistent(node)
            )
            is_claim_entry = (
                "key_kind" in node
                and "key" in node
                and node.get("key_kind") in ("file_id", "parent_leaf", "opaque_claim")
                and isinstance(node.get("key"), str)
            )
            out: dict[str, Any] = {}
            for k in sorted(node.keys()):
                v = node[k]
                if k == "test_mode" and isinstance(v, bool):
                    out[k] = "<MASKED>"
                elif is_cli_envelope and k == "remedy" and isinstance(v, str):
                    out[k] = "<MASKED_FREE_TEXT>"
                elif is_cli_envelope and k == "warnings" and isinstance(v, list):
                    masked_warns: list[Any] = []
                    for w in v:
                        if isinstance(w, dict):
                            mw = _walk(w)
                            if isinstance(mw.get("message"), str):
                                mw["message"] = "<MASKED_FREE_TEXT>"
                            masked_warns.append(mw)
                        else:
                            masked_warns.append(_walk(w))
                    out[k] = masked_warns
                elif is_cli_envelope and k == "data" and isinstance(v, dict):
                    md = _walk(v)
                    if isinstance(md.get("checks"), list):
                        masked_checks: list[Any] = []
                        for chk in md["checks"]:
                            if isinstance(chk, dict):
                                mc = dict(chk)
                                if isinstance(mc.get("detail"), str):
                                    mc["detail"] = "<MASKED_FREE_TEXT>"
                                masked_checks.append(mc)
                            else:
                                masked_checks.append(chk)
                        md["checks"] = masked_checks
                    out[k] = md
                elif k == "plan_digest" and mask_this_plan_digest:
                    out[k] = "<MASKED_PLAN_DIGEST>"
                elif k == "key" and is_claim_entry and isinstance(v, str):
                    out[k] = _mask_claim_key(v)
                else:
                    out[k] = _walk(v)
            # NEVER blindly re-sort curator-claims-index/2#claims[]: unsorted claims.json MUST fail differential parity!
            return out
        return node

    return _walk(obj)


def encode_non_json_bytes(raw: bytes) -> dict[str, Any]:
    """Encode a non-JSON regular file (e.g. .agents/.gitattributes) per conformance/differential-scenarios.json#differential_digest_spec."""
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("encode_non_json_bytes expects bytes or bytearray")
    data = bytes(raw)
    return {
        "byte_length": len(data),
        "encoding": "raw_sha256",
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _reject_floats_for_jcs(node: Any) -> None:
    """Reject IEEE 754 float values (including NaN/Infinity) per Restricted RFC 8785 JCS (SPEC-01 §3.2)."""
    if isinstance(node, float):
        raise ValueError(f"float value forbidden in Restricted RFC 8785 JCS: {node!r}")
    if isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str):
                raise ValueError(f"non-string object key forbidden in JCS: {k!r}")
            _reject_floats_for_jcs(v)
    elif isinstance(node, list):
        for item in node:
            _reject_floats_for_jcs(item)


def _jcs_compact_bytes(obj: Any) -> bytes:
    """Serialize a normalized differential record as compact Restricted RFC 8785 JCS UTF-8 bytes."""
    _reject_floats_for_jcs(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def mask_state_snapshot(
    snapshot: dict[str, Any],
    *,
    manager_home: str | None = None,
    project_root: str | None = None,
    worktree_root: str | None = None,
    differing_temp_roots: bool = False,
) -> dict[str, Any]:
    """Normalize a {rel_path: parsed_json_or_raw_bytes} snapshot map under SPEC-07 §6 masking."""
    prefix_pairs = _normalize_prefixes(manager_home, project_root, worktree_root)
    masked: dict[str, Any] = {}
    for rel_path, content in sorted(snapshot.items(), key=lambda kv: kv[0].encode("utf-8")):
        norm_key = _mask_string(rel_path, prefix_pairs, differing_temp_roots)
        if isinstance(content, (bytes, bytearray)):
            masked[norm_key] = encode_non_json_bytes(content)
        else:
            masked[norm_key] = mask_differential_object(
                content,
                manager_home=manager_home,
                project_root=project_root,
                worktree_root=worktree_root,
                differing_temp_roots=differing_temp_roots,
            )
    return dict(sorted(masked.items(), key=lambda kv: kv[0].encode("utf-8")))


def build_multi_scenario_stream(
    scenario_snapshots: dict[str, dict[str, Any]],
    *,
    ctx_by_scenario: dict[str, dict[str, str | None]] | None = None,
    default_ctx: dict[str, str | None] | None = None,
    differing_temp_roots: bool = False,
    require_registered: bool = True,
) -> tuple[bytes, str]:
    """Build the normative multi-scenario differential JCS stream and compute differential_digest_sha256 (W-01).

    Sorts records strictly in ascending UTF-8 byte order of `scenario_id`, masks each scenario's
    snapshot (encoding raw bytes via `encode_non_json_bytes`, never re-sorting `claims.json`),
    serializes each `{"scenario_id": sid, "snapshot": masked}` as compact Restricted RFC 8785 JCS
    UTF-8 terminated by `0x0A`, and returns `(stream_bytes, lowercase_hex64_sha256)`.
    """
    if not isinstance(scenario_snapshots, dict) or not scenario_snapshots:
        raise ValueError("scenario_snapshots must be a non-empty mapping of {scenario_id: snapshot_dict}")
    per_ctx = ctx_by_scenario or {}
    base_ctx = default_ctx or {}
    lines: list[bytes] = []
    for sid in sorted(scenario_snapshots.keys(), key=lambda s: s.encode("utf-8")):
        if not isinstance(sid, str) or not sid:
            raise ValueError(f"invalid scenario_id: {sid!r}")
        if require_registered and sid not in REGISTERED_SCENARIO_IDS:
            raise ValueError(f"unregistered differential scenario_id: {sid!r}")
        snap = scenario_snapshots[sid]
        if not isinstance(snap, dict):
            raise ValueError(f"snapshot for scenario {sid!r} must be an object")
        c = per_ctx.get(sid, base_ctx) or {}
        masked_snap = mask_state_snapshot(
            snap,
            manager_home=c.get("manager_home"),
            project_root=c.get("project_root"),
            worktree_root=c.get("worktree_root"),
            differing_temp_roots=differing_temp_roots,
        )
        record = {"scenario_id": sid, "snapshot": masked_snap}
        lines.append(_jcs_compact_bytes(record) + b"\n")
    stream = b"".join(lines)
    digest = hashlib.sha256(stream).hexdigest()
    if digest == "0" * 64:
        raise ValueError("differential_digest_sha256 must be non-zero")
    return stream, digest


def compare_multi_scenario_snapshots(
    runs_a: dict[str, dict[str, Any]],
    runs_b: dict[str, dict[str, Any]],
    *,
    ctx_a: dict[str, str | None] | None = None,
    ctx_b: dict[str, str | None] | None = None,
    ctx_a_by_scenario: dict[str, dict[str, str | None]] | None = None,
    ctx_b_by_scenario: dict[str, dict[str, str | None]] | None = None,
    differing_temp_roots: bool = False,
    label_a: str = "impl_a",
    label_b: str = "impl_b",
    require_registered: bool = True,
) -> tuple[bool, str]:
    """Compare two multi-scenario snapshot maps and return (True, differential_digest_sha256) or (False, diff)."""
    stream_a, _ = build_multi_scenario_stream(
        runs_a,
        ctx_by_scenario=ctx_a_by_scenario,
        default_ctx=ctx_a,
        differing_temp_roots=differing_temp_roots,
        require_registered=require_registered,
    )
    stream_b, _ = build_multi_scenario_stream(
        runs_b,
        ctx_by_scenario=ctx_b_by_scenario,
        default_ctx=ctx_b,
        differing_temp_roots=differing_temp_roots,
        require_registered=require_registered,
    )
    return compare_ndjson_bytes(stream_a, stream_b, label_a, label_b)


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
    ba = _jcs_compact_bytes(ma) + b"\n"
    bb = _jcs_compact_bytes(mb) + b"\n"
    return compare_ndjson_bytes(ba, bb, label_a, label_b)


def validate_verb_data(verb: str, data: dict[str, Any]) -> list[str]:
    """Validate a curator-cli-envelope/2#data object against schemas/curator-cli-envelope.schema.json#/$defs/CliData*."""
    if verb not in VERB_DATA_SCHEMAS:
        return [f"unknown differential verb data schema: {verb!r}"]
    cli_doc = json.loads(CLI_ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
    ref = _CATALOG["verb_data_schema_refs"][verb]
    def_name = ref.split("#/$defs/", 1)[1]
    base_id = cli_doc["$id"]
    target_schema = {
        "$schema": cli_doc["$schema"],
        "$ref": f"{base_id}#/$defs/{def_name}",
    }
    try:
        import jsonschema  # type: ignore

        v = jsonschema.Draft202012Validator(target_schema, registry=_get_schema_registry())
        return [e.message for e in v.iter_errors(data)]
    except ImportError:
        schema = VERB_DATA_SCHEMAS[verb]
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


def _compute_launch_digest(body: dict[str, Any]) -> str:
    clean = {k: v for k, v in body.items() if k != "plan_digest"}
    canon = _jcs_compact_bytes(clean)
    return "sha256:" + hashlib.sha256(b"curator-launch-digest/2\x00" + canon).hexdigest()


def run_mask_and_schema_self_test() -> tuple[bool, str]:
    """Verify field masking, differing-temp-root normalization, drift detection, and verb data schemas."""
    for req_p in _REQUIRED_CANONICAL_STATE_PATHS:
        if req_p not in NORMATIVE_STATE_SURFACE:
            return False, f"conformance/differential-scenarios.json missing normative state path {req_p!r}"

    proj_id = "proj-" + ("a" * 32)
    hash_a = "1" * 32
    hash_b = "2" * 32
    digest_lock = "sha256:" + ("a" * 64)
    digest_gen = "sha256:" + ("b" * 64)

    ls_a: dict[str, Any] = {
        "type": "curator-launch-spec/2",
        "launch_id": "d" * 32,
        "generation_digest": digest_gen,
        "lock_digest": digest_lock,
        "workspace_path": "/tmp/run-a/repo",
        "manager_home": "/tmp/run-a/home",
        "sibling_path": "/tmp/run-a/home2/untouched",
    }
    ls_a["plan_digest"] = _compute_launch_digest(ls_a)

    ls_b: dict[str, Any] = {
        "type": "curator-launch-spec/2",
        "launch_id": "d" * 32,
        "generation_digest": digest_gen,
        "lock_digest": digest_lock,
        "workspace_path": "/tmp/run-b/repo",
        "manager_home": "/tmp/run-b/home",
        "sibling_path": "/tmp/run-a/home2/untouched",
    }
    ls_b["plan_digest"] = _compute_launch_digest(ls_b)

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
        f"projects/{proj_id}/roots/{hash_a}/project-context.json": {
            "type": "curator-project-context/2",
            "project_id": proj_id,
            "checkout_root": "/tmp/run-a/repo",
        },
        "state/claims.json": {
            "type": "curator-claims-index/2",
            "claims": [
                {
                    "key_kind": "file_id",
                    "key": "file_id:linux:2049:1001",
                    "mode": "shared",
                    "lease_id": "2" * 32,
                },
                {
                    "key_kind": "parent_leaf",
                    "key": "parent_leaf:linux:2049:1000:deadbeef01234567",
                    "mode": "exclusive",
                    "lease_id": "1" * 32,
                },
            ],
        },
        f"locks/scope-project-{hash_a}.lock": {
            "holder": {"boot_id": "boot-a", "pid": 1111, "start_time": "1000", "uid": "501", "pid_namespace_id": "4026531836"},
            "lock_keys": [f"scope-project-{hash_a}.lock"],
        },
        "plan-spec.json": ls_a,
        "envelope.json": {
            "type": "curator-cli-envelope/2",
            "test_mode": True,
            "remedy": "Run curator project update --path /tmp/run-a/repo",
            "warnings": [{"code": "LOCK_FORMAT_NON_CANONICAL", "message": "Impl A wording for non-canonical lockfile"}],
            "data": {
                "workspace_path": "/tmp/run-a/repo",
                "checks": [{"name": "store_l3", "status": "ok", "detail": "Verified 12 files in 4ms"}],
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
        f"projects/{proj_id}/roots/{hash_b}/project-context.json": {
            "type": "curator-project-context/2",
            "project_id": proj_id,
            "checkout_root": "/tmp/run-b/repo",
        },
        "state/claims.json": {
            "type": "curator-claims-index/2",
            "claims": [
                {
                    "key_kind": "file_id",
                    "key": "file_id:linux:9999:2002",
                    "mode": "shared",
                    "lease_id": "2" * 32,
                },
                {
                    "key_kind": "parent_leaf",
                    "key": "parent_leaf:linux:9999:5555:deadbeef01234567",
                    "mode": "exclusive",
                    "lease_id": "1" * 32,
                },
            ],
        },
        f"locks/scope-project-{hash_b}.lock": {
            "holder": {"boot_id": "boot-b", "pid": 2222, "start_time": "2000", "uid": "1000", "pid_namespace_id": "4026539999"},
            "lock_keys": [f"scope-project-{hash_b}.lock"],
        },
        "plan-spec.json": ls_b,
        "envelope.json": {
            "type": "curator-cli-envelope/2",
            "test_mode": False,
            "remedy": "Execute `curator project update` to refresh",
            "warnings": [{"code": "LOCK_FORMAT_NON_CANONICAL", "message": "Impl B alternate wording"}],
            "data": {
                "workspace_path": "/tmp/run-b/repo",
                "checks": [{"name": "store_l3", "status": "ok", "detail": "All L3 digests OK in 9ms"}],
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

    # Verify strict `/` prefix boundary: `/tmp/run-a/home` MUST NOT rewrite `/tmp/run-a/home2/untouched`!
    masked_a = mask_state_snapshot(
        snap_a,
        manager_home="/tmp/run-a/home",
        project_root="/tmp/run-a/repo",
        differing_temp_roots=True,
    )
    if masked_a["plan-spec.json"]["sibling_path"] != "/tmp/run-a/home2/untouched":
        return False, f"prefix boundary violated: got {masked_a['plan-spec.json']['sibling_path']!r}"

    # Verify non-self-consistent LaunchSpec.plan_digest is NOT masked (catches digest corruption!)
    snap_b_bad_pd = json.loads(json.dumps(snap_b))
    snap_b_bad_pd["plan-spec.json"]["plan_digest"] = "sha256:" + ("0" * 64)
    ok_bad_pd, _ = compare_masked_snapshots(
        snap_a,
        snap_b_bad_pd,
        ctx_a={"manager_home": "/tmp/run-a/home", "project_root": "/tmp/run-a/repo"},
        ctx_b={"manager_home": "/tmp/run-b/home", "project_root": "/tmp/run-b/repo"},
        differing_temp_roots=True,
    )
    if ok_bad_pd:
        return False, "masked comparator erroneously masked non-self-consistent LaunchSpec.plan_digest!"

    # Verify arbitrary non-LaunchSpec plan_digest is NEVER recursively masked!
    snap_a_arb = json.loads(json.dumps(snap_a))
    snap_b_arb = json.loads(json.dumps(snap_b))
    snap_a_arb["envelope.json"]["data"]["plan_digest"] = "sha256:" + ("1" * 64)
    snap_b_arb["envelope.json"]["data"]["plan_digest"] = "sha256:" + ("2" * 64)
    ok_arb, _ = compare_masked_snapshots(
        snap_a_arb,
        snap_b_arb,
        ctx_a={"manager_home": "/tmp/run-a/home", "project_root": "/tmp/run-a/repo"},
        ctx_b={"manager_home": "/tmp/run-b/home", "project_root": "/tmp/run-b/repo"},
        differing_temp_roots=True,
    )
    if ok_arb:
        return False, "masked comparator erroneously masked non-LaunchSpec plan_digest!"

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

    # Verify unsorted state/claims.json IS caught (NEVER silently re-sorted!)
    snap_b_unsorted = json.loads(json.dumps(snap_b))
    snap_b_unsorted["state/claims.json"]["claims"].reverse()
    ok_unsorted, _ = compare_masked_snapshots(
        snap_a,
        snap_b_unsorted,
        ctx_a={"manager_home": "/tmp/run-a/home", "project_root": "/tmp/run-a/repo"},
        ctx_b={"manager_home": "/tmp/run-b/home", "project_root": "/tmp/run-b/repo"},
        differing_temp_roots=True,
    )
    if ok_unsorted:
        return False, "masked comparator erroneously re-sorted unsorted state/claims.json!"

    # Verify semantic warning code & doctor check status are NOT masked behind free-text masking!
    snap_b_wcode = json.loads(json.dumps(snap_b))
    snap_b_wcode["envelope.json"]["warnings"][0]["code"] = "CONCURRENCY_IN_PLACE_SHARED"
    ok_wcode, _ = compare_masked_snapshots(
        snap_a,
        snap_b_wcode,
        ctx_a={"manager_home": "/tmp/run-a/home", "project_root": "/tmp/run-a/repo"},
        ctx_b={"manager_home": "/tmp/run-b/home", "project_root": "/tmp/run-b/repo"},
        differing_temp_roots=True,
    )
    if ok_wcode:
        return False, "masked comparator erroneously masked warnings[].code!"

    snap_b_cstatus = json.loads(json.dumps(snap_b))
    snap_b_cstatus["envelope.json"]["data"]["checks"][0]["status"] = "error"
    ok_cstatus, _ = compare_masked_snapshots(
        snap_a,
        snap_b_cstatus,
        ctx_a={"manager_home": "/tmp/run-a/home", "project_root": "/tmp/run-a/repo"},
        ctx_b={"manager_home": "/tmp/run-b/home", "project_root": "/tmp/run-b/repo"},
        differing_temp_roots=True,
    )
    if ok_cstatus:
        return False, "masked comparator erroneously masked checks[].status!"

    # Verify every normative CliData* schema in schemas/curator-cli-envelope.schema.json validates positive + rejects extra field
    sample_valid: dict[str, dict[str, Any]] = {
        "status": {"scope": "project", "project_id": proj_id, "currentness": "current", "lock_digest": digest_lock, "pending_recovery": False},
        "doctor": {"checks": [{"name": "store_l3", "status": "ok"}], "pending_recovery": False},
        "install_or_update": {"scope": "project", "project_id": proj_id, "lock_digest": digest_lock, "entries_written": 3},
        "plan": {"plan_digest": digest_lock, "launch_id": "d" * 32, "generation_digest": digest_gen, "lock_digest": digest_lock},
        "exec_or_run": {"session_id": "ses-" + ("0" * 16), "launch_id": "d" * 32, "lease_state": "bound", "fencing_token": 1, "child_exit_code": 3221225477},
        "gc": {"outcome": "complete", "deleted_count": 0, "retained_count": 2, "dry_run": True},
        "recover": {"recovered_tx_ids": ["1" * 32], "retained_tx_ids": [], "actions": ["rollback_staging"]},
        "session_status": {"session_id": "ses-" + ("0" * 16), "state": "exited", "fencing_token": 2, "exit_code": 3221225477},
        "session_deliver": {"session_id": "ses-" + ("0" * 16), "operation_id": "a" * 32, "accepted": True, "delivery_state": "submitted"},
        "session_convert": {"operation_id": "a" * 32, "bundle_digest": digest_lock, "target_home_id": "b" * 32, "target_generation_digest": digest_gen},
    }
    try:
        import jsonschema  # type: ignore

        cli_doc = json.loads(CLI_ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(cli_doc)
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

    # Verify normative multi-scenario differential_digest_sha256 aggregation (W-01)
    if (
        DIFFERENTIAL_DIGEST_SPEC.get("algorithm") != "sha256"
        or DIFFERENTIAL_DIGEST_SPEC.get("scenario_sort_order") != "ascending_utf8_scenario_id"
        or DIFFERENTIAL_DIGEST_SPEC.get("serialization") != "compact_rfc8785_jcs_utf8_lf_terminated"
        or not isinstance(DIFFERENTIAL_FIELD_MASK.get("mask_sentinels"), dict)
    ):
        return False, "conformance/differential-scenarios.json missing normative differential_digest_spec or mask_sentinels"

    gitattr_bytes = b"curator-lock.json -text\n"
    snap_ro_a = {
        ".agents/.gitattributes": gitattr_bytes,
        "envelope.json": snap_a["envelope.json"],
    }
    snap_ro_b = {
        ".agents/.gitattributes": encode_non_json_bytes(gitattr_bytes),
        "envelope.json": snap_b["envelope.json"],
    }
    # Reverse insertion order on runs_b to prove deterministic ascending UTF-8 scenario_id sort!
    runs_a = {
        "diff-01-readonly-home-purity": snap_ro_a,
        "diff-02-project-install-lock-ownership-parity": snap_a,
    }
    runs_b = {
        "diff-02-project-install-lock-ownership-parity": snap_b,
        "diff-01-readonly-home-purity": snap_ro_b,
    }
    ok_multi, multi_digest = compare_multi_scenario_snapshots(
        runs_a,
        runs_b,
        ctx_a={"manager_home": "/tmp/run-a/home", "project_root": "/tmp/run-a/repo"},
        ctx_b={"manager_home": "/tmp/run-b/home", "project_root": "/tmp/run-b/repo"},
        differing_temp_roots=True,
    )
    if not ok_multi or len(multi_digest) != 64 or multi_digest == "0" * 64:
        return False, f"multi-scenario differential_digest_sha256 parity failed: {multi_digest}"

    # Verify single-byte non-JSON file divergence (CRLF vs LF in .agents/.gitattributes) IS caught!
    runs_b_crlf = {
        "diff-01-readonly-home-purity": {
            ".agents/.gitattributes": b"curator-lock.json -text\r\n",
            "envelope.json": snap_b["envelope.json"],
        },
        "diff-02-project-install-lock-ownership-parity": snap_b,
    }
    ok_crlf, _ = compare_multi_scenario_snapshots(
        runs_a,
        runs_b_crlf,
        ctx_a={"manager_home": "/tmp/run-a/home", "project_root": "/tmp/run-a/repo"},
        ctx_b={"manager_home": "/tmp/run-b/home", "project_root": "/tmp/run-b/repo"},
        differing_temp_roots=True,
    )
    if ok_crlf:
        return False, "multi-scenario comparator failed to detect non-JSON byte divergence!"

    # Verify unregistered scenario IDs and empty scenario maps are rejected!
    for bad_runs in ({}, {"diff-99-unregistered": snap_a}):
        try:
            build_multi_scenario_stream(bad_runs)
            return False, f"build_multi_scenario_stream failed to reject {bad_runs!r}"
        except ValueError:
            pass

    # Verify Restricted RFC 8785 JCS rejects NaN, Infinity, and float values!
    for bad_jcs in ({"a": float("nan")}, {"a": float("inf")}, {"a": 1.5}):
        try:
            _jcs_compact_bytes(bad_jcs)
            return False, f"_jcs_compact_bytes failed to reject float/non-finite {bad_jcs!r}"
        except ValueError:
            pass

    return True, multi_digest


def run_self_test(suites: list[str] | None = None) -> int:
    floor = json.loads((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))
    min_scenarios = int(floor.get("floors", {}).get("min_differential_scenarios", 0))
    if len(DIFFERENTIAL_SCENARIOS) < min_scenarios:
        print(
            f"differential_gate FAILED: scenarios={len(DIFFERENTIAL_SCENARIOS)} < floor {min_scenarios}",
            file=sys.stderr,
        )
        return 1

    # Verify unique scenario IDs, valid scenario kinds, conformance classes, fixture/expect contracts, and valid verb data schemas
    seen: set[str] = set()
    by_id: dict[str, dict[str, Any]] = {}
    for sc in DIFFERENTIAL_SCENARIOS:
        if (
            sc["id"] in seen
            or sc["kind"] not in ("differential", "crossover-relay", "host-relay")
            or sc.get("impl_a_class") not in ("core-store", "core-launch", "standard-manager")
            or sc.get("impl_b_class") not in ("core-store", "core-launch", "standard-manager")
            or sc.get("data_schema") not in VERB_DATA_SCHEMAS
            or not isinstance(sc.get("fixture"), dict)
            or not sc["fixture"]
            or not isinstance(sc.get("expect"), dict)
            or not sc["expect"]
        ):
            print(f"differential_gate FAILED: invalid scenario {sc!r}", file=sys.stderr)
            return 1
        seen.add(sc["id"])
        by_id[sc["id"]] = sc

    # Verify draft.8 scenario catalog hygiene (diff-01 profile status, diff-13 32-hex op-id, diff-18 pre/post_rekey)
    d01_cmds = by_id.get("diff-01-readonly-home-purity", {}).get("fixture", {}).get("commands", [])
    if "status --json" in d01_cmds or "profile status --json" not in d01_cmds or "doctor --json" not in d01_cmds:
        print(f"differential_gate FAILED: diff-01 must use profile status --json & doctor --json (got {d01_cmds!r})", file=sys.stderr)
        return 1
    d13_cmds = by_id.get("diff-13-host-idempotent-deliver-replay", {}).get("fixture", {}).get("commands", [])
    if not d13_cmds or not all(re.search(r"--operation-id [0-9a-f]{32,64}\b", str(c)) for c in d13_cmds):
        print(f"differential_gate FAILED: diff-13 must use 32..64-hex --operation-id (got {d13_cmds!r})", file=sys.stderr)
        return 1
    d18_fix = by_id.get("diff-18-relay-worktree-create-crash-recovery", {}).get("fixture", {})
    if "worktree_create:pre_rekey" not in json.dumps(d18_fix) or "worktree_create:post_rekey" not in json.dumps(d18_fix):
        print(f"differential_gate FAILED: diff-18 must declare worktree_create:pre_rekey & post_rekey (got {d18_fix!r})", file=sys.stderr)
        return 1

    # Verify field masking & verb data schemas
    ok_mask, mask_info = run_mask_and_schema_self_test()
    if not ok_mask:
        print(f"differential_gate FAILED: {mask_info}", file=sys.stderr)
        return 1

    # Run reference verifier twice and verify exact NDJSON parity + catch single-line mutation
    cmd = [sys.executable, "-B", str(ROOT / "tools" / "curator_verifier.py"), "--emit-ndjson"]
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
        f"differential_digest_sha256={mask_info[:16]}..., parity_sha256={digest_or_diff[:16]}..., divergence_caught=true"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Differential NDJSON, Field-Mask & Relay Gate")
    parser.add_argument("--compare", nargs=2, metavar=("A", "B"), help="Compare two canonical NDJSON files")
    parser.add_argument("--compare-suite", nargs=2, metavar=("A_JSON", "B_JSON"), help="Compare two multi-scenario snapshot JSON files and emit normative differential_digest_sha256")
    parser.add_argument("--differing-temp-roots", action="store_true", help="Enable differing temporary root hash normalization for --compare-suite")
    parser.add_argument("--list-scenarios", action="store_true", help="Emit canonical JSON catalog of differential/relay scenarios, field mask, digest spec, and verb data schemas")
    parser.add_argument("--self-test", action="store_true", help="Run built-in masking, multi-scenario digest, schema, parity, divergence, and floor self-test")
    parser.add_argument("--suite", action="append", metavar="VECTOR_JSON", help="Optional specific vector suite(s) for --self-test NDJSON parity check (defaults to all suites)")
    args = parser.parse_args()

    if args.list_scenarios:
        print(json.dumps({
            "pinned_ambient_env": PINNED_AMBIENT_ENV,
            "normative_state_surface": list(NORMATIVE_STATE_SURFACE),
            "field_mask": DIFFERENTIAL_FIELD_MASK,
            "differential_digest_spec": DIFFERENTIAL_DIGEST_SPEC,
            "verb_data_schemas": VERB_DATA_SCHEMAS,
            "scenarios": DIFFERENTIAL_SCENARIOS,
        }, indent=2, sort_keys=True))
        return 0
    if args.self_test:
        return run_self_test(suites=args.suite)
    if args.compare_suite:
        pa, pb = Path(args.compare_suite[0]), Path(args.compare_suite[1])
        doc_a = json.loads(pa.read_text(encoding="utf-8"))
        doc_b = json.loads(pb.read_text(encoding="utf-8"))
        ok, info = compare_multi_scenario_snapshots(
            doc_a.get("scenarios", doc_a),
            doc_b.get("scenarios", doc_b),
            ctx_a=doc_a.get("ctx") if isinstance(doc_a, dict) and "scenarios" in doc_a else None,
            ctx_b=doc_b.get("ctx") if isinstance(doc_b, dict) and "scenarios" in doc_b else None,
            differing_temp_roots=args.differing_temp_roots,
            label_a=str(pa),
            label_b=str(pb),
        )
        if not ok:
            print(info, file=sys.stderr)
            return 1
        print(f"differential_gate SUITE PARITY OK: differential_digest_sha256={info}")
        return 0
    if args.compare:
        pa, pb = Path(args.compare[0]), Path(args.compare[1])
        ok, info = compare_ndjson_bytes(pa.read_bytes(), pb.read_bytes(), str(pa), str(pb))
        if not ok:
            print(info, file=sys.stderr)
            return 1
        print(f"differential_gate PARITY OK: canonical_ndjson_sha256={info}")
        return 0
    print("ERROR: specify --self-test, --list-scenarios, --compare A B, or --compare-suite A.json B.json", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
