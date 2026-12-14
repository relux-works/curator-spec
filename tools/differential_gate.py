#!/usr/bin/env python3
"""Curator v2 Differential NDJSON Parity, Field Masking & Cross-Over Relay Gate (CONFORMANCE.md §3, SPEC-07 §6).

Normative schemas, field masks, and scenario definitions are loaded directly from:
  - `schemas/curator-cli-envelope.schema.json#/$defs/CliData*` (closed command results)
  - `conformance/differential-scenarios.json` (field mask, state surface, snapshot key conventions, and 18 scenarios)
  - `conformance/floor.json` (`min_differential_scenarios` floor)

Provides:
  1. Byte-identical canonical JCS NDJSON comparator (`--compare <a.ndjson> <b.ndjson>`)
     for verifying independent conforming implementations against `curator_verifier.py`.
  2. Pre-mask Draft 2020-12 & field-type validation followed by concrete closed host-dependent
     field masking (`SPEC-07 §6`) normalizing ONLY:
     - KernelFileID (`volume_id`, `file_id`, `boot_id`, `volume_uuid`; preserving `platform`),
     - KernelProcessIdentity (`boot_id`, `pid`, `start_time`, `uid`, `pid_namespace_id`; validating strict integer `pid` before masking!),
     - `claims.json` `file_id:*` and `parent_leaf:*` keys (preserving `platform`, `leaf_hex`, AND exact array order — unsorted `claims.json` MUST fail!),
     - host root prefixes with strict `/` segment boundary checks,
     - `curator-cli-envelope/2` `test_mode` (strictly scoped to `curator-cli-envelope/2`, NEVER non-envelope objects!) and CLI envelope free-text strings (`warnings[].message`, `remedy`, `doctor` `data.checks[].detail` ONLY — preserving codes/statuses!), and
     - (when comparing across differing temporary roots) deterministic per-scenario indexed
       `scope-project-<ROOT_HASH32_<i>>.lock` / `roots/<ROOT_HASH32_<i>>/{ownership,project-context}.json`
       hashes seeded deterministically from canonical root role order in `ctx`
       (`project_root` -> `<ROOT_HASH32_0>`, `worktree_root` -> `<ROOT_HASH32_1>`, plus optional `extra_roots`,
       with first-appearance fallback for any unregistered hashes; refusing any normalized snapshot key collision!) and
       self-consistent `LaunchSpec.plan_digest` ONLY (never arbitrary recursive `plan_digest` keys!).
  3. Diagnostic multi-scenario suite aggregation (`W-01`, `D8-W01`, `GOVERNANCE.md §4.2`):
     parses suite JSON strictly (rejecting duplicate keys), enforces `len(suite) >= min_differential_scenarios`,
     forbids empty `{}` snapshots, sorts closed `{"scenario_id","snapshot"}` records in ascending UTF-8 byte
     order of `scenario_id`, encodes non-JSON regular files as `{"byte_length","encoding":"raw_sha256","sha256"}`,
     serializes each record via canonical RFC 8785 UTF-16BE JCS UTF-8 terminated by `0x0A`,
     verifies byte-for-byte stream parity across implementations (`--compare-suite <a.json> <b.json>`),
     and computes the non-zero 64-char lowercase hex SHA-256 over the concatenated stream.
  4. `--compare-matrix` compares observed outcomes and masked state for every qualified pair variant.
  5. `--self-test` verifying field masking, indexed `<ROOT_HASH32_<i>>` collision refusal,
     pre-mask schema/type validation, duplicate-key / empty-snapshot / floor enforcement,
     `test_mode` envelope scoping, RFC 8785 UTF-16BE JCS sorting, multi-scenario
     `differential_digest_sha256`, divergence detection, normative verb `data` schemas,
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
sys.path.insert(0, str(Path(__file__).resolve().parent))

import curator_verifier as cv  # noqa: E402
from differential_matrix import check_matrix, exercise_matrix  # noqa: E402

SCENARIOS_PATH = ROOT / "conformance" / "differential-scenarios.json"
FLOOR_PATH = ROOT / "conformance" / "floor.json"
CLI_ENVELOPE_SCHEMA_PATH = ROOT / "schemas" / "curator-cli-envelope.schema.json"

# Canonical paths verified against registry/scopes.json#canonical_layout & conformance/differential-scenarios.json
_REQUIRED_CANONICAL_STATE_PATHS = (
    ".agents/.gitattributes",
    ".agents/.gitignore",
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


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant forbidden (XC-02): {token!r}")


def loads_strict_json(raw: str | bytes) -> Any:
    """Parse strict UTF-8 JSON rejecting duplicate object keys and NaN/Infinity constants (XC-02)."""
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
    )


def _load_normative_catalog() -> dict[str, Any]:
    return loads_strict_json(SCENARIOS_PATH.read_text(encoding="utf-8"))


def _load_min_differential_scenarios() -> int:
    floor = loads_strict_json(FLOOR_PATH.read_text(encoding="utf-8"))
    val = floor.get("floors", {}).get("min_differential_scenarios")
    if type(val) is not int or val < 1:
        raise ValueError(f"invalid min_differential_scenarios in {FLOOR_PATH}: {val!r}")
    return val


def _load_verb_data_schemas(catalog: dict[str, Any]) -> dict[str, dict[str, Any]]:
    cli_doc = loads_strict_json(CLI_ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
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
MIN_DIFFERENTIAL_SCENARIOS: int = _load_min_differential_scenarios()
PINNED_AMBIENT_ENV: dict[str, str] = dict(_CATALOG["pinned_ambient_env"])
NORMATIVE_STATE_SURFACE: tuple[str, ...] = tuple(_CATALOG["normative_state_surface"])
TEST_DOUBLES: tuple[str, ...] = tuple(_CATALOG["test_doubles"])
DIFFERENTIAL_FIELD_MASK: dict[str, Any] = dict(_CATALOG["field_mask"])
DIFFERENTIAL_DIGEST_SPEC: dict[str, Any] = dict(_CATALOG["differential_digest_spec"])
SNAPSHOT_KEY_CONVENTIONS: dict[str, Any] = dict(DIFFERENTIAL_DIGEST_SPEC["snapshot_key_conventions"])
VERB_DATA_SCHEMAS: dict[str, dict[str, Any]] = _load_verb_data_schemas(_CATALOG)
DIFFERENTIAL_SCENARIOS: list[dict[str, Any]] = list(_CATALOG["scenarios"])
REGISTERED_SCENARIO_IDS: frozenset[str] = frozenset(sc["id"] for sc in DIFFERENTIAL_SCENARIOS)

_SCOPE_LOCK_HASH_RE = re.compile(r"(scope-project-)([0-9a-f]{32})(\.lock)")
_PROJECT_ROOT_FILE_RE = re.compile(
    r"(projects/proj-[0-9a-f]{32,64}/roots/)([0-9a-f]{32})(/(?:ownership|project-context)\.json)"
)
_CLAIM_FILE_ID_KEY_RE = re.compile(
    r"^file_id:(linux|darwin|windows):(0|[1-9][0-9]{0,38}):(0|[1-9][0-9]{0,38})\Z"
)
_CLAIM_PARENT_LEAF_KEY_RE = re.compile(
    r"^parent_leaf:(linux|darwin|windows):(0|[1-9][0-9]{0,38}):(0|[1-9][0-9]{0,38}):([0-9a-f]{16,64})\Z"
)
_CLAIM_OPAQUE_KEY_RE = re.compile(r"^opaque:[a-z0-9][a-z0-9:._-]{0,127}\Z")
_CLI_ENVELOPE_SINGLE_KEY: str = str(SNAPSHOT_KEY_CONVENTIONS["cli_envelope_keys"]["single_command"])
_CLI_ENVELOPE_MULTI_RE = re.compile(
    str(SNAPSHOT_KEY_CONVENTIONS["cli_envelope_keys"]["multi_command_pattern"]).removesuffix("$") + r"\Z"
)


def _is_valid_cli_envelope_key(key: str) -> bool:
    return key == _CLI_ENVELOPE_SINGLE_KEY or bool(_CLI_ENVELOPE_MULTI_RE.match(key))
_UINT128_RE = re.compile(r"^(0|[1-9][0-9]{0,38})\Z")
_MAX_UINT128 = (1 << 128) - 1
_MAX_UINT53 = 9007199254740991
_VALID_PLATFORMS = frozenset({"linux", "darwin", "windows"})

_KERNEL_FILE_ID_REQ = frozenset({"platform", "boot_id", "volume_id", "file_id"})
_KERNEL_FILE_ID_ALL = frozenset({"platform", "boot_id", "volume_id", "file_id", "volume_uuid"})
_KERNEL_PROC_ID_REQ = frozenset({"boot_id", "pid", "start_time", "uid"})
_KERNEL_PROC_ID_ALL = frozenset({"boot_id", "pid", "start_time", "uid", "pid_namespace_id"})

_SCHEMA_REGISTRY_CACHE: Any = None
_CLI_ENVELOPE_VALIDATOR_CACHE: Any = None
_VERB_DATA_VALIDATORS_CACHE: dict[str, Any] = {}
_SPEC_CONTEXT_CACHE: Any = None


def _get_spec_context() -> Any:
    global _SPEC_CONTEXT_CACHE
    if _SPEC_CONTEXT_CACHE is None:
        _SPEC_CONTEXT_CACHE = cv.SpecContext(ROOT)
    return _SPEC_CONTEXT_CACHE


def _get_schema_registry() -> Any:
    global _SCHEMA_REGISTRY_CACHE
    if _SCHEMA_REGISTRY_CACHE is not None:
        return _SCHEMA_REGISTRY_CACHE
    from referencing import Registry, Resource  # type: ignore

    resources = []
    for sp in sorted((ROOT / "schemas").glob("*.schema.json")):
        doc = loads_strict_json(sp.read_text(encoding="utf-8"))
        res = Resource.from_contents(doc)
        if "$id" in doc:
            resources.append((doc["$id"], res))
        resources.append((sp.name, res))
    _SCHEMA_REGISTRY_CACHE = Registry().with_resources(resources)
    return _SCHEMA_REGISTRY_CACHE


def _get_cli_envelope_validator() -> Any:
    global _CLI_ENVELOPE_VALIDATOR_CACHE
    if _CLI_ENVELOPE_VALIDATOR_CACHE is not None:
        return _CLI_ENVELOPE_VALIDATOR_CACHE
    import jsonschema  # type: ignore

    cli_doc = loads_strict_json(CLI_ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
    _CLI_ENVELOPE_VALIDATOR_CACHE = jsonschema.Draft202012Validator(
        cli_doc, registry=_get_schema_registry()
    )
    return _CLI_ENVELOPE_VALIDATOR_CACHE


def _is_valid_uint128_str(val: Any) -> bool:
    if type(val) is not str:
        return False
    if not _UINT128_RE.match(val):
        return False
    return int(val) <= _MAX_UINT128


def _validate_kernel_file_id(node: dict[str, Any]) -> None:
    """Validate KernelFileID schema & field types strictly BEFORE masking."""
    platform = node.get("platform")
    if type(platform) is not str or platform not in _VALID_PLATFORMS:
        raise ValueError(f"KernelFileID.platform invalid: {platform!r}")
    boot_id = node.get("boot_id")
    if (
        type(boot_id) is not str
        or not (1 <= len(boot_id) <= 128)
        or not cv._check_string_hygiene(boot_id, allow_lf=False, allow_tab=False)
    ):
        raise ValueError(f"KernelFileID.boot_id invalid: {boot_id!r}")
    if not _is_valid_uint128_str(node.get("volume_id")):
        raise ValueError(f"KernelFileID.volume_id invalid: {node.get('volume_id')!r}")
    if not _is_valid_uint128_str(node.get("file_id")):
        raise ValueError(f"KernelFileID.file_id invalid: {node.get('file_id')!r}")
    if "volume_uuid" in node:
        vuuid = node["volume_uuid"]
        if (
            type(vuuid) is not str
            or not (1 <= len(vuuid) <= 128)
            or not cv._check_string_hygiene(vuuid, allow_lf=False, allow_tab=False)
        ):
            raise ValueError(f"KernelFileID.volume_uuid invalid: {vuuid!r}")


def _validate_kernel_process_identity(node: dict[str, Any]) -> None:
    """Validate KernelProcessIdentity schema & field types strictly BEFORE masking (e.g. pid must be PositiveUint53 int)."""
    boot_id = node.get("boot_id")
    if (
        type(boot_id) is not str
        or not (1 <= len(boot_id) <= 128)
        or not cv._check_string_hygiene(boot_id, allow_lf=False, allow_tab=False)
    ):
        raise ValueError(f"KernelProcessIdentity.boot_id invalid: {boot_id!r}")
    pid = node.get("pid")
    if type(pid) is not int or not (1 <= pid <= _MAX_UINT53):
        raise ValueError(f"KernelProcessIdentity.pid must be integer in [1, {_MAX_UINT53}], got {pid!r}")
    if not _is_valid_uint128_str(node.get("start_time")):
        raise ValueError(f"KernelProcessIdentity.start_time invalid: {node.get('start_time')!r}")
    uid = node.get("uid")
    if (
        type(uid) is not str
        or not (1 <= len(uid) <= 128)
        or not cv._check_string_hygiene(uid, allow_lf=False, allow_tab=False)
    ):
        raise ValueError(f"KernelProcessIdentity.uid invalid: {uid!r}")
    if "pid_namespace_id" in node:
        if not _is_valid_uint128_str(node["pid_namespace_id"]):
            raise ValueError(f"KernelProcessIdentity.pid_namespace_id invalid: {node['pid_namespace_id']!r}")


def validate_cli_envelope(node: dict[str, Any]) -> list[str]:
    """Validate a curator-cli-envelope/2 object (Draft 2020-12 schema + Step-8 wire semantics, F-C1B-07) BEFORE masking."""
    if not isinstance(node, dict):
        return ["curator-cli-envelope/2 must be an object"]
    try:
        validator = _get_cli_envelope_validator()
    except ImportError:
        return ["jsonschema is required for Draft 2020-12 curator-cli-envelope/2 validation"]
    errs = [e.message for e in validator.iter_errors(node)]
    if errs:
        return errs
    sem_err = cv._validate_w3_wire_semantics(_get_spec_context(), node, "curator-cli-envelope/2")
    if sem_err is not None:
        return [f"curator-cli-envelope/2 Step-8 wire semantics violation: {sem_err}"]
    return []


def _normalize_prefixes(
    manager_home: str | None,
    project_root: str | None,
    worktree_root: str | None,
) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for name, raw, placeholder in (
        ("manager_home", manager_home, "<MANAGER_HOME>"),
        ("project_root", project_root, "<PROJECT_ROOT>"),
        ("worktree_root", worktree_root, "<WORKTREE_ROOT>"),
    ):
        if raw is None:
            continue
        if type(raw) is not str:
            raise ValueError(f"{name} prefix must be a string or None, got {type(raw).__name__}")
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


def _compute_scope_root_hash32(root_path: str) -> str:
    """Compute canonical 32-hex curator-scope-lock/2 hash for a root path."""
    clean = root_path.replace("\\", "/").rstrip("/")
    if not clean:
        clean = "/"
    return hashlib.sha256(b"curator-scope-lock/2\x00" + clean.encode("utf-8")).hexdigest()[:32]


def _seed_root_hash_map(
    project_root: str | None,
    worktree_root: str | None,
    extra_roots: list[str] | tuple[str, ...] | None = None,
) -> dict[str, str]:
    """Deterministically bind canonical root roles in ctx to <ROOT_HASH32_i> (F-C1B-05).

    Canonical role order: project_root -> <ROOT_HASH32_0>, worktree_root -> <ROOT_HASH32_1>,
    followed by optional extra_roots in caller-declared role order, guaranteeing <ROOT_HASH32_i>
    invariance even when differing temp roots hash in opposite lexical orders.
    """
    rhm: dict[str, str] = {}
    ordered_roots: list[tuple[str, Any]] = []
    if project_root is not None:
        ordered_roots.append(("project_root", project_root))
    if worktree_root is not None:
        ordered_roots.append(("worktree_root", worktree_root))
    if extra_roots is not None:
        if not isinstance(extra_roots, (list, tuple)):
            raise ValueError(f"extra_roots must be a list of strings, got {type(extra_roots).__name__}")
        for idx, er in enumerate(extra_roots):
            ordered_roots.append((f"extra_roots[{idx}]", er))
    for name, raw in ordered_roots:
        if type(raw) is not str:
            raise ValueError(f"{name} must be a string, got {type(raw).__name__}")
        clean = raw.replace("\\", "/").rstrip("/")
        if not clean:
            continue
        h32 = hashlib.sha256(b"curator-scope-lock/2\x00" + clean.encode("utf-8")).hexdigest()[:32]
        if h32 not in rhm:
            rhm[h32] = f"<ROOT_HASH32_{len(rhm)}>"
    return rhm


def _sub_root_hash(m: re.Match[str], root_hash_map: dict[str, str]) -> str:
    raw_hash = m.group(2)
    tag = root_hash_map.get(raw_hash)
    if tag is None:
        tag = f"<ROOT_HASH32_{len(root_hash_map)}>"
        root_hash_map[raw_hash] = tag
    return f"{m.group(1)}{tag}{m.group(3)}"


def _mask_string(
    value: str,
    prefix_pairs: list[tuple[str, str]],
    differing_temp_roots: bool,
    root_hash_map: dict[str, str],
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
        out = _SCOPE_LOCK_HASH_RE.sub(lambda m: _sub_root_hash(m, root_hash_map), out)
        out = _PROJECT_ROOT_FILE_RE.sub(lambda m: _sub_root_hash(m, root_hash_map), out)
    return out


def _mask_claim_key(key_kind: str, key_str: str) -> str:
    if key_kind == "file_id":
        m_fid = _CLAIM_FILE_ID_KEY_RE.match(key_str)
        if not m_fid or int(m_fid.group(2)) > _MAX_UINT128 or int(m_fid.group(3)) > _MAX_UINT128:
            raise ValueError(f"invalid file_id claim key: {key_str!r}")
        return f"file_id:{m_fid.group(1)}:<MASKED>:<MASKED>"
    if key_kind == "parent_leaf":
        m_pl = _CLAIM_PARENT_LEAF_KEY_RE.match(key_str)
        if not m_pl or int(m_pl.group(2)) > _MAX_UINT128 or int(m_pl.group(3)) > _MAX_UINT128:
            raise ValueError(f"invalid parent_leaf claim key: {key_str!r}")
        return f"parent_leaf:{m_pl.group(1)}:<MASKED>:<MASKED>:{m_pl.group(4)}"
    if key_kind == "opaque_claim":
        if not _CLAIM_OPAQUE_KEY_RE.match(key_str):
            raise ValueError(f"invalid opaque_claim key: {key_str!r}")
        return key_str
    raise ValueError(f"unknown claim key_kind: {key_kind!r}")


def _launch_spec_plan_digest_is_self_consistent(node: dict[str, Any]) -> bool:
    """Verify LaunchSpec.plan_digest == sha256(b'curator-launch-digest/2\\x00' || JCS(node without plan_digest))."""
    pd = node.get("plan_digest")
    if not isinstance(pd, str) or not pd.startswith("sha256:"):
        return False
    body = {k: v for k, v in node.items() if k != "plan_digest"}
    try:
        canon = cv.jcs_encode(body, allow_signed_int=True).encode("utf-8")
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
    extra_roots: list[str] | tuple[str, ...] | None = None,
    differing_temp_roots: bool = False,
    root_hash_map: dict[str, str] | None = None,
) -> Any:
    """Validate schemas/types BEFORE applying the closed SPEC-07 §6 differential field mask."""
    prefix_pairs = _normalize_prefixes(manager_home, project_root, worktree_root)
    rhm: dict[str, str] = (
        root_hash_map
        if root_hash_map is not None
        else (_seed_root_hash_map(project_root, worktree_root, extra_roots) if differing_temp_roots else {})
    )

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return _mask_string(node, prefix_pairs, differing_temp_roots, rhm)
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            keys = set(node.keys())
            if _KERNEL_FILE_ID_REQ.issubset(keys) and keys.issubset(_KERNEL_FILE_ID_ALL):
                _validate_kernel_file_id(node)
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
                _validate_kernel_process_identity(node)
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
            if is_cli_envelope:
                env_errs = validate_cli_envelope(node)
                if env_errs:
                    raise ValueError(f"invalid curator-cli-envelope/2 before masking: {env_errs[0]}")

            is_launch_spec = node.get("type") == "curator-launch-spec/2"
            mask_this_plan_digest = (
                differing_temp_roots
                and is_launch_spec
                and _launch_spec_plan_digest_is_self_consistent(node)
            )
            is_claim_entry = "key_kind" in node and "key" in node
            if is_claim_entry:
                kk = node.get("key_kind")
                kv = node.get("key")
                if kk not in ("file_id", "parent_leaf", "opaque_claim") or type(kv) is not str:
                    raise ValueError(f"invalid claim entry key_kind/key: key_kind={kk!r}, key={kv!r}")

            out: dict[str, Any] = {}
            for k in sorted(node.keys(), key=lambda s: s.encode("utf-16-be")):
                v = node[k]
                if is_cli_envelope and k == "test_mode":
                    if type(v) is not bool:
                        raise ValueError(f"curator-cli-envelope/2#test_mode must be bool, got {v!r}")
                    out[k] = "<MASKED>"
                elif is_cli_envelope and k == "remedy" and isinstance(v, str):
                    if not cv._check_string_hygiene(v, allow_lf=True, allow_tab=True):
                        raise ValueError(f"curator-cli-envelope/2#remedy fails WIRE_STRING hygiene: {v!r}")
                    out[k] = "<MASKED_FREE_TEXT>"
                elif is_cli_envelope and k == "warnings" and isinstance(v, list):
                    masked_warns: list[Any] = []
                    for w in v:
                        if isinstance(w, dict):
                            mw: dict[str, Any] = {}
                            for wk in sorted(w.keys(), key=lambda s: s.encode("utf-16-be")):
                                if wk == "message" and isinstance(w[wk], str):
                                    if not cv._check_string_hygiene(w[wk], allow_lf=True, allow_tab=True):
                                        raise ValueError(
                                            f"curator-cli-envelope/2#warnings[].message fails WIRE_STRING hygiene: {w[wk]!r}"
                                        )
                                    mw[wk] = "<MASKED_FREE_TEXT>"
                                else:
                                    mw[wk] = _walk(w[wk])
                            masked_warns.append(mw)
                        else:
                            masked_warns.append(_walk(w))
                    out[k] = masked_warns
                elif is_cli_envelope and k == "data" and isinstance(v, dict):
                    if node.get("verb") == "doctor" and isinstance(v.get("checks"), list):
                        md: dict[str, Any] = {}
                        for dk in sorted(v.keys(), key=lambda s: s.encode("utf-16-be")):
                            if dk == "checks":
                                masked_checks: list[Any] = []
                                for chk in v["checks"]:
                                    if isinstance(chk, dict):
                                        mc: dict[str, Any] = {}
                                        for ck in sorted(chk.keys(), key=lambda s: s.encode("utf-16-be")):
                                            if ck == "detail" and isinstance(chk[ck], str):
                                                if not cv._check_string_hygiene(chk[ck], allow_lf=True, allow_tab=True):
                                                    raise ValueError(
                                                        f"curator-cli-envelope/2#data.checks[].detail fails WIRE_STRING hygiene: {chk[ck]!r}"
                                                    )
                                                mc[ck] = "<MASKED_FREE_TEXT>"
                                            else:
                                                mc[ck] = _walk(chk[ck])
                                        masked_checks.append(mc)
                                    else:
                                        masked_checks.append(_walk(chk))
                                md["checks"] = masked_checks
                            else:
                                md[dk] = _walk(v[dk])
                        out[k] = md
                    else:
                        out[k] = _walk(v)
                elif k == "plan_digest" and mask_this_plan_digest:
                    out[k] = "<MASKED_PLAN_DIGEST>"
                elif k == "key" and is_claim_entry and isinstance(v, str):
                    out[k] = _mask_claim_key(node["key_kind"], v)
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


def _validate_restricted_jcs(
    node: Any,
    *,
    allow_signed_int: bool = False,
    allow_lf: bool = True,
    allow_tab: bool = True,
) -> bool:
    """Enforce Restricted RFC 8785 JCS value rules; returns True iff any object key is non-ASCII."""
    if node is None or isinstance(node, bool):
        return False
    if isinstance(node, float):
        raise ValueError(f"float value forbidden in Restricted RFC 8785 JCS: {node!r}")
    if isinstance(node, int):
        lo = -cv.MAX_UINT53 if allow_signed_int else 0
        if node < lo or node > cv.MAX_UINT53:
            raise ValueError(f"integer out of Restricted RFC 8785 JCS bounds: {node!r}")
        return False
    if isinstance(node, str):
        if not cv._check_string_hygiene(node, allow_lf=allow_lf, allow_tab=allow_tab):
            raise ValueError(f"string fails WIRE_STRING hygiene in JCS: {node!r}")
        return False
    if isinstance(node, list):
        has_non_ascii = False
        for item in node:
            if _validate_restricted_jcs(
                item,
                allow_signed_int=allow_signed_int,
                allow_lf=allow_lf,
                allow_tab=allow_tab,
            ):
                has_non_ascii = True
        return has_non_ascii
    if isinstance(node, dict):
        has_non_ascii = False
        for k, v in node.items():
            if not isinstance(k, str):
                raise ValueError(f"non-string object key forbidden in JCS: {k!r}")
            if not cv._check_string_hygiene(k, allow_lf=False, allow_tab=False):
                raise ValueError(f"object key fails WIRE_STRING hygiene in JCS: {k!r}")
            if not k.isascii():
                has_non_ascii = True
            if _validate_restricted_jcs(
                v,
                allow_signed_int=allow_signed_int,
                allow_lf=allow_lf,
                allow_tab=allow_tab,
            ):
                has_non_ascii = True
        return has_non_ascii
    raise ValueError(f"unsupported type in Restricted RFC 8785 JCS: {type(node).__name__}")


def _jcs_compact_bytes(
    obj: Any,
    *,
    allow_signed_int: bool = False,
    allow_lf: bool = True,
    allow_tab: bool = True,
) -> bytes:
    """Serialize a normalized differential record as compact Restricted RFC 8785 UTF-16BE JCS UTF-8 bytes.

    Delegates canonical serialization directly to `curator_verifier` (`jcs_encode` for pure-ASCII-keyed
    Curator wire objects, and `_jcs_encode_rfc8785` with RFC 8785 §3.2.3 UTF-16BE key sorting whenever
    snapshot paths contain non-ASCII UTF-8 characters).
    """
    has_non_ascii_key = _validate_restricted_jcs(
        obj,
        allow_signed_int=allow_signed_int,
        allow_lf=allow_lf,
        allow_tab=allow_tab,
    )
    if has_non_ascii_key:
        return cv._jcs_encode_rfc8785(obj).encode("utf-8")
    return cv.jcs_encode(
        obj,
        allow_signed_int=allow_signed_int,
        allow_lf=allow_lf,
        allow_tab=allow_tab,
    ).encode("utf-8")


def mask_state_snapshot(
    snapshot: dict[str, Any],
    *,
    manager_home: str | None = None,
    project_root: str | None = None,
    worktree_root: str | None = None,
    extra_roots: list[str] | tuple[str, ...] | None = None,
    differing_temp_roots: bool = False,
) -> dict[str, Any]:
    """Normalize a non-empty {rel_path: parsed_json_or_raw_bytes} snapshot map under SPEC-07 §6 masking."""
    if not isinstance(snapshot, dict) or not snapshot:
        raise ValueError("state snapshot must be a non-empty object")
    prefix_pairs = _normalize_prefixes(manager_home, project_root, worktree_root)
    root_hash_map: dict[str, str] = (
        _seed_root_hash_map(project_root, worktree_root, extra_roots) if differing_temp_roots else {}
    )
    masked: dict[str, Any] = {}
    for rel_path, content in sorted(snapshot.items(), key=lambda kv: kv[0].encode("utf-8")):
        if not isinstance(rel_path, str) or not rel_path:
            raise ValueError(f"invalid snapshot relative path key: {rel_path!r}")
        norm_key = _mask_string(rel_path, prefix_pairs, differing_temp_roots, root_hash_map)
        if norm_key in masked:
            raise ValueError(f"normalized snapshot key collision: {norm_key!r} (from {rel_path!r})")
        if norm_key == "envelope.json" or norm_key.startswith("cli/"):
            if not _is_valid_cli_envelope_key(norm_key):
                raise ValueError(
                    f"CLI envelope snapshot key {norm_key!r} violates snapshot_key_conventions.cli_envelope_keys"
                )
            if not isinstance(content, dict) or content.get("type") != "curator-cli-envelope/2":
                raise ValueError(
                    f"CLI envelope snapshot key {norm_key!r} MUST contain a curator-cli-envelope/2 object"
                )
        if isinstance(content, (bytes, bytearray)):
            masked[norm_key] = encode_non_json_bytes(content)
        else:
            masked[norm_key] = mask_differential_object(
                content,
                manager_home=manager_home,
                project_root=project_root,
                worktree_root=worktree_root,
                extra_roots=extra_roots,
                differing_temp_roots=differing_temp_roots,
                root_hash_map=root_hash_map,
            )
    return dict(sorted(masked.items(), key=lambda kv: kv[0].encode("utf-16-be")))


def build_multi_scenario_stream(
    scenario_snapshots: dict[str, dict[str, Any]],
    *,
    ctx_by_scenario: dict[str, dict[str, str | None]] | None = None,
    default_ctx: dict[str, str | None] | None = None,
    differing_temp_roots: bool = True,
    require_registered: bool = True,
    min_scenarios: int = MIN_DIFFERENTIAL_SCENARIOS,
) -> tuple[bytes, str]:
    """Build the normative multi-scenario differential JCS stream and compute differential_digest_sha256 (W-01).

    Enforces `len(scenario_snapshots) >= min_scenarios` (defaulting to `conformance/floor.json` floor 15),
    forbids empty `{}` snapshots, sorts records strictly in ascending UTF-8 byte order of `scenario_id`,
    validates schemas/types before masking each scenario's snapshot (with deterministic per-scenario indexed
    `<ROOT_HASH32_<i>>` normalization and key-collision refusal, encoding raw bytes via `encode_non_json_bytes`,
    never re-sorting `claims.json`), serializes each `{"scenario_id": sid, "snapshot": masked}` as compact
    Restricted RFC 8785 UTF-16BE JCS UTF-8 terminated by `0x0A`, and returns `(stream_bytes, lowercase_hex64_sha256)`.
    """
    if not isinstance(scenario_snapshots, dict) or not scenario_snapshots:
        raise ValueError("scenario_snapshots must be a non-empty mapping of {scenario_id: snapshot_dict}")
    if len(scenario_snapshots) < min_scenarios:
        raise ValueError(
            f"differential suite has {len(scenario_snapshots)} scenario(s) < required floor {min_scenarios}"
        )
    if ctx_by_scenario is not None and not isinstance(ctx_by_scenario, dict):
        raise ValueError("ctx_by_scenario must be an object when provided")
    if default_ctx is not None and not isinstance(default_ctx, dict):
        raise ValueError("default_ctx must be an object when provided")
    per_ctx = ctx_by_scenario or {}
    base_ctx = default_ctx or {}
    lines: list[bytes] = []
    for sid in sorted(scenario_snapshots.keys(), key=lambda s: s.encode("utf-8")):
        if not isinstance(sid, str) or not sid:
            raise ValueError(f"invalid scenario_id: {sid!r}")
        if require_registered and sid not in REGISTERED_SCENARIO_IDS:
            raise ValueError(f"unregistered differential scenario_id: {sid!r}")
        snap = scenario_snapshots[sid]
        if not isinstance(snap, dict) or not snap:
            raise ValueError(f"snapshot for scenario {sid!r} must be a non-empty object")
        raw_c = per_ctx.get(sid, base_ctx)
        if raw_c is None:
            c: dict[str, Any] = {}
        elif isinstance(raw_c, dict):
            c = raw_c
        else:
            raise ValueError(f"ctx_by_scenario[{sid!r}] must be an object, got {type(raw_c).__name__}")
        masked_snap = mask_state_snapshot(
            snap,
            manager_home=c.get("manager_home"),
            project_root=c.get("project_root"),
            worktree_root=c.get("worktree_root"),
            extra_roots=c.get("extra_roots"),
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
    differing_temp_roots: bool = True,
    label_a: str = "impl_a",
    label_b: str = "impl_b",
    require_registered: bool = True,
    min_scenarios: int = MIN_DIFFERENTIAL_SCENARIOS,
) -> tuple[bool, str]:
    """Compare two multi-scenario snapshot maps and return (True, differential_digest_sha256) or (False, diff)."""
    stream_a, _ = build_multi_scenario_stream(
        runs_a,
        ctx_by_scenario=ctx_a_by_scenario,
        default_ctx=ctx_a,
        differing_temp_roots=differing_temp_roots,
        require_registered=require_registered,
        min_scenarios=min_scenarios,
    )
    stream_b, _ = build_multi_scenario_stream(
        runs_b,
        ctx_by_scenario=ctx_b_by_scenario,
        default_ctx=ctx_b,
        differing_temp_roots=differing_temp_roots,
        require_registered=require_registered,
        min_scenarios=min_scenarios,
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
    if ctx_a is not None and not isinstance(ctx_a, dict):
        raise ValueError("ctx_a must be an object when provided")
    if ctx_b is not None and not isinstance(ctx_b, dict):
        raise ValueError("ctx_b must be an object when provided")
    ca = ctx_a or {}
    cb = ctx_b or {}
    ma = mask_state_snapshot(
        snap_a,
        manager_home=ca.get("manager_home"),
        project_root=ca.get("project_root"),
        worktree_root=ca.get("worktree_root"),
        extra_roots=ca.get("extra_roots"),
        differing_temp_roots=differing_temp_roots,
    )
    mb = mask_state_snapshot(
        snap_b,
        manager_home=cb.get("manager_home"),
        project_root=cb.get("project_root"),
        worktree_root=cb.get("worktree_root"),
        extra_roots=cb.get("extra_roots"),
        differing_temp_roots=differing_temp_roots,
    )
    ba = _jcs_compact_bytes(ma) + b"\n"
    bb = _jcs_compact_bytes(mb) + b"\n"
    return compare_ndjson_bytes(ba, bb, label_a, label_b)


def validate_verb_data(verb: str, data: dict[str, Any]) -> list[str]:
    """Validate a curator-cli-envelope/2#data object against schemas/curator-cli-envelope.schema.json#/$defs/CliData*."""
    if verb not in VERB_DATA_SCHEMAS:
        return [f"unknown differential verb data schema: {verb!r}"]
    try:
        import jsonschema  # type: ignore

        validator = _VERB_DATA_VALIDATORS_CACHE.get(verb)
        if validator is None:
            cli_doc = loads_strict_json(CLI_ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
            ref = _CATALOG["verb_data_schema_refs"][verb]
            def_name = ref.split("#/$defs/", 1)[1]
            base_id = cli_doc["$id"]
            target_schema = {
                "$schema": cli_doc["$schema"],
                "$ref": f"{base_id}#/$defs/{def_name}",
            }
            validator = jsonschema.Draft202012Validator(
                target_schema, registry=_get_schema_registry()
            )
            _VERB_DATA_VALIDATORS_CACHE[verb] = validator
        return [e.message for e in validator.iter_errors(data)]
    except ImportError:
        return ["jsonschema is required for Draft 2020-12 CliData* validation"]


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
    canon = cv.jcs_encode(clean, allow_signed_int=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(b"curator-launch-digest/2\x00" + canon).hexdigest()


def _make_cli_envelope(
    *,
    verb: str,
    data: dict[str, Any] | None,
    verdict: str = "admit",
    exit_code: int = 0,
    refusal_code: str | None = None,
    test_mode: bool = True,
    remedy: str | None = None,
    warnings: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "type": "curator-cli-envelope/2",
        "spec_version": str(_CATALOG.get("version", "2.0.0-draft.14")),
        "verb": verb,
        "verdict": verdict,
        "exit_code": exit_code,
        "refusal_code": refusal_code,
        "evidence_class": "observed",
        "complete": True,
        "test_mode": test_mode,
        "obligations": [],
        "warnings": list(warnings) if warnings is not None else [],
        "data": data,
    }
    if remedy is not None:
        env["remedy"] = remedy
    return env


def run_mask_and_schema_self_test() -> tuple[bool, str]:
    """Verify field masking, indexed root-hash collision refusal, pre-mask validation, and multi-scenario digest."""
    for req_p in _REQUIRED_CANONICAL_STATE_PATHS:
        if req_p not in NORMATIVE_STATE_SURFACE:
            return False, f"conformance/differential-scenarios.json missing normative state path {req_p!r}"

    # Verify closed snapshot_key_conventions in conformance/differential-scenarios.json (D8-W01)
    skc = DIFFERENTIAL_DIGEST_SPEC.get("snapshot_key_conventions")
    if (
        not isinstance(skc, dict)
        or not isinstance(skc.get("root_prefixes"), dict)
        or set(skc["root_prefixes"].keys()) != {"manager_home", "project_root", "worktree_root"}
        or not isinstance(skc.get("cli_envelope_keys"), dict)
        or not skc["cli_envelope_keys"].get("single_command")
        or not skc["cli_envelope_keys"].get("multi_command_pattern")
        or skc.get("differing_temp_roots") is not True
    ):
        return False, f"conformance/differential-scenarios.json invalid snapshot_key_conventions: {skc!r}"

    proj_id = "proj-" + ("a" * 32)
    # F-C1B-05: real curator-scope-lock/2 hashes with INVERTED lexical order between run-a (wt < repo) and run-b (repo < wt)
    ctx_a = {
        "manager_home": "/tmp/run-a/home",
        "project_root": "/tmp/run-a/repo",
        "worktree_root": "/tmp/run-a/wt",
    }
    ctx_b = {
        "manager_home": "/tmp/run-b/home",
        "project_root": "/tmp/run-b/repo",
        "worktree_root": "/tmp/run-b/wt-14",
    }
    hash_a0 = _compute_scope_root_hash32(ctx_a["project_root"])
    hash_a1 = _compute_scope_root_hash32(ctx_a["worktree_root"])
    hash_b0 = _compute_scope_root_hash32(ctx_b["project_root"])
    hash_b1 = _compute_scope_root_hash32(ctx_b["worktree_root"])
    if not (hash_a1 < hash_a0 and hash_b0 < hash_b1):
        return False, f"F-C1B-05 test invariant broken: ({hash_a0}, {hash_a1}) vs ({hash_b0}, {hash_b1})"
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

    env_doctor_a = _make_cli_envelope(
        verb="doctor",
        test_mode=True,
        remedy="Run curator project update --path /tmp/run-a/repo",
        warnings=[{"code": "LOCK_FORMAT_NON_CANONICAL", "message": "Impl A wording for non-canonical lockfile"}],
        data={
            "checks": [{"name": "store_l3", "status": "ok", "detail": "Verified 12 files in 4ms"}],
            "pending_recovery": False,
        },
    )
    env_doctor_b = _make_cli_envelope(
        verb="doctor",
        test_mode=False,
        remedy="Execute `curator project update` to refresh",
        warnings=[{"code": "LOCK_FORMAT_NON_CANONICAL", "message": "Impl B alternate wording"}],
        data={
            "checks": [{"name": "store_l3", "status": "ok", "detail": "All L3 digests OK in 9ms"}],
            "pending_recovery": False,
        },
    )

    snap_a: dict[str, Any] = {
        f"manager_home/projects/{proj_id}/roots/{hash_a0}/ownership.json": {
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
        f"manager_home/projects/{proj_id}/roots/{hash_a0}/project-context.json": {
            "type": "curator-project-context/2",
            "project_id": proj_id,
            "checkout_root": "/tmp/run-a/repo",
        },
        f"manager_home/projects/{proj_id}/roots/{hash_a1}/ownership.json": {
            "type": "curator-ownership/2",
            "owner_scope": "project",
            "lock_digest": digest_gen,
            "entries": [],
        },
        "manager_home/state/claims.json": {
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
        f"manager_home/locks/scope-project-{hash_a0}.lock": {
            "holder": {"boot_id": "boot-a", "pid": 1111, "start_time": "1000", "uid": "501", "pid_namespace_id": "4026531836"},
            "lock_keys": [f"scope-project-{hash_a0}.lock", f"scope-project-{hash_a1}.lock"],
        },
        f"manager_home/locks/scope-project-{hash_a1}.lock": {
            "holder": {"boot_id": "boot-a", "pid": 1112, "start_time": "1001", "uid": "501"},
            "lock_keys": [f"scope-project-{hash_a1}.lock"],
        },
        "plan-spec.json": ls_a,
        "cli/00-doctor.json": env_doctor_a,
    }
    snap_b: dict[str, Any] = {
        f"manager_home/projects/{proj_id}/roots/{hash_b0}/ownership.json": {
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
        f"manager_home/projects/{proj_id}/roots/{hash_b0}/project-context.json": {
            "type": "curator-project-context/2",
            "project_id": proj_id,
            "checkout_root": "/tmp/run-b/repo",
        },
        f"manager_home/projects/{proj_id}/roots/{hash_b1}/ownership.json": {
            "type": "curator-ownership/2",
            "owner_scope": "project",
            "lock_digest": digest_gen,
            "entries": [],
        },
        "manager_home/state/claims.json": {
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
        f"manager_home/locks/scope-project-{hash_b0}.lock": {
            "holder": {"boot_id": "boot-b", "pid": 2222, "start_time": "2000", "uid": "1000", "pid_namespace_id": "4026539999"},
            "lock_keys": [f"scope-project-{hash_b0}.lock", f"scope-project-{hash_b1}.lock"],
        },
        f"manager_home/locks/scope-project-{hash_b1}.lock": {
            "holder": {"boot_id": "boot-b", "pid": 2223, "start_time": "2001", "uid": "1000"},
            "lock_keys": [f"scope-project-{hash_b1}.lock"],
        },
        "plan-spec.json": ls_b,
        "cli/00-doctor.json": env_doctor_b,
    }
    ok_eq, info_eq = compare_masked_snapshots(
        snap_a,
        snap_b,
        ctx_a=ctx_a,
        ctx_b=ctx_b,
        differing_temp_roots=True,
    )
    if not ok_eq:
        return False, f"masked snapshots failed to match across differing temp roots:\n{info_eq}"

    # NEW-DIFF-1 & F-C1B-05: Verify canonical role-seeded <ROOT_HASH32_0> (project_root) & <ROOT_HASH32_1> (worktree_root) remain distinct and sort-order-invariant!
    masked_a = mask_state_snapshot(
        snap_a,
        manager_home=ctx_a["manager_home"],
        project_root=ctx_a["project_root"],
        worktree_root=ctx_a["worktree_root"],
        differing_temp_roots=True,
    )
    if (
        f"manager_home/projects/{proj_id}/roots/<ROOT_HASH32_0>/ownership.json" not in masked_a
        or f"manager_home/projects/{proj_id}/roots/<ROOT_HASH32_1>/ownership.json" not in masked_a
        or "manager_home/locks/scope-project-<ROOT_HASH32_0>.lock" not in masked_a
        or "manager_home/locks/scope-project-<ROOT_HASH32_1>.lock" not in masked_a
    ):
        return False, f"NEW-DIFF-1 failed: expected distinct <ROOT_HASH32_0>/<ROOT_HASH32_1> keys, got {sorted(masked_a.keys())!r}"
    if masked_a[f"manager_home/projects/{proj_id}/roots/<ROOT_HASH32_0>/ownership.json"]["lock_digest"] != digest_lock:
        return False, "F-C1B-05 failed: project_root did not map to <ROOT_HASH32_0> when hash(worktree_root) < hash(project_root)"
    if masked_a["manager_home/locks/scope-project-<ROOT_HASH32_0>.lock"]["lock_keys"] != [
        "scope-project-<ROOT_HASH32_0>.lock",
        "scope-project-<ROOT_HASH32_1>.lock",
    ]:
        return False, "NEW-DIFF-1 failed: root hash index mapping drifted between keys and values"

    # NEW-DIFF-1: Verify colliding normalized keys (pre-masked literal <ROOT_HASH32_0> + raw hash, or prefix collision) MUST raise ValueError!
    snap_collide_hash = {
        f"manager_home/projects/{proj_id}/roots/{hash_a0}/ownership.json": {"x": 1},
        f"manager_home/projects/{proj_id}/roots/<ROOT_HASH32_0>/ownership.json": {"x": 2},
    }
    try:
        mask_state_snapshot(snap_collide_hash, differing_temp_roots=True)
        return False, "NEW-DIFF-1 failed: colliding <ROOT_HASH32_0> snapshot keys were not refused!"
    except ValueError:
        pass

    snap_collide_prefix = {
        "/tmp/run-a/mgrhome/state/claims.json": {"x": 1},
        "<MANAGER_HOME>/state/claims.json": {"x": 2},
    }
    try:
        mask_state_snapshot(snap_collide_prefix, manager_home="/tmp/run-a/mgrhome")
        return False, "NEW-DIFF-1 failed: colliding normalized prefix snapshot keys were not refused!"
    except ValueError:
        pass

    # Verify strict `/` prefix boundary: `/tmp/run-a/home` MUST NOT rewrite `/tmp/run-a/home2/untouched`!
    if masked_a["plan-spec.json"]["sibling_path"] != "/tmp/run-a/home2/untouched":
        return False, f"prefix boundary violated: got {masked_a['plan-spec.json']['sibling_path']!r}"

    # Verify non-self-consistent LaunchSpec.plan_digest is NOT masked (catches digest corruption!)
    snap_b_bad_pd = loads_strict_json(json.dumps(snap_b))
    snap_b_bad_pd["plan-spec.json"]["plan_digest"] = "sha256:" + ("0" * 64)
    ok_bad_pd, _ = compare_masked_snapshots(
        snap_a,
        snap_b_bad_pd,
        ctx_a=ctx_a,
        ctx_b=ctx_b,
        differing_temp_roots=True,
    )
    if ok_bad_pd:
        return False, "masked comparator erroneously masked non-self-consistent LaunchSpec.plan_digest!"

    # Verify arbitrary non-LaunchSpec plan_digest (including CliDataPlan.plan_digest!) is NEVER recursively masked!
    snap_a_arb = loads_strict_json(json.dumps(snap_a))
    snap_b_arb = loads_strict_json(json.dumps(snap_b))
    snap_a_arb["cli/01-plan.json"] = _make_cli_envelope(
        verb="plan",
        data={
            "plan_digest": "sha256:" + ("1" * 64),
            "requested_policy": {"requested_containment_tier": "tier0_uncontained", "requested_custody_tier": "tier0_ephemeral_memory"},
            "available_capabilities": {"containment_tiers": ["tier0_uncontained"], "custody_tiers": ["tier0_ephemeral_memory"]},
            "launch_id": "d" * 32,
            "generation_digest": digest_gen,
            "lock_digest": digest_lock,
        },
    )
    snap_b_arb["cli/01-plan.json"] = _make_cli_envelope(
        verb="plan",
        data={
            "plan_digest": "sha256:" + ("2" * 64),
            "requested_policy": {"requested_containment_tier": "tier0_uncontained", "requested_custody_tier": "tier0_ephemeral_memory"},
            "available_capabilities": {"containment_tiers": ["tier0_uncontained"], "custody_tiers": ["tier0_ephemeral_memory"]},
            "launch_id": "d" * 32,
            "generation_digest": digest_gen,
            "lock_digest": digest_lock,
        },
    )
    ok_arb, _ = compare_masked_snapshots(
        snap_a_arb,
        snap_b_arb,
        ctx_a=ctx_a,
        ctx_b=ctx_b,
        differing_temp_roots=True,
    )
    if ok_arb:
        return False, "masked comparator erroneously masked non-LaunchSpec plan_digest!"

    # Verify non-masked semantic divergence (lock_digest changed) IS caught!
    snap_b_bad = loads_strict_json(json.dumps(snap_b))
    snap_b_bad[f"manager_home/projects/{proj_id}/roots/{hash_b0}/ownership.json"]["lock_digest"] = "sha256:" + ("f" * 64)
    ok_bad, _ = compare_masked_snapshots(
        snap_a,
        snap_b_bad,
        ctx_a=ctx_a,
        ctx_b=ctx_b,
        differing_temp_roots=True,
    )
    if ok_bad:
        return False, "masked comparator failed to detect unmasked lock_digest divergence!"

    # Verify unsorted state/claims.json IS caught (NEVER silently re-sorted!)
    snap_b_unsorted = loads_strict_json(json.dumps(snap_b))
    snap_b_unsorted["manager_home/state/claims.json"]["claims"].reverse()
    ok_unsorted, _ = compare_masked_snapshots(
        snap_a,
        snap_b_unsorted,
        ctx_a=ctx_a,
        ctx_b=ctx_b,
        differing_temp_roots=True,
    )
    if ok_unsorted:
        return False, "masked comparator erroneously re-sorted unsorted state/claims.json!"

    # Verify semantic warning code & doctor check status are NOT masked behind free-text masking!
    snap_b_wcode = loads_strict_json(json.dumps(snap_b))
    snap_b_wcode["cli/00-doctor.json"]["warnings"][0]["code"] = "CONCURRENCY_IN_PLACE_SHARED"
    ok_wcode, _ = compare_masked_snapshots(
        snap_a,
        snap_b_wcode,
        ctx_a=ctx_a,
        ctx_b=ctx_b,
        differing_temp_roots=True,
    )
    if ok_wcode:
        return False, "masked comparator erroneously masked warnings[].code!"

    snap_b_cstatus = loads_strict_json(json.dumps(snap_b))
    snap_b_cstatus["cli/00-doctor.json"]["data"]["checks"][0]["status"] = "fail"
    ok_cstatus, _ = compare_masked_snapshots(
        snap_a,
        snap_b_cstatus,
        ctx_a=ctx_a,
        ctx_b=ctx_b,
        differing_temp_roots=True,
    )
    if ok_cstatus:
        return False, "masked comparator erroneously masked checks[].status!"

    # NEW-DIFF-2 & XC-02: Duplicate JSON keys, NaN/Infinity constants, empty {} snapshots, bad KernelProcessIdentity pid / KernelFileID, and invalid CliData* BEFORE masking MUST fail!
    for dup_raw in (
        '{"a": 1, "a": 2}',
        '{"diff-01-readonly-home-purity": {"a": 1}, "diff-01-readonly-home-purity": {"a": 2}}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
    ):
        try:
            loads_strict_json(dup_raw)
            return False, f"NEW-DIFF-2/XC-02 failed: loads_strict_json did not reject {dup_raw!r}"
        except ValueError:
            pass

    try:
        mask_state_snapshot({})
        return False, "NEW-DIFF-2 failed: mask_state_snapshot accepted empty {} snapshot!"
    except ValueError:
        pass

    # Bad KernelProcessIdentity pid ("not-an-int", True, 0) MUST fail BEFORE masking!
    for bad_pid in ("not-an-int", True, 0, -5):
        snap_bad_pid = loads_strict_json(json.dumps(snap_a))
        snap_bad_pid[f"manager_home/locks/scope-project-{hash_a0}.lock"]["holder"]["pid"] = bad_pid
        try:
            mask_state_snapshot(snap_bad_pid, differing_temp_roots=True)
            return False, f"NEW-DIFF-2 failed: mask_state_snapshot accepted invalid KernelProcessIdentity.pid={bad_pid!r}"
        except ValueError:
            pass

    # Bad KernelFileID (non-string file_id, leading-zero volume_id) MUST fail BEFORE masking!
    snap_bad_fid = loads_strict_json(json.dumps(snap_a))
    snap_bad_fid[f"manager_home/projects/{proj_id}/roots/{hash_a0}/ownership.json"]["entries"][0]["file_id"]["file_id"] = 1001
    try:
        mask_state_snapshot(snap_bad_fid, differing_temp_roots=True)
        return False, "NEW-DIFF-2 failed: mask_state_snapshot accepted non-string KernelFileID.file_id!"
    except ValueError:
        pass

    # Invalid CLI envelope snapshot keys ("envelope.json", "cli/00.json") MUST be rejected against closed snapshot_key_conventions!
    for bad_cli_key in ("envelope.json", "cli/00.json", "cli/00-doctor.json\n"):
        try:
            mask_state_snapshot({bad_cli_key: env_doctor_a}, differing_temp_roots=True)
            return False, f"D8-W01 failed: invalid CLI envelope snapshot key {bad_cli_key!r} was not rejected!"
        except ValueError:
            pass

    # Pre-mask WIRE_STRING hygiene on free-text CLI fields (remedy, warnings[].message, doctor checks[].detail) & KernelID strings!
    bad_hygiene_envs = [
        _make_cli_envelope(
            verb="doctor",
            remedy="bad\x00remedy",
            data={"checks": [{"name": "store_l3", "status": "ok"}], "pending_recovery": False},
        ),
        _make_cli_envelope(
            verb="doctor",
            warnings=[{"code": "LOCK_FORMAT_NON_CANONICAL", "message": "bad\x00warning"}],
            data={"checks": [{"name": "store_l3", "status": "ok"}], "pending_recovery": False},
        ),
        _make_cli_envelope(
            verb="doctor",
            data={"checks": [{"name": "store_l3", "status": "ok", "detail": "bad\x00detail"}], "pending_recovery": False},
        ),
    ]
    for bh_env in bad_hygiene_envs:
        try:
            mask_state_snapshot({"cli/00-envelope.json": bh_env}, differing_temp_roots=True)
            return False, f"NEW-DIFF-2 failed: control char in masked free-text was not rejected: {bh_env!r}"
        except ValueError:
            pass

    snap_bad_boot = loads_strict_json(json.dumps(snap_a))
    snap_bad_boot[f"manager_home/locks/scope-project-{hash_a0}.lock"]["holder"]["boot_id"] = "boot\x00evil"
    try:
        mask_state_snapshot(snap_bad_boot, differing_temp_roots=True)
        return False, "NEW-DIFF-2 failed: NUL control char in KernelProcessIdentity.boot_id was not rejected!"
    except ValueError:
        pass

    # Non-string prefix values and non-dict per-scenario ctx MUST raise ValueError (never unhandled AttributeError)!
    try:
        mask_state_snapshot(snap_a, manager_home=123, differing_temp_roots=True)  # type: ignore[arg-type]
        return False, "non-string manager_home prefix was not rejected with ValueError!"
    except ValueError:
        pass

    # Invalid CliData* inside curator-cli-envelope/2 (bad status enum, missing pending_recovery, bad type) MUST fail BEFORE masking!
    bad_envelopes = [
        _make_cli_envelope(
            verb="doctor",
            data={"checks": [{"name": "store_l3", "status": "error"}], "pending_recovery": False},
        ),
        _make_cli_envelope(
            verb="doctor",
            data={"checks": [{"name": "store_l3", "status": "ok"}]},
        ),
        _make_cli_envelope(
            verb="exec",
            data={"session_id": "ses-" + ("0" * 16), "launch_id": "d" * 32, "lease_state": "bound", "realized_custody_tier": "tier0_ephemeral_memory", "realized_containment_tier": "tier0_uncontained", "fencing_token": "not-an-int"},
        ),
        # F-C1B-07: Draft 2020-12 schema-valid envelopes that violate Step-8 wire semantics MUST fail!
        _make_cli_envelope(
            verb="doctor",
            verdict="refuse",
            exit_code=2,
            refusal_code="LEASE_CONFLICT",
            data=None,
        ),
        _make_cli_envelope(
            verb="exec",
            verdict="admit",
            exit_code=0,
            data={
                "session_id": "ses-" + ("0" * 16),
                "launch_id": "d" * 32,
                "lease_state": "bound", "realized_custody_tier": "tier0_ephemeral_memory", "realized_containment_tier": "tier0_uncontained",
                "fencing_token": 1,
                "classified_as": "child_exit",
                "child_exit_code": 42,
            },
        ),
        _make_cli_envelope(
            verb="doctor",
            warnings=[{"code": "UNREGISTERED_BOGUS_WARNING", "message": "should fail Step 8"}],
            data={"checks": [{"name": "store_l3", "status": "ok"}], "pending_recovery": False},
        ),
    ]
    for bad_env in bad_envelopes:
        try:
            mask_state_snapshot({"cli/00-envelope.json": bad_env}, differing_temp_roots=True)
            return False, f"NEW-DIFF-2 failed: invalid CliData* envelope was not rejected before masking: {bad_env!r}"
        except ValueError:
            pass

    # NEW-DIFF-3: `test_mode` MUST NOT be masked on non-envelope objects!
    snap_tm_a = {"state/non-envelope.json": {"type": "other-record/1", "test_mode": True}}
    snap_tm_b = {"state/non-envelope.json": {"type": "other-record/1", "test_mode": False}}
    ok_tm, _ = compare_masked_snapshots(snap_tm_a, snap_tm_b, differing_temp_roots=True)
    if ok_tm:
        return False, "NEW-DIFF-3 failed: test_mode on non-envelope object was erroneously masked!"
    masked_tm_a = mask_state_snapshot(snap_tm_a, differing_temp_roots=True)
    if masked_tm_a["state/non-envelope.json"]["test_mode"] is not True:
        return False, f"NEW-DIFF-3 failed: non-envelope test_mode mutated to {masked_tm_a['state/non-envelope.json']['test_mode']!r}"

    # NEW-DIFF-3: RFC 8785 §3.2.3 UTF-16BE JCS sorting (`U+10000` surrogate 0xD800 0xDC00 MUST sort BEFORE BMP `U+E000`!)
    jcs_utf16 = _jcs_compact_bytes({"\uE000": 1, "\U00010000": 2})
    expected_utf16 = '{"\U00010000":2,"\uE000":1}'.encode("utf-8")
    if jcs_utf16 != expected_utf16:
        return False, f"NEW-DIFF-3 failed: RFC 8785 UTF-16BE JCS sort wrong: got {jcs_utf16!r}, expected {expected_utf16!r}"

    # Verify every normative CliData* schema in schemas/curator-cli-envelope.schema.json validates positive + rejects extra field & bad type
    sample_valid: dict[str, dict[str, Any]] = {
        "status": {"scope": "project", "project_id": proj_id, "currentness": "current", "lock_digest": digest_lock, "pending_recovery": False},
        "doctor": {"checks": [{"name": "store_l3", "status": "ok"}], "pending_recovery": False},
        "install_or_update": {"scope": "project", "project_id": proj_id, "lock_digest": digest_lock, "entries_written": 3},
        "plan": {"requested_policy": {"requested_containment_tier": "tier0_uncontained", "requested_custody_tier": "tier0_ephemeral_memory"}, "available_capabilities": {"containment_tiers": ["tier0_uncontained"], "custody_tiers": ["tier0_ephemeral_memory"]}, "plan_digest": digest_lock, "launch_id": "d" * 32, "generation_digest": digest_gen, "lock_digest": digest_lock},
        "exec_or_run": {"session_id": "ses-" + ("0" * 16), "launch_id": "d" * 32, "lease_state": "bound", "realized_custody_tier": "tier0_ephemeral_memory", "realized_containment_tier": "tier0_uncontained", "fencing_token": 1, "child_exit_code": 3221225477},
        "gc": {"outcome": "complete", "deleted_count": 0, "retained_count": 2, "dry_run": True},
        "recover": {"recovered_tx_ids": ["1" * 32], "retained_tx_ids": [], "actions": ["rollback_staging"]},
        "session_status": {"session_id": "ses-" + ("0" * 16), "state": "exited", "fencing_token": 2, "exit_code": 3221225477},
        "session_deliver": {"session_id": "ses-" + ("0" * 16), "operation_id": "a" * 32, "accepted": True, "delivery_state": "submitted"},
        "session_convert": {"operation_id": "a" * 32, "bundle_digest": digest_lock, "target_home_id": "b" * 32, "target_generation_digest": digest_gen},
    }
    # In addition to the relay cases, cover all result families registered for commands.
    sample_valid.update({
        "catalog": {"catalog_id": "registry"},
        "gateway": {"gateway_id": "example", "running": False, "custody_tier": "tier0_ephemeral_memory", "available_capabilities": {"containment_tiers": ["tier0_uncontained"], "custody_tiers": ["tier0_ephemeral_memory"]}},
        "local_model": {"model_profile_id": "small"},
        "inventory": {"items": [{"id": "default"}]},
        "config": {"items": []},
        "slots": {"profile_name": "default", "items": []},
        "inspection": {"checks": [{"name": "profile", "status": "ok"}]},
        "mutation": {"changed": True},
        "schema": {"object_type": "curator-lock/2", "schema_json": "{}"},
    })
    if sample_valid.keys() != VERB_DATA_SCHEMAS.keys():
        return False, "missing closed command data control"
    import jsonschema  # type: ignore

    cli_doc = loads_strict_json(CLI_ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(cli_doc)
    for vname, sample in sample_valid.items():
        errs = validate_verb_data(vname, sample)
        if errs:
            return False, f"verb data schema {vname!r} rejected valid sample: {errs}"
        bad = dict(sample)
        bad["unexpected_extra"] = 1
        if not validate_verb_data(vname, bad):
            return False, f"verb data schema {vname!r} failed to reject unexpected property"

    # Verify normative multi-scenario differential_digest_sha256 aggregation (W-01 + NEW-DIFF-2 floor >= 15)
    if (
        DIFFERENTIAL_DIGEST_SPEC.get("algorithm") != "sha256"
        or DIFFERENTIAL_DIGEST_SPEC.get("scenario_sort_order") != "ascending_pair_then_scenario_variant"
        or DIFFERENTIAL_DIGEST_SPEC.get("serialization") != "compact_rfc8785_jcs_utf8_lf_terminated"
        or not isinstance(DIFFERENTIAL_FIELD_MASK.get("mask_sentinels"), dict)
    ):
        return False, "conformance/differential-scenarios.json missing normative differential_digest_spec or mask_sentinels"

    gitattr_bytes = b"curator-lock.json -text\n"
    snap_ro_a = {
        "project_root/.agents/.gitattributes": gitattr_bytes,
        "cli/00-doctor.json": env_doctor_a,
    }
    snap_ro_b = {
        "project_root/.agents/.gitattributes": encode_non_json_bytes(gitattr_bytes),
        "cli/00-doctor.json": env_doctor_b,
    }

    # NEW-DIFF-2: Default build_multi_scenario_stream MUST reject suites with < min_differential_scenarios (15)!
    under_floor_runs = {
        "diff-01-readonly-home-purity": snap_ro_a,
        "diff-02-project-install-lock-ownership-parity": snap_a,
    }
    try:
        build_multi_scenario_stream(under_floor_runs)
        return False, f"NEW-DIFF-2 failed: build_multi_scenario_stream accepted {len(under_floor_runs)} < floor {MIN_DIFFERENTIAL_SCENARIOS} scenarios!"
    except ValueError:
        pass

    # Build full 18-scenario valid suite (>= floor 15) and reverse insertion order on runs_b to prove ascending UTF-8 scenario_id sort!
    all_sids = [sc["id"] for sc in DIFFERENTIAL_SCENARIOS]
    runs_a: dict[str, dict[str, Any]] = {}
    runs_b: dict[str, dict[str, Any]] = {}
    for sid in all_sids:
        if sid == "diff-01-readonly-home-purity":
            runs_a[sid] = snap_ro_a
        else:
            runs_a[sid] = snap_a
    for sid in reversed(all_sids):
        if sid == "diff-01-readonly-home-purity":
            runs_b[sid] = snap_ro_b
        else:
            runs_b[sid] = snap_b

    ok_multi, multi_digest = compare_multi_scenario_snapshots(
        runs_a,
        runs_b,
        ctx_a=ctx_a,
        ctx_b=ctx_b,
        differing_temp_roots=True,
    )
    if not ok_multi or len(multi_digest) != 64 or multi_digest == "0" * 64:
        return False, f"multi-scenario differential_digest_sha256 parity failed: {multi_digest}"

    # Verify single-byte non-JSON file divergence (CRLF vs LF in .agents/.gitattributes) IS caught!
    runs_b_crlf = dict(runs_b)
    runs_b_crlf["diff-01-readonly-home-purity"] = {
        "project_root/.agents/.gitattributes": b"curator-lock.json -text\r\n",
        "cli/00-doctor.json": env_doctor_b,
    }
    ok_crlf, _ = compare_multi_scenario_snapshots(
        runs_a,
        runs_b_crlf,
        ctx_a=ctx_a,
        ctx_b=ctx_b,
        differing_temp_roots=True,
    )
    if ok_crlf:
        return False, "multi-scenario comparator failed to detect non-JSON byte divergence!"

    # Non-dict ctx_by_scenario[sid] MUST raise ValueError (never unhandled AttributeError)!
    try:
        build_multi_scenario_stream(
            runs_a,
            ctx_by_scenario={"diff-01-readonly-home-purity": "not-a-dict"},  # type: ignore[dict-item]
        )
        return False, "non-dict ctx_by_scenario entry was not rejected with ValueError!"
    except ValueError:
        pass

    # Verify empty snapshot inside a >=15-scenario suite IS rejected!
    runs_with_empty = dict(runs_a)
    runs_with_empty["diff-01-readonly-home-purity"] = {}
    try:
        build_multi_scenario_stream(runs_with_empty)
        return False, "NEW-DIFF-2 failed: build_multi_scenario_stream accepted empty {} scenario snapshot!"
    except ValueError:
        pass

    # Verify unregistered scenario IDs and empty scenario maps are rejected!
    runs_unreg = dict(runs_a)
    runs_unreg["diff-99-unregistered"] = snap_a
    for bad_runs in ({}, runs_unreg):
        try:
            build_multi_scenario_stream(bad_runs)
            return False, f"build_multi_scenario_stream failed to reject {list(bad_runs.keys())!r}"
        except ValueError:
            pass

    # Verify Restricted RFC 8785 JCS rejects NaN, Infinity, floats, and out-of-range ints!
    for bad_jcs in ({"a": float("nan")}, {"a": float("inf")}, {"a": 1.5}, {"a": 1 << 53}, {"a": -1}):
        try:
            _jcs_compact_bytes(bad_jcs)
            return False, f"_jcs_compact_bytes failed to reject invalid JCS value {bad_jcs!r}"
        except ValueError:
            pass

    return True, multi_digest


def matrix_stream(doc: dict) -> bytes:
    """Canonicalize every observed variant after checking the independently derived obligations."""
    if not isinstance(doc, dict) or set(doc) != {"implementations", "differential_pair_runs", "observations"}:
        raise ValueError("expected implementation declarations, pair runs and observations")
    impls, runs, observations = (doc[k] for k in ("implementations", "differential_pair_runs", "observations"))
    if not isinstance(impls, dict) or not isinstance(observations, dict):
        raise ValueError("invalid matrix declarations")
    errors = check_matrix(impls, runs, MIN_DIFFERENTIAL_SCENARIOS)
    if errors:
        raise ValueError("; ".join(errors))
    if set(observations) != {pair["pair_id"] for pair in runs}:
        raise ValueError("observations do not cover the signed pairs")
    contracts = {(s["id"], v["variant_id"]): v["expect"] for s in DIFFERENTIAL_SCENARIOS for v in s["variants"]}
    records = []
    for pair in runs:
        pid = pair["pair_id"]
        rows = observations[pid]
        if not isinstance(rows, list) or len(rows) != len(pair["executed_variants"]):
            raise ValueError(f"{pid}: missing or extra observation")
        for ref, row in zip(pair["executed_variants"], rows):
            if (not isinstance(row, dict) or set(row) - {"scenario_id", "variant_id", "result", "snapshot", "ctx"}
                    or any(row.get(k) != v for k, v in ref.items()) or not isinstance(row.get("result"), dict)):
                raise ValueError(f"{pid}: malformed or unordered observations")
            expected = dict(contracts[ref["scenario_id"], ref["variant_id"]])
            if "reason_in" in expected:
                reason = row["result"].get("reason")
                if reason not in expected.pop("reason_in"):
                    raise ValueError(f"{pid}: invalid Safe Absence reason")
                expected["reason"] = reason
            if _jcs_compact_bytes(row["result"]) != _jcs_compact_bytes(expected):
                raise ValueError(f"{pid}: observed result violates {ref}")
            ctx = row.get("ctx", {})
            if not isinstance(ctx, dict) or set(ctx) - {"manager_home", "project_root", "worktree_root", "extra_roots"}:
                raise ValueError(f"{pid}: invalid observation roots")
            snapshot = mask_state_snapshot(row.get("snapshot"), differing_temp_roots=True, **ctx)
            records.append(_jcs_compact_bytes(dict(pair_id=pid, **ref, result=row["result"], snapshot=snapshot)))
    return b"\n".join(records) + b"\n"


def compare_matrix_captures(a: dict, b: dict) -> str:
    """Pair IDs are meaningful only under the same candidate revisions and declarations."""
    left, right = matrix_stream(a), matrix_stream(b)
    for key in ("implementations", "differential_pair_runs"):
        if _jcs_compact_bytes(a[key]) != _jcs_compact_bytes(b[key]):
            raise ValueError(f"matrix {key} differ")
    if left != right:
        raise ValueError("matrix observation streams diverge")
    return hashlib.sha256(left).hexdigest()


def _exercise_matrix_stream() -> None:
    """Matching synthetic observations pass. Equal wrong outcomes and unequal state both fail."""
    from _pqc_kats import DRAFT14_EVIDENCE as fixture
    runs = fixture["differential_pair_runs"]
    observations = {}
    contracts = {(s["id"], v["variant_id"]): v["expect"] for s in DIFFERENTIAL_SCENARIOS for v in s["variants"]}
    for pair in runs:
        rows = observations[pair["pair_id"]] = []
        for ref in pair["executed_variants"]:
            result = dict(contracts[ref["scenario_id"], ref["variant_id"]])
            if "reason_in" in result:
                result["reason"] = result.pop("reason_in")[0]
            rows.append(dict(**ref, result=result, snapshot={"manager_home/state/probe.json": {"generation": 1}}))
    doc = dict(implementations=fixture["implementations"], differential_pair_runs=runs, observations=observations)
    before = matrix_stream(doc)
    if compare_matrix_captures(doc, doc) != hashlib.sha256(before).hexdigest():
        raise ValueError("matrix digest mismatch")
    changed = loads_strict_json(json.dumps(doc))
    changed["implementations"]["curator-py"]["revision"] = "different"
    try:
        compare_matrix_captures(doc, changed)
    except ValueError as exc:
        if "implementations differ" not in str(exc):
            raise
    else:
        raise ValueError("cross-revision comparison was accepted")
    probe = observations["alpha"][0]
    probe["snapshot"]["manager_home/state/probe.json"]["generation"] = 2
    if before == matrix_stream(doc):
        raise ValueError("matrix failed to bind state")
    probe["result"]["verdict"] = "refuse"
    try:
        matrix_stream(doc)
    except ValueError as exc:
        if "observed result violates" in str(exc):
            return
        raise
    raise ValueError("matrix accepted wrong outcome")


def run_self_test(suites: list[str] | None = None) -> int:
    min_scenarios = MIN_DIFFERENTIAL_SCENARIOS
    try:
        _exercise_matrix_stream()
        print("Comparator self-test (no live qualification):", exercise_matrix(min_scenarios))
    except ValueError as exc:
        print(f"differential_gate matrix FAILED: {exc}", file=sys.stderr)
        return 1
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
            or sc.get("data_schema") not in VERB_DATA_SCHEMAS
            or not isinstance(sc.get("fixture"), dict)
            or not sc["fixture"]
            or not sc.get("variants")
        ):
            print(f"differential_gate FAILED: invalid scenario {sc!r}", file=sys.stderr)
            return 1
        seen.add(sc["id"])
        by_id[sc["id"]] = sc

    # Verify scenario catalog hygiene (diff-01 profile status, diff-13 32-hex op-id, diff-18 pre/post_rekey)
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
        f"diagnostic_suite_sha256={mask_info[:16]}..., parity_sha256={digest_or_diff[:16]}..., divergence_caught=true"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Differential NDJSON, Field-Mask & Relay Gate")
    parser.add_argument("--compare", nargs=2, metavar=("A", "B"), help="Compare two canonical NDJSON files")
    parser.add_argument("--compare-matrix", nargs=2, metavar=("A_JSON", "B_JSON"), help="Compare complete class-qualified observations and emit the release differential digest")
    parser.add_argument("--compare-suite", nargs=2, metavar=("A_JSON", "B_JSON"), help="Compare two multi-scenario snapshot JSON files and emit diagnostic suite digest")
    parser.add_argument("--differing-temp-roots", action="store_true", help="Enable differing temporary root hash normalization for --compare-suite (default true per snapshot_key_conventions)")
    parser.add_argument("--same-temp-roots", action="store_true", help="Disable differing temporary root hash normalization for --compare-suite")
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
            "pair_digest_spec": _CATALOG["pair_digest_spec"],
        }, indent=2, sort_keys=True))
        return 0
    if args.self_test:
        return run_self_test(suites=args.suite)
    if args.compare_matrix:
        try:
            left, right = (loads_strict_json(Path(p).read_bytes()) for p in args.compare_matrix)
            print("differential_digest_sha256=" + compare_matrix_captures(left, right))
            return 0
        except (OSError, ValueError, TypeError, KeyError) as exc:
            print(f"differential_gate MATRIX ERROR: {exc}", file=sys.stderr)
            return 1
    if args.compare_suite:
        pa, pb = Path(args.compare_suite[0]), Path(args.compare_suite[1])
        try:
            doc_a = loads_strict_json(pa.read_text(encoding="utf-8"))
            doc_b = loads_strict_json(pb.read_text(encoding="utf-8"))
            if not isinstance(doc_a, dict) or not isinstance(doc_b, dict):
                raise ValueError("suite JSON documents must be top-level JSON objects")
            use_diff_roots = SNAPSHOT_KEY_CONVENTIONS.get("differing_temp_roots", True) is True
            if args.same_temp_roots:
                use_diff_roots = False
            elif args.differing_temp_roots:
                use_diff_roots = True
            ctx_a = doc_a.get("ctx") if "scenarios" in doc_a else None
            ctx_b = doc_b.get("ctx") if "scenarios" in doc_b else None
            ctx_a_by = doc_a.get("ctx_by_scenario") if "scenarios" in doc_a else None
            ctx_b_by = doc_b.get("ctx_by_scenario") if "scenarios" in doc_b else None
            for lbl, cval in (("ctx_a", ctx_a), ("ctx_b", ctx_b), ("ctx_a_by_scenario", ctx_a_by), ("ctx_b_by_scenario", ctx_b_by)):
                if cval is not None and not isinstance(cval, dict):
                    raise ValueError(f"{lbl} must be an object when present")
            ok, info = compare_multi_scenario_snapshots(
                doc_a.get("scenarios", doc_a),
                doc_b.get("scenarios", doc_b),
                ctx_a=ctx_a,
                ctx_b=ctx_b,
                ctx_a_by_scenario=ctx_a_by,
                ctx_b_by_scenario=ctx_b_by,
                differing_temp_roots=use_diff_roots,
                label_a=str(pa),
                label_b=str(pb),
            )
        except (OSError, ValueError) as exc:
            print(f"differential_gate SUITE ERROR: {exc}", file=sys.stderr)
            return 1
        if not ok:
            print(info, file=sys.stderr)
            return 1
        print(f"differential_gate SUITE PARITY OK: diagnostic_suite_sha256={info}")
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
