#!/usr/bin/env python3
"""Curator v2 Pure-Function Reference Verifier (CONFORMANCE.md §3).

Verifies strictly pure protocol functions (Restricted RFC 8785 JCS, digests,
tree adversary checks, closed Draft 2020-12 schemas, PQC policy evaluation,
HTTP redirect rules, Git resolution/deltas, ownership/command guards, and
crash-recovery transition decisions). Emits canonical single-line JCS NDJSON
(--emit-ndjson) for byte-identical cross-implementation verification.
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import re
import struct
import sys
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import jsonschema
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parent.parent

MAX_UINT53 = (1 << 53) - 1
MAX_UINT128 = (1 << 128) - 1
MAX_INGRESS_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 64

WINDOWS_RESERVED_DEVICES = {
    "con", "prn", "aux", "nul", "conin$", "conout$",
    *(f"com{i}" for i in range(0, 10)),
    *(f"lpt{i}" for i in range(0, 10)),
    "com¹", "com²", "com³", "lpt¹", "lpt²", "lpt³",
}
ILLEGAL_PORTABLE_CHARS = set('\\:*?"<>|\x00')
WINDOWS_EXEC_SUFFIXES = tuple(
    json.loads((ROOT / "data" / "protected-commands.json").read_text(encoding="utf-8"))[
        "windows_executable_suffixes"
    ]
)
WINDOWS_83_RE = re.compile(r"~[0-9]+$")
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")
REMOTE_HELPER_RE = re.compile(r"^[A-Za-z0-9+.-]+::")
SCP_LIKE_RE = re.compile(r"^(?:([^/@:\s]+)@)?(\[[0-9A-Fa-f:]+\]|[^/@:\s]+):(.+)$")
SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
SSH_PATH_FORBIDDEN_CHARS = set("%~;|`$()?#")
MULTILINE_LF_KEYS = frozenset({
    "description", "summary", "content_utf8", "text",
    "remedy", "message", "exact_prompt", "arguments_json",
})
TAB_ALLOWED_KEYS = frozenset({"content_utf8", "text"})
GO_BANNED_EXTS = (
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx",
    ".m", ".mm", ".f", ".for", ".f90", ".swig", ".swigcxx", ".sx", ".syso",
)
RAW_NUM_TOKEN_RE = re.compile(r'(?:"(?:\\.|[^"\\])*")|(-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)')
MANAGER_NAMESPACE_PREFIXES = ("curator-", "csk-", "git-", "pip3.", "python3.", "ssh-")
PROXY_ENV_LOWER = {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
OSC_7501_RE = re.compile(r"^\x1b\]7501;([^;\x07\x1b]+)(?:\x1b\\|\x07)$")
OSC_7577_RE = re.compile(r"^\x1b\]7577;([1-9][0-9]*);([^;\x07\x1b]+);([0-9a-f]{64})(?:\x1b\\|\x07)$")


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def h_tag(tag: str, msg: bytes) -> bytes:
    th = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(th + th + msg).digest()


def _build_smt_empty_table() -> list[bytes]:
    tbl = [b""] * 257
    tbl[256] = h_tag("seallink-smt-empty/1", b"")
    for d in range(255, -1, -1):
        tbl[d] = h_tag("seallink-smt-node/1", tbl[d + 1] + tbl[d + 1])
    return tbl


SMT_EMPTY = _build_smt_empty_table()


class SpecContext:
    """Loaded SSOT registries, normative data baselines, and Draft 2020-12 schema registry."""

    def __init__(self, root: Path = ROOT) -> None:
        self.root = root
        self.cfg = load_json(root / "spec-config.json")
        self.spec_version = self._base_semver(self.cfg["version"])
        self.modules = {
            m["id"]: m for m in load_json(root / "registry" / "modules.json")["modules"]
        }
        self.object_types = {
            t["type"]: t for t in load_json(root / "registry" / "object-types.json")["types"]
        }
        self.artifact_schemes = {
            s["scheme"]: s for s in load_json(root / "registry" / "artifact-schemes.json")["schemes"]
        }
        self.crypto_doc = load_json(root / "registry" / "crypto-algorithms.json")
        self.crypto_algs = {a["id"]: a for a in self.crypto_doc["algorithms"]}
        self.suite_order = {
            name: idx for idx, name in enumerate(self.crypto_doc["suite_tier_order"])
        }
        self.limits = load_json(root / "registry" / "limits.json")["limits"]
        ig_doc = load_json(root / "registry" / "ignorable-os-files.json")
        ig_names: set[str] = set()
        for f in ig_doc["files"]:
            if "name_hex" in f:
                ig_names.add(bytes.fromhex(f["name_hex"]).decode("latin1"))
            else:
                ig_names.add(f["name"])
        self.ignorable_os_files = ig_names
        self.ignorable_os_files_lower = {n.lower() for n in ig_names}
        self.ignorable_os_prefixes = tuple(p["prefix"] for p in ig_doc.get("prefixes", []))
        self.toolchain_floors = {
            f["tool"]: f for f in load_json(root / "registry" / "toolchain-floors.json")["floors"]
        }
        self.env_allowlist = load_json(root / "registry" / "env-allowlist.json")
        self.knobs = {
            tuple(k["address"]): k for k in load_json(root / "registry" / "knobs.json")["knobs"]
        }
        asm_doc = load_json(root / "data" / "go-audited-vendor-asm.json")
        self.audited_go_asm = {
            (e["module_path"], e["module_version"], e["rel_path"], e["file_sha256"]): e
            for e in asm_doc.get("entries", [])
        }
        self.schemas: dict[str, dict[str, Any]] = {}
        self.schema_registry = Registry()
        for sp in sorted((root / "schemas").glob("*.schema.json")):
            doc = load_json(sp)
            self.schemas[sp.name] = doc
            self.schema_registry = self.schema_registry.with_resource(
                doc["$id"], Resource.from_contents(doc)
            )

    @staticmethod
    def _base_semver(ver: str) -> tuple[int, int, int]:
        core = ver.split("-", 1)[0].split("+", 1)[0]
        parts = core.split(".")
        return int(parts[0]), int(parts[1]), int(parts[2])


def jcs_encode(val: Any) -> str:
    """Restricted RFC 8785 JCS over ASCII-keyed Curator objects (SPEC-01 CR-WIRE-002)."""
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        if val < 0 or val > MAX_UINT53:
            raise ValueError("WIRE_NUMBER")
        return str(val)
    if isinstance(val, float):
        raise ValueError("WIRE_NUMBER")
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
    if isinstance(val, list):
        return "[" + ",".join(jcs_encode(x) for x in val) + "]"
    if isinstance(val, dict):
        items = []
        for k in sorted(val.keys()):
            if not isinstance(k, str) or not k.isascii():
                raise ValueError("WIRE_STRING")
            items.append(jcs_encode(k) + ":" + jcs_encode(val[k]))
        return "{" + ",".join(items) + "}"
    raise ValueError("WIRE_JSON")


def jcs_pretty_encode(val: Any, indent: int = 0) -> str:
    """Canonical Pretty JCS for human-diffed curator-lock/2 files (SPEC-01 CR-WIRE-002)."""
    if isinstance(val, dict):
        if not val:
            return "{}"
        pad = " " * (indent + 2)
        end_pad = " " * indent
        lines = []
        for k in sorted(val.keys()):
            if not isinstance(k, str) or not k.isascii():
                raise ValueError("WIRE_STRING")
            lines.append(f"{pad}{jcs_encode(k)}: {jcs_pretty_encode(val[k], indent + 2)}")
        return "{\n" + ",\n".join(lines) + f"\n{end_pad}}}"
    if isinstance(val, list):
        if not val:
            return "[]"
        pad = " " * (indent + 2)
        end_pad = " " * indent
        lines = [f"{pad}{jcs_pretty_encode(x, indent + 2)}" for x in val]
        return "[\n" + ",\n".join(lines) + f"\n{end_pad}]"
    return jcs_encode(val)


def _check_string_hygiene(s: str, *, allow_lf: bool = False, allow_tab: bool = False) -> bool:
    for ch in s:
        cp = ord(ch)
        if cp < 0x20:
            if (allow_lf and cp == 0x0A) or (allow_tab and cp == 0x09):
                continue
            return False
        if cp == 0x7F or (0x80 <= cp <= 0x9F):
            return False
        if 0xD800 <= cp <= 0xDFFF:
            return False
        if cp in (0x2028, 0x2029):
            return False
        if (0xFDD0 <= cp <= 0xFDEF) or (cp & 0xFFFE) == 0xFFFE:
            return False
    return True


def _lexical_prepass(text: str) -> str | None:
    """Enforce nesting depth <= MAX_JSON_DEPTH before duplicate/DOM parsing (SPEC-01 §5 Step 1, MED-04)."""
    depth = 0
    in_str = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch in "{[":
                depth += 1
                if depth > MAX_JSON_DEPTH:
                    return "WIRE_SIZE"
            elif ch in "}]":
                depth -= 1
        i += 1
    return None


def _has_lone_surrogate_escape(text: str) -> bool:
    """Lexically reject unpaired UTF-16 \\uD800..\\uDFFF escapes (MED-04 Go/Python parity)."""
    in_str = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\":
                if i + 5 < n and text[i + 1] == "u":
                    hx = text[i + 2 : i + 6]
                    if all(c in "0123456789abcdefABCDEF" for c in hx):
                        code = int(hx, 16)
                        if 0xD800 <= code <= 0xDBFF:
                            if i + 11 < n and text[i + 6 : i + 8] == "\\u":
                                hx2 = text[i + 8 : i + 12]
                                if all(c in "0123456789abcdefABCDEF" for c in hx2):
                                    code2 = int(hx2, 16)
                                    if 0xDC00 <= code2 <= 0xDFFF:
                                        i += 12
                                        continue
                            return True
                        if 0xDC00 <= code <= 0xDFFF:
                            return True
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        i += 1
    return False


def _decode_hex_exact(val: Any, nbytes: int) -> bytes | None:
    """Decode strict lowercase/ASCII hex of exact byte length `nbytes`, else None."""
    if not isinstance(val, str) or len(val) != nbytes * 2:
        return None
    try:
        out = bytes.fromhex(val)
    except ValueError:
        return None
    return out if len(out) == nbytes else None


def _check_depth_and_values(val: Any, depth: int = 1, *, key_name: str | None = None) -> str | None:
    """Validate object key hygiene, uint53 integer bounds, and string hygiene (depth already enforced lexically)."""
    if isinstance(val, dict):
        for k, v in val.items():
            if not _check_string_hygiene(k, allow_lf=False) or not k.isascii():
                return "WIRE_STRING"
            err = _check_depth_and_values(v, depth + 1, key_name=k)
            if err:
                return err
    elif isinstance(val, list):
        for item in val:
            err = _check_depth_and_values(item, depth + 1, key_name=key_name)
            if err:
                return err
    elif isinstance(val, bool) or val is None:
        return None
    elif isinstance(val, int):
        if val < 0 or val > MAX_UINT53:
            return "WIRE_NUMBER"
    elif isinstance(val, str):
        allow_lf = key_name in MULTILINE_LF_KEYS
        allow_tab = key_name in TAB_ALLOWED_KEYS
        if not _check_string_hygiene(val, allow_lf=allow_lf, allow_tab=allow_tab):
            return "WIRE_STRING"
    return None


def _has_bad_number_tokens(raw_text: str) -> bool:
    for m in RAW_NUM_TOKEN_RE.finditer(raw_text):
        tok = m.group(1)
        if tok is None:
            continue
        if "." in tok or "e" in tok or "E" in tok or tok.startswith("-"):
            return True
        if len(tok) > 1 and tok.startswith("0"):
            return True
    return False


def _compare_semver(a: str, b: str) -> int:
    pa = tuple(int(x) for x in a.split("-", 1)[0].split("+", 1)[0].split("."))
    pb = tuple(int(x) for x in b.split("-", 1)[0].split("+", 1)[0].split("."))
    return (pa > pb) - (pa < pb)


def _ok(outputs: dict[str, Any] | None = None) -> dict[str, Any]:
    res: dict[str, Any] = {"verdict": "admit", "refusal_code": None}
    if outputs is not None:
        res["outputs"] = outputs
    return res


def _refuse(code: str, verdict: str = "refuse", outputs: dict[str, Any] | None = None) -> dict[str, Any]:
    res: dict[str, Any] = {"verdict": verdict, "refusal_code": code}
    if outputs is not None:
        res["outputs"] = outputs
    return res


# ---------------------------------------------------------------------------
# Pure-function runners (SPEC-01, SPEC-02, SPEC-03)
# ---------------------------------------------------------------------------

def run_wire_validate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    if inp.get("non_regular_input"):
        return _refuse("WIRE_SIZE")
    if "raw_hex" in inp:
        raw = bytes.fromhex(inp["raw_hex"])
    elif "raw_text" in inp:
        raw = inp["raw_text"].encode("utf-8")
    else:
        raw = jcs_encode(inp["doc"]).encode("utf-8")

    max_ingress = int(inp.get("max_ingress_bytes", MAX_INGRESS_BYTES))
    if len(raw) > max_ingress:
        return _refuse("WIRE_SIZE")
    if raw.startswith(b"\xef\xbb\xbf"):
        return _refuse("WIRE_JSON")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return _refuse("WIRE_JSON")

    # Step 1 (continued): Lexical nesting depth BEFORE duplicate-key / DOM parse
    lex_err = _lexical_prepass(text)
    if lex_err:
        return _refuse(lex_err)

    dup_found = False

    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal dup_found
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                dup_found = True
            out[k] = v
        return out

    bad_float = False

    def reject_float(s: str) -> float:
        nonlocal bad_float
        bad_float = True
        return float(s)

    def reject_constant(s: str) -> Any:
        raise ValueError(f"non-RFC8259 JSON constant: {s}")

    try:
        obj = json.loads(
            text,
            object_pairs_hook=pairs_hook,
            parse_float=reject_float,
            parse_constant=reject_constant,
        )
    except Exception:
        return _refuse("WIRE_JSON")

    if not isinstance(obj, dict):
        return _refuse("WIRE_JSON")
    # B12: reject unpaired UTF-16 surrogate escapes lexically BEFORE duplicate-key check
    # (prevents Go encoding/json U+FFFD collapse from turning {"\ud800":1,"\udbff":2} into WIRE_DUPLICATE)
    if _has_lone_surrogate_escape(text):
        return _refuse("WIRE_STRING")
    if dup_found:
        return _refuse("WIRE_DUPLICATE")
    if bad_float or _has_bad_number_tokens(text):
        return _refuse("WIRE_NUMBER")

    err = _check_depth_and_values(obj, 1)
    if err:
        return _refuse(err)

    # B2: detect legacy v1 machine state BEFORE Step 5 canonical JCS check so pretty-printed v1 markers
    # (.csk-install.json with indent=2 + LF) return LEGACY_STATE_MIGRATION_REQUIRED (exit 5), not WIRE_NOT_CANONICAL!
    if "type" not in obj and isinstance(obj.get("schema_version"), int):
        if inp.get("is_machine_state", True):
            return _refuse("LEGACY_STATE_MIGRATION_REQUIRED")
        return _refuse("WIRE_TYPE")

    # Step 5: Canonical JCS & signed-object null ban (SPEC-01 CR-WIRE-002, MED-05, D2-B05)
    # Per-type encoding ('compact_jcs' | 'pretty_jcs' | 'authored') is driven by registry/object-types.json.
    obj_type_peek = obj.get("type")
    meta_peek = ctx.object_types.get(obj_type_peek, {}) if isinstance(obj_type_peek, str) else {}
    is_signed_type = bool(meta_peek.get("signed"))
    encoding_peek = meta_peek.get("encoding", "compact_jcs")
    if inp.get("require_canonical") or is_signed_type:
        try:
            canon = jcs_encode(obj).encode("utf-8")
            pretty = (jcs_pretty_encode(obj) + "\n").encode("utf-8") if encoding_peek == "pretty_jcs" else None
        except ValueError as exc:
            return _refuse(str(exc))
        if canon != raw and (pretty is None or pretty != raw):
            return _refuse("WIRE_NOT_CANONICAL")
    if is_signed_type:
        def _has_null(node: Any) -> bool:
            if node is None:
                return True
            if isinstance(node, dict):
                return any(_has_null(v) for v in node.values())
            if isinstance(node, list):
                return any(_has_null(x) for x in node)
            return False

        if _has_null(obj):
            return _refuse("WIRE_MEMBER")

    # Step 6: Canonical type registry & object max_bytes
    obj_type = obj.get("type")
    if not isinstance(obj_type, str) or obj_type not in ctx.object_types:
        return _refuse("WIRE_TYPE")
    if inp.get("expected_type") and obj_type != inp["expected_type"]:
        return _refuse("WIRE_TYPE")

    meta = ctx.object_types[obj_type]
    max_obj_bytes = int(inp.get("max_object_bytes", meta["max_bytes"]))
    if len(raw) > max_obj_bytes:
        return _refuse("WIRE_SIZE")

    # Step 7: Module gate (supports single `module` OR shared `modules[]` any-of, MED-02)
    enabled = set(inp.get("enabled_modules", ["core"]))
    enabled.add("core")
    allowed_mods = meta.get("modules") if isinstance(meta.get("modules"), list) else [meta["module"]]
    if not any(m in enabled for m in allowed_mods):
        return _refuse("MODULE_UNSUPPORTED")

    # Check module-gated manifest dependency slots before schema
    if obj_type == "curator-skill/2":
        deps = obj.get("dependencies")
        if isinstance(deps, dict):
            if deps.get("tools") and "tool-provisioning-v1" not in enabled:
                return _refuse("MODULE_UNSUPPORTED")
            if deps.get("scripts") and "script-worker-v1" not in enabled:
                return _refuse("MODULE_UNSUPPORTED")
            if deps.get("mcp") and "mcp-v1" not in enabled:
                return _refuse("MODULE_UNSUPPORTED")
            if deps.get("builds"):
                for b in deps["builds"]:
                    drv = b.get("driver") if isinstance(b, dict) else None
                    mod_map = {"go-v1": "build-go-v1", "go-repository-v1": "build-go-v1", "swiftpm-v1": "build-swiftpm-v1", "rust-v1": "build-rust-v1"}
                    req_mod = mod_map.get(drv)
                    if req_mod and req_mod not in enabled:
                        return _refuse("MODULE_UNSUPPORTED")
    elif obj_type == "curator-skillfile/2":
        if obj.get("tools") and "tool-provisioning-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        if obj.get("mcp") and "mcp-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")

    # Step 8: Closed Draft 2020-12 Schema validation (exact fragment if #/$defs/... present)
    schema_ref = meta["schema"]
    if "#" in schema_ref:
        schema_path_part, frag = schema_ref.split("#", 1)
        schema_name = Path(schema_path_part).name
    else:
        schema_name = Path(schema_ref).name
        frag = ""
    if frag:
        target_schema: dict[str, Any] = {
            "$schema": ctx.cfg["schema_draft"],
            "$ref": f"{ctx.cfg['spec_base_url'].rstrip('/')}/schemas/{schema_name}#{frag}",
        }
    else:
        target_schema = ctx.schemas[schema_name]
    validator = jsonschema.Draft202012Validator(target_schema, registry=ctx.schema_registry)
    if list(validator.iter_errors(obj)):
        return _refuse("WIRE_MEMBER")

    # Unknown critical extensions refuse WIRE_MEMBER; non_critical ignored
    known_critical = set(inp.get("known_critical_extensions", []))
    exts = obj.get("extensions")
    if isinstance(exts, dict) and isinstance(exts.get("critical"), dict):
        for k in exts["critical"]:
            if k not in known_critical:
                return _refuse("WIRE_MEMBER")

    # Check UnsignedDecimal128 range on KernelFileID (volume_id/file_id) and start_time (FS-3)
    def _check_uint128_fields(node: Any) -> bool:
        if isinstance(node, dict):
            if "volume_id" in node and "file_id" in node and isinstance(node["volume_id"], str) and isinstance(node["file_id"], str):
                for fld in (node["volume_id"], node["file_id"]):
                    if not fld.isdigit() or (len(fld) > 1 and fld.startswith("0")) or int(fld) > MAX_UINT128:
                        return False
            if "boot_id" in node and "start_time" in node and isinstance(node["start_time"], str):
                st = node["start_time"]
                if not st.isdigit() or (len(st) > 1 and st.startswith("0")) or int(st) > MAX_UINT128:
                    return False
            return all(_check_uint128_fields(v) for v in node.values())
        if isinstance(node, list):
            return all(_check_uint128_fields(x) for x in node)
        return True

    if not _check_uint128_fields(obj):
        return _refuse("WIRE_MEMBER")

    # min_spec_version check
    min_ver = obj.get("min_spec_version")
    if isinstance(min_ver, str):
        cur_ver = ".".join(str(x) for x in ctx.spec_version)
        if _compare_semver(min_ver, cur_ver) > 0:
            return _refuse("MANIFEST_INVALID")

    return _ok({"type": obj_type})


def run_jcs_canonical(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    try:
        out = jcs_encode(inp["doc"])
    except ValueError as exc:
        return _refuse(str(exc))
    return _ok({"jcs": out, "sha256": hashlib.sha256(out.encode("utf-8")).hexdigest()})


def run_artifact_target_id(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    ai = inp["artifact_identity"]
    # Validate against ArtifactIdentity schema
    schema = {
        "$schema": ctx.cfg["schema_draft"],
        "$ref": f"{ctx.cfg['spec_base_url'].rstrip('/')}/schemas/curator-common.schema.json#/$defs/ArtifactIdentity",
    }
    v = jsonschema.Draft202012Validator(schema, registry=ctx.schema_registry)
    if list(v.iter_errors(ai)):
        return _refuse("WIRE_MEMBER")
    # MED-01: enforce fixed_params registered in artifact-schemes.json (e.g., fsverity-sha256 block_size=4096)
    smeta = ctx.artifact_schemes.get(ai["scheme"], {})
    fixed = smeta.get("fixed_params")
    if isinstance(fixed, dict) and "params" in ai:
        for fk, fv in fixed.items():
            if fk in ai["params"] and ai["params"][fk] != fv:
                return _refuse("WIRE_MEMBER")
    canonical_pair = jcs_encode({"digest": ai["digest"], "scheme": ai["scheme"]}).encode("utf-8")
    tid = h_tag("seallink-artifact-id/1", canonical_pair).hex()
    return _ok({"target_sha256": tid})


def _validate_endpoint(ctx: SpecContext, ep: str) -> tuple[str | None, str | None]:
    """Closed per-transport endpoint grammar (SPEC-02 CR-MNFT-009, X5/L04/M15/CRIT-05).

    Returns (refusal_code, extracted_host).
    """
    if not isinstance(ep, str) or not ep or len(ep.encode("utf-8")) > ctx.limits["max_endpoint_bytes"]:
        return "SCOPE_SOURCE_INVALID", None
    if REMOTE_HELPER_RE.match(ep):
        return "TRANSPORT_ENDPOINT_DENIED", None
    if ep.startswith("-") or "\\" in ep or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in ep):
        return "SCOPE_SOURCE_INVALID", None

    m_scheme = SCHEME_RE.match(ep)
    if m_scheme:
        scheme = m_scheme.group(1).lower()
        if scheme not in ("https", "http", "ssh"):
            return "TRANSPORT_ENDPOINT_DENIED", None
        rest = ep[len(m_scheme.group(0)):]
        authority, *path_parts = rest.split("/", 1)
        path_tail = path_parts[0] if path_parts else ""
        if "%" in authority:
            return "SCOPE_SOURCE_INVALID", None
        if "@" in authority:
            userinfo, hostport = authority.rsplit("@", 1)
            # X5/L04: HTTP(S) forbids ANY userinfo; ssh:// forbids password & leading '-' (CRIT-05)
            if scheme in ("http", "https") or ":" in userinfo or not userinfo or userinfo.startswith("-"):
                return "SCOPE_SOURCE_INVALID", None
        else:
            hostport = authority
        host = (urlsplit(ep).hostname or "").lower()
        if (
            not hostport
            or hostport.startswith("-")
            or ("[" in hostport and not hostport.startswith("["))
            or (scheme == "ssh" and (path_tail.startswith("-") or any(c in SSH_PATH_FORBIDDEN_CHARS for c in path_tail)))
            or not host
            or host.startswith("-")
        ):
            return "SCOPE_SOURCE_INVALID", None
        return None, host

    # Check scp-like SSH form: [user@]host:path (supports [ipv6]:path; bans user:pass@, leading '-', shell metachars, ~, %, ?/#, single-letter host)
    if ":" in ep:
        m_scp = SCP_LIKE_RE.match(ep) if not ("@" in ep and ep.index(":") < ep.index("@")) else None
        if not m_scp:
            return "SCOPE_SOURCE_INVALID", None
        user, host, path_part = m_scp.group(1), m_scp.group(2), m_scp.group(3)
        if host.startswith("["):
            try:
                ipaddress.ip_address(host[1:-1])
            except ValueError:
                return "SCOPE_SOURCE_INVALID", None
        if (
            "%" in host
            or (user and "%" in user)
            or (user and user.startswith("-"))
            or host.startswith("-")
            or path_part.startswith("-")
            or any(c in SSH_PATH_FORBIDDEN_CHARS for c in path_part)
            or (len(host) == 1 and host.isalpha())
            or not path_part
        ):
            return "SCOPE_SOURCE_INVALID", None
        return None, host.lower()

    return "SCOPE_SOURCE_INVALID", None


def _canonical_endpoint(ep: str) -> str:
    """CanonicalEndpoint() normalizer (SPEC-02 CR-MNFT-009, D2-W04).

    Lowercases scheme & IDNA 2008 host, elides default port (:443/:80/:22),
    normalizes scp-like [user@]host:path -> ssh://[user@]host/path, and strips trailing '/'.
    """
    m_scheme = SCHEME_RE.match(ep)
    if m_scheme:
        scheme = m_scheme.group(1).lower()
        rest = ep[len(m_scheme.group(0)):]
        authority, *path_parts = rest.split("/", 1)
        path_tail = path_parts[0].rstrip("/") if path_parts else ""
        userinfo = ""
        if "@" in authority:
            userinfo, hostport = authority.rsplit("@", 1)
            userinfo = userinfo + "@"
        else:
            hostport = authority
        if hostport.startswith("["):
            end_br = hostport.index("]")
            host_canon = hostport[: end_br + 1].lower()
            port_part = hostport[end_br + 1 :]
        elif ":" in hostport:
            h_raw, p_raw = hostport.rsplit(":", 1)
            host_canon = _idna2008_normalize_host(h_raw) or h_raw.lower()
            port_part = ":" + p_raw
        else:
            host_canon = _idna2008_normalize_host(hostport) or hostport.lower()
            port_part = ""
        default_port = {"https": ":443", "http": ":80", "ssh": ":22"}.get(scheme, "")
        if port_part == default_port:
            port_part = ""
        return f"{scheme}://{userinfo}{host_canon}{port_part}" + (f"/{path_tail}" if path_tail else "")

    m_scp = SCP_LIKE_RE.match(ep)
    if m_scp:
        user, host, path_part = m_scp.group(1), m_scp.group(2), m_scp.group(3)
        u_prefix = f"{user}@" if user else ""
        host_canon = host.lower() if host.startswith("[") else (_idna2008_normalize_host(host) or host.lower())
        path_clean = path_part.lstrip("/").rstrip("/")
        return f"ssh://{u_prefix}{host_canon}/{path_clean}"
    return ep


def run_repo_cache_key(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    ep = inp["endpoint"]
    err, _ = _validate_endpoint(ctx, ep)
    if err:
        return _refuse(err)
    canon = _canonical_endpoint(ep)
    digest = hashlib.sha256(b"curator-repo-cache-key/2\x00" + canon.encode("utf-8")).hexdigest()
    return _ok({"canonical_endpoint": canon, "cache_key": digest})


def run_digest_compute(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Compute exact domain-separated Curator v2 digests (SPEC-01 §3.4.3, D2-B04, D2-W09)."""
    kind = inp.get("kind")
    if kind == "source_id":
        sk = inp.get("source_kind")
        if sk == "git":
            url = inp.get("url", "")
            err, _ = _validate_endpoint(ctx, url)
            if err:
                return _refuse(err)
            canon = _canonical_endpoint(url)
            h = hashlib.sha256(b"curator-source-id/2\x00git\x00" + canon.encode("utf-8")).hexdigest()[:32]
            return _ok({"digest": f"git:{h}"})
        if sk == "path":
            raw_path = inp.get("path", "")
            if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path or ".." in raw_path.split("/"):
                return _refuse("SCOPE_SOURCE_INVALID")
            norm = raw_path.rstrip("/") or "/"
            h = hashlib.sha256(b"curator-source-id/2\x00path\x00" + norm.encode("utf-8")).hexdigest()[:32]
            return _ok({"digest": f"path:{h}"})
        return _refuse("SCOPE_SOURCE_INVALID")

    if kind == "l2_inventory":
        raw_entries = inp.get("entries", [])
        canon_entries = sorted(
            [
                {"kind": e["kind"], "mode": e["mode"], "path": e["path"], "size": e["size"]}
                for e in raw_entries
            ],
            key=lambda x: x["path"].encode("utf-8"),
        )
        h = hashlib.sha256(b"curator-l2-inventory/2\x00" + jcs_encode(canon_entries).encode("utf-8")).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    if kind == "lock_digest":
        lock_doc = dict(inp["lock"])
        if "project_id" in lock_doc:
            return _refuse("WIRE_MEMBER")
        lock_doc.pop("lock_digest", None)
        h = hashlib.sha256(b"curator-lock-digest/2\x00" + jcs_encode(lock_doc).encode("utf-8")).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    if kind == "generation_digest":
        man = dict(inp["manifest"])
        man.pop("generation_digest", None)
        man.pop("created_at_unix", None)
        man.pop("materialization_mode", None)
        if "store_refs" in man:
            man["store_refs"] = sorted(man["store_refs"])
        if "exported_commands" in man:
            man["exported_commands"] = sorted(man["exported_commands"], key=lambda x: x["command"])
        if "files" in man:
            man["files"] = sorted(man["files"], key=lambda x: x["path"].encode("utf-8"))
        h = hashlib.sha256(b"curator-generation-digest/2\x00" + jcs_encode(man).encode("utf-8")).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    if kind == "plan_digest":
        spec_doc = dict(inp["launch_spec"])
        spec_doc.pop("plan_digest", None)
        h = hashlib.sha256(b"curator-launch-digest/2\x00" + jcs_encode(spec_doc).encode("utf-8")).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    if kind == "effective_context":
        ec = dict(inp["effective_context"])
        h = hashlib.sha256(b"curator-context-digest/2\x00" + jcs_encode(ec).encode("utf-8")).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    return _refuse("WIRE_MEMBER")


def run_v1_translate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Optional deterministic legacy v1 manifest translator (SPEC-02 CR-MNFT-007, module v1-compat-v1)."""
    enabled = set(inp.get("enabled_modules", ["core", "v1-compat-v1"]))
    if "v1-compat-v1" not in enabled:
        return _refuse("MODULE_UNSUPPORTED")

    legacy_kind = inp.get("legacy_kind")
    raw_doc = inp.get("raw_doc")
    if not isinstance(raw_doc, dict):
        return _refuse("WIRE_JSON")

    warnings: list[str] = []
    if legacy_kind == "agent-skill":
        if "assurance" in raw_doc:
            return _refuse("MANIFEST_INVALID")
        sv = raw_doc.get("schema_version")
        if sv not in (3, 8, 10):
            return _refuse("MANIFEST_INVALID")
        out: dict[str, Any] = {
            "type": "curator-skill/2",
            "name": raw_doc["name"],
            "version": raw_doc["version"],
        }
        if "description" in raw_doc:
            out["description"] = raw_doc["description"]
        for adv in ("locale", "author", "homepage"):
            if adv in raw_doc:
                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
        deps: dict[str, Any] = {}
        raw_skills = raw_doc.get("dependencies", {}).get("skills") if isinstance(raw_doc.get("dependencies"), dict) else raw_doc.get("skills")
        if raw_skills:
            deps["skills"] = [
                {
                    "name": s["name"],
                    "source": s["source"],
                    "dir": s.get("dir", ""),
                    "mode": s.get("mode", "full"),
                    **({"range": s["range"]} if "range" in s else {}),
                    **({"tag": s["tag"]} if "tag" in s else {}),
                    **({"revision": s["revision"]} if "revision" in s else {}),
                }
                for s in raw_skills
            ]
        if raw_doc.get("system_commands"):
            deps["system_commands"] = list(raw_doc["system_commands"])
        if raw_doc.get("build_commands"):
            builds: list[dict[str, Any]] = []
            for b in raw_doc["build_commands"]:
                drv = b.get("driver")
                if drv in ("node-v1", "npm-v1", "pnpm-v1", "yarn-v1"):
                    return _refuse("MANIFEST_INVALID")
                mod_map = {"go-v1": "build-go-v1", "go-repository-v1": "build-go-v1", "swiftpm-v1": "build-swiftpm-v1", "rust-v1": "build-rust-v1"}
                req_mod = mod_map.get(drv)
                if not req_mod:
                    return _refuse("MANIFEST_INVALID")
                if req_mod not in enabled:
                    return _refuse("MODULE_UNSUPPORTED")
                builds.append({k: b[k] for k in ("driver", "command", "source_dir", "package_target") if k in b})
            deps["builds"] = builds
        if deps:
            out["dependencies"] = deps
        jcs_str = jcs_encode(out)
        return _ok({"translated_jcs": jcs_str, "translated_sha256": hashlib.sha256(jcs_str.encode("utf-8")).hexdigest(), "warnings": sorted(set(warnings))})

    if legacy_kind == "skillfile":
        sv = raw_doc.get("schema_version")
        if sv not in (1, 2):
            return _refuse("MANIFEST_INVALID")
        sources_out: dict[str, Any] = {}
        for sname, sdef in sorted(raw_doc.get("sources", {}).items()):
            if "url" in sdef:
                sources_out[sname] = {"kind": "git", "endpoint": sdef["url"]}
            elif "path" in sdef:
                sources_out[sname] = {"kind": "local", "path": sdef["path"]}
            else:
                return _refuse("SCOPE_SOURCE_INVALID")
        skills_out = sorted(
            [
                {
                    "name": s["name"],
                    "source": s["source"],
                    "dir": s.get("dir", ""),
                    "mode": s.get("mode", "full"),
                    **({"range": s["range"]} if "range" in s else {}),
                    **({"tag": s["tag"]} if "tag" in s else {}),
                    **({"revision": s["revision"]} if "revision" in s else {}),
                }
                for s in raw_doc.get("skills", [])
            ],
            key=lambda x: (x["source"], x["dir"], x["name"]),
        )
        out = {
            "type": "curator-skillfile/2",
            "sources": sources_out,
            "skills": skills_out,
        }
        jcs_str = jcs_encode(out)
        return _ok({"translated_jcs": jcs_str, "translated_sha256": hashlib.sha256(jcs_str.encode("utf-8")).hexdigest(), "warnings": warnings})

    return _refuse("WIRE_MEMBER")


def _is_default_ignorable(ch: str) -> bool:
    cp = ord(ch)
    if unicodedata.category(ch) == "Cf":
        return True
    return (
        cp in (0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180F, 0x3164, 0xFFA0)
        or (0x180B <= cp <= 0x180D)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xE0100 <= cp <= 0xE01EF)
    )


def _validate_rel_path_segments(path: str, *, allow_icon_cr_leaf: bool = False) -> str | None:
    if not path or path.startswith("/") or path.endswith("/"):
        return "TREE_UNSAFE"
    check_str = path[:-1] if (allow_icon_cr_leaf and (path == "Icon\r" or path.endswith("/Icon\r"))) else path
    if any(
        ch in ILLEGAL_PORTABLE_CHARS
        or ord(ch) < 0x20
        or (0x7F <= ord(ch) <= 0x9F)
        or _is_default_ignorable(ch)
        for ch in check_str
    ):
        return "TREE_UNSAFE"
    if len(path.encode("utf-8")) > 512:
        return "RESOURCE_LIMIT_EXCEEDED"
    segs = path.split("/")
    if len(segs) > 32:
        return "RESOURCE_LIMIT_EXCEEDED"
    for seg in segs:
        if not seg or seg in (".", ".."):
            return "TREE_UNSAFE"
        # HIGH-01: case- and Cf-insensitive .git ban
        if seg.casefold() == ".git":
            return "TREE_UNSAFE"
        if seg.endswith(".") or seg.endswith(" "):
            return "TREE_UNSAFE"
        # FS-4 & HIGH-01: Windows reserved device names & 8.3 short-name segments (~[0-9]+)
        stem = seg.split(".", 1)[0].rstrip(" ").lower()
        if stem in WINDOWS_RESERVED_DEVICES or WINDOWS_83_RE.search(stem):
            return "TREE_UNSAFE"
    return None


def _is_ignorable_os_file(ctx: SpecContext, name: str, *, case_insensitive: bool = False) -> bool:
    if case_insensitive:
        if name.lower() in ctx.ignorable_os_files_lower:
            return True
    elif name in ctx.ignorable_os_files:
        return True
    return any(name.startswith(pref) for pref in ctx.ignorable_os_prefixes)


def _path_fold_keys(nfc_str: str) -> tuple[tuple[int, str], tuple[int, str]]:
    """Unicode 15.1.0 full CaseFolding + simple uppercase (NTFS $UpCase, B13)."""
    return (
        (0, unicodedata.normalize("NFC", nfc_str.casefold())),
        (1, unicodedata.normalize("NFC", nfc_str.upper())),
    )


def run_dir_tree_digest(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    alg = inp.get("alg", "sha256")
    if alg not in ("sha256", "sha512"):
        return _refuse("CRYPTO_ALG_UNSUPPORTED")
    entries = inp["entries"]
    source_mode = inp.get("source_mode", "runtime_walk")  # runtime_walk | archive | git
    max_files = inp.get("max_tree_files", ctx.limits["max_tree_files"])
    max_file_bytes = inp.get("max_tree_file_bytes", ctx.limits["max_tree_file_bytes"])
    max_total_bytes = inp.get("max_tree_total_bytes", ctx.limits["max_tree_total_bytes"])

    # Pass 1: validate EVERY walked entry & charge resource bounds BEFORE skipping ignorable OS files (HIGH-01)
    declared_paths = {
        e["path"]
        for e in entries
        if e.get("kind", "file") in ("file", "dir")
        and not _is_ignorable_os_file(ctx, e["path"].rsplit("/", 1)[-1])
    }
    kept: list[tuple[str, str, str, bytes]] = []
    seen_folded: set[tuple[int, str]] = set()
    dir_prefix_raw_by_fold: dict[tuple[int, str], str] = {}
    file_keys_fold: set[tuple[int, str]] = set()
    walked_count = 0
    walked_bytes = 0

    for e in entries:
        kind = e.get("kind", "file")
        path = e["path"]
        name = path.rsplit("/", 1)[-1]
        if kind not in ("file", "dir"):
            return _refuse("TREE_UNSAFE")
        if kind == "file" and e.get("nlink", 1) != 1:
            return _refuse("TREE_UNSAFE")
        walked_count += 1
        if walked_count > max_files:
            return _refuse("RESOURCE_LIMIT_EXCEEDED")
        content = b""
        if kind == "file":
            content = bytes.fromhex(e["content_hex"]) if "content_hex" in e else e.get("content", "").encode("utf-8")
            if len(content) > max_file_bytes:
                return _refuse("RESOURCE_LIMIT_EXCEEDED")
            walked_bytes += len(content)
            if walked_bytes > max_total_bytes:
                return _refuse("RESOURCE_LIMIT_EXCEEDED")

        is_ig = _is_ignorable_os_file(ctx, name, case_insensitive=(source_mode in ("archive", "git")))
        if is_ig:
            if source_mode in ("archive", "git"):
                return _refuse("TREE_UNSAFE")
            if kind == "dir":
                return _refuse("TREE_UNSAFE")
            if path not in declared_paths:
                # Validate full path length, depth, ancestor & segment hygiene (exempting literal Icon\r leaf 0x0D only!)
                aerr = _validate_rel_path_segments(path, allow_icon_cr_leaf=True)
                if aerr:
                    return _refuse(aerr)
                continue

        perr = _validate_rel_path_segments(path)
        if perr:
            return _refuse(perr)
        nfc = unicodedata.normalize("NFC", path)
        if nfc != path:
            return _refuse("TREE_UNSAFE")
        fkeys = _path_fold_keys(nfc)
        if any(k in seen_folded for k in fkeys):
            return _refuse("TREE_UNSAFE")
        if kind == "file" and any(k in dir_prefix_raw_by_fold for k in fkeys):
            return _refuse("TREE_UNSAFE")
        if kind == "dir":
            for k in fkeys:
                prev_fold = dir_prefix_raw_by_fold.get(k)
                if k in file_keys_fold or (prev_fold is not None and prev_fold != path):
                    return _refuse("TREE_UNSAFE")
                dir_prefix_raw_by_fold[k] = path
        else:
            file_keys_fold.update(fkeys)
        seen_folded.update(fkeys)

        # Check every ancestor directory prefix for full CaseFolding, NTFS simple-upper, or file-vs-dir collisions (X3/M02/B13)
        segs = path.split("/")
        for depth_i in range(1, len(segs)):
            pref = "/".join(segs[:depth_i])
            for pk in _path_fold_keys(pref):
                prev_fold = dir_prefix_raw_by_fold.get(pk)
                if pk in file_keys_fold or (prev_fold is not None and prev_fold != pref):
                    return _refuse("TREE_UNSAFE")
                dir_prefix_raw_by_fold[pk] = pref

        if kind == "dir":
            kept.append(("D", path, "0755", b""))
        else:
            mode = "0755" if e.get("executable") else "0644"
            kept.append(("F", path, mode, content))

    # SPEC-01 §3.4.4: emit `D` strictly for LEAF EMPTY directories (non-empty dirs are implied by children)
    non_empty_dirs: set[str] = set()
    for _, p, _, _ in kept:
        segs = p.split("/")
        for depth_i in range(1, len(segs)):
            non_empty_dirs.add("/".join(segs[:depth_i]))
    kept = [t for t in kept if not (t[0] == "D" and t[1] in non_empty_dirs)]

    kept.sort(key=lambda t: (t[1].encode("utf-8"), t[0]))
    domain = f"curator-dir-tree-{alg}/2".encode("utf-8")
    hasher = hashlib.sha256() if alg == "sha256" else hashlib.sha512()
    hasher.update(domain + b"\x00")
    file_count = 0
    dir_count = 0
    for marker, path, mode, content in kept:
        if marker == "D":
            dir_count += 1
            hasher.update(b"D\x00" + path.encode("utf-8") + b"\x000755\x00")
        else:
            file_count += 1
            fh = hashlib.sha256(content).digest() if alg == "sha256" else hashlib.sha512(content).digest()
            hasher.update(b"F\x00" + path.encode("utf-8") + b"\x00" + mode.encode("ascii") + b"\x00")
            hasher.update(struct.pack(">Q", len(content)) + fh)
    return _ok({"tree_digest": f"{alg}:{hasher.hexdigest()}", "file_count": file_count, "dir_count": dir_count})


def _parse_ver_tuple(v: str) -> tuple[int, ...]:
    nums = re.findall(r"[0-9]+", v)
    return tuple(int(n) for n in nums[:3])


def run_crypto_policy(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    alg = inp["alg"]
    min_suite = inp.get("min_suite", "pqc-or-hybrid")
    denied = set(inp.get("denied_algorithms", []))
    enabled = set(inp.get("enabled_modules", ["core"]))
    enabled.add("core")
    read_only = bool(inp.get("read_only", False))

    # Exact SPEC-01 §5 / SPEC-04 CR-PLCY-010 precedence: ALG_DENIED -> ALG_UNSUPPORTED -> MODULE_UNSUPPORTED -> SUITE -> KEY -> SIG -> DIGEST -> LOG_COMPROMISED
    if alg in denied:
        return _refuse("CRYPTO_ALG_DENIED")
    meta = ctx.crypto_algs.get(alg)
    if not meta or meta.get("family") != "signature" or meta.get("not_yet_available") or meta.get("status") == "reserved_open":
        return _refuse("CRYPTO_ALG_UNSUPPORTED")
    if meta["module"] not in enabled:
        return _refuse("MODULE_UNSUPPORTED")
    if ctx.suite_order[meta["suite_tier"]] < ctx.suite_order[min_suite]:
        return _refuse("CRYPTO_SUITE_POLICY_DENIED")

    if inp.get("key_invalid"):
        return _refuse("CRYPTO_KEY_INVALID")
    if inp.get("anchor_alg") is not None and inp["anchor_alg"] != alg:
        return _refuse("CRYPTO_KEY_INVALID")
    if inp.get("anchor_log_id") is not None and inp.get("object_log_id") is not None and inp["anchor_log_id"] != inp["object_log_id"]:
        return _refuse("CRYPTO_KEY_INVALID")

    # Key role, validity window (incl. inverted window & revoked_at_unix), and exact pubkey/signature byte lengths (B-06, CR-WIRE-007)
    req_role = inp.get("required_role")
    if req_role is not None and req_role not in set(inp.get("anchor_roles", [])):
        return _refuse("CRYPTO_KEY_INVALID")
    if inp.get("not_before") is not None and inp.get("not_after") is not None and int(inp["not_before"]) > int(inp["not_after"]):
        return _refuse("CRYPTO_KEY_INVALID")
    if "now_utc" in inp:
        skew = int(inp.get("clock_skew_seconds", 300))
        now = int(inp["now_utc"])
        if inp.get("not_before") is not None and now + skew < int(inp["not_before"]):
            return _refuse("CRYPTO_KEY_INVALID")
        if inp.get("not_after") is not None and now - skew > int(inp["not_after"]):
            return _refuse("CRYPTO_KEY_INVALID")
        if inp.get("revoked_at_unix") is not None and now >= int(inp["revoked_at_unix"]):
            return _refuse("CRYPTO_KEY_INVALID")
    if "pubkey_hex" in inp and isinstance(meta.get("pubkey_bytes"), int):
        if _decode_hex_exact(inp["pubkey_hex"], meta["pubkey_bytes"]) is None:
            return _refuse("CRYPTO_KEY_INVALID")
    if "sig_hex" in inp and isinstance(meta.get("sig_bytes"), int):
        if _decode_hex_exact(inp["sig_hex"], meta["sig_bytes"]) is None:
            return _refuse("CRYPTO_SIGNATURE_INVALID")

    if meta.get("min_client_version"):
        req_tool, req_ver = meta["min_client_version"].split(">=", 1)
        obs_ver = inp.get("client_version")
        if not obs_ver or _parse_ver_tuple(obs_ver) < _parse_ver_tuple(req_ver):
            return _refuse("CRYPTO_SIGNATURE_INVALID")

    if inp.get("digest_mismatch"):
        return _refuse("CRYPTO_DIGEST_MISMATCH")
    if inp.get("simulated_log_compromised"):
        return _refuse("TRUST_LOG_COMPROMISED", verdict="pending_close" if read_only else "close")

    warnings = ["CRYPTO_CLASSICAL_LEGACY_WARNING"] if meta["suite_tier"] == "transitional" else []
    return _ok({"alg": alg, "suite_tier": meta["suite_tier"], "warnings": warnings})


def _idna2008_normalize_host(host: str) -> str | None:
    """Unicode 15.1.0 UTS#46 non-transitional IDNA 2008 host normalization (U+1E9E -> U+00DF, preserves ß != ss, HIGH-05)."""
    if not host:
        return None
    trailing_dot = host.endswith(".")
    core = host[:-1] if trailing_dot else host
    if not core:
        return None
    out_labels: list[str] = []
    for raw_lbl in core.split("."):
        if not raw_lbl:
            return None
        lbl = unicodedata.normalize("NFC", raw_lbl)
        if lbl.isascii():
            albl = lbl.lower()
        else:
            # Unicode 15.1.0 UTS#46 non-transitional: U+1E9E -> U+00DF via .lower(), preserving ß != ss & ς != σ
            mapped = "".join(ch if ch in ("\u00df", "\u03c2") else ch.lower() for ch in lbl)
            try:
                puny = mapped.encode("punycode").decode("ascii")
            except UnicodeError:
                return None
            albl = "xn--" + puny
        if len(albl) > 63 or albl.startswith("-") or albl.endswith("-"):
            return None
        if not all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in albl):
            return None
        out_labels.append(albl)
    return ".".join(out_labels) + ("." if trailing_dot else "")


def _origin(url: str) -> tuple[str, str, int] | None:
    p = urlsplit(url)
    scheme = p.scheme.lower()
    raw_host = p.hostname or ""
    if not scheme or not raw_host or p.username is not None or p.password is not None or "@" in p.netloc:
        return None
    # IP literals pass through directly; domain names undergo IDNA 2008 normalization
    try:
        ipaddress.ip_address(raw_host)
        host = raw_host.lower()
    except ValueError:
        host = _idna2008_normalize_host(raw_host)
        if host is None:
            return None
    port = p.port if p.port is not None else (443 if scheme == "https" else 80)
    return scheme, host, port


def _is_ssrf_blocked_ip(ip_str: str) -> bool:
    """Global-unicast-only SSRF guard unwrapping IPv4-mapped, NAT64 (64:ff9b::/96), 6to4, and Teredo."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None:
            ip = ip.sixtofour
        elif (int(ip) >> 32) == 0x0064FF9B0000000000000000:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return bool(not ip.is_global or ip.is_multicast)


def run_http_redirects(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    stall_ms = inp.get("stall_ms", ctx.limits["default_stall_timeout_ms"])
    overall_ms = inp.get("overall_ms", ctx.limits["default_overall_timeout_ms"])
    if stall_ms <= 0 or overall_ms <= 0:
        return _refuse("CONFIG_KNOB_UNKNOWN")

    orig_url = inp["initial_url"]
    orig_scheme = urlsplit(orig_url).scheme.lower()
    if orig_scheme and orig_scheme not in ("http", "https"):
        return _refuse("TRANSPORT_ENDPOINT_DENIED")
    orig_origin = _origin(orig_url)
    if orig_origin is None:
        return _refuse("SCOPE_SOURCE_INVALID")
    if inp.get("initial_resolved_ip") and not inp.get("allow_private_ip"):
        if _is_ssrf_blocked_ip(inp["initial_resolved_ip"]):
            return _refuse("TRANSPORT_ENDPOINT_DENIED")

    hops = inp.get("hops", [])
    max_redirs = inp.get("max_redirects", ctx.limits["max_http_redirects"])
    if len(hops) > max_redirs:
        return _refuse("TRANSPORT_ENDPOINT_DENIED")

    has_creds = bool(inp.get("initial_has_credentials", True))
    has_cred_body = bool(inp.get("credential_bearing_body", False))
    creds_active = has_creds
    hop_states: list[bool] = []

    for hop in hops:
        status = hop["status"]
        target = hop["location"]
        target_scheme = urlsplit(target).scheme.lower()
        if target_scheme and target_scheme not in ("http", "https"):
            return _refuse("TRANSPORT_ENDPOINT_DENIED")
        target_origin = _origin(target)
        if target_origin is None:
            return _refuse("SCOPE_SOURCE_INVALID")
        # Forbid https -> http downgrade
        if orig_origin[0] == "https" and target_origin[0] != "https":
            return _refuse("TRANSPORT_ENDPOINT_DENIED")
        if hop.get("resolved_ip") and not inp.get("allow_private_ip"):
            if _is_ssrf_blocked_ip(hop["resolved_ip"]):
                return _refuse("TRANSPORT_ENDPOINT_DENIED")
        cross_origin = target_origin != orig_origin
        if cross_origin:
            if status in (307, 308) and has_cred_body:
                return _refuse("TRANSPORT_ENDPOINT_DENIED")
            creds_active = False
        hop_states.append(creds_active)

    return _ok({"final_credentials_sent": creds_active, "hop_credentials_sent": hop_states})


def _parse_strict_semver(s: str) -> tuple[int, int, int, str | None] | None:
    """Parse SemVer excluding build metadata tags (+build are never candidates per D-08)."""
    m = SEMVER_RE.match(s)
    if not m or m.group(5) is not None:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)


def _compare_prerelease(pa: str | None, pb: str | None) -> int:
    """SemVer 2.0.0 §11 prerelease precedence comparison (MED-06)."""
    if pa == pb:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    ia = pa.split(".")
    ib = pb.split(".")
    for x, y in zip(ia, ib):
        if x == y:
            continue
        x_num = x.isdigit()
        y_num = y.isdigit()
        if x_num and y_num:
            return (int(x) > int(y)) - (int(x) < int(y))
        if x_num:
            return -1
        if y_num:
            return 1
        return (x > y) - (x < y)
    return (len(ia) > len(ib)) - (len(ia) < len(ib))


def _compare_semver_tuple(a: tuple[int, int, int, str | None], b: tuple[int, int, int, str | None]) -> int:
    if a[:3] != b[:3]:
        return (a[:3] > b[:3]) - (a[:3] < b[:3])
    return _compare_prerelease(a[3], b[3])


def _matches_range(cand: tuple[int, int, int, str | None], rng: str) -> bool:
    maj, mn, pat, pre = cand
    if rng in ("latest", "*"):
        return pre is None
    if rng.startswith("<"):
        bound_str = rng[1:]
        if bound_str.count(".") == 0 and bound_str.isdigit():
            # <3 means <3.0.0-0 (D-08: excludes 3.0.0-rc.1)
            return (maj, mn, pat) < (int(bound_str), 0, 0) and pre is None
        bp = _parse_strict_semver(bound_str)
        if bp is None:
            return False
        if pre is not None and (bp[3] is None or (maj, mn, pat) != bp[:3]):
            return False
        return _compare_semver_tuple(cand, bp) < 0
    if rng.startswith("^"):
        bp = _parse_strict_semver(rng[1:])
        if bp is None:
            return False
        bmaj, bmin, bpat, bpre = bp
        if pre is not None and (bpre is None or (maj, mn, pat) != (bmaj, bmin, bpat)):
            return False
        if _compare_semver_tuple(cand, bp) < 0:
            return False
        if bmaj > 0:
            return maj == bmaj
        if bmin > 0:
            # D-08: ^0.1.5 locks 0.1.* (excludes 0.2.0)
            return maj == 0 and mn == bmin
        return (maj, mn, pat) == (0, 0, bpat)
    bp = _parse_strict_semver(rng)
    if bp is None:
        return False
    return (maj, mn, pat, pre) == bp


def run_git_resolve_and_delta(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    url = inp.get("url", "")
    dir_sel = inp.get("dir", "")
    ep_err, host = _validate_endpoint(ctx, url)
    if ep_err:
        return _refuse(ep_err)
    for opt_val in inp.get("ssh_path_options", []):
        if "%" in opt_val or "${" in opt_val or opt_val.startswith("~"):
            return _refuse("SCOPE_SOURCE_INVALID")
    if dir_sel:
        if dir_sel.startswith("/") or ".." in dir_sel.split("/") or "\\" in dir_sel or inp.get("dir_missing_or_symlink"):
            return _refuse("SCOPE_SOURCE_INVALID")
    allowed_hosts = inp.get("allowed_hosts")
    if allowed_hosts is not None:
        if (host or "") not in {h.lower() for h in allowed_hosts}:
            return _refuse("TRANSPORT_ENDPOINT_DENIED")

    if inp.get("missing_system_commands"):
        return _refuse("HOST_PREREQUISITE_MISSING", outputs={"missing_commands": sorted(inp["missing_system_commands"])})
    if inp.get("timeout_kind") in ("stall", "overall"):
        return _refuse("TRANSPORT_TIMEOUT")
    if inp.get("remote_unreachable"):
        return _refuse("TRANSPORT_UNAVAILABLE")

    if inp.get("expected_tag_commit") and inp.get("observed_tag_commit"):
        if inp["expected_tag_commit"] != inp["observed_tag_commit"]:
            return _refuse("TRANSPORT_TAG_BINDING_FAILED")

    # X10/M04: manifestless applies ONLY when lstat(agent-skill.json) == ENOENT
    manifest_lstat = inp.get("manifest_lstat")
    if manifest_lstat == "symlink":
        return _refuse("TREE_UNSAFE")
    if manifest_lstat in ("unreadable", "directory", "invalid_json"):
        return _refuse("MANIFEST_INVALID")

    if inp.get("skill_md_present") is False:
        return _refuse("MANIFEST_INVALID")
    req_name = inp.get("requested_name")
    manifest_name = inp.get("manifest_name")
    if manifest_name is not None and req_name is not None and manifest_name != req_name:
        return _refuse("MANIFEST_INVALID")

    constraint = inp.get("constraint", {})
    tags = inp.get("repo_tags", {})
    resolved_commit = None
    if "revision" in constraint:
        resolved_commit = constraint["revision"]
    elif "tag" in constraint:
        t = constraint["tag"]
        if t not in tags:
            return _refuse("SCOPE_RESOLUTION_CONFLICT")
        resolved_commit = tags[t]
    elif "range" in constraint:
        prefix = inp.get("tag_prefix", "")
        candidates = []
        for tname, oid in tags.items():
            if prefix:
                if not tname.startswith(prefix):
                    continue
                stripped = tname[len(prefix):]
            else:
                stripped = tname
            sv = stripped[1:] if stripped.startswith("v") else stripped
            parsed = _parse_strict_semver(sv)
            if parsed is not None:
                candidates.append((parsed, tname, oid))
        if not candidates:
            return _refuse("SCOPE_RESOLUTION_CONFLICT")
        rng = constraint["range"]
        matching = [c for c in candidates if _matches_range(c[0], rng)]
        if not matching:
            return _refuse("SCOPE_RESOLUTION_CONFLICT")
        from functools import cmp_to_key
        matching.sort(key=cmp_to_key(lambda a, b: _compare_semver_tuple(a[0], b[0])))
        resolved_commit = matching[-1][2]

    # Delta computation including dir (G02-C01)
    delta_status = "unchanged"
    old = inp.get("old_lock_member")
    if old is not None:
        if old.get("dir", "") != dir_sel or old.get("commit") != resolved_commit or old.get("version") != inp.get("new_version"):
            delta_status = "moved"

    manifest_mode = "manifest" if manifest_name is not None else "manifestless"
    return _ok({
        "resolved_commit": resolved_commit,
        "manifest_mode": manifest_mode,
        "delta_status": delta_status,
        "confirm_triggered": delta_status == "moved",
    })


def _norm_cmd(name: str, platform: str) -> str:
    if platform == "windows":
        low = name.lower()
        for suf in WINDOWS_EXEC_SUFFIXES:
            if low.endswith(suf):
                return low[:-len(suf)]
        return low
    return name


def run_ownership_and_commands(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    op = inp["op"]
    if op == "marker_check":
        owned = set(inp.get("owned_paths", []))
        actual = inp.get("actual_entries", [])
        for item in actual:
            p = item["path"]
            kind = item.get("kind", "file")
            name = p.rsplit("/", 1)[-1]
            if _is_ignorable_os_file(ctx, name):
                if kind != "file":
                    return _refuse("TREE_UNSAFE")
                if p not in owned:
                    continue
            if p not in owned:
                return _refuse("OWNERSHIP_CONFLICT")
        return _ok({"verified_count": len(owned)})

    if op == "entry_ownership":
        if inp.get("duplicate_key_in_coowned_file"):
            return _refuse("OWNERSHIP_CONFLICT")
        owned_keys = set(inp.get("owned_keys", []))
        existing_keys = set(inp.get("existing_keys", []))
        target_key = inp["write_key"]
        if isinstance(target_key, list):
            target_key = "\x00".join(target_key)
            owned_keys = {"\x00".join(k) if isinstance(k, list) else k for k in inp.get("owned_keys", [])}
            existing_keys = {"\x00".join(k) if isinstance(k, list) else k for k in inp.get("existing_keys", [])}
        if target_key in existing_keys and target_key not in owned_keys:
            return _refuse("OWNERSHIP_CONFLICT")
        if inp.get("syntax_unpreservable"):
            return _refuse("OWNERSHIP_CONFLICT")
        return _ok({"entry_admitted": inp["write_key"]})

    if op == "command_check":
        platform = inp.get("platform", "darwin")
        locked_inv = inp.get("locked_inventory")
        if inp.get("locked_inventory_pin_present") and locked_inv is None:
            return _refuse("PROTECTED_INVENTORY_UNAVAILABLE")
        protected = {_norm_cmd(x, platform) for x in inp.get("current_inventory", [])}
        if locked_inv is not None:
            protected |= {_norm_cmd(x, platform) for x in locked_inv}
        seen_owners: dict[str, str] = {}
        for exp in inp.get("exports", []):
            raw_cmd = exp["command"]
            cmd = _norm_cmd(raw_cmd, platform)
            pkg = exp["owner"]
            if platform == "windows" and "." in cmd:
                return _refuse("PROTECTED_CMD_COLLISION")
            if cmd in protected or any(cmd.lower().startswith(pref) for pref in MANAGER_NAMESPACE_PREFIXES):
                return _refuse("PROTECTED_CMD_COLLISION")
            if cmd in seen_owners and seen_owners[cmd] != pkg:
                return _refuse("PROTECTED_CMD_COLLISION")
            seen_owners[cmd] = pkg
        return _ok({"admitted_commands": sorted(seen_owners.keys())})

    if op == "install_activation":
        before = inp.get("defaults_profile_before")
        return _ok({"defaults_profile_after": before})

    if op == "currentness":
        if inp.get("lock_wait_expired"):
            return _refuse("LOCK_TIMEOUT")
        if inp.get("store_observation") == "unavailable":
            return _ok({"currentness": "unavailable"})
        if inp.get("lock_corrupt") or inp.get("marker_corrupt"):
            return _ok({"currentness": "corrupt"})
        if inp.get("marker_drifted"):
            return _ok({"currentness": "drifted"})
        if inp.get("manifest_lock_mismatch"):
            return _ok({"currentness": "stale"})
        return _ok({"currentness": "current"})

    return _refuse("WIRE_MEMBER")


def run_crash_recover(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    if inp.get("operation") == "store_publish":
        sp = inp.get("store_publish_phase")
        if sp == "staged_sealed":
            return _ok({"journal_retained": False, "action": "clean_staging"})
        if sp == "thawed_for_rename":
            # CRIT-06: if crash occurred AFTER rename() before phase advanced to renamed_unsealed, target is already present!
            if inp.get("target_present", False):
                if inp.get("l3_digest_matches"):
                    return _ok({"journal_retained": False, "action": "reseal_before_l3_and_clean"})
                return _refuse("STORE_INTEGRITY_FAILED", outputs={"journal_retained": False, "action": "quarantine"})
            return _ok({"journal_retained": False, "action": "clean_staging"})
        if sp == "renamed_unsealed":
            # CRIT-06: re-seal permissions BEFORE running L3 content verification!
            if inp.get("l3_digest_matches"):
                return _ok({"journal_retained": False, "action": "reseal_before_l3_and_clean"})
            return _refuse("STORE_INTEGRITY_FAILED", outputs={"journal_retained": False, "action": "quarantine"})
        if sp == "sealed":
            return _ok({"journal_retained": False, "action": "clean_committed"})
        return _refuse("WIRE_MEMBER")

    phase = inp["phase"]
    parent_ok = inp.get("parent_dir_file_id_matches", True)
    if not parent_ok:
        return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "retain_journal"})

    create_new = bool(inp.get("create_new", False))
    target_present = inp["target_present"]
    file_id_matches = inp.get("file_id_matches", True)
    staging_file_id_matches = inp.get("staging_file_id_matches", True)
    preimage_matches = inp.get("preimage_matches", True)
    target_equals_staging = inp.get("target_equals_staging", False)

    # CRIT-06: CP-5 post-rename target has staging_file_id (NOT old target_file_id!), AND create-new expects absent target pre-rename!
    if phase == "preimage_verified" and target_present and target_equals_staging:
        if staging_file_id_matches:
            return _ok({"journal_retained": False, "action": "finalize_committed"})
        return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "retain_journal"})

    if create_new:
        if target_present:
            # Unexpected file appeared at create-new target without matching staging_file_id + digest
            return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "retain_journal"})
    else:
        # CP-7: Target disappeared / unmounted / substituted -> NEVER auto-drop journal!
        if not target_present or not file_id_matches:
            return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "retain_journal"})

    if phase == "prepared":
        if not create_new and not preimage_matches:
            return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "operator_inspect"})
        return _ok({"journal_retained": False, "action": "clean_noop"})
    if phase == "staging_written":
        if create_new or preimage_matches:
            return _ok({"journal_retained": False, "action": "rollback_staging"})
        return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "operator_inspect"})
    if phase == "preimage_verified":
        if create_new or preimage_matches:
            return _ok({"journal_retained": False, "action": "rollback_staging"})
        return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "operator_inspect"})
    if phase == "committed":
        return _ok({"journal_retained": False, "action": "clean_committed"})
    return _refuse("WIRE_MEMBER")


def run_verdict_compose(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Compose Observation + Admission + Mandatory Obligations (SPEC-01 CR-WIRE-008, HIGH-07)."""
    checks = inp.get("checks", [])
    read_only = bool(inp.get("read_only", False))
    commit_fails = bool(inp.get("simulate_close_commit_failure", False))

    obligations: list[dict[str, Any]] = []
    first_close_code: str | None = None
    first_refuse_code: str | None = None

    for ch in checks:
        v = ch["verdict"]
        code = ch.get("refusal_code")
        if v == "close":
            if first_close_code is None:
                first_close_code = code
            if read_only:
                st = "pending_readonly"
            elif commit_fails or ch.get("commit_failed"):
                st = "commit_failed"
            else:
                st = "committed"
            obligations.append({
                "kind": "durable_close",
                "scope": ch.get("scope", "artifact"),
                "refusal_code": code,
                "status": st,
            })
        elif v == "refuse" and first_refuse_code is None:
            first_refuse_code = code

    if obligations:
        # HIGH-07: If ANY durable_close obligation failed to commit, NEVER return verdict="close" — refuse OUTCOME_UNKNOWN (exit 6)!
        any_commit_failed = any(o["status"] == "commit_failed" for o in obligations)
        if any_commit_failed and not read_only:
            return _refuse(
                "OUTCOME_UNKNOWN",
                verdict="refuse",
                outputs={
                    "obligations_count": len(obligations),
                    "obligation_status": "commit_failed",
                    "secondary_refusal_code": first_close_code or first_refuse_code,
                    "exit_code": 6,
                },
            )
        verdict = "pending_close" if read_only else "close"
        return _refuse(
            first_close_code or first_refuse_code or "TRUST_REVOKED_PERMANENT",
            verdict=verdict,
            outputs={
                "obligations_count": len(obligations),
                "obligation_status": obligations[0]["status"],
                "secondary_refusal_code": first_refuse_code,
            },
        )
    if first_refuse_code is not None:
        return _refuse(first_refuse_code, outputs={"obligations_count": 0})
    return _ok({"obligations_count": 0})


BOOL_TRUE = {"1", "true", "yes", "on"}
BOOL_FALSE = {"0", "false", "no", "off", ""}


def _parse_strict_bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        low = v.lower()
        if low in BOOL_TRUE:
            return True
        if low in BOOL_FALSE:
            return False
    return None


def run_policy_eval(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function SPEC-04 configuration, unconditional monotone layering, permissions, network, trust & consent evaluator."""
    op = inp["op"]

    if op == "parse_bool":
        parsed = _parse_strict_bool(inp.get("raw"))
        if parsed is None:
            return _refuse("CONFIG_KNOB_UNKNOWN")
        return _ok({"value": parsed})

    if op == "system_policy_layer":
        if inp.get("system_owner_untrusted") or inp.get("windows_programdata_env_mismatch"):
            return _refuse("CONFIG_SYSTEM_UNTRUSTED")
        if inp.get("test_system_config_with_real_policy_present"):
            return _refuse("CONFIG_SYSTEM_UNTRUSTED")
        if inp.get("forbid_overlays") and inp.get("machine_base_context") is not None:
            return _refuse("CONFIG_KNOB_UNKNOWN")
        posture = inp.get("system_posture", "standard")
        if posture == "hardened" and inp.get("allowed_endpoints") == []:
            return _refuse("ARTIFACT_POLICY_DENIED")

        # CRIT-04: Monotone narrowing against System Policy applies UNCONDITIONALLY regardless of locks[]!
        perm_rank = {"bypass": 0, "prompt": 1}
        sys_perm = inp.get("system_permissions_level")
        locked = bool(inp.get("permissions_locked")) or posture == "hardened"
        mach_perm = inp.get("machine_permissions_level")
        cli_perm = inp.get("cli_permissions_level")

        for candidate in (sys_perm, mach_perm, cli_perm):
            if candidate is not None and candidate not in perm_rank:
                return _refuse("CONFIG_KNOB_UNKNOWN")

        sys_floor = sys_perm if sys_perm is not None else ("prompt" if posture == "hardened" else None)
        eff_perm = sys_floor or "prompt"
        origin = "system-locked" if (sys_perm and locked) else ("system" if sys_perm else "builtin")
        overridden_layers: list[str] = []

        if mach_perm is not None:
            if sys_floor is not None and perm_rank[mach_perm] < perm_rank[sys_floor]:
                overridden_layers.append("machine")
            elif locked and sys_floor is not None and mach_perm != sys_floor:
                overridden_layers.append("machine")
            else:
                eff_perm = mach_perm
                origin = "machine"
        if cli_perm is not None:
            if (sys_floor is not None and perm_rank[cli_perm] < perm_rank[sys_floor]) or (locked and sys_floor is not None and cli_perm != sys_floor):
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            eff_perm = cli_perm
            origin = "cli"

        # Two-axis permissions & launch class (G01-C51, D-34)
        mapping = "qualified" if posture == "hardened" else inp.get("permissions_mapping", "qualified")
        launch_class = inp.get("launch_class", "interactive")
        if eff_perm == "bypass" and (mapping == "qualified" or launch_class == "hosted"):
            if not inp.get("bypass_qualified", False):
                return _refuse("QUALIFICATION_REQUIRED")

        # Network policy consistency (CR-PLCY-005)
        net_route = inp.get("network_route", "gateway" if posture == "hardened" else "direct")
        sensitive = bool(inp.get("network_sensitive_egress", posture == "hardened"))
        net_policy = inp.get("network_policy", "strict")
        if sensitive and net_route == "direct":
            return _refuse("NETWORK_ROUTE_CONFLICT")
        if (posture == "hardened" or sensitive) and net_policy == "optimistic":
            return _refuse("NETWORK_ROUTE_CONFLICT")

        # Instruction floor
        min_ver = inp.get("min_instruction_version")
        obs_ver = inp.get("observed_instruction_version")
        if min_ver and obs_ver and _compare_semver(obs_ver, min_ver) < 0:
            return _refuse("BOUNDARY_VERSION_BELOW_FLOOR")

        return _ok({
            "effective_permissions_level": eff_perm,
            "origin": origin,
            "overridden_layers": overridden_layers,
        })

    if op == "implicit_bind":
        # G11-C28: shallow, unborn, or home-rooted local Git repo
        repo_edge = inp.get("repo_edge_case")  # "shallow" | "unborn" | "home_rooted" | None
        policy = inp.get("implicit_bind_policy", "degrade-warn")
        if repo_edge and policy == "strict-refuse":
            return _refuse("TRUST_BIND_REQUIRED")
        warnings = [f"IMPLICIT_BIND_DEGRADED_{repo_edge.upper()}"] if repo_edge else []
        return _ok({"repo_identity_kind": "directory" if repo_edge else "git", "warnings": warnings})

    if op == "consent_check":
        if inp.get("config_preconfirm_attempted"):
            return _refuse("POLICY_WIDENING_FORBIDDEN")
        if inp.get("requires_consent"):
            if inp.get("headless") and not inp.get("explicit_digest_flag_matches"):
                return _refuse("INTERACTION_REQUIRED")
            if inp.get("granted_digest") != inp.get("target_digest"):
                return _refuse("INTERACTION_REQUIRED")
            # HIGH-08: Subject-scoped DigestConsent prevents cross-subject digest reuse!
            if inp.get("target_subject_kind") is not None and inp.get("granted_subject_kind") != inp.get("target_subject_kind"):
                return _refuse("INTERACTION_REQUIRED")
            if inp.get("target_subject_id") is not None and inp.get("granted_subject_id") != inp.get("target_subject_id"):
                return _refuse("INTERACTION_REQUIRED")
        return _ok({"consent_verified": True})

    if op == "revocation_rollback":
        # Multi-axis equivocation & rollback check (never closes unsigned input or healthy checkpoint growth!)
        if not inp.get("witness_signed", True):
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        p_rev = int(inp.get("persisted_revocation_seq", inp.get("persisted_seq", 0)))
        o_rev = int(inp.get("observed_revocation_seq", inp.get("observed_seq", 0)))
        p_ckpt = int(inp.get("persisted_checkpoint_seq", p_rev))
        o_ckpt = int(inp.get("observed_checkpoint_seq", o_rev))
        if o_ckpt < p_ckpt or o_rev < p_rev:
            return _refuse("REVOCATION_STATE_ROLLBACK")
        p_den = inp.get("persisted_denials_root", inp.get("persisted_root"))
        o_den = inp.get("observed_denials_root", inp.get("observed_root"))
        p_croot = inp.get("persisted_checkpoints_root", p_den)
        o_croot = inp.get("observed_checkpoints_root", o_den)
        p_ts = inp.get("persisted_tree_size")
        o_ts = inp.get("observed_tree_size")
        p_br = inp.get("persisted_batch_root")
        o_br = inp.get("observed_batch_root")
        ts_diff = p_ts is not None and o_ts is not None and int(o_ts) != int(p_ts)
        ts_trunc = p_ts is not None and o_ts is not None and int(o_ts) < int(p_ts)
        br_diff = p_br is not None and o_br is not None and o_br != p_br
        same_ckpt_diff = (o_ckpt == p_ckpt) and (o_croot != p_croot or o_den != p_den or o_rev != p_rev or ts_diff or br_diff)
        same_rev_diff_denials = (o_rev == p_rev) and (o_den != p_den)
        if same_ckpt_diff or same_rev_diff_denials or ts_trunc:
            verdict = "pending_close" if inp.get("read_only") else "close"
            return _refuse("TRUST_LOG_COMPROMISED", verdict=verdict)
        return _ok({"new_hwm_seq": max(p_rev, o_rev), "new_checkpoint_seq": max(p_ckpt, o_ckpt)})

    if op == "session_import_policy":
        # Monotone 3-value session_import.cross_vendor: allow < confirm < deny (standard=allow, hardened=confirm)
        order = {"allow": 0, "confirm": 1, "deny": 2}
        posture = inp.get("posture", "standard")
        default_val = "confirm" if posture == "hardened" else "allow"
        sys_val = inp.get("system_cross_vendor")
        locked = bool(inp.get("system_locked"))
        mach_val = inp.get("machine_cross_vendor")
        cli_val = inp.get("cli_cross_vendor")
        for c in (sys_val, mach_val, cli_val):
            if c is not None and c not in order:
                return _refuse("CONFIG_KNOB_UNKNOWN")
        # CRIT-04: System floor (or hardened floor) enforces monotone narrowing UNCONDITIONALLY!
        sys_floor = sys_val if sys_val is not None else ("confirm" if posture == "hardened" else None)
        eff = sys_floor if sys_floor is not None else default_val
        if mach_val is not None:
            if sys_floor is not None and order[mach_val] < order[sys_floor]:
                pass  # overridden to stricter system/hardened floor
            elif not locked or order[mach_val] >= order[eff]:
                eff = mach_val
        if cli_val is not None:
            if (sys_floor is not None and order[cli_val] < order[sys_floor]) or (locked and order[cli_val] < order[eff]):
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            eff = cli_val
        if not inp.get("cross_vendor", True):
            return _ok({"effective_policy": eff, "cross_vendor_admitted": True})
        if inp.get("network_sensitive_egress") and inp.get("target_route") == "direct":
            return _refuse("SESSION_IMPORT_EGRESS_DENIED")
        if eff == "deny":
            return _refuse("SESSION_IMPORT_EGRESS_DENIED")
        if eff == "confirm" and not inp.get("operator_confirmed"):
            return _refuse("INTERACTION_REQUIRED")
        return _ok({"effective_policy": eff, "cross_vendor_admitted": True})

    if op == "worktree_trust":
        # worktree_derived trust: strictly location-only; requires valid two-way Git link & common_git_dir_file_id match
        if not inp.get("parent_project_trusted"):
            return _refuse("TRUST_BIND_REQUIRED")
        if not inp.get("two_way_git_link_valid") or not inp.get("common_git_dir_file_id_matches"):
            return _refuse("IDENTITY_CHANGED")
        if inp.get("mcp_or_scripts_delta_unapproved"):
            return _refuse("INTERACTION_REQUIRED")
        return _ok({"trust_scope": "location_only", "worktree_derived": True})

    return _refuse("WIRE_MEMBER")


def run_provider_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function SPEC-05 provider custody, anti-shadowing, secret-carrier, argv, idempotency & line-channel gate."""
    op = inp["op"]

    if op == "register_provider":
        pid = inp["provider_id"]
        if inp.get("provider_unregistered"):
            return _refuse("PROVIDER_UNREGISTERED")
        if pid in set(inp.get("system_or_bundled_ids", [])):
            return _refuse("PROVIDER_REGISTRY_SHADOWED")
        if inp.get("kind") == "external" and inp.get("require_sha256"):
            pin = inp.get("executable_sha256")
            obs = inp.get("observed_sha256")
            if not pin or pin != obs or inp.get("ancestry_writable"):
                return _refuse("PROVIDER_BINARY_UNTRUSTED")
        return _ok({"registered": pid})

    if op == "session_host_op":
        if inp.get("payload_bytes", 0) > ctx.limits["max_session_host_payload_bytes"]:
            return _refuse("WIRE_SIZE")
        if inp.get("expected_fencing_token") is not None:
            obs_ft = inp.get("observed_fencing_token")
            if obs_ft is None or int(obs_ft) != int(inp["expected_fencing_token"]):
                return _refuse("LEASE_CONFLICT")
        req_cap = inp.get("required_capability")
        if req_cap and req_cap not in set(inp.get("frozen_capabilities", [])):
            return _refuse("SESSION_CAPABILITY_MISSING")
        if inp.get("operation_tombstoned_or_expired"):
            return _refuse("SESSION_OPERATION_CONFLICT")
        if inp.get("previous_digest") is not None:
            if inp["previous_digest"] != inp.get("request_digest"):
                return _refuse("SESSION_OPERATION_CONFLICT")
            return _ok({"idempotent_replay": True})
        if inp.get("turn_input_channel") == "pty_bracketed":
            payload_str = str(inp.get("turn_payload", ""))
            if any(
                (ord(ch) < 0x20 and ch not in ("\n", "\t")) or ord(ch) == 0x7F or (0x80 <= ord(ch) <= 0x9F)
                for ch in payload_str
            ):
                return _refuse("PROVIDER_PROTOCOL_ERROR")
            # Fail closed unless turn_observation_state is explicitly confirmed "awaiting_user_input"!
            if inp.get("turn_observation_state") != "awaiting_user_input":
                return _refuse("STATE_CONTENTION")
        if inp.get("recorded_argv") != inp.get("executed_argv"):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        return _ok({"idempotent_replay": False, "argv_exact": True})

    if op == "env_and_secret_check":
        reserved = (
            set(ctx.env_allowlist["reserved_model_credential_vars"])
            | set(inp.get("provider_reserved_vars", []))
            | set(ctx.env_allowlist.get("core_never_exports_to_child", []))
            | set(ctx.env_allowlist.get("core_synthesized_vars", []))
            | set(ctx.env_allowlist.get("network_route_managed_vars", []))
        )
        suffixes = tuple(ctx.env_allowlist["reserved_model_credential_suffixes"])
        deny_patterns = tuple(ctx.env_allowlist.get("explicit_denylist_patterns", []))
        if inp.get("raw_secret_in_carrier"):
            return _refuse("SECRET_CARRIER_FORBIDDEN")
        for var in inp.get("proposed_env_vars", []):
            if var in reserved or any(var.endswith(s) for s in suffixes):
                return _refuse("ENV_RESERVED_NAME")
            # CRIT-03: Enforce explicit_denylist_patterns (SSL_CERT_*, LD_*, DYLD_*, PYTHON*, NODE_OPTIONS, BASH_ENV, TMUX*, etc.)
            if any(fnmatch.fnmatchcase(var, pat) or fnmatch.fnmatchcase(var.upper(), pat.upper()) for pat in deny_patterns):
                return _refuse("ENV_RESERVED_NAME")
        return _ok({"env_admitted": True})

    if op == "line_secret_encode":
        # SEC-3 / CRIT-07: CR, LF, NUL forbidden; binary-safe hex encoding (`add -X <hex>`), NEVER broken single-quote shell escaping!
        val = inp["secret_value"]
        max_len = inp.get("max_encoded_line_bytes", 4094)
        if any(ch in val for ch in ("\n", "\r", "\x00")):
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        hex_payload = val.encode("utf-8").hex()
        line = f"add -X {hex_payload}"
        if len(line.encode("utf-8")) > max_len:
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        return _ok({"encoded_bytes": len(line.encode("utf-8")), "encoding": "hex"})

    if op == "broker_tombstone":
        if inp.get("revocation_tombstone_active"):
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        if inp.get("backing_store_unreadable"):
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        return _ok({"channel_admitted": True})

    if op == "session_converter_gate":
        # 5-of-5 unanimous offline 3-stage boundary + stopped source + mandatory containment in hardened
        if inp.get("source_session_running"):
            return _refuse("IMPORT_FAILED")
        if inp.get("posture") == "hardened" and not inp.get("containment_available", True):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        if inp.get("converter_accessed_source_home") or inp.get("converter_wrote_target_home"):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        if inp.get("target_native_session_id_exists"):
            return _refuse("IMPORT_FAILED")
        if inp.get("receipt_digest_mismatch") or inp.get("receipt_missing_core_fields"):
            return _refuse("IMPORT_FAILED")
        mode = inp.get("publication_mode", "create_only_seed")
        if mode == "official_harness_import" and not inp.get("official_import_supported"):
            return _refuse("SESSION_CAPABILITY_MISSING")
        return _ok({"publication_mode": mode, "import_admitted": True})

    return _refuse("WIRE_MEMBER")


def _matches_denied_selector(arg: str, denied: set[str]) -> bool:
    """HIGH-03: detect exact, `=`, single-dash long opts, camelCase/underscore folding, alphanumeric short bundles (`-1c`), attached values (`-C/etc`), and >=3-char prefix abbreviations (`--p=`)."""
    key = arg.split("=", 1)[0]
    if arg in denied or key in denied:
        return True
    short_denied = {d[1] for d in denied if len(d) == 2 and d.startswith("-") and not d.startswith("--")}
    long_denied = {d for d in denied if d.startswith("--")}
    if key.startswith("-") and not key.startswith("--") and len(key) > 2:
        # Single-dash long option (Go/standard flag style: -permission-mode=bypass)
        if ("-" + key) in long_denied or any(d.startswith("-" + key) for d in long_denied):
            return True
        # Attached value (`-C/etc` starts with `-C`) OR alphanumeric bundled short flags (`-vc`, `-1c`)
        if key[1] in short_denied:
            return True
        if key[1:].isalnum() and any(ch in short_denied for ch in key[1:]):
            return True
    if key.startswith("--") and len(key) >= 3:
        for d in long_denied:
            if d.startswith(key):
                return True
    # Case-insensitive & camelCase/hyphen/underscore folded match for option flags (--permissionMode)
    if key.startswith("-") and len(key.lstrip("-")) >= 4:
        folded = key.lstrip("-").lower().replace("-", "").replace("_", "")
        for d in long_denied:
            if d.lstrip("-").lower().replace("-", "").replace("_", "") == folded:
                return True
    return False


def run_home_launch_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function SPEC-06 home marker, credentials, Gateway Contract A, passthrough, lease & exec gate."""
    op = inp["op"]

    if op == "home_origin_check":
        if inp.get("legacy_v1_marker"):
            return _refuse("LEGACY_STATE_MIGRATION_REQUIRED")
        origin = inp.get("provisioning_origin")
        if not isinstance(origin, dict) or not origin.get("initial_lock_digest"):
            return _refuse("HOME_REPAIR_REQUIRED")
        if inp.get("observed_credential_domain") and inp["observed_credential_domain"] != origin.get("credential_domain"):
            return _refuse("HOME_REPAIR_REQUIRED")
        if inp.get("exported_command_missing"):
            return _refuse("HOME_REPAIR_REQUIRED")
        return _ok({"origin_verified": True, "profile_name": origin.get("profile_name")})

    if op == "credential_domain_check":
        domains = set(inp.get("present_domains", []))
        if "native_per_home" in domains and "credential_broker_ipc" in domains:
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        if inp.get("unattended") and not inp.get("configured_domain"):
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        if inp.get("binding_state") == "revoked":
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        if inp.get("binding_state") == "detached":
            return _refuse("HOME_REPAIR_REQUIRED")
        return _ok({"domain": inp.get("configured_domain", "none")})

    if op == "gateway_and_passthrough":
        route = inp.get("network_route", "direct")
        posture = inp.get("posture", "standard")
        if route in ("proxy", "gateway"):
            if inp.get("network_route_unavailable"):
                return _refuse("NETWORK_ROUTE_UNAVAILABLE")
            if not inp.get("route_qualified") or not inp.get("witness_present"):
                return _refuse("QUALIFICATION_REQUIRED")
            # HIGH-03: Compare proxy env vars case-insensitively (no_proxy vs NO_PROXY!)
            req_pairs = set(inp.get("required_env_pairs", []))
            req_lower = {k.lower() for k in req_pairs if k.lower() in PROXY_ENV_LOWER}
            overridden = set(inp.get("caller_override_env", []))
            forbidden = set(inp.get("forbidden_env_vars", []))
            forb_lower = {k.lower() for k in forbidden if k.lower() in PROXY_ENV_LOWER}
            if (req_pairs & overridden) or (forbidden & overridden):
                return _refuse("NETWORK_ROUTE_CONFLICT")
            if any(o.lower() in (req_lower | forb_lower) for o in overridden):
                return _refuse("NETWORK_ROUTE_CONFLICT")
        if inp.get("hook_setup_invalid"):
            return _refuse("HOOK_SETUP_FAILED")
        if inp.get("exclusive_root_context_requested") and not inp.get("root_context_canary_passed"):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("mcp_suppression_required") and not inp.get("mcp_suppression_qualified"):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("native_trust_projection_target_path") is not None and inp["native_trust_projection_target_path"] != inp.get("workspace_path"):
            return _refuse("TRUST_BIND_REQUIRED")
        denied_perm = set(inp.get("denied_permission_selectors", []))
        denied_pass = set(inp.get("denied_passthrough_selectors", [])) | set(inp.get("forbidden_args", []))
        allowlisted = inp.get("allowlisted_native_tail")
        # Fail closed: in hardened or gateway mode, omitted/None allowlisted_native_tail is treated as []!
        require_allowlist = (posture == "hardened" or route == "gateway")
        allow_map: dict[str, tuple[int, str | None]] = {}
        for item in (allowlisted or []):
            if isinstance(item, dict):
                allow_map[item["flag"]] = (int(item.get("arity", 0)), item.get("value_pattern"))
            else:
                allow_map[str(item)] = (0, None)
        args_list = list(inp.get("passthrough_args", []))
        idx = 0
        while idx < len(args_list):
            arg = args_list[idx]
            if _matches_denied_selector(arg, denied_perm):
                return _refuse("PASSTHROUGH_ARG_DENIED")
            if _matches_denied_selector(arg, denied_pass):
                return _refuse("PASSTHROUGH_ARG_DENIED")
            if require_allowlist:
                has_eq = "=" in arg
                key, eq_val = arg.split("=", 1) if has_eq else (arg, None)
                spec = allow_map.get(key)
                if spec is None:
                    return _refuse("PASSTHROUGH_ARG_DENIED")
                arity, val_pat = spec
                if arity == 0:
                    if has_eq:
                        return _refuse("PASSTHROUGH_ARG_DENIED")
                    idx += 1
                    continue
                # arity == 1
                if has_eq:
                    val = eq_val
                    idx += 1
                else:
                    if idx + 1 >= len(args_list):
                        return _refuse("PASSTHROUGH_ARG_DENIED")
                    val = args_list[idx + 1]
                    if _matches_denied_selector(val, denied_perm) or _matches_denied_selector(val, denied_pass):
                        return _refuse("PASSTHROUGH_ARG_DENIED")
                    idx += 2
                if val_pat is not None and not re.fullmatch(val_pat, str(val)):
                    return _refuse("PASSTHROUGH_ARG_DENIED")
                continue
            idx += 1
        return _ok({"route_and_args_admitted": True})

    if op == "lease_and_exec":
        phase = inp.get("existing_lease_phase")
        if phase == "start_requested":
            return _refuse("LEASE_RECONCILE_REQUIRED")
        if inp.get("existing_start_receipt") or inp.get("launch_id_already_used"):
            return _refuse("SESSION_OPERATION_CONFLICT")
        if inp.get("session_key_held"):
            return _refuse("LEASE_CONFLICT")
        if inp.get("workspace_branch_in_use"):
            return _refuse("LEASE_CONFLICT")
        if inp.get("workspace_key_collision"):
            return _refuse("IDENTITY_CHANGED")
        if inp.get("workspace_identity_changed"):
            return _refuse("IDENTITY_CHANGED")
        if inp.get("workspace_claim_held"):
            return _refuse("LEASE_CONFLICT")
        if inp.get("lease_mode") == "shared" and inp.get("concurrent_home_safe") is False:
            return _refuse("LEASE_CONFLICT")
        if inp.get("exclusive_home_lease_held") or inp.get("exclusive_claim_conflict"):
            return _refuse("LEASE_CONFLICT")
        if inp.get("liveness") == "unknown":
            return _refuse("SESSION_LIVENESS_UNKNOWN", outputs={"lease_retained": True})
        if inp.get("pinned_generation_revoked"):
            return _refuse("TRUST_REVOKED_PERMANENT", verdict="close")
        posture = inp.get("posture", "standard")
        default_rp = "confirm_all" if posture == "hardened" else "rebind_reference"
        resume_policy = inp.get("resume_policy", default_rp)
        # H-01: pinned requires exclusive lease OR generation_addressed_projection (or explicit session_private_projection)
        if resume_policy == "pinned":
            can_pin = (
                inp.get("lease_mode") == "exclusive"
                or bool(inp.get("generation_addressed_projection"))
                or bool(inp.get("session_private_projection"))
                or inp.get("worktree_mode") == "worktree"
            )
            if not can_pin:
                return _refuse("SESSION_GENERATION_MISMATCH")
        if inp.get("pinned_generation_missing"):
            return _refuse("SESSION_GENERATION_MISMATCH")
        if (inp.get("resume_system_lock_changed") or inp.get("resume_capability_changed")) and not inp.get("explicit_rebind_generation"):
            return _refuse("SESSION_GENERATION_MISMATCH")
        if inp.get("dependency_pin_changed") or inp.get("plan_digest_mismatch") or inp.get("workspace_file_id_changed"):
            return _refuse("LAUNCH_DIGEST_MISMATCH")
        if inp.get("update_creates_new_generation_under_live_lease"):
            return _ok({
                "live_session_generation": inp["live_session_generation"],
                "new_generation_published": inp["new_generation"],
                "live_session_mutated": False,
            })
        if inp.get("resume_reference_only_changed"):
            # HIGH-02: confirm_all (hardened default) & pinned refuse reference-only drift without explicit --rebind-generation!
            if resume_policy in ("confirm_all", "pinned") and not inp.get("explicit_rebind_generation"):
                return _refuse("SESSION_GENERATION_MISMATCH")
            return _ok({"rebound_reference": True, "resume_policy": resume_policy})
        return _ok({"transition": "start_requested", "fencing_token": inp.get("fencing_token", 1)})

    if op == "render_root_context":
        modules = inp.get("modules", [])
        for mod in modules:
            if mod.startswith("\ufeff") or "\r\n" in mod or not mod.endswith("\n") or mod.endswith("\n\n"):
                return _refuse("MANIFEST_INVALID")
        rendered = "# Curator Root Context v2\n\n" + "\n".join(modules)
        return _ok({"rendered_sha256": hashlib.sha256(rendered.encode("utf-8")).hexdigest()})

    return _refuse("WIRE_MEMBER")


CLOSED_CI_MARKERS = {"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL"}


def run_cli_contract_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function SPEC-07 headless predicate, confirmation, enumeration completeness, exit & child propagation gate."""
    op = inp["op"]

    if op == "headless_and_confirm":
        env = inp.get("env", {})
        is_headless = (
            bool(inp.get("non_interactive_flag"))
            or not bool(inp.get("tty_all_three", False))
            or any(bool(env.get(k)) for k in CLOSED_CI_MARKERS)
        )
        if inp.get("requires_confirm"):
            if is_headless:
                if inp.get("yes_flag") or inp.get("confirm_digest_matches"):
                    return _ok({"headless": True, "confirmed": True})
                return _refuse("INTERACTION_REQUIRED", outputs={"headless": True, "confirmed": False})
            ans = (inp.get("tty_answer") or "").lower()
            if ans in ("y", "yes"):
                return _ok({"headless": False, "confirmed": True})
            return _refuse("INTERACTION_REQUIRED", outputs={"headless": False, "confirmed": False})
        return _ok({"headless": is_headless})

    if op == "enumeration_gate":
        complete = bool(inp.get("complete", False))
        findings = int(inp.get("findings_count", 0))
        if not complete:
            return _refuse("STATE_CONTENTION", outputs={"complete": False, "admitted": False})
        if findings > 0:
            return _refuse("ARTIFACT_POLICY_DENIED", outputs={"complete": True, "admitted": False})
        return _ok({"complete": True, "admitted": True})

    if op == "child_exit_classify":
        # H1/H2: child exit codes propagate verbatim; Curator/host refusal requires envelope or fd-4 record!
        has_envelope = bool(inp.get("has_refusal_envelope"))
        has_fd4 = bool(inp.get("has_fd4_refusal_record"))
        child_exit = inp.get("child_exit_code")
        signal_num = inp.get("child_signal")
        if has_envelope or has_fd4:
            code = inp.get("refusal_code", "POLICY_WIDENING_FORBIDDEN")
            return _refuse(code, outputs={"classified_as": "curator_refusal", "exit_code": inp.get("refusal_exit_code", 3)})
        exit_code = (128 + int(signal_num)) if signal_num is not None else int(child_exit)
        return _ok({"classified_as": "child_exit", "exit_code": exit_code})

    if op == "multi_target_exit":
        # Precedence: 6 > 3 > 5 > 4 > 1 > 0
        rank = {0: 0, 1: 1, 4: 2, 5: 3, 3: 4, 6: 5}
        codes = inp.get("target_exit_codes", [0])
        worst = max(codes, key=lambda c: rank.get(c, 5))
        return _ok({"aggregate_exit_code": worst, "targets_evaluated": len(codes)})

    if op == "claims_check":
        claim = inp.get("claim")
        if claim == "isolated_from_other_homes" and inp.get("same_user"):
            return _refuse("WIRE_MEMBER")
        if claim == "turn_completed" and "turn-observation/1" not in set(inp.get("frozen_capabilities", [])):
            return _refuse("SESSION_CAPABILITY_MISSING")
        return _ok({"claim_admitted": claim})

    if op == "project_and_resume_parse":
        reserved_runtimes = {"claude-code", "codex", "gemini", "antigravity", "opencode", "cursor", "aider"}
        reserved_verbs = {"run", "resume", "plan", "exec", "session", "project", "profile", "doctor", "install", "update", "verify", "gc", "trust", "mcp"}
        uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        action = inp["action"]
        if action == "register_alias":
            alias = inp["alias"]
            if alias in reserved_runtimes or alias in reserved_verbs or alias.startswith(("ses-", "proj-")) or uuid_re.match(alias.lower()):
                return _refuse("CLI_USAGE_ERROR")
            return _ok({"alias_admitted": alias})
        if action == "resolve_run_target":
            tok = inp["target"]
            is_path_syntax = tok in (".", "..") or tok.startswith(("/", "./", "../", "~/")) or "\\" in tok or (len(tok) >= 2 and tok[1] == ":")
            if not is_path_syntax:
                if tok in reserved_runtimes or tok in reserved_verbs:
                    return _refuse("CLI_USAGE_ERROR")
                registered = set(inp.get("registered_projects", []))
                if tok not in registered:
                    return _refuse("PROJECT_NOT_REGISTERED")
                if inp.get("root_file_id_changed"):
                    return _refuse("IDENTITY_CHANGED")
                return _ok({"resolution_kind": "alias", "project_alias": tok})
            return _ok({"resolution_kind": "path", "path": tok})
        if action == "resolve_resume":
            if inp.get("outcome_unknown"):
                return _refuse("OUTCOME_UNKNOWN")
            candidates = inp.get("matching_sessions", [])
            if inp.get("explicit_session_id"):
                if inp["explicit_session_id"] in candidates:
                    return _ok({"selected_session": inp["explicit_session_id"]})
                return _refuse("SESSION_UNAVAILABLE")
            if len(candidates) == 0:
                return _refuse("SESSION_UNAVAILABLE")
            if len(candidates) > 1 and not inp.get("last_flag"):
                return _refuse("INTERACTION_REQUIRED")
            return _ok({"selected_session": candidates[0]})

    return _refuse("WIRE_MEMBER")


def run_profile_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function Wave 3.5 Standard Profile verifier (tool, script, go/swift/rust builds, MCP, project-context, OSC, GUI, qual, attended-SSH)."""
    op = inp["op"]

    if op == "tool_provision":
        # PROFILE-tool-provisioning-v1 (closes G12-C35)
        enabled = set(inp.get("enabled_modules", ["core", "tool-provisioning-v1"]))
        if "tool-provisioning-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        posture = inp.get("posture", "standard")
        default_bc = False if posture == "hardened" else True
        bc_raw = inp.get("builtin_catalog", default_bc)
        builtin_catalog = bc_raw if isinstance(bc_raw, bool) else (bc_raw == "enabled")
        if inp.get("uses_builtin_catalog") and not builtin_catalog and not inp.get("explicit_system_catalog_pin"):
            return _refuse("ARTIFACT_POLICY_DENIED")
        if inp.get("expected_digest") and inp.get("observed_digest") and inp["expected_digest"] != inp["observed_digest"]:
            return _refuse("CRYPTO_DIGEST_MISMATCH")
        return _ok({"tool_admitted": True, "builtin_catalog": builtin_catalog})

    if op == "script_worker":
        # PROFILE-script-worker-v1 (CSK-1 Layer 2 + PR-SCRP-002: require -E -s -B -X utf8 -X pycache_prefix=...)
        enabled = set(inp.get("enabled_modules", ["core", "script-worker-v1"]))
        if "script-worker-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        flags = list(inp.get("python_flags", []))
        has_utf8 = ("utf8" in flags) or ("-Xutf8" in flags) or ("-X utf8" in flags)
        if not ("-E" in flags and "-s" in flags and "-B" in flags and has_utf8 and any(f.startswith("pycache_prefix=") for f in flags)):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        if inp.get("containment_required") and not inp.get("containment_available"):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        return _ok({"script_admitted": True, "isolated_flags": True})

    if op == "build_go":
        # PROFILE-build-go-v1 (closes G12-C01, G12-C17, CRIT-08)
        enabled = set(inp.get("enabled_modules", ["core", "build-go-v1"]))
        if "build-go-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        pkg_target = inp.get("package_target")
        if isinstance(pkg_target, str):
            if not pkg_target or pkg_target.startswith("-") or any(c.isspace() for c in pkg_target) or ".." in pkg_target.split("/"):
                return _refuse("MANIFEST_INVALID")
        for rep in inp.get("go_mod_replaces", []):
            if rep.startswith("/") or "\\" in rep or ".." in rep.split("/"):
                return _refuse("SCOPE_SOURCE_INVALID")
        for emb in inp.get("go_embeds", []):
            if emb.startswith("/") or "\\" in emb or ".." in emb.split("/"):
                return _refuse("SCOPE_SOURCE_INVALID")
        raw_files = inp.get("scan_files", [])
        # Normalize scan_files: accept list of {path, sha256, module_path?, module_version?} dicts or strings
        file_entries: list[tuple[str, str, str | None, str | None]] = []
        for f in raw_files:
            if isinstance(f, dict):
                file_entries.append((f["path"], f["sha256"], f.get("module_path"), f.get("module_version")))
            else:
                file_entries.append((f, hashlib.sha256(f.encode("utf-8")).hexdigest(), None, None))
        paths = [p for p, _, _, _ in file_entries]
        if "go.mod" not in paths:
            return _refuse("MANIFEST_INVALID")
        if any(p.lower().endswith(GO_BANNED_EXTS) for p in paths) or inp.get("uses_cgo"):
            return _refuse("MANIFEST_INVALID")
        posture = inp.get("posture", "standard")
        allow_audited = bool(inp.get("allow_audited_vendor_asm", posture != "hardened"))
        # Check mandatory hermetic Go env vars if provided
        build_env = inp.get("build_env")
        if isinstance(build_env, dict):
            if build_env.get("GOWORK") != "off" or build_env.get("GOFLAGS", "") != "" or build_env.get("GOENV") != "off":
                return _refuse("ARTIFACT_POLICY_DENIED")
        # CRIT-08: Exact 4-tuple (module_path, module_version, rel_path, file_sha256) pin check against data/go-audited-vendor-asm.json!
        unsafe_set = set(inp.get("unsafe_files", []))
        linkname_set = set(inp.get("linkname_files", []))
        for p, fsha, mod_p, mod_v in file_entries:
            needs_asm = p.lower().endswith(".s") or p in linkname_set
            needs_unsafe = p in unsafe_set
            if needs_asm or needs_unsafe:
                pin = ctx.audited_go_asm.get((mod_p or "", mod_v or "", p, fsha))
                if not allow_audited or pin is None:
                    return _refuse("ARTIFACT_POLICY_DENIED")
                if needs_unsafe and not pin.get("allows_unsafe", False):
                    return _refuse("ARTIFACT_POLICY_DENIED")
        if inp.get("containment_required") and not inp.get("containment_available"):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        # CRIT-08: Hash sorted (rel_path, file_sha256) pairs for scan_surface_digest!
        surf_payload = "\n".join(f"{p}:{h}" for p, h, _, _ in sorted(file_entries, key=lambda x: (x[0], x[1]))).encode("utf-8")
        scan_digest = hashlib.sha256(surf_payload).hexdigest()
        return _ok({"build_admitted": True, "scan_surface_digest": f"sha256:{scan_digest}"})

    if op == "build_swiftpm":
        # PROFILE-build-swiftpm-v1
        enabled = set(inp.get("enabled_modules", ["core", "build-swiftpm-v1"]))
        if "build-swiftpm-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        if inp.get("platform", "darwin") != "darwin":
            return _refuse("PLATFORM_UNSUPPORTED")
        if inp.get("uses_swiftpm_plugin") or inp.get("allow_network_connections") or (inp.get("posture") == "hardened" and not inp.get("source_signed")):
            return _refuse("ARTIFACT_POLICY_DENIED")
        if not inp.get("containment_available", True):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        return _ok({"build_admitted": True})

    if op == "build_rust":
        # PROFILE-build-rust-v1 (HIGH-06: ban .cargo/config* in source_dir!)
        enabled = set(inp.get("enabled_modules", ["core", "build-rust-v1"]))
        if "build-rust-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        for sf in inp.get("source_files", []):
            low = sf.lower()
            if low == ".cargo/config" or low == ".cargo/config.toml" or low.endswith(("/.cargo/config", "/.cargo/config.toml")):
                return _refuse("TREE_UNSAFE")
        if not inp.get("has_cargo_lock", True):
            return _refuse("MANIFEST_INVALID")
        if inp.get("posture") == "hardened" and not inp.get("source_signed"):
            return _refuse("ARTIFACT_POLICY_DENIED")
        if not inp.get("containment_available", True):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        return _ok({"build_admitted": True})

    if op == "mcp_gate":
        # PROFILE-mcp-v1 (closes G07-C05 & G07-C13)
        enabled = set(inp.get("enabled_modules", ["core", "mcp-v1"]))
        if "mcp-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        action = inp["action"]
        if action == "compute_project_id":
            seed = inp.get("id_seed") or f"{inp['root_path']}\x00{inp['volume_id']}:{inp['file_id']}"
            raw = b"curator-project-id/2\x00" + seed.encode("utf-8")
            return _ok({"project_id": "proj-" + hashlib.sha256(raw).hexdigest()[:32]})
        if inp.get("inline_project_server"):
            return _refuse("OWNERSHIP_CONFLICT")
        if action == "verify_owned_entry":
            if inp.get("observed_entry_digest") != inp.get("recorded_entry_digest"):
                return _refuse("OWNERSHIP_CONFLICT", outputs={"entry_state": "drifted"})
            return _ok({"entry_state": "active"})
        if action == "remove_owned_entry":
            if inp.get("observed_entry_digest") != inp.get("recorded_entry_digest"):
                return _refuse("OWNERSHIP_CONFLICT", outputs={"entry_state": "drifted"})
            return _ok({"entry_state": "removed"})
        if action == "restore_owned_entry":
            if not inp.get("explicit_force_confirmed"):
                return _refuse("INTERACTION_REQUIRED")
            return _ok({"entry_state": "active", "restored": True})
        return _refuse("WIRE_MEMBER")

    if op == "project_context_gate":
        # PROFILE-project-context-v1
        enabled = set(inp.get("enabled_modules", ["core", "project-context-v1"]))
        if "project-context-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        if not inp.get("workspace_trusted", True):
            return _refuse("TRUST_BIND_REQUIRED")
        if inp.get("candidate_digest") and inp["candidate_digest"] != inp.get("approved_digest") and not inp.get("explicit_approve"):
            return _refuse("INTERACTION_REQUIRED")
        return _ok({"composition_mode": inp.get("composition_mode", "strict_additive"), "admitted": True})

    if op == "osc_frame":
        # PROFILE-session-host-v1 (CRIT-07: exact raw OSC 7501/7577 wire grammar + length-prefixed HMAC + monotonic seq!)
        enabled = set(inp.get("enabled_modules", ["core", "session-host-v1"]))
        if "session-host-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        frame = inp["frame"]
        frame_bytes = frame.encode("utf-8")
        if len(frame_bytes) > 4096:
            return _refuse("OSC_FRAME_INVALID")
        kind = inp.get("osc_kind", "7501")
        m = OSC_7501_RE.match(frame) if kind == "7501" else (OSC_7577_RE.match(frame) if kind == "7577" else None)
        if not m:
            return _refuse("OSC_FRAME_INVALID")
        if kind == "7501":
            b64_payload = m.group(1)
            seq_val = None
            mac_hex = None
        else:
            seq_val = int(m.group(1))
            b64_payload = m.group(2)
            mac_hex = m.group(3)

        if any(ch.isspace() for ch in b64_payload):
            return _refuse("OSC_FRAME_INVALID")
        try:
            decoded = base64.b64decode(b64_payload, validate=True)
            text = decoded.decode("utf-8")
        except Exception:
            return _refuse("OSC_FRAME_INVALID")
        if not _check_string_hygiene(text, allow_lf=False):
            return _refuse("OSC_FRAME_INVALID")
        if kind == "7577":
            last_seq = inp.get("last_accepted_seq")
            if last_seq is not None and seq_val is not None and seq_val <= int(last_seq):
                return _refuse("OSC_FRAME_INVALID")
            key = bytes.fromhex(inp["mac_key_hex"])
            sid_b = inp["session_id"].encode("utf-8")
            nonce_b = inp["incarnation_nonce"].encode("utf-8")
            assert seq_val is not None and mac_hex is not None
            mac_input = (
                b"curator-osc-7577/2\x00"
                + struct.pack(">I", len(sid_b)) + sid_b
                + struct.pack(">I", len(nonce_b)) + nonce_b
                + struct.pack(">Q", seq_val)
                + decoded
            )
            expected_mac = hmac.new(key, mac_input, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_mac, mac_hex):
                return _refuse("OSC_FRAME_INVALID")
        return _ok({"osc_kind": kind, "decoded_bytes": len(decoded)})

    if op == "gui_host":
        # PROFILE-gui-host-v1 (as session-host/1 gui_host capability profile, S-04/S-05)
        enabled = set(inp.get("enabled_modules", ["core", "gui-host-v1"]))
        if "gui-host-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        if not inp.get("codesign_valid", True) or not inp.get("asar_valid", True):
            return _refuse("QUALIFICATION_REQUIRED")
        if not inp.get("isolated_instance_ok", True):
            return _refuse("QUALIFICATION_REQUIRED")
        if not inp.get("check_project_ok", True):
            return _refuse("QUALIFICATION_REQUIRED")
        return _ok({"gui_admitted": True})

    if op == "harness_qual":
        # PROFILE-harness-qualification-v1 + D-RESUME (unified QUALIFICATION_REQUIRED, S-03/S-05)
        enabled = set(inp.get("enabled_modules", ["core", "harness-qualification-v1"]))
        if "harness-qualification-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        if not inp.get("qualification_record_present", True):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("live_probe_mismatch"):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("requested_bypass") and not inp.get("bypass_verified"):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("recorded_resume_format") and inp.get("current_resume_format"):
            fmt_same = inp["recorded_resume_format"] == inp["current_resume_format"]
            if not fmt_same and not inp.get("backward_compat_certified"):
                return _refuse("SESSION_GENERATION_MISMATCH")
        return _ok({"qualified": True})

    if op == "attended_ssh":
        # PROFILE-attended-ssh-v1
        enabled = set(inp.get("enabled_modules", ["core", "attended-ssh-v1"]))
        if "attended-ssh-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        if not inp.get("policy_enabled", False):
            return _refuse("POLICY_WIDENING_FORBIDDEN")
        if inp.get("headless", False):
            return _refuse("INTERACTION_REQUIRED")
        if not inp.get("tty_available", True) or not inp.get("builtin_fido_provider", True):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("posture") == "hardened" and not inp.get("variant_qualified", False):
            return _refuse("QUALIFICATION_REQUIRED")
        return _ok({"attended_ssh_admitted": True})

    return _refuse("WIRE_MEMBER")


def run_trust_proof_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function RFC 9162 Merkle inclusion/consistency, Fixed-Depth-256 SMT, Gatekeeper & SealLink Tier verifier."""
    op = inp["op"]

    if op == "merkle_inclusion":
        # CRIT-02: RFC 9162 §2.1.3.2 over unified seallink-log-ckpt-{leaf,node}/1
        leaf_hash = h_tag("seallink-log-ckpt-leaf/1", bytes.fromhex(inp["leaf_payload_hex"]))
        idx = int(inp["leaf_index"])
        tree_size = int(inp["tree_size"])
        if idx < 0 or tree_size <= 0 or idx >= tree_size:
            return _refuse("TICKET_PROOF_INVALID")
        cur = leaf_hash
        fn = idx
        sn = tree_size - 1
        for sib_hex in inp["audit_path"]:
            sib = _decode_hex_exact(sib_hex, 32)
            if sn == 0 or sib is None:
                return _refuse("TICKET_PROOF_INVALID")
            if (fn & 1) == 1 or fn == sn:
                cur = h_tag("seallink-log-ckpt-node/1", sib + cur)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                cur = h_tag("seallink-log-ckpt-node/1", cur + sib)
            fn >>= 1
            sn >>= 1
        if fn != 0 or sn != 0 or cur.hex() != inp["expected_root"]:
            return _refuse("TICKET_PROOF_INVALID")
        return _ok({"verified_root": cur.hex()})

    if op == "merkle_consistency":
        # CRIT-02: RFC 9162 §2.1.4.2 consistency proof over seallink-log-ckpt-{empty,node}/1
        first = int(inp["first_size"])
        second = int(inp["second_size"])
        first_root = _decode_hex_exact(inp.get("first_root"), 32)
        second_root = _decode_hex_exact(inp.get("second_root"), 32)
        raw_proof = inp.get("proof_hashes", inp.get("proof", []))
        proof = [_decode_hex_exact(h, 32) for h in raw_proof]
        if first < 0 or second < first or first_root is None or second_root is None or any(p is None for p in proof):
            return _refuse("TICKET_PROOF_INVALID")
        proof_bytes: list[bytes] = [p for p in proof if p is not None]
        # Empty-log base case (first_size == 0)
        if first == 0:
            empty_root = h_tag("seallink-log-ckpt-empty/1", b"")
            if not proof_bytes and first_root == empty_root and (second > 0 or second_root == empty_root):
                return _ok({"consistent": True})
            return _refuse("TICKET_PROOF_INVALID")
        if first == second:
            if not proof_bytes and first_root == second_root:
                return _ok({"consistent": True})
            if inp.get("witness_signed") and first_root != second_root:
                return _refuse("TRUST_LOG_COMPROMISED", verdict="pending_close" if inp.get("read_only") else "close")
            return _refuse("TICKET_PROOF_INVALID")
        if not proof_bytes:
            return _refuse("TICKET_PROOF_INVALID")
        is_pow2 = (first & (first - 1)) == 0
        nodes = ([first_root] + proof_bytes) if is_pow2 else list(proof_bytes)
        fn = first - 1
        sn = second - 1
        while (fn & 1) == 1:
            fn >>= 1
            sn >>= 1
        fr = nodes[0]
        sr = nodes[0]
        for c in nodes[1:]:
            if sn == 0:
                return _refuse("TICKET_PROOF_INVALID")
            if (fn & 1) == 1 or fn == sn:
                fr = h_tag("seallink-log-ckpt-node/1", c + fr)
                sr = h_tag("seallink-log-ckpt-node/1", c + sr)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                sr = h_tag("seallink-log-ckpt-node/1", sr + c)
            fn >>= 1
            sn >>= 1
        if sn != 0 or fr != first_root or sr != second_root:
            if inp.get("witness_signed"):
                return _refuse("TRUST_LOG_COMPROMISED", verdict="pending_close" if inp.get("read_only") else "close")
            return _refuse("TICKET_PROOF_INVALID")
        return _ok({"consistent": True})

    if op == "smt256_verify":
        # SealLink v1.0.0-draft.23 byte-compatible Fixed-Depth-256 SMT verification (N-B4, CRIT-01):
        # denial_key = (act|rel|cred|target):<hex64>|* ; k = SHA256(UTF8(denial_key))
        # absent: cur = SMT_EMPTY[256] (D[0])
        # included: cur = H_tag("seallink-smt-leaf/1", k || state_record_content_addr_32B)
        denial_key = inp.get("denial_key")
        bitmap_bytes = _decode_hex_exact(inp.get("bitmap_hex"), 32)
        siblings_hex = inp.get("siblings", [])
        if not isinstance(denial_key, str) or not re.fullmatch(r"(act|rel|cred|target):[0-9a-f]{64}\|\*", denial_key) or bitmap_bytes is None:
            return _refuse("TICKET_PROOF_INVALID")
        smt_key = hashlib.sha256(denial_key.encode("utf-8")).digest()
        state = inp.get("state")
        content_addr_hex = inp.get("state_record_content_addr")
        record_kind = inp.get("state_record_kind", "revocation")
        state_seq = inp.get("state_seq")
        if state == "absent":
            if content_addr_hex is not None or state_seq is not None:
                return _refuse("TICKET_PROOF_INVALID")
            cur = SMT_EMPTY[256]
        elif state == "included":
            content_addr = _decode_hex_exact(content_addr_hex, 32)
            min_seq = 2 if record_kind == "reinstatement" else 1
            if (
                content_addr is None
                or record_kind not in ("revocation", "reinstatement")
                or not isinstance(state_seq, int)
                or isinstance(state_seq, bool)
                or state_seq < min_seq
            ):
                return _refuse("TICKET_PROOF_INVALID")
            cur = h_tag("seallink-smt-leaf/1", smt_key + content_addr)
        else:
            return _refuse("TICKET_PROOF_INVALID")

        popcount = sum(b.bit_count() for b in bitmap_bytes)
        if popcount != len(siblings_hex):
            return _refuse("TICKET_PROOF_INVALID")
        sib_idx = 0
        for level in range(255, -1, -1):
            b_bit = (bitmap_bytes[level >> 3] >> (7 - (level & 7))) & 1
            if b_bit == 1:
                sib = _decode_hex_exact(siblings_hex[sib_idx], 32)
                sib_idx += 1
                if sib is None or sib == SMT_EMPTY[level + 1]:
                    # Reject malformed hex, wrong length, OR non-canonical explicit empty sibling!
                    return _refuse("TICKET_PROOF_INVALID")
            else:
                sib = SMT_EMPTY[level + 1]
            k_bit = (smt_key[level >> 3] >> (7 - (level & 7))) & 1
            if k_bit == 0:
                cur = h_tag("seallink-smt-node/1", cur + sib)
            else:
                cur = h_tag("seallink-smt-node/1", sib + cur)
        if cur.hex() != inp.get("expected_denials_root"):
            return _refuse("TICKET_PROOF_INVALID")
        # Ticket denial-set completeness check (must cover target:, rel:, and every act:)
        req_keys = set(inp.get("ticket_required_keys", []))
        prov_keys = set(inp.get("ticket_provided_keys", []))
        if req_keys and not req_keys.issubset(prov_keys):
            return _refuse("TICKET_PROOF_INVALID")
        if state == "included" and record_kind == "revocation":
            verdict = "pending_close" if inp.get("read_only") else "close"
            return _refuse("TRUST_REVOKED_PERMANENT", verdict=verdict)
        return _ok({"denials_root_verified": True, "state": state})

    if op == "gatekeeper_eval":
        if inp.get("verifier_unreachable"):
            return _refuse("TRUST_VERIFICATION_UNAVAILABLE")
        if inp.get("offline_bundle") and not inp.get("bundle_key_pinned"):
            return _refuse("TICKET_PROOF_INVALID")
        # Reject future-dated checkpoints beyond clock_skew_seconds (CR-PLCY-007)
        if inp.get("checkpoint_issued_at") is not None and inp.get("now_utc") is not None:
            skew = int(inp.get("clock_skew_seconds", 300))
            if int(inp["checkpoint_issued_at"]) > int(inp["now_utc"]) + skew:
                return _refuse("TICKET_PROOF_INVALID")
        if inp.get("min_verification_tier") == "tier2_spv" and inp.get("observed_verification_tier") != "tier2_spv":
            return _refuse("ARTIFACT_POLICY_DENIED")
        verdicts = list(inp.get("notary_verdicts", []))
        seen_pass_keys: set[str] = set()
        passes = 0
        for idx_v, v in enumerate(verdicts):
            if isinstance(v, dict):
                vv = v.get("verdict")
                kid = str(v.get("key_id", f"k{idx_v}"))
            else:
                vv = v
                kid = f"pos{idx_v}"
            if vv == "fail":
                return _refuse("ARTIFACT_POLICY_DENIED")
            if vv == "pass" and kid not in seen_pass_keys:
                seen_pass_keys.add(kid)
                passes += 1
        if passes < int(inp.get("quorum", 1)):
            return _refuse("ARTIFACT_POLICY_DENIED")
        return _ok({"passes": passes, "gatekeeper_admitted": True})

    return _refuse("WIRE_MEMBER")


RUNNERS = {
    "wire_validate": run_wire_validate,
    "jcs_canonical": run_jcs_canonical,
    "artifact_target_id": run_artifact_target_id,
    "repo_cache_key": run_repo_cache_key,
    "dir_tree_digest": run_dir_tree_digest,
    "digest_compute": run_digest_compute,
    "v1_translate": run_v1_translate,
    "crypto_policy": run_crypto_policy,
    "http_redirects": run_http_redirects,
    "git_resolve_and_delta": run_git_resolve_and_delta,
    "ownership_and_commands": run_ownership_and_commands,
    "crash_recover": run_crash_recover,
    "verdict_compose": run_verdict_compose,
    "policy_eval": run_policy_eval,
    "provider_gate": run_provider_gate,
    "home_launch_gate": run_home_launch_gate,
    "cli_contract_gate": run_cli_contract_gate,
    "profile_gate": run_profile_gate,
    "trust_proof_gate": run_trust_proof_gate,
}

CORE_STORE_RUNNERS = frozenset({
    "wire_validate",
    "jcs_canonical",
    "artifact_target_id",
    "repo_cache_key",
    "dir_tree_digest",
    "digest_compute",
    "crypto_policy",
    "http_redirects",
    "git_resolve_and_delta",
    "ownership_and_commands",
    "crash_recover",
    "verdict_compose",
    "policy_eval",
})


def _case_matches_class(case: dict[str, Any], target_class: str | None) -> bool:
    if target_class is None:
        return True
    explicit = case.get("conformance_class")
    if target_class == "core-store":
        if explicit is not None:
            return explicit == "core-store"
        return case.get("module") == "core" and case.get("runner") in CORE_STORE_RUNNERS
    if target_class == "core-launch":
        if explicit is not None:
            return explicit in ("core-store", "core-launch")
        return case.get("module") == "core"
    return True


def execute_suites(
    ctx: SpecContext,
    vector_paths: list[Path],
    emit_ndjson: bool = False,
    conformance_class: str | None = None,
) -> int:
    contract_validator = jsonschema.Draft202012Validator(
        ctx.schemas["runner-contract.schema.json"], registry=ctx.schema_registry
    )
    rows: list[tuple[str, str, dict[str, Any]]] = []
    failures = 0

    for vp in sorted(vector_paths):
        doc = load_json(vp)
        errs = list(contract_validator.iter_errors(doc))
        if errs:
            print(f"ERROR: {vp.name} fails runner-contract.schema.json: {errs[0].message}", file=sys.stderr)
            return 1
        suite = doc["suite"]
        for case in doc["cases"]:
            if not _case_matches_class(case, conformance_class):
                continue
            cid = case["case_id"]
            fn = RUNNERS[case["runner"]]
            got = fn(ctx, case["inputs"])
            exp = case["expected"]
            ok = (
                got["verdict"] == exp["verdict"]
                and got["refusal_code"] == exp["refusal_code"]
                and (
                    "outputs" not in exp
                    or all(got.get("outputs", {}).get(k) == v for k, v in exp["outputs"].items())
                )
            )
            if not ok:
                failures += 1
                print(
                    f"FAIL {suite}/{cid}: expected={exp!r} got={got!r}",
                    file=sys.stderr,
                )
            actual_out = got.get("outputs")
            outputs_sha = (
                hashlib.sha256(jcs_encode(actual_out).encode("utf-8")).hexdigest()
                if actual_out
                else None
            )
            ndjson_row = {
                "case_id": cid,
                "module": case["module"],
                "outputs_sha256": outputs_sha,
                "refusal_code": got["refusal_code"],
                "suite": suite,
                "verdict": got["verdict"],
            }
            rows.append((suite, cid, ndjson_row))

    rows.sort(key=lambda r: (r[0], r[1]))
    lines = [jcs_encode(r[2]) for r in rows]
    ndjson_bytes = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
    ndjson_sha = hashlib.sha256(ndjson_bytes).hexdigest()

    if emit_ndjson:
        sys.stdout.write(ndjson_bytes.decode("utf-8"))
    else:
        status = "OK" if failures == 0 else "FAILED"
        cls_tag = f", class={conformance_class}" if conformance_class else ""
        print(
            f"curator_verifier {status}: suites={len(vector_paths)}, cases={len(rows)}{cls_tag}, "
            f"failures={failures}, canonical_ndjson_sha256={ndjson_sha}"
        )
    return 0 if failures == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Pure-Function Reference Verifier")
    parser.add_argument("--emit-ndjson", action="store_true", help="Emit canonical JCS NDJSON stream to stdout")
    parser.add_argument(
        "--class",
        dest="conformance_class",
        choices=("core-store", "core-launch"),
        default=None,
        help="Filter vectors by conformance class for per-class NDJSON parity (CONFORMANCE.md §1, D2-W23)",
    )
    parser.add_argument("suites", nargs="*", help="Optional specific vector JSON files")
    args = parser.parse_args()

    ctx = SpecContext(ROOT)
    if args.suites:
        paths = [Path(s) for s in args.suites]
    else:
        paths = sorted((ROOT / "vectors").glob("*.json"))
    if not paths:
        print("ERROR: no vector suites found under vectors/", file=sys.stderr)
        return 1
    return execute_suites(ctx, paths, emit_ndjson=args.emit_ndjson, conformance_class=args.conformance_class)


if __name__ == "__main__":
    sys.exit(main())
