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
import hashlib
import hmac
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
MAX_INGRESS_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 64

WINDOWS_RESERVED_DEVICES = {
    "con", "prn", "aux", "nul", "conin$", "conout$",
    *(f"com{i}" for i in range(0, 10)),
    *(f"lpt{i}" for i in range(0, 10)),
    "com¹", "com²", "com³", "lpt¹", "lpt²", "lpt³",
}
ILLEGAL_PORTABLE_CHARS = set('\\:*?"<>|\x00')
WINDOWS_EXEC_SUFFIXES = (".exe", ".cmd", ".bat", ".com", ".ps1")
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")
REMOTE_HELPER_RE = re.compile(r"^[A-Za-z0-9+.-]+::")
SCP_LIKE_RE = re.compile(r"^(?:([^/@:\s]+)@)?([^/@:\s]+):(.+)$")
SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
RAW_NUM_TOKEN_RE = re.compile(r'(?:"(?:\\.|[^"\\])*")|(-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)')
MANAGER_NAMESPACE_PREFIXES = ("curator-", "csk-")


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


class SpecContext:
    """Loaded SSOT registries and Draft 2020-12 schema registry."""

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
        self.crypto_doc = load_json(root / "registry" / "crypto-algorithms.json")
        self.crypto_algs = {a["id"]: a for a in self.crypto_doc["algorithms"]}
        self.suite_order = {
            name: idx for idx, name in enumerate(self.crypto_doc["suite_tier_order"])
        }
        self.limits = load_json(root / "registry" / "limits.json")["limits"]
        ig_doc = load_json(root / "registry" / "ignorable-os-files.json")
        self.ignorable_os_files = {f["name"] for f in ig_doc["files"]}
        self.ignorable_os_prefixes = tuple(p["prefix"] for p in ig_doc.get("prefixes", []))
        self.toolchain_floors = {
            f["tool"]: f for f in load_json(root / "registry" / "toolchain-floors.json")["floors"]
        }
        self.env_allowlist = load_json(root / "registry" / "env-allowlist.json")
        self.knobs = {
            tuple(k["address"]): k for k in load_json(root / "registry" / "knobs.json")["knobs"]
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


def h_tag(tag: str, msg: bytes) -> bytes:
    th = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(th + th + msg).digest()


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


def _check_string_hygiene(s: str, *, allow_lf: bool = False) -> bool:
    for ch in s:
        cp = ord(ch)
        if cp < 0x20:
            if allow_lf and cp == 0x0A:
                continue
            return False
        if cp == 0x7F or (0x80 <= cp <= 0x9F):
            return False
        if 0xD800 <= cp <= 0xDFFF:
            return False
        if (0xFDD0 <= cp <= 0xFDEF) or (cp & 0xFFFE) == 0xFFFE:
            return False
    return True


def _check_depth_and_values(val: Any, depth: int, *, key_name: str | None = None) -> str | None:
    if depth > MAX_JSON_DEPTH:
        return "WIRE_SIZE"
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
    elif isinstance(val, float):
        return "WIRE_NUMBER"
    elif isinstance(val, str):
        allow_lf = key_name in {"description", "summary"}
        if not _check_string_hygiene(val, allow_lf=allow_lf):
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

    if len(raw) > MAX_INGRESS_BYTES:
        return _refuse("WIRE_SIZE")
    if raw.startswith(b"\xef\xbb\xbf"):
        return _refuse("WIRE_JSON")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return _refuse("WIRE_JSON")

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

    try:
        obj = json.loads(
            text,
            object_pairs_hook=pairs_hook,
            parse_float=reject_float,
            parse_constant=reject_float,
        )
    except Exception:
        return _refuse("WIRE_JSON")

    if not isinstance(obj, dict):
        return _refuse("WIRE_JSON")
    if dup_found:
        return _refuse("WIRE_DUPLICATE")
    if bad_float or _has_bad_number_tokens(text):
        return _refuse("WIRE_NUMBER")

    err = _check_depth_and_values(obj, 1)
    if err:
        return _refuse(err)

    if inp.get("require_canonical"):
        try:
            canon = jcs_encode(obj).encode("utf-8")
        except ValueError as exc:
            return _refuse(str(exc))
        if canon != raw:
            return _refuse("WIRE_NOT_CANONICAL")

    # Step 6: Legacy v1 machine state detection vs canonical type registry
    if "type" not in obj and isinstance(obj.get("schema_version"), int):
        if inp.get("is_machine_state", True):
            return _refuse("LEGACY_STATE_MIGRATION_REQUIRED")
        return _refuse("WIRE_TYPE")

    obj_type = obj.get("type")
    if not isinstance(obj_type, str) or obj_type not in ctx.object_types:
        return _refuse("WIRE_TYPE")
    if inp.get("expected_type") and obj_type != inp["expected_type"]:
        return _refuse("WIRE_TYPE")

    meta = ctx.object_types[obj_type]
    if len(raw) > meta["max_bytes"]:
        return _refuse("WIRE_SIZE")

    # Step 7: Module gate (document module + module-gated manifest slots)
    enabled = set(inp.get("enabled_modules", ["core"]))
    enabled.add("core")
    if meta["module"] not in enabled:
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
                    mod_map = {"go-v1": "build-go-v1", "swiftpm-v1": "build-swiftpm-v1", "rust-v1": "build-rust-v1"}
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
    if schema_name not in ctx.schemas:
        return _refuse("MODULE_UNSUPPORTED")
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

    # Check KernelFileID 128-bit range (FS-3) anywhere in validated object
    def _check_file_ids(node: Any) -> bool:
        if isinstance(node, dict):
            if "volume_id" in node and "file_id" in node and isinstance(node["volume_id"], str) and isinstance(node["file_id"], str):
                for fld in (node["volume_id"], node["file_id"]):
                    if not fld.isdigit() or (len(fld) > 1 and fld.startswith("0")) or int(fld) > MAX_UINT128:
                        return False
            return all(_check_file_ids(v) for v in node.values())
        if isinstance(node, list):
            return all(_check_file_ids(x) for x in node)
        return True

    if not _check_file_ids(obj):
        return _refuse("WIRE_MEMBER")

    # Signed SealLink payloads forbid null members (SL-WIRE-004..006)
    if obj_type in {"seallink-release/1", "seallink-notary/1", "seallink-log-revocation/1", "seallink-log-reinstatement/1"}:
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
    canonical_pair = jcs_encode({"digest": ai["digest"], "scheme": ai["scheme"]}).encode("utf-8")
    tid = h_tag("seallink-artifact-id/1", canonical_pair).hex()
    return _ok({"target_sha256": tid})


def _validate_endpoint(ctx: SpecContext, ep: str) -> tuple[str | None, str | None]:
    """Closed per-transport endpoint grammar (SPEC-02 CR-MNFT-009, X5/L04/M15).

    Returns (refusal_code, extracted_host).
    """
    if not isinstance(ep, str) or not ep:
        return "SCOPE_SOURCE_INVALID", None
    if len(ep.encode("utf-8")) > ctx.limits["max_endpoint_bytes"]:
        return "SCOPE_SOURCE_INVALID", None
    if REMOTE_HELPER_RE.match(ep):
        return "TRANSPORT_ENDPOINT_DENIED", None
    if ep.startswith("-") or "\\" in ep or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in ep):
        return "SCOPE_SOURCE_INVALID", None

    m_scheme = SCHEME_RE.match(ep)
    if m_scheme:
        scheme = m_scheme.group(1).lower()
        if scheme == "file":
            return "TRANSPORT_ENDPOINT_DENIED", None
        if scheme not in ("https", "http", "ssh"):
            return "TRANSPORT_ENDPOINT_DENIED", None
        rest = ep[len(m_scheme.group(0)):]
        authority = rest.split("/", 1)[0]
        if "%" in authority:
            return "SCOPE_SOURCE_INVALID", None
        if "@" in authority:
            userinfo, hostport = authority.rsplit("@", 1)
            if scheme in ("http", "https"):
                # X5/L04: HTTP(S) forbids ANY userinfo (including bare token@host)
                return "SCOPE_SOURCE_INVALID", None
            # ssh:// admits username, NEVER password
            if ":" in userinfo or not userinfo:
                return "SCOPE_SOURCE_INVALID", None
        else:
            hostport = authority
        if not hostport or ("[" in hostport and not hostport.startswith("[")):
            return "SCOPE_SOURCE_INVALID", None
        host = (urlsplit(ep).hostname or "").lower()
        if not host:
            return "SCOPE_SOURCE_INVALID", None
        return None, host

    # Check scp-like SSH form: [user@]host:path (reject user:pass@ and single-letter host c:...)
    if ":" in ep:
        # Reject opaque scheme: forms like "mailto:a" or "user:pass@host:path"
        before_colon = ep.split(":", 1)[0]
        if "@" in ep and ep.index(":") < ep.index("@"):
            # user:pass@host:path
            return "SCOPE_SOURCE_INVALID", None
        m_scp = SCP_LIKE_RE.match(ep)
        if not m_scp:
            return "SCOPE_SOURCE_INVALID", None
        user, host, path_part = m_scp.group(1), m_scp.group(2), m_scp.group(3)
        if "%" in host or (user and "%" in user):
            return "SCOPE_SOURCE_INVALID", None
        # M15: Single-letter scp host collides with Windows drive letters across all platforms
        if len(host) == 1 and host.isalpha():
            return "SCOPE_SOURCE_INVALID", None
        if not path_part or path_part.startswith("/"):
            # Wait: absolute path in scp like git@host:/org/repo.git is valid if non-empty; just disallow empty
            if not path_part:
                return "SCOPE_SOURCE_INVALID", None
        return None, host.lower()

    return "SCOPE_SOURCE_INVALID", None


def run_repo_cache_key(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    ep = inp["endpoint"]
    err, _ = _validate_endpoint(ctx, ep)
    if err:
        return _refuse(err)
    digest = hashlib.sha256(b"curator-repo-cache-key/2\x00" + ep.encode("utf-8")).hexdigest()
    return _ok({"cache_key": digest})


def _validate_rel_path_segments(path: str) -> str | None:
    if not path or path.startswith("/") or path.endswith("/"):
        return "TREE_UNSAFE"
    if any(ch in ILLEGAL_PORTABLE_CHARS or ord(ch) < 0x20 or (0x7F <= ord(ch) <= 0x9F) for ch in path):
        return "TREE_UNSAFE"
    if len(path.encode("utf-8")) > 512:
        return "RESOURCE_LIMIT_EXCEEDED"
    segs = path.split("/")
    if len(segs) > 32:
        return "RESOURCE_LIMIT_EXCEEDED"
    for seg in segs:
        if not seg or seg in (".", "..", ".git"):
            return "TREE_UNSAFE"
        if seg.endswith(".") or seg.endswith(" "):
            return "TREE_UNSAFE"
        # FS-4: compare stem before first dot with trailing spaces stripped (e.g. "nul .txt")
        stem = seg.split(".", 1)[0].rstrip(" ").lower()
        if stem in WINDOWS_RESERVED_DEVICES:
            return "TREE_UNSAFE"
    return None


def _is_ignorable_os_file(ctx: SpecContext, name: str) -> bool:
    if name in ctx.ignorable_os_files:
        return True
    return any(name.startswith(pref) for pref in ctx.ignorable_os_prefixes)


def run_dir_tree_digest(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    alg = inp.get("alg", "sha256")
    if alg not in ("sha256", "sha512"):
        return _refuse("CRYPTO_ALG_UNSUPPORTED")
    entries = inp["entries"]
    max_files = inp.get("max_tree_files", ctx.limits["max_tree_files"])
    max_file_bytes = inp.get("max_tree_file_bytes", ctx.limits["max_tree_file_bytes"])
    max_total_bytes = inp.get("max_tree_total_bytes", ctx.limits["max_tree_total_bytes"])

    # Pass 1: validate entries, ignore regular OS metadata unless colliding; admit F (file) and D (dir) per X1
    declared_paths = {
        e["path"]
        for e in entries
        if e.get("kind", "file") in ("file", "dir")
        and not _is_ignorable_os_file(ctx, e["path"].rsplit("/", 1)[-1])
    }
    kept: list[tuple[str, str, str, bytes]] = []
    seen_casefold: set[str] = set()
    seen_nfc: set[str] = set()
    dir_prefix_raw_by_cf: dict[str, str] = {}
    dir_prefix_raw_by_nfc: dict[str, str] = {}
    file_keys_cf: set[str] = set()
    total_bytes = 0

    for e in entries:
        kind = e.get("kind", "file")
        path = e["path"]
        name = path.rsplit("/", 1)[-1]
        if kind not in ("file", "dir"):
            return _refuse("TREE_UNSAFE")
        if kind == "file" and e.get("nlink", 1) != 1:
            return _refuse("TREE_UNSAFE")
        if kind == "file" and _is_ignorable_os_file(ctx, name) and path not in declared_paths:
            continue
        if kind == "dir" and _is_ignorable_os_file(ctx, name):
            return _refuse("TREE_UNSAFE")
        perr = _validate_rel_path_segments(path)
        if perr:
            return _refuse(perr)
        nfc = unicodedata.normalize("NFC", path)
        cf = unicodedata.normalize("NFC", nfc.casefold())
        if cf in seen_casefold or nfc in seen_nfc:
            return _refuse("TREE_UNSAFE")
        if kind == "file" and cf in dir_prefix_raw_by_cf:
            return _refuse("TREE_UNSAFE")
        if kind == "dir":
            if cf in file_keys_cf:
                return _refuse("TREE_UNSAFE")
            prev_cf = dir_prefix_raw_by_cf.get(cf)
            if prev_cf is not None and prev_cf != path:
                return _refuse("TREE_UNSAFE")
            prev_nfc = dir_prefix_raw_by_nfc.get(nfc)
            if prev_nfc is not None and prev_nfc != path:
                return _refuse("TREE_UNSAFE")
            dir_prefix_raw_by_cf[cf] = path
            dir_prefix_raw_by_nfc[nfc] = path
        else:
            file_keys_cf.add(cf)
        seen_casefold.add(cf)
        seen_nfc.add(nfc)

        # Check every ancestor directory prefix for case-fold, NFC/NFD, or file-vs-dir collisions (X3/M02)
        segs = path.split("/")
        for depth_i in range(1, len(segs)):
            pref = "/".join(segs[:depth_i])
            p_nfc = unicodedata.normalize("NFC", pref)
            p_cf = unicodedata.normalize("NFC", p_nfc.casefold())
            if p_cf in file_keys_cf:
                return _refuse("TREE_UNSAFE")
            prev_cf = dir_prefix_raw_by_cf.get(p_cf)
            if prev_cf is not None and prev_cf != pref:
                return _refuse("TREE_UNSAFE")
            prev_nfc = dir_prefix_raw_by_nfc.get(p_nfc)
            if prev_nfc is not None and prev_nfc != pref:
                return _refuse("TREE_UNSAFE")
            dir_prefix_raw_by_cf[p_cf] = pref
            dir_prefix_raw_by_nfc[p_nfc] = pref

        if kind == "dir":
            kept.append(("D", path, "0755", b""))
        else:
            content = bytes.fromhex(e["content_hex"]) if "content_hex" in e else e.get("content", "").encode("utf-8")
            if len(content) > max_file_bytes:
                return _refuse("RESOURCE_LIMIT_EXCEEDED")
            total_bytes += len(content)
            if total_bytes > max_total_bytes:
                return _refuse("RESOURCE_LIMIT_EXCEEDED")
            mode = "0755" if e.get("executable") else "0644"
            kept.append(("F", path, mode, content))

    if len(kept) > max_files:
        return _refuse("RESOURCE_LIMIT_EXCEEDED")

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

    if inp.get("simulated_log_compromised"):
        return _refuse("TRUST_LOG_COMPROMISED", verdict="pending_close" if read_only else "close")
    if inp.get("key_invalid"):
        return _refuse("CRYPTO_KEY_INVALID")
    if inp.get("digest_mismatch"):
        return _refuse("CRYPTO_DIGEST_MISMATCH")

    if alg in denied:
        return _refuse("CRYPTO_ALG_DENIED")
    meta = ctx.crypto_algs.get(alg)
    if not meta or meta.get("not_yet_available") or meta.get("status") == "reserved_open":
        return _refuse("CRYPTO_ALG_UNSUPPORTED")
    if meta["module"] not in enabled:
        return _refuse("MODULE_UNSUPPORTED")
    if ctx.suite_order[meta["suite_tier"]] < ctx.suite_order[min_suite]:
        return _refuse("CRYPTO_SUITE_POLICY_DENIED")

    if meta.get("min_client_version"):
        req_tool, req_ver = meta["min_client_version"].split(">=", 1)
        obs_ver = inp.get("client_version")
        if not obs_ver or _parse_ver_tuple(obs_ver) < _parse_ver_tuple(req_ver):
            return _refuse("CRYPTO_SIGNATURE_INVALID")

    warnings = ["CRYPTO_CLASSICAL_LEGACY_WARNING"] if meta["suite_tier"] == "transitional" else []
    return _ok({"alg": alg, "suite_tier": meta["suite_tier"], "warnings": warnings})


def _origin(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    scheme = p.scheme.lower()
    raw_host = p.hostname or ""
    trailing_dot = raw_host.endswith(".")
    core_host = raw_host[:-1] if trailing_dot else raw_host
    try:
        a_label = core_host.encode("idna").decode("ascii").lower() if core_host else ""
    except UnicodeError:
        a_label = core_host.lower()
    host = a_label + ("." if trailing_dot else "")
    port = p.port if p.port is not None else (443 if scheme == "https" else 80)
    return scheme, host, port


def run_http_redirects(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    stall_ms = inp.get("stall_ms", ctx.limits["default_stall_timeout_ms"])
    overall_ms = inp.get("overall_ms", ctx.limits["default_overall_timeout_ms"])
    if stall_ms <= 0 or overall_ms <= 0:
        return _refuse("CONFIG_KNOB_UNKNOWN")

    orig_url = inp["initial_url"]
    orig_origin = _origin(orig_url)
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
        target_origin = _origin(target)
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
        return (maj, mn, pat) < bp[:3]
    if rng.startswith("^"):
        bp = _parse_strict_semver(rng[1:])
        if bp is None:
            return False
        bmaj, bmin, bpat, bpre = bp
        if pre is not None and (bpre is None or (maj, mn, pat) != (bmaj, bmin, bpat)):
            return False
        if bmaj > 0:
            return maj == bmaj and (maj, mn, pat) >= (bmaj, bmin, bpat)
        if bmin > 0:
            # D-08: ^0.1.5 locks 0.1.* (excludes 0.2.0)
            return maj == 0 and mn == bmin and pat >= bpat
        return (maj, mn, pat) == (0, 0, bpat)
    bp = _parse_strict_semver(rng)
    if bp is None:
        return False
    return (maj, mn, pat, pre) == bp


def run_git_resolve_and_delta(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    # Precedence per SPEC-02 CR-MNFT-012:
    # 1. source endpoint grammar / dir syntax & escape -> SCOPE_SOURCE_INVALID / TRANSPORT_ENDPOINT_DENIED
    # 2. endpoint allowlist -> TRANSPORT_ENDPOINT_DENIED
    # 3. tag-to-commit binding -> TRANSPORT_TAG_BINDING_FAILED
    # 4. manifest lstat / semantics (SKILL.md, name cross-check) -> TREE_UNSAFE / MANIFEST_INVALID
    # 5. version resolution -> SCOPE_RESOLUTION_CONFLICT
    url = inp.get("url", "")
    dir_sel = inp.get("dir", "")
    ep_err, host = _validate_endpoint(ctx, url)
    if ep_err:
        return _refuse(ep_err)
    if dir_sel:
        if dir_sel.startswith("/") or ".." in dir_sel.split("/") or "\\" in dir_sel or inp.get("dir_missing_or_symlink"):
            return _refuse("SCOPE_SOURCE_INVALID")
    allowed_hosts = inp.get("allowed_hosts")
    if allowed_hosts is not None:
        if (host or "") not in {h.lower() for h in allowed_hosts}:
            return _refuse("TRANSPORT_ENDPOINT_DENIED")

    if inp.get("missing_system_commands"):
        return _refuse("HOST_PREREQUISITE_MISSING", outputs={"missing_commands": sorted(inp["missing_system_commands"])})
    if inp.get("timeout_kind") == "stall":
        return _refuse("TRANSPORT_TIMEOUT_STALL")
    if inp.get("timeout_kind") == "overall":
        return _refuse("TRANSPORT_TIMEOUT_OVERALL")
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
        matching.sort(key=lambda c: (c[0][0], c[0][1], c[0][2], c[0][3] is None, c[0][3] or ""))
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
            if name in ctx.ignorable_os_files:
                if kind != "file":
                    return _refuse("TREE_UNSAFE")
                if p not in owned:
                    continue
            if p not in owned:
                return _refuse("MARKER_OWNERSHIP_UNPROVEN")
        return _ok({"verified_count": len(owned)})

    if op == "entry_ownership":
        owned_keys = set(inp.get("owned_keys", []))
        existing_keys = set(inp.get("existing_keys", []))
        target_key = inp["write_key"]
        if target_key in existing_keys and target_key not in owned_keys:
            return _refuse("ENTRY_OWNERSHIP_CONFLICT")
        if inp.get("syntax_unpreservable"):
            return _refuse("ENTRY_OWNERSHIP_CONFLICT")
        return _ok({"entry_admitted": target_key})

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
            cmd = _norm_cmd(exp["command"], platform)
            pkg = exp["owner"]
            if cmd in protected or any(cmd.lower().startswith(pref) for pref in MANAGER_NAMESPACE_PREFIXES):
                return _refuse("PROTECTED_CMD_COLLISION")
            if cmd in seen_owners and seen_owners[cmd] != pkg:
                return _refuse("COMMAND_OWNER_CONFLICT")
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
        if sp in ("staged_sealed", "thawed_for_rename"):
            return _ok({"journal_retained": False, "action": "clean_staging"})
        if sp == "renamed_unsealed":
            if inp.get("l3_digest_matches"):
                return _ok({"journal_retained": False, "action": "reseal_and_clean"})
            return _refuse("STORE_INTEGRITY_FAILED", outputs={"journal_retained": False, "action": "quarantine"})
        if sp == "sealed":
            return _ok({"journal_retained": False, "action": "clean_committed"})
        return _refuse("WIRE_MEMBER")

    phase = inp["phase"]
    target_present = inp["target_present"]
    file_id_matches = inp.get("file_id_matches", True)
    preimage_matches = inp.get("preimage_matches", True)
    target_equals_staging = inp.get("target_equals_staging", False)

    # CP-7: Target disappeared / unmounted / substituted -> NEVER auto-drop journal!
    if not target_present or not file_id_matches:
        return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "retain_journal"})

    if phase == "prepared":
        if not preimage_matches:
            return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "operator_inspect"})
        return _ok({"journal_retained": False, "action": "clean_noop"})
    if phase == "staging_written":
        if preimage_matches:
            return _ok({"journal_retained": False, "action": "rollback_staging"})
        return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "operator_inspect"})
    if phase == "preimage_verified":
        if target_equals_staging:
            return _ok({"journal_retained": False, "action": "finalize_committed"})
        if preimage_matches:
            return _ok({"journal_retained": False, "action": "rollback_staging"})
        return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "operator_inspect"})
    if phase == "committed":
        return _ok({"journal_retained": False, "action": "clean_committed"})
    return _refuse("WIRE_MEMBER")


def run_verdict_compose(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Compose Observation + Admission + Mandatory Obligations (SPEC-01 CR-WIRE-008)."""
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
            elif commit_fails:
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
    """Pure-function SPEC-04 configuration, monotone layering, permissions, network, trust & consent evaluator."""
    op = inp["op"]

    if op == "parse_bool":
        parsed = _parse_strict_bool(inp.get("raw"))
        if parsed is None:
            return _refuse("CONFIG_KNOB_UNKNOWN")
        return _ok({"value": parsed})

    if op == "system_policy_layer":
        if inp.get("system_owner_untrusted"):
            return _refuse("CONFIG_SYSTEM_UNTRUSTED")
        if inp.get("forbid_overlays") and inp.get("machine_base_context") is not None:
            return _refuse("CONFIG_KNOB_UNKNOWN")
        posture = inp.get("system_posture", "standard")
        if posture == "hardened" and inp.get("allowed_endpoints") == []:
            return _refuse("ARTIFACT_POLICY_DENIED")

        # Locked knob handling (D-33): CLI widening refuses; stored machine widening overrides with warning
        sys_perm = inp.get("system_permissions_level")
        locked = bool(inp.get("permissions_locked")) or posture == "hardened"
        mach_perm = inp.get("machine_permissions_level")
        cli_perm = inp.get("cli_permissions_level")

        valid_perms = {"bypass", "prompt"}
        for candidate in (sys_perm, mach_perm, cli_perm):
            if candidate is not None and candidate not in valid_perms:
                return _refuse("CONFIG_KNOB_UNKNOWN")

        eff_perm = sys_perm or "prompt"
        origin = "system-locked" if (sys_perm and locked) else ("system" if sys_perm else "builtin")
        overridden_layers: list[str] = []

        if mach_perm is not None:
            if locked and eff_perm == "prompt" and mach_perm == "bypass":
                overridden_layers.append("machine")
            elif not locked:
                eff_perm = mach_perm
                origin = "machine"
        if cli_perm is not None:
            if locked and eff_perm == "prompt" and cli_perm == "bypass":
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            eff_perm = cli_perm
            origin = "cli"

        # Two-axis permissions & launch class (G01-C51, D-34)
        mapping = "qualified" if posture == "hardened" else inp.get("permissions_mapping", "qualified")
        launch_class = inp.get("launch_class", "interactive")
        if eff_perm == "bypass" and (mapping == "qualified" or launch_class == "hosted"):
            if not inp.get("bypass_qualified", False):
                return _refuse("PERMISSION_MAPPING_UNVERIFIED")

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
        return _ok({"consent_verified": True})

    if op == "revocation_rollback":
        persisted_seq = inp["persisted_seq"]
        observed_seq = inp["observed_seq"]
        if observed_seq < persisted_seq:
            return _refuse("REVOCATION_STATE_ROLLBACK")
        if observed_seq == persisted_seq and inp.get("persisted_root") != inp.get("observed_root"):
            verdict = "pending_close" if inp.get("read_only") else "close"
            return _refuse("TRUST_LOG_COMPROMISED", verdict=verdict)
        return _ok({"new_hwm_seq": max(persisted_seq, observed_seq)})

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
        eff = sys_val if sys_val is not None else default_val
        if mach_val is not None:
            if locked and order[mach_val] < order[eff]:
                pass  # overridden to stricter system floor
            elif not locked:
                eff = mach_val
        if cli_val is not None:
            if locked and order[cli_val] < order[eff]:
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            eff = cli_val
        if not inp.get("cross_vendor", True):
            return _ok({"effective_policy": eff, "cross_vendor_admitted": True})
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
            return _refuse("WORKSPACE_IDENTITY_CHANGED")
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
        if inp.get("expected_fencing_token") is not None and inp.get("observed_fencing_token") != inp.get("expected_fencing_token"):
            return _refuse("SESSION_INCARNATION_UNAVAILABLE")
        req_cap = inp.get("required_capability")
        if req_cap and req_cap not in set(inp.get("frozen_capabilities", [])):
            return _refuse("SESSION_CAPABILITY_MISSING")
        if inp.get("operation_tombstoned_or_expired"):
            return _refuse("SESSION_OPERATION_EXPIRED")
        if inp.get("previous_digest") is not None:
            if inp["previous_digest"] != inp.get("request_digest"):
                return _refuse("SESSION_OPERATION_CONFLICT")
            return _ok({"idempotent_replay": True})
        if inp.get("recorded_argv") != inp.get("executed_argv"):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        return _ok({"idempotent_replay": False, "argv_exact": True})

    if op == "env_and_secret_check":
        reserved = set(ctx.env_allowlist["reserved_model_credential_vars"]) | set(
            inp.get("provider_reserved_vars", [])
        )
        suffixes = tuple(ctx.env_allowlist["reserved_model_credential_suffixes"])
        if inp.get("raw_secret_in_carrier"):
            return _refuse("SECRET_CARRIER_FORBIDDEN")
        for var in inp.get("proposed_env_vars", []):
            if var in reserved or any(var.endswith(s) for s in suffixes):
                return _refuse("ENV_RESERVED_NAME")
        return _ok({"env_admitted": True})

    if op == "line_secret_encode":
        # SEC-3: CR, LF, NUL forbidden; encoded line length strictly < max_line_bytes (e.g. 4095 refuses, 4094 admits)
        val = inp["secret_value"]
        max_len = inp.get("max_encoded_line_bytes", 4094)
        if any(ch in val for ch in ("\n", "\r", "\x00")):
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        escaped = val.replace("\\", "\\\\").replace("'", "\\'")
        line = f"add '{escaped}'"
        if len(line.encode("utf-8")) > max_len:
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        return _ok({"encoded_bytes": len(line.encode("utf-8"))})

    if op == "broker_tombstone":
        if inp.get("revocation_tombstone_active"):
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        if inp.get("backing_store_unreadable"):
            return _refuse("CREDENTIAL_CHANNEL_UNAVAILABLE")
        return _ok({"channel_admitted": True})

    if op == "session_converter_gate":
        # 5-of-5 unanimous offline 3-stage boundary: converter never touches source home or target harness_owned_paths[]
        if inp.get("converter_accessed_source_home") or inp.get("converter_wrote_target_home"):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        if inp.get("target_native_session_id_exists"):
            return _refuse("IMPORT_TARGET_COLLISION")
        if inp.get("receipt_digest_mismatch") or inp.get("receipt_missing_core_fields"):
            return _refuse("IMPORT_RECEIPT_INVALID")
        mode = inp.get("publication_mode", "create_only_seed")
        if mode == "official_harness_import" and not inp.get("official_import_supported"):
            return _refuse("SESSION_CAPABILITY_MISSING")
        return _ok({"publication_mode": mode, "import_admitted": True})

    return _refuse("WIRE_MEMBER")


def run_home_launch_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function SPEC-06 home marker, credentials, Gateway Contract A, passthrough, lease & exec gate."""
    op = inp["op"]

    if op == "home_origin_check":
        if inp.get("legacy_v1_marker"):
            return _refuse("LEGACY_STATE_MIGRATION_REQUIRED")
        origin = inp.get("provisioning_origin")
        if not isinstance(origin, dict) or not origin.get("initial_lock_digest"):
            return _refuse("HOME_STALE_REPAIR_REQUIRED")
        if inp.get("observed_credential_domain") and inp["observed_credential_domain"] != origin.get("credential_domain"):
            return _refuse("HOME_STALE_REPAIR_REQUIRED")
        if inp.get("exported_command_missing"):
            return _refuse("HOME_STALE_REPAIR_REQUIRED")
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
            return _refuse("HOME_STALE_REPAIR_REQUIRED")
        return _ok({"domain": inp.get("configured_domain", "none")})

    if op == "gateway_and_passthrough":
        route = inp.get("network_route", "direct")
        if route in ("proxy", "gateway"):
            if inp.get("network_route_unavailable"):
                return _refuse("NETWORK_ROUTE_UNAVAILABLE")
            if not inp.get("route_qualified") or not inp.get("witness_present"):
                return _refuse("NETWORK_ROUTE_UNQUALIFIED")
            req_pairs = set(inp.get("required_env_pairs", []))
            overridden = set(inp.get("caller_override_env", []))
            forbidden = set(inp.get("forbidden_env_vars", []))
            if (req_pairs & overridden) or (forbidden & overridden):
                return _refuse("NETWORK_ROUTE_ENV_OVERRIDDEN")
        if inp.get("hook_setup_invalid"):
            return _refuse("HOOK_SETUP_FAILED")
        if inp.get("exclusive_root_context_requested") and not inp.get("root_context_canary_passed"):
            return _refuse("ROOT_CONTEXT_EXCLUSION_UNQUALIFIED")
        denied_perm = set(inp.get("denied_permission_selectors", []))
        denied_pass = set(inp.get("denied_passthrough_selectors", []))
        for arg in inp.get("passthrough_args", []):
            key = arg.split("=", 1)[0]
            if arg in denied_perm or key in denied_perm:
                return _refuse("PERMISSION_ARG_FORBIDDEN")
            if arg in denied_pass or key in denied_pass:
                return _refuse("PASSTHROUGH_ARG_DENIED")
        return _ok({"route_and_args_admitted": True})

    if op == "lease_and_exec":
        phase = inp.get("existing_lease_phase")
        if phase == "start_requested":
            return _refuse("LEASE_RECONCILE_REQUIRED")
        if inp.get("existing_start_receipt"):
            return _refuse("LAUNCH_DIGEST_MISMATCH")
        if inp.get("session_key_held"):
            return _refuse("SESSION_IDENTITY_HELD")
        if inp.get("workspace_branch_in_use"):
            return _refuse("WORKSPACE_BRANCH_IN_USE")
        if inp.get("workspace_key_collision"):
            return _refuse("WORKSPACE_KEY_COLLISION")
        if inp.get("workspace_identity_changed"):
            return _refuse("WORKSPACE_IDENTITY_CHANGED")
        if inp.get("workspace_claim_held"):
            return _refuse("WORKSPACE_HELD")
        if inp.get("exclusive_home_lease_held") or inp.get("exclusive_claim_conflict"):
            return _refuse("LEASE_CONFLICT")
        if inp.get("liveness") == "unknown":
            return _refuse("SESSION_LIVENESS_UNKNOWN", outputs={"lease_retained": True})
        if inp.get("pinned_generation_revoked"):
            return _refuse("TRUST_REVOKED_PERMANENT", verdict="close")
        resume_policy = inp.get("resume_policy", "rebind_reference")
        if resume_policy == "pinned" and inp.get("worktree_mode") == "in-place" and not inp.get("session_private_projection"):
            return _refuse("SESSION_GENERATION_MISMATCH")
        if inp.get("pinned_generation_missing"):
            return _refuse("SESSION_GENERATION_MISMATCH")
        if (inp.get("resume_system_lock_changed") or inp.get("resume_capability_changed")) and not inp.get("explicit_rebind_generation"):
            return _refuse("SESSION_GENERATION_MISMATCH")
        if inp.get("dependency_pin_changed") or inp.get("plan_digest_mismatch"):
            return _refuse("LAUNCH_DIGEST_MISMATCH")
        if inp.get("update_creates_new_generation_under_live_lease"):
            return _ok({
                "live_session_generation": inp["live_session_generation"],
                "new_generation_published": inp["new_generation"],
                "live_session_mutated": False,
            })
        if inp.get("resume_reference_only_changed"):
            if resume_policy == "pinned" and not inp.get("explicit_rebind_generation"):
                return _refuse("SESSION_GENERATION_MISMATCH")
            return _ok({"rebound_reference": True, "resume_policy": resume_policy})
        return _ok({"transition": "start_requested", "fencing_token": inp.get("fencing_token", 1)})

    if op == "render_root_context":
        modules = inp.get("modules", [])
        for mod in modules:
            if mod.startswith("\ufeff") or "\r\n" in mod or not mod.endswith("\n") or mod.endswith("\n\n"):
                return _refuse("MANIFEST_INVALID")
        rendered = "# Curator Root Context\n\n" + "\n".join(modules)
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
        # SPEC-07 CR-CLI-001/006: reserved tokens, syntax-only path vs alias, unambiguous resume
        reserved_runtimes = {"claude-code", "codex", "gemini", "antigravity", "opencode", "cursor", "aider"}
        reserved_verbs = {"run", "resume", "plan", "exec", "session", "project", "profile", "doctor", "install", "update", "verify", "gc", "trust"}
        uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        action = inp["action"]
        if action == "register_alias":
            alias = inp["alias"]
            if alias in reserved_runtimes or alias in reserved_verbs or uuid_re.match(alias.lower()):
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
                    return _refuse("PROJECT_IDENTITY_CHANGED")
                return _ok({"resolution_kind": "alias", "project_id": tok})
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
    """Pure-function Wave 3 Standard Profile verifier (tool, script, go/swift/rust builds, MCP, project-context, OSC, GUI, qual, attended-SSH)."""
    op = inp["op"]

    if op == "tool_provision":
        # PROFILE-tool-provisioning-v1 (closes G12-C35)
        enabled = set(inp.get("enabled_modules", ["core", "tool-provisioning-v1"]))
        if "tool-provisioning-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        posture = inp.get("posture", "standard")
        builtin_catalog = inp.get("builtin_catalog", "disabled" if posture == "hardened" else "enabled")
        if inp.get("uses_builtin_catalog") and builtin_catalog == "disabled" and not inp.get("explicit_system_catalog_pin"):
            return _refuse("ARTIFACT_POLICY_DENIED")
        if inp.get("expected_digest") and inp.get("observed_digest") and inp["expected_digest"] != inp["observed_digest"]:
            return _refuse("CRYPTO_DIGEST_MISMATCH")
        return _ok({"tool_admitted": True, "builtin_catalog": builtin_catalog})

    if op == "script_worker":
        # PROFILE-script-worker-v1 (CSK-1 Layer 2 + OS containment)
        enabled = set(inp.get("enabled_modules", ["core", "script-worker-v1"]))
        if "script-worker-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        flags = list(inp.get("python_flags", []))
        if not ("-E" in flags and "-s" in flags and "-B" in flags and any(f.startswith("pycache_prefix=") for f in flags)):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        if inp.get("containment_required") and not inp.get("containment_available"):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        return _ok({"script_admitted": True, "isolated_flags": True})

    if op == "build_go":
        # PROFILE-build-go-v1 (closes G12-C01 & G12-C17)
        enabled = set(inp.get("enabled_modules", ["core", "build-go-v1"]))
        if "build-go-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        for rep in inp.get("go_mod_replaces", []):
            if rep.startswith("/") or ".." in rep.split("/"):
                return _refuse("SCOPE_SOURCE_INVALID")
        files = list(inp.get("scan_files", []))
        if "go.mod" not in files:
            return _refuse("MANIFEST_INVALID")
        if any(f.endswith((".c", ".h", ".cc", ".cpp", ".syso")) for f in files) or inp.get("uses_cgo"):
            return _refuse("MANIFEST_INVALID")
        audited_prefixes = ("vendor/golang.org/x/sys/", "vendor/golang.org/x/crypto/")
        allow_audited = bool(inp.get("allow_audited_vendor_asm", True))
        for f in files:
            if f.endswith((".s", ".S")):
                if not (allow_audited and f.startswith(audited_prefixes)):
                    return _refuse("ARTIFACT_POLICY_DENIED")
        if inp.get("containment_required") and not inp.get("containment_available"):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        scan_digest = hashlib.sha256("\n".join(sorted(files)).encode("utf-8")).hexdigest()
        return _ok({"build_admitted": True, "scan_surface_digest": f"sha256:{scan_digest}"})

    if op == "build_swiftpm":
        # PROFILE-build-swiftpm-v1
        enabled = set(inp.get("enabled_modules", ["core", "build-swiftpm-v1"]))
        if "build-swiftpm-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        if inp.get("platform", "darwin") != "darwin":
            return _refuse("PLATFORM_UNSUPPORTED")
        if inp.get("uses_swiftpm_plugin") or (inp.get("posture") == "hardened" and not inp.get("source_signed")):
            return _refuse("ARTIFACT_POLICY_DENIED")
        if not inp.get("containment_available", True):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        return _ok({"build_admitted": True})

    if op == "build_rust":
        # PROFILE-build-rust-v1
        enabled = set(inp.get("enabled_modules", ["core", "build-rust-v1"]))
        if "build-rust-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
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
            raw = (
                b"curator-project-id/2\x00"
                + inp["root_path"].encode("utf-8")
                + b"\x00"
                + f"{inp['volume_id']}:{inp['file_id']}".encode("utf-8")
            )
            return _ok({"project_id": "proj-" + hashlib.sha256(raw).hexdigest()})
        if inp.get("inline_project_server"):
            return _refuse("MCP_OWNERSHIP_DRIFT")
        if action == "verify_owned_entry":
            if inp.get("observed_entry_digest") != inp.get("recorded_entry_digest"):
                return _refuse("MCP_OWNERSHIP_DRIFT", outputs={"entry_state": "drifted"})
            return _ok({"entry_state": "active"})
        if action == "remove_owned_entry":
            if inp.get("observed_entry_digest") != inp.get("recorded_entry_digest"):
                return _refuse("MCP_OWNERSHIP_DRIFT", outputs={"entry_state": "drifted"})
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
        # PROFILE-session-host-v1 (OSC 7501 & OSC 7577)
        enabled = set(inp.get("enabled_modules", ["core", "session-host-v1"]))
        if "session-host-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        frame_bytes = inp["frame"].encode("utf-8")
        if len(frame_bytes) > 4096:
            return _refuse("OSC_FRAME_INVALID")
        b64_payload = inp["payload_b64"]
        if any(ch.isspace() for ch in b64_payload):
            return _refuse("OSC_FRAME_INVALID")
        try:
            decoded = base64.b64decode(b64_payload, validate=True)
            text = decoded.decode("utf-8")
        except Exception:
            return _refuse("OSC_FRAME_INVALID")
        if not _check_string_hygiene(text, allow_lf=False):
            return _refuse("OSC_FRAME_INVALID")
        if inp.get("osc_kind") == "7577":
            key = bytes.fromhex(inp["mac_key_hex"])
            mac_input = (inp["session_id"] + "|" + inp["incarnation_nonce"] + "|").encode("utf-8") + decoded
            expected_mac = hmac.new(key, mac_input, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_mac, inp.get("mac_hex", "")):
                return _refuse("OSC_FRAME_INVALID")
        return _ok({"osc_kind": inp.get("osc_kind", "7501"), "decoded_bytes": len(decoded)})

    if op == "gui_host":
        # PROFILE-gui-host-v1
        enabled = set(inp.get("enabled_modules", ["core", "gui-host-v1"]))
        if "gui-host-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        if not inp.get("codesign_valid", True):
            return _refuse("GUI_HOST_UNQUALIFIED")
        if not inp.get("isolated_instance_ok", True):
            return _refuse("GUI_HOST_UNQUALIFIED")
        if not inp.get("check_project_ok", True):
            return _refuse("GUI_HOST_UNQUALIFIED")
        return _ok({"gui_admitted": True})

    if op == "harness_qual":
        # PROFILE-harness-qualification-v1 + D-RESUME
        enabled = set(inp.get("enabled_modules", ["core", "harness-qualification-v1"]))
        if "harness-qualification-v1" not in enabled:
            return _refuse("MODULE_UNSUPPORTED")
        if not inp.get("qualification_record_present", True):
            return _refuse("HARNESS_UNQUALIFIED")
        if inp.get("live_probe_mismatch"):
            return _refuse("CAPABILITY_DRIFT_DETECTED")
        if inp.get("requested_bypass") and not inp.get("bypass_verified"):
            return _refuse("PERMISSION_MAPPING_UNVERIFIED")
        if inp.get("recorded_semver") and inp.get("current_semver"):
            r_maj, r_min, _ = SpecContext._base_semver(inp["recorded_semver"])
            c_maj, c_min, _ = SpecContext._base_semver(inp["current_semver"])
            fmt_same = inp.get("recorded_resume_format") == inp.get("current_resume_format")
            if ((r_maj, r_min) != (c_maj, c_min) or not fmt_same) and not inp.get("backward_compat_certified"):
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
            return _refuse("ATTENDED_SSH_UNQUALIFIED")
        if inp.get("posture") == "hardened" and not inp.get("variant_qualified", False):
            return _refuse("ATTENDED_SSH_UNQUALIFIED")
        return _ok({"attended_ssh_admitted": True})

    return _refuse("WIRE_MEMBER")


def run_trust_proof_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function RFC 9162 Merkle, Fixed-Depth-256 SMT, Gatekeeper & SealLink Tier verifier."""
    op = inp["op"]

    if op == "merkle_inclusion":
        # RFC 9162 inclusion proof using H_tag("curator-registry-ckpt-leaf/2" / "node/2")
        leaf_hash = h_tag("curator-registry-ckpt-leaf/2", bytes.fromhex(inp["leaf_payload_hex"]))
        idx = int(inp["leaf_index"])
        tree_size = int(inp["tree_size"])
        if tree_size <= 0 or idx >= tree_size:
            return _refuse("TICKET_PROOF_INVALID")
        cur = leaf_hash
        fn = idx
        sn = tree_size - 1
        for sib_hex in inp["audit_path"]:
            sib = bytes.fromhex(sib_hex)
            if (fn & 1) == 1 or fn == sn:
                cur = h_tag("curator-registry-ckpt-node/2", sib + cur)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                cur = h_tag("curator-registry-ckpt-node/2", cur + sib)
            fn >>= 1
            sn >>= 1
        if sn != 0 or cur.hex() != inp["expected_root"]:
            return _refuse("TICKET_PROOF_INVALID")
        return _ok({"verified_root": cur.hex()})

    if op == "smt256_verify":
        # Fixed-Depth-256 SMT verification using seallink-smt-empty/1, leaf/1, node/1
        key_bytes = bytes.fromhex(inp["key_hash"])
        state = inp["state"]
        if state == "absent":
            cur = h_tag("seallink-smt-empty/1", b"")
        else:
            cur = h_tag("seallink-smt-leaf/1", key_bytes + state.encode("utf-8"))
        # Traverse bottom-up over provided depth bits (supports compact test depth or full 256)
        siblings = inp["siblings"]
        depth = len(siblings)
        for level in range(depth - 1, -1, -1):
            byte_i = level // 8
            bit_i = 7 - (level % 8)
            bit = (key_bytes[byte_i] >> bit_i) & 1
            sib = bytes.fromhex(siblings[depth - 1 - level])
            if bit == 0:
                cur = h_tag("seallink-smt-node/1", cur + sib)
            else:
                cur = h_tag("seallink-smt-node/1", sib + cur)
        if cur.hex() != inp["expected_denials_root"]:
            return _refuse("TICKET_PROOF_INVALID")
        if state == "revoked":
            verdict = "pending_close" if inp.get("read_only") else "close"
            return _refuse("TRUST_REVOKED_PERMANENT", verdict=verdict)
        return _ok({"denials_root_verified": True, "state": state})

    if op == "gatekeeper_eval":
        if inp.get("verifier_unreachable"):
            return _refuse("TRUST_VERIFICATION_UNAVAILABLE")
        if inp.get("offline_bundle") and not inp.get("bundle_key_pinned"):
            return _refuse("TICKET_PROOF_INVALID")
        if inp.get("min_verification_tier") == "tier2_spv" and inp.get("observed_verification_tier") != "tier2_spv":
            return _refuse("ARTIFACT_POLICY_DENIED")
        verdicts = list(inp.get("notary_verdicts", []))
        if "fail" in verdicts:
            return _refuse("ARTIFACT_POLICY_DENIED")
        passes = sum(1 for v in verdicts if v == "pass")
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


def execute_suites(ctx: SpecContext, vector_paths: list[Path], emit_ndjson: bool = False) -> int:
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
            ndjson_row = {
                "case_id": cid,
                "module": case["module"],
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
        print(
            f"curator_verifier {status}: suites={len(vector_paths)}, cases={len(rows)}, "
            f"failures={failures}, canonical_ndjson_sha256={ndjson_sha}"
        )
    return 0 if failures == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Pure-Function Reference Verifier")
    parser.add_argument("--emit-ndjson", action="store_true", help="Emit canonical JCS NDJSON stream to stdout")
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
    return execute_suites(ctx, paths, emit_ndjson=args.emit_ndjson)


if __name__ == "__main__":
    sys.exit(main())
