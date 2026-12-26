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
import datetime
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import math
import posixpath
import re
import struct
import sys
import tomllib
from bisect import bisect_right
from functools import cmp_to_key
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import jsonschema
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import curator_pqc as pqc  # noqa: E402
import seallink_v2_adapter as sl  # noqa: E402

MAX_UINT53 = (1 << 53) - 1
MAX_UINT64 = (1 << 64) - 1
MAX_UINT128 = (1 << 128) - 1
MAX_INGRESS_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 64

def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"invalid JSON constant {token}")


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"),
                      object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_non_finite)


# Pinned Unicode 15.1.0 tables (SPEC-01 §3.4.4 — zero runtime standard Unicode tables drift!)
_U151 = load_json(ROOT / "data" / "unicode-15.1-fold.json")
_U151_ASSIGNED_STARTS = [r[0] for r in _U151["assigned_ranges"]]
_U151_ASSIGNED_ENDS = [r[1] for r in _U151["assigned_ranges"]]
_U151_IGNORABLE_STARTS = [r[0] for r in _U151["default_ignorable_ranges"]]
_U151_IGNORABLE_ENDS = [r[1] for r in _U151["default_ignorable_ranges"]]
_U151_CF_STARTS = [r[0] for r in _U151["format_cf_ranges"]]
_U151_CF_ENDS = [r[1] for r in _U151["format_cf_ranges"]]
_U151_LS_STARTS = [r[0] for r in _U151["line_separator_ranges"]]
_U151_LS_ENDS = [r[1] for r in _U151["line_separator_ranges"]]
_U151_NFKC_CHG_STARTS = [r[0] for r in _U151["idna_nfkc_changed_ranges"]]
_U151_NFKC_CHG_ENDS = [r[1] for r in _U151["idna_nfkc_changed_ranges"]]
_U151_COMB_MARK_STARTS = [r[0] for r in _U151["combining_mark_ranges"]]
_U151_COMB_MARK_ENDS = [r[1] for r in _U151["combining_mark_ranges"]]
_U151_CAT_DISALLOWED_STARTS = [r[0] for r in _U151["general_category_disallowed_ranges"]]
_U151_CAT_DISALLOWED_ENDS = [r[1] for r in _U151["general_category_disallowed_ranges"]]
_U151_BIDI_RTL_STARTS = [r[0] for r in _U151["bidi_rtl_ranges"]]
_U151_BIDI_RTL_ENDS = [r[1] for r in _U151["bidi_rtl_ranges"]]
_U151_BIDI_LTR_STARTS = [r[0] for r in _U151["bidi_ltr_ranges"]]
_U151_BIDI_LTR_ENDS = [r[1] for r in _U151["bidi_ltr_ranges"]]
_U151_IDNA_VALID_STARTS = [r[0] for r in _U151["idna_valid_ranges"]]
_U151_IDNA_VALID_ENDS = [r[1] for r in _U151["idna_valid_ranges"]]
_U151_BIDI_CLASS_RANGES: tuple[tuple[str, list[int], list[int]], ...] = tuple(
    (bc, [r[0] for r in ranges], [r[1] for r in ranges])
    for bc, ranges in _U151["bidi_classes"].items()
)
_RFC5893_RTL_ALLOWED = frozenset({"R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"})
_RFC5893_RTL_END = frozenset({"R", "AL", "EN", "AN"})
_RFC5893_LTR_ALLOWED = frozenset({"L", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"})
_RFC5893_LTR_END = frozenset({"L", "EN"})
_U151_FULL_FOLD: dict[int, str] = {
    int(k, 16): "".join(chr(int(cp, 16)) for cp in v)
    for k, v in _U151["full_case_folding"].items()
}
_U151_SIMPLE_UPPER: dict[int, str] = {
    int(k, 16): chr(int(v, 16))
    for k, v in _U151["simple_uppercase"].items()
}
_U151_CCC: dict[int, int] = {int(k, 16): int(v) for k, v in _U151["ccc"].items()}
_U151_CANON_DECOMP: dict[int, tuple[int, ...]] = {
    int(k, 16): tuple(int(x, 16) for x in v)
    for k, v in _U151["canonical_decomp"].items()
}
_U151_CANON_COMP: dict[tuple[int, int], int] = {
    (int(k.split("+", 1)[0], 16), int(k.split("+", 1)[1], 16)): int(v, 16)
    for k, v in _U151["canonical_comp"].items()
}

_HANGUL_SBASE = 0xAC00
_HANGUL_LBASE = 0x1100
_HANGUL_VBASE = 0x1161
_HANGUL_TBASE = 0x11A7
_HANGUL_LCOUNT = 19
_HANGUL_VCOUNT = 21
_HANGUL_TCOUNT = 28
_HANGUL_NCOUNT = _HANGUL_VCOUNT * _HANGUL_TCOUNT
_HANGUL_SCOUNT = _HANGUL_LCOUNT * _HANGUL_NCOUNT


def _in_ranges(cp: int, starts: list[int], ends: list[int]) -> bool:
    idx = bisect_right(starts, cp) - 1
    return idx >= 0 and cp <= ends[idx]


def _u151_is_assigned(cp: int) -> bool:
    return _in_ranges(cp, _U151_ASSIGNED_STARTS, _U151_ASSIGNED_ENDS)


def _u151_is_default_ignorable(cp: int) -> bool:
    return _in_ranges(cp, _U151_IGNORABLE_STARTS, _U151_IGNORABLE_ENDS)


def _u151_is_forbidden_format(cp: int) -> bool:
    return (
        _u151_is_default_ignorable(cp)
        or _in_ranges(cp, _U151_CF_STARTS, _U151_CF_ENDS)
        or _in_ranges(cp, _U151_LS_STARTS, _U151_LS_ENDS)
    )


def _u151_is_nfkc_changed(cp: int) -> bool:
    return _in_ranges(cp, _U151_NFKC_CHG_STARTS, _U151_NFKC_CHG_ENDS)


def _u151_is_combining_mark(cp: int) -> bool:
    return _in_ranges(cp, _U151_COMB_MARK_STARTS, _U151_COMB_MARK_ENDS)


def _u151_is_idna_cat_disallowed(cp: int) -> bool:
    return _in_ranges(cp, _U151_CAT_DISALLOWED_STARTS, _U151_CAT_DISALLOWED_ENDS)


def _u151_is_bidi_rtl(cp: int) -> bool:
    return _in_ranges(cp, _U151_BIDI_RTL_STARTS, _U151_BIDI_RTL_ENDS)


def _u151_is_bidi_ltr(cp: int) -> bool:
    return _in_ranges(cp, _U151_BIDI_LTR_STARTS, _U151_BIDI_LTR_ENDS)


def _u151_is_idna2008_valid(cp: int) -> bool:
    return _in_ranges(cp, _U151_IDNA_VALID_STARTS, _U151_IDNA_VALID_ENDS)


def _u151_bidi_class(cp: int) -> str:
    for bc, starts, ends in _U151_BIDI_CLASS_RANGES:
        if _in_ranges(cp, starts, ends):
            return bc
    return ""


def _u151_full_casefold(s: str) -> str:
    return "".join(_U151_FULL_FOLD.get(ord(ch), ch) for ch in s)


def _u151_simple_upper(s: str) -> str:
    return "".join(_U151_SIMPLE_UPPER.get(ord(ch), ch) for ch in s)


def _ascii_lower(s: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _u151_decomp_cp(cp: int, out: list[int]) -> None:
    if _HANGUL_SBASE <= cp < _HANGUL_SBASE + _HANGUL_SCOUNT:
        s_idx = cp - _HANGUL_SBASE
        out.append(_HANGUL_LBASE + s_idx // _HANGUL_NCOUNT)
        out.append(_HANGUL_VBASE + (s_idx % _HANGUL_NCOUNT) // _HANGUL_TCOUNT)
        t = _HANGUL_TBASE + s_idx % _HANGUL_TCOUNT
        if t != _HANGUL_TBASE:
            out.append(t)
        return
    d = _U151_CANON_DECOMP.get(cp)
    if d is None:
        out.append(cp)
        return
    for x in d:
        _u151_decomp_cp(x, out)


def _u151_nfc(s: str) -> str:
    """Pure pinned Unicode 15.1.0 UAX #15 NFC (zero dependency on runtime standard Unicode tables)."""
    if s.isascii():
        return s
    cps: list[int] = []
    for ch in s:
        _u151_decomp_cp(ord(ch), cps)
    n = len(cps)
    i = 1
    while i < n:
        c_i = _U151_CCC.get(cps[i], 0)
        if c_i != 0:
            j = i
            while j > 0:
                c_prev = _U151_CCC.get(cps[j - 1], 0)
                if c_prev > c_i:
                    cps[j - 1], cps[j] = cps[j], cps[j - 1]
                    j -= 1
                else:
                    break
        i += 1
    out: list[int] = []
    starter_idx = -1
    last_ccc = -1
    for ch in cps:
        c_ch = _U151_CCC.get(ch, 0)
        composed: int | None = None
        if starter_idx >= 0 and (last_ccc < c_ch or last_ccc == 0):
            starter = out[starter_idx]
            if _HANGUL_LBASE <= starter < _HANGUL_LBASE + _HANGUL_LCOUNT and _HANGUL_VBASE <= ch < _HANGUL_VBASE + _HANGUL_VCOUNT:
                composed = _HANGUL_SBASE + ((starter - _HANGUL_LBASE) * _HANGUL_VCOUNT + (ch - _HANGUL_VBASE)) * _HANGUL_TCOUNT
            elif _HANGUL_SBASE <= starter < _HANGUL_SBASE + _HANGUL_SCOUNT and (starter - _HANGUL_SBASE) % _HANGUL_TCOUNT == 0 and _HANGUL_TBASE < ch < _HANGUL_TBASE + _HANGUL_TCOUNT:
                composed = starter + (ch - _HANGUL_TBASE)
            else:
                composed = _U151_CANON_COMP.get((starter, ch))
        if composed is not None:
            out[starter_idx] = composed
        else:
            if c_ch == 0:
                starter_idx = len(out)
                last_ccc = 0
            else:
                last_ccc = c_ch
            out.append(ch)
    return "".join(chr(c) for c in out)


WINDOWS_RESERVED_DEVICES = {
    "con", "prn", "aux", "nul", "conin$", "conout$",
    *(f"com{i}" for i in range(0, 10)),
    *(f"lpt{i}" for i in range(0, 10)),
    "com¹", "com²", "com³", "lpt¹", "lpt²", "lpt³",
}
WINDOWS_RESERVED_DEVICES_UPPER = {w.upper() for w in WINDOWS_RESERVED_DEVICES}
ILLEGAL_PORTABLE_CHARS = set('\\:*?"<>|\x00')
_PROTECTED_COMMANDS_DOC = load_json(ROOT / "data" / "protected-commands.json")
WINDOWS_EXEC_SUFFIXES = tuple(_PROTECTED_COMMANDS_DOC["windows_executable_suffixes"])
WINDOWS_83_RE = re.compile(r"~[0-9]+\Z")
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?\Z")
REMOTE_HELPER_RE = re.compile(r"^[A-Za-z0-9+.-]+::")
SCP_LIKE_RE = re.compile(r"^(?:([^/@:\s]+)@)?(\[[0-9A-Fa-f:]+\]|[^/@:\s]+):(.+)$")
SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
SSH_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
HEX_LABEL_RE = re.compile(r"^0[xX][0-9A-Fa-f]+\Z")
ASCII_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}\Z")
SAFE_ENV_PASSTHROUGH_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}\Z")
SAFE_ENV_INTEGRATION_RE = re.compile(r"^[A-Z][A-Z0-9_*]{0,63}\Z")
SAFE_DISPOSABLE_GLOB_RE = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9._-]*(/(\*([A-Za-z0-9._-]+(\*[A-Za-z0-9._-]+)*\*?)?|[A-Za-z0-9_][A-Za-z0-9._-]*(\*[A-Za-z0-9._-]+)*\*?))*\Z"
)
SSH_PATH_FORBIDDEN_CHARS = set("%~;|`$()?#\"'&<>")
GIT_PATH_FORBIDDEN_CHARS = set("%~;|`$()?#\"'&<>")
MULTILINE_LF_KEYS = frozenset({
    "description", "summary", "content_utf8", "text",
    "remedy", "message", "exact_prompt", "arguments_json",
})
TAB_ALLOWED_KEYS = frozenset({"content_utf8", "text"})
GO_BANNED_EXTS = (
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx",
    ".m", ".mm", ".f", ".for", ".f90", ".swig", ".swigcxx", ".sx", ".syso",
)
GO_REQUIRED_BUILD_ENV = {
    "GOWORK": "off",
    "GOFLAGS": "",
    "GOENV": "off",
    "CGO_ENABLED": "0",
    "GOPROXY": "off",
    "GOSUMDB": "off",
    "GOTOOLCHAIN": "local",
}
GO_HERMETIC_BUILD_ENV_ALLOWLIST = frozenset({
    *GO_REQUIRED_BUILD_ENV.keys(),
    "HOME", "PATH", "TMPDIR", "TEMP", "TMP",
    "GOCACHE", "GOMODCACHE",
    "GOOS", "GOARCH", "GOARM", "GOAMD64", "GO386", "GOMIPS", "GOPPC64", "GORISCV64",
    "LC_ALL", "LANG", "TZ", "SystemRoot", "WINDIR",
})
RUST_HERMETIC_BUILD_ENV_ALLOWLIST = frozenset({
    "CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME",
    "TMPDIR", "TEMP", "TMP",
    "LANG", "LC_ALL", "TZ", "SOURCE_DATE_EPOCH",
})
SWIFTPM_HERMETIC_BUILD_ENV_ALLOWLIST = frozenset({
    "SWIFTPM_CACHE_DIR",
    "TMPDIR", "TEMP", "TMP",
    "LANG", "LC_ALL", "TZ", "SOURCE_DATE_EPOCH",
})
BUILD_DRIVER_MOD_MAP = {
    "go-v1": "build-go-v1",
    "go-repository-v1": "build-go-v1",
    "swiftpm-v1": "build-swiftpm-v1",
    "rust-v1": "build-rust-v1",
}
GO_PACKAGE_TARGET_RE = re.compile(
    r"^(\.|\./[A-Za-z0-9_][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)*(/[A-Za-z0-9_][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)*)*)\Z"
)
SHARED_TMP_PREFIXES = ("/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/dev/shm", "/run/shm")
RAW_NUM_TOKEN_RE = re.compile(r'(?:"(?:\\.|[^"\\])*")|(-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)')
MANAGER_NAMESPACE_PREFIXES = tuple(_PROTECTED_COMMANDS_DOC["reserved_prefixes"])
_ASCII_LOWER_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)
REGISTRY_SIGNING_ROLES = {
    "curator-registry-release/2": "release_issuer",
    "curator-registry-notary/2": "notary",
    "curator-registry-log-revocation/2": "revocation_authority",
    "curator-registry-log-reinstatement/2": "revocation_authority",
}
WRAPPED_REGISTRY_TYPES = frozenset(REGISTRY_SIGNING_ROLES)
PROXY_ENV_LOWER = {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "socks_proxy", "ftp_proxy"}
OSC_7501_RE = re.compile(r"^\x1b\]7501;([^;\x07\x1b]+)(?:\x1b\\|\x07)\Z")
OSC_7577_RE = re.compile(r"^\x1b\]7577;([1-9][0-9]*);([^;\x07\x1b]+);([0-9a-f]{64})(?:\x1b\\|\x07)\Z")


def h_tag(tag: str, msg: bytes) -> bytes:
    th = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(th + th + msg).digest()


def h_tag512(tag: str, msg: bytes) -> bytes:
    th = hashlib.sha512(tag.encode("utf-8")).digest()
    return hashlib.sha512(th + th + msg).digest()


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
        self.commands = {c["verb"]: c for c in load_json(root / "registry/commands.json")["commands"]}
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
        rc_doc = load_json(root / "registry" / "refusal-codes.json")
        self.refusal_codes: dict[str, dict[str, Any]] = {
            c["code"]: c
            for c in rc_doc.get("codes", [])
            if isinstance(c, dict) and isinstance(c.get("code"), str)
        }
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
        self.audited_go_pkgs = {
            (p["module_path"], p["module_version"], p["package_rel_dir"], p["package_tree_sha256"]): p
            for p in asm_doc.get("packages", [])
        }
        self.audited_go_gccgo_dirs = {
            p["package_rel_dir"]
            for p in asm_doc.get("packages", [])
            if p.get("allows_gccgo_c")
        }
        self.provider_roles = {
            r["protocol"]: r for r in load_json(root / "registry" / "provider-roles.json")["roles"]
        }
        rk_doc = load_json(root / "registry" / "resource-kinds.json")
        self.resource_kinds = {
            k["id"]: k for k in rk_doc["kinds"]
        }
        self.closed_skill_package_roots = frozenset(rk_doc.get("closed_skill_package_roots", []))
        self.skill_script_capabilities = set(
            load_json(root / "registry" / "capabilities.json").get("skill_script_capabilities", [])
        )
        self.schemas: dict[str, dict[str, Any]] = {}
        self.schema_registry = Registry()
        self._validators: dict[str, jsonschema.Draft202012Validator] = {}
        for sp in sorted((root / "schemas").glob("*.schema.json")):
            doc = load_json(sp)
            self.schemas[sp.name] = doc
            self.schema_registry = self.schema_registry.with_resource(
                doc["$id"], Resource.from_contents(doc)
            )

    def validator_for(self, key: str, schema: dict[str, Any]) -> jsonschema.Draft202012Validator:
        val = self._validators.get(key)
        if val is None:
            val = jsonschema.Draft202012Validator(schema, registry=self.schema_registry)
            self._validators[key] = val
        return val

    @staticmethod
    def _base_semver(ver: str) -> tuple[int, int, int]:
        core = ver.split("-", 1)[0].split("+", 1)[0]
        parts = core.split(".")
        return int(parts[0]), int(parts[1]), int(parts[2])


def jcs_encode(
    val: Any,
    *,
    allow_signed_int: bool = False,
    allow_lf: bool = False,
    allow_tab: bool = False,
) -> str:
    """Restricted RFC 8785 JCS over ASCII-keyed Curator objects (SPEC-01 CR-WIRE-002)."""
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        lo = -MAX_UINT53 if allow_signed_int else 0
        if val < lo or val > MAX_UINT53:
            raise ValueError("WIRE_NUMBER")
        return str(val)
    if isinstance(val, float):
        raise ValueError("WIRE_NUMBER")
    if isinstance(val, str):
        if not _check_string_hygiene(val, allow_lf=allow_lf, allow_tab=allow_tab):
            raise ValueError("WIRE_STRING")
        return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
    if isinstance(val, list):
        return "[" + ",".join(
            jcs_encode(x, allow_signed_int=allow_signed_int, allow_lf=allow_lf, allow_tab=allow_tab)
            for x in val
        ) + "]"
    if isinstance(val, dict):
        items = []
        for k in sorted(val.keys()):
            if not isinstance(k, str) or not k.isascii() or not _check_string_hygiene(k, allow_lf=False, allow_tab=False):
                raise ValueError("WIRE_STRING")
            items.append(
                jcs_encode(k)
                + ":"
                + jcs_encode(val[k], allow_signed_int=allow_signed_int, allow_lf=allow_lf, allow_tab=allow_tab)
            )
        return "{" + ",".join(items) + "}"
    raise ValueError("WIRE_JSON")


def _es6_format_float(x: float) -> str:
    """RFC 8785 §3.2.2.3 / ECMAScript ES6 Number::toString(x, 10) shortest-round-trip float serialization."""
    if math.isnan(x) or math.isinf(x):
        raise ValueError("WIRE_NUMBER")
    if x == 0.0:
        return "0"
    if x < 0.0:
        return "-" + _es6_format_float(-x)
    # Python repr(float) uses shortest round-trip Ryu/dtoa digits matching ES6 §7.1.12.1
    s = repr(x)
    if "e" in s or "E" in s:
        mant, exp_s = s.lower().split("e", 1)
        exp_val = int(exp_s)
    else:
        mant, exp_val = s, 0
    if "." in mant:
        int_p, frac_p = mant.split(".", 1)
        raw_digits = int_p + frac_p
        n = len(int_p) + exp_val
    else:
        raw_digits = mant
        n = len(mant) + exp_val
    # Strip leading zeros (adjusting n) and trailing zeros
    stripped_l = raw_digits.lstrip("0")
    n -= len(raw_digits) - len(stripped_l)
    digits = stripped_l.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        return digits + ("0" * (n - k))
    if 0 < n < k:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + ("0" * (-n)) + digits
    mant_out = digits[0] if k == 1 else f"{digits[0]}.{digits[1:]}"
    e_out = n - 1
    sign = "+" if e_out > 0 else "-"
    return f"{mant_out}e{sign}{abs(e_out)}"


def _has_surrogate(text: str) -> bool:
    """RFC 8785 and TOML both require Unicode scalar values in keys and values."""
    for ch in text:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            return True
    return False


def _jcs_encode_rfc8785(val: Any) -> str:
    """Full RFC 8785 JCS (ES6 numbers + UTF-16 code-unit key order) for foreign third-party entry_value hashing."""
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        try:
            fval = float(val)
        except OverflowError as exc:
            raise ValueError("WIRE_NUMBER") from exc
        return _es6_format_float(fval)
    if isinstance(val, float):
        return _es6_format_float(val)
    if isinstance(val, str):
        if _has_surrogate(val):
            raise ValueError("WIRE_STRING")
        return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
    if isinstance(val, list):
        return "[" + ",".join(_jcs_encode_rfc8785(x) for x in val) + "]"
    if isinstance(val, dict):
        for k in val.keys():
            if not isinstance(k, str) or _has_surrogate(k):
                raise ValueError("WIRE_STRING")
        items = []
        for k in sorted(val.keys(), key=lambda s: s.encode("utf-16-be")):
            items.append(_jcs_encode_rfc8785(k) + ":" + _jcs_encode_rfc8785(val[k]))
        return "{" + ",".join(items) + "}"
    raise ValueError("WIRE_JSON")


_TOML_INT_RE = re.compile(r"^(?:0|-?[1-9][0-9]*)\Z")
_TOML_DT_RE = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?(Z|[+-][0-9]{2}:[0-9]{2})\Z")
_TOML_LDT_RE = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?\Z")
_TOML_LD_RE = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})\Z")
_TOML_LT_RE = re.compile(r"^([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?\Z")
_TOML_INT64_MIN = -(1 << 63)
_TOML_INT64_MAX = (1 << 63) - 1
_TOML_BARE_TIME_RE = re.compile(r"(?:[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ]|(?<![0-9A-Za-z_]))([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?")
_TOML_BARE_SECONDLESS_TIME_RE = re.compile(
    r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt])?[0-9]{2}:[0-9]{2}(?:[Zz]|[+-][0-9]{2}:[0-9]{2})?\Z"
)
_TOML_BARE_INT_RE = re.compile(r"^[+-]?(?:0|[1-9](?:_?[0-9])*)\Z")
_TOML_BARE_RADIX_INT_RE = re.compile(r"^(?:0x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*|0o[0-7](?:_?[0-7])*|0b[01](?:_?[01])*)\Z")
_TOML_BARE_FLOAT_RE = re.compile(
    r"^[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*(?:[eE][+-]?[0-9](?:_?[0-9])*)?|[eE][+-]?[0-9](?:_?[0-9])*)\Z"
)


def _valid_ymd(y: int, mo: int, d: int) -> bool:
    if not (1 <= y <= 9999) or not (1 <= mo <= 12):
        return False
    days = [0, 31, 29 if (y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return 1 <= d <= days[mo]


def _valid_hms(h: int, mi: int, s: int) -> bool:
    return 0 <= h <= 23 and 0 <= mi <= 59 and 0 <= s <= 59


def _check_toml_frac(frac: str | None) -> str | None:
    if frac is None:
        return None
    if len(frac) > 6:
        return "WIRE_MEMBER"
    if frac.endswith("0"):
        return "WIRE_MEMBER"
    return None


def _validate_toml_ast(node: Any, depth: int = 1) -> str | None:
    """Validate normative SPEC-01 §3.4.3 tagged TOML AST {'toml_type': T, 'value': V} recursively.

    Returns None when valid, or a refusal code ('WIRE_NUMBER' | 'WIRE_STRING' | 'WIRE_MEMBER' | 'WIRE_SIZE').
    """
    if not isinstance(node, dict) or set(node.keys()) != {"toml_type", "value"}:
        return "WIRE_MEMBER"
    t = node["toml_type"]
    v = node["value"]
    if t in ("array", "table") and depth > MAX_JSON_DEPTH:
        return "WIRE_SIZE"
    if t == "string":
        if not isinstance(v, str):
            return "WIRE_MEMBER"
        if _has_surrogate(v):
            return "WIRE_STRING"
        return None
    if t == "bool":
        return None if isinstance(v, bool) else "WIRE_MEMBER"
    if t == "int":
        if not isinstance(v, str) or not v:
            return "WIRE_MEMBER"
        unsigned = v[1:] if v[0] in "+-" else v
        if not unsigned or not unsigned.isascii() or not unsigned.isdigit():
            return "WIRE_MEMBER"
        if len(unsigned) > 20 or not _TOML_INT_RE.match(v):
            return "WIRE_NUMBER"
        iv = int(v)
        if not (_TOML_INT64_MIN <= iv <= _TOML_INT64_MAX):
            return "WIRE_NUMBER"
        return None
    if t == "float":
        if not isinstance(v, str) or not v:
            return "WIRE_MEMBER"
        if v in ("nan", "inf", "-inf"):
            return None
        if v.startswith("+") or v in ("-0", "-0.0") or any(c.isspace() for c in v):
            return "WIRE_NUMBER"
        try:
            fv = float(v)
            return None if _es6_format_float(fv) == v else "WIRE_NUMBER"
        except Exception:
            return "WIRE_NUMBER"
    if t == "datetime":
        if not isinstance(v, str):
            return "WIRE_MEMBER"
        m = _TOML_DT_RE.match(v)
        if not m:
            return "WIRE_MEMBER"
        ferr = _check_toml_frac(m.group(7))
        if ferr:
            return ferr
        y, mo, d, hh, mm, ss = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), int(m.group(6))
        tz = m.group(8)
        if tz in ("+00:00", "-00:00"):
            return "WIRE_MEMBER"  # MUST normalize +00:00 / -00:00 -> Z
        if tz != "Z":
            tzh, tzm = int(tz[1:3]), int(tz[4:6])
            if not (0 <= tzh <= 23 and 0 <= tzm <= 59):
                return "WIRE_MEMBER"
        return None if (_valid_ymd(y, mo, d) and _valid_hms(hh, mm, ss)) else "WIRE_MEMBER"
    if t == "local_datetime":
        if not isinstance(v, str):
            return "WIRE_MEMBER"
        m = _TOML_LDT_RE.match(v)
        if not m:
            return "WIRE_MEMBER"
        ferr = _check_toml_frac(m.group(7))
        if ferr:
            return ferr
        return (
            None
            if (_valid_ymd(int(m.group(1)), int(m.group(2)), int(m.group(3))) and _valid_hms(int(m.group(4)), int(m.group(5)), int(m.group(6))))
            else "WIRE_MEMBER"
        )
    if t == "local_date":
        if not isinstance(v, str):
            return "WIRE_MEMBER"
        m = _TOML_LD_RE.match(v)
        return None if (bool(m) and _valid_ymd(int(m.group(1)), int(m.group(2)), int(m.group(3)))) else "WIRE_MEMBER"
    if t == "local_time":
        if not isinstance(v, str):
            return "WIRE_MEMBER"
        m = _TOML_LT_RE.match(v)
        if not m:
            return "WIRE_MEMBER"
        ferr = _check_toml_frac(m.group(4))
        if ferr:
            return ferr
        return None if _valid_hms(int(m.group(1)), int(m.group(2)), int(m.group(3))) else "WIRE_MEMBER"
    if t == "array":
        if not isinstance(v, list):
            return "WIRE_MEMBER"
        for el in v:
            err = _validate_toml_ast(el, depth + 1)
            if err:
                return err
        return None
    if t == "table":
        if not isinstance(v, dict):
            return "WIRE_MEMBER"
        for k, val in v.items():
            if not isinstance(k, str):
                return "WIRE_MEMBER"
            if _has_surrogate(k):
                return "WIRE_STRING"
            err = _validate_toml_ast(val, depth + 1)
            if err:
                return err
        return None
    return "WIRE_MEMBER"


def _prescan_toml_1_0(raw_toml: str) -> tuple[str | None, str | None]:
    """Strict TOML 1.0.0 lexical pre-scan (DEC-18) returning (stripped_bare_text, refusal_code).

    Rejects lone Unicode surrogates across the entire raw text (including comments -> WIRE_STRING),
    enforces MAX_JSON_DEPTH nesting depth (-> WIRE_SIZE), and rejects ALL 5 TOML 1.1.0 extensions
    deterministically with WIRE_MEMBER across Python 3.11-3.15:
      1. \\e escape sequences in basic / multiline-basic strings or quoted keys
      2. \\xHH escape sequences in basic / multiline-basic strings or quoted keys
      3. Trailing commas in inline tables ({ a = 1, })
      4. Newlines or # comments directly inside inline tables (permitting newlines inside nested multiline strings or arrays)
      5. Secondless HH:MM local times / datetimes (checked on bare value tokens in _parse_raw_toml_to_ast)
    """
    if _has_surrogate(raw_toml):
        return None, "WIRE_STRING"
    out: list[str] = []
    stack: list[tuple[str, int]] = []  # ('[' for array, '{' for inline table, added_depth)
    stack_depth = 0
    header_depth = 0
    in_value = False
    in_header = False
    at_line_start = True
    key_dots = 0
    i = 0
    n = len(raw_toml)

    def _scan_basic_str(*, multiline: bool) -> str | None:
        nonlocal i
        i += 3 if multiline else 1
        while i < n:
            c = raw_toml[i]
            if c == "\\":
                if i + 1 >= n:
                    return "WIRE_MEMBER"
                nxt = raw_toml[i + 1]
                if nxt in ("e", "x"):
                    return "WIRE_MEMBER"  # Reject TOML 1.1 \e and \xHH escapes
                if nxt in ('"', "\\", "b", "f", "n", "r", "t"):
                    i += 2
                    continue
                if nxt in ("u", "U"):
                    hex_len = 4 if nxt == "u" else 8
                    hex_part = raw_toml[i + 2 : i + 2 + hex_len]
                    if len(hex_part) != hex_len or not all(ch in "0123456789abcdefABCDEF" for ch in hex_part):
                        return "WIRE_MEMBER"
                    cp = int(hex_part, 16)
                    if 0xD800 <= cp <= 0xDFFF:
                        return "WIRE_STRING"
                    if cp > 0x10FFFF:
                        return "WIRE_MEMBER"
                    i += 2 + hex_len
                    continue
                if multiline and nxt in (" ", "\t", "\r", "\n"):
                    j = i + 1
                    while j < n and raw_toml[j] in (" ", "\t"):
                        j += 1
                    if j < n and raw_toml[j] in ("\r", "\n"):
                        while j < n and raw_toml[j] in (" ", "\t", "\r", "\n"):
                            j += 1
                        i = j
                        continue
                    return "WIRE_MEMBER"
                return "WIRE_MEMBER"
            if multiline:
                if raw_toml[i : i + 3] == '"""':
                    i += 3
                    extra_q = 0
                    while i < n and raw_toml[i] == '"' and extra_q < 2:
                        i += 1
                        extra_q += 1
                    return None
            else:
                if c in ("\n", "\r"):
                    return "WIRE_MEMBER"
                if c == '"':
                    i += 1
                    return None
            i += 1
        return "WIRE_MEMBER"

    def _scan_literal_str(*, multiline: bool) -> str | None:
        nonlocal i
        i += 3 if multiline else 1
        while i < n:
            if multiline:
                if raw_toml[i : i + 3] == "'''":
                    i += 3
                    extra_q = 0
                    while i < n and raw_toml[i] == "'" and extra_q < 2:
                        i += 1
                        extra_q += 1
                    return None
            else:
                if raw_toml[i] in ("\n", "\r"):
                    return "WIRE_MEMBER"
                if raw_toml[i] == "'":
                    i += 1
                    return None
            i += 1
        return "WIRE_MEMBER"

    while i < n:
        ch = raw_toml[i]
        if ch == "#":
            if stack and stack[-1][0] == "{":
                return None, "WIRE_MEMBER"  # Reject TOML 1.1 comment inside inline table
            i += 1
            while i < n and raw_toml[i] != "\n":
                i += 1
            out.append(" ")
            continue
        if raw_toml[i : i + 3] == '"""':
            err = _scan_basic_str(multiline=True)
            if err:
                return None, err
            out.append(" ")
            at_line_start = False
            continue
        if raw_toml[i : i + 3] == "'''":
            err = _scan_literal_str(multiline=True)
            if err:
                return None, err
            out.append(" ")
            at_line_start = False
            continue
        if ch == '"':
            err = _scan_basic_str(multiline=False)
            if err:
                return None, err
            out.append(" ")
            at_line_start = False
            continue
        if ch == "'":
            err = _scan_literal_str(multiline=False)
            if err:
                return None, err
            out.append(" ")
            at_line_start = False
            continue
        if ch in ("\n", "\r"):
            if stack and stack[-1][0] == "{":
                return None, "WIRE_MEMBER"  # Reject TOML 1.1 multiline inline table
            if not stack:
                in_value = False
                in_header = False
                at_line_start = True
                key_dots = 0
            out.append(ch)
            i += 1
            continue
        if ch in (" ", "\t"):
            out.append(ch)
            i += 1
            continue
        if not stack and at_line_start and ch == "[":
            in_header = True
            at_line_start = False
            key_dots = 0
            if raw_toml[i : i + 2] == "[[":
                header_depth = 2
                out.append("[[")
                i += 2
            else:
                header_depth = 1
                out.append("[")
                i += 1
            continue
        at_line_start = False
        if in_header and ch == ".":
            header_depth += 1
            if header_depth >= MAX_JSON_DEPTH:
                return None, "WIRE_SIZE"
            out.append(ch)
            i += 1
            continue
        if in_header:
            out.append(ch)
            i += 1
            continue
        if not in_value and ch == ".":
            key_dots += 1
            if header_depth + stack_depth + key_dots >= MAX_JSON_DEPTH:
                return None, "WIRE_SIZE"
            out.append(ch)
            i += 1
            continue
        if ch == "," and stack and stack[-1][0] == "{":
            j = i + 1
            while j < n and raw_toml[j] in (" ", "\t"):
                j += 1
            if j < n and raw_toml[j] == "}":
                return None, "WIRE_MEMBER"  # Reject TOML 1.1 trailing comma in inline table (incl. after nested [] or {})
            in_value = False
            key_dots = 0
            out.append(ch)
            i += 1
            continue
        if not in_value:
            if ch == "=":
                in_value = True
            elif stack and stack[-1][0] == "{" and ch == "}":
                _, popped_d = stack.pop()
                stack_depth -= popped_d
                in_value = bool(stack and stack[-1][0] == "[")
                key_dots = 0
            out.append(ch)
            i += 1
            continue
        # In value mode
        if ch == "{":
            add_d = key_dots + 1
            if header_depth + stack_depth + add_d >= MAX_JSON_DEPTH:
                return None, "WIRE_SIZE"
            stack.append(("{", add_d))
            stack_depth += add_d
            in_value = False
            key_dots = 0
            j = i + 1
            while j < n and raw_toml[j] in (" ", "\t"):
                j += 1
            if j < n and raw_toml[j] == ",":
                return None, "WIRE_MEMBER"
            out.append(ch)
            i += 1
            continue
        if ch == "[":
            add_d = key_dots + 1
            if header_depth + stack_depth + add_d >= MAX_JSON_DEPTH:
                return None, "WIRE_SIZE"
            stack.append(("[", add_d))
            stack_depth += add_d
            in_value = True
            key_dots = 0
            out.append(ch)
            i += 1
            continue
        if ch == "}":
            if stack and stack[-1][0] == "{":
                _, popped_d = stack.pop()
                stack_depth -= popped_d
                in_value = bool(stack and stack[-1][0] == "[")
            key_dots = 0
            out.append(ch)
            i += 1
            continue
        if ch == "]":
            if stack and stack[-1][0] == "[":
                _, popped_d = stack.pop()
                stack_depth -= popped_d
                in_value = bool(stack and stack[-1][0] == "[")
            key_dots = 0
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), None


def _py_toml_to_ast(val: Any, depth: int = 1) -> tuple[dict[str, Any] | None, str | None]:
    """Convert tomllib results. Native date and datetime already guarantee years 1..9999."""
    if isinstance(val, (list, dict)) and depth > MAX_JSON_DEPTH:
        return None, "WIRE_SIZE"
    if isinstance(val, bool):
        return {"toml_type": "bool", "value": val}, None
    if isinstance(val, int):
        if not (_TOML_INT64_MIN <= val <= _TOML_INT64_MAX):
            return None, "WIRE_NUMBER"
        return {"toml_type": "int", "value": str(val)}, None
    if isinstance(val, float):
        if math.isnan(val):
            return {"toml_type": "float", "value": "nan"}, None
        if math.isinf(val):
            return {"toml_type": "float", "value": "inf" if val > 0 else "-inf"}, None
        return {"toml_type": "float", "value": _es6_format_float(val)}, None
    if isinstance(val, str):
        if _has_surrogate(val):
            return None, "WIRE_STRING"
        return {"toml_type": "string", "value": val}, None
    if isinstance(val, datetime.datetime):
        base = f"{val.year:04d}-{val.month:02d}-{val.day:02d}T{val.hour:02d}:{val.minute:02d}:{val.second:02d}"
        if val.microsecond:
            base += "." + f"{val.microsecond:06d}".rstrip("0")
        if val.tzinfo is not None:
            off = val.utcoffset()
            if off is None:
                return None, "WIRE_MEMBER"
            tot = int(off.total_seconds())
            if tot == 0:
                tz_str = "Z"
            else:
                sign = "+" if tot > 0 else "-"
                ab = abs(tot)
                hh, rem = divmod(ab, 3600)
                mm = rem // 60
                tz_str = f"{sign}{hh:02d}:{mm:02d}"
            return {"toml_type": "datetime", "value": base + tz_str}, None
        return {"toml_type": "local_datetime", "value": base}, None
    if isinstance(val, datetime.date):
        return {"toml_type": "local_date", "value": f"{val.year:04d}-{val.month:02d}-{val.day:02d}"}, None
    if isinstance(val, datetime.time):
        base = f"{val.hour:02d}:{val.minute:02d}:{val.second:02d}"
        if val.microsecond:
            base += "." + f"{val.microsecond:06d}".rstrip("0")
        return {"toml_type": "local_time", "value": base}, None
    if isinstance(val, list):
        arr: list[dict[str, Any]] = []
        for el in val:
            sub, err = _py_toml_to_ast(el, depth + 1)
            if err or sub is None:
                return None, err or "WIRE_MEMBER"
            arr.append(sub)
        return {"toml_type": "array", "value": arr}, None
    if isinstance(val, dict):
        tbl: dict[str, Any] = {}
        for k, v in val.items():
            if not isinstance(k, str) or _has_surrogate(k):
                return None, "WIRE_STRING"
            sub, err = _py_toml_to_ast(v, depth + 1)
            if err or sub is None:
                return None, err or "WIRE_MEMBER"
            tbl[k] = sub
        return {"toml_type": "table", "value": tbl}, None
    return None, "WIRE_MEMBER"


def _iter_toml_bare_value_tokens(bare: str) -> list[str]:
    """Yield bare non-string/non-comment tokens in TOML value positions (skipping table headers and keys)."""
    tokens: list[str] = []
    stack: list[str] = []  # '[' for array, '{' for inline table
    in_value = False
    at_line_start = True
    i = 0
    n = len(bare)
    while i < n:
        ch = bare[i]
        if ch in ("\n", "\r"):
            if not stack:
                in_value = False
                at_line_start = True
            i += 1
            continue
        if ch in (" ", "\t"):
            i += 1
            continue
        if not stack and at_line_start and ch == "[":
            # Table header [a.b] or [[a.b]]: skip to end of line
            while i < n and bare[i] != "\n":
                i += 1
            continue
        at_line_start = False
        if not in_value:
            if ch == "=":
                in_value = True
            elif stack and stack[-1] == "{" and ch == "}":
                stack.pop()
                in_value = bool(stack and stack[-1] == "[")
            i += 1
            continue
        # In value mode
        if ch == "[":
            stack.append("[")
            in_value = True
            i += 1
            continue
        if ch == "{":
            stack.append("{")
            in_value = False
            i += 1
            continue
        if ch == "]":
            if stack and stack[-1] == "[":
                stack.pop()
                in_value = bool(stack and stack[-1] == "[")
            i += 1
            continue
        if ch == "}":
            if stack and stack[-1] == "{":
                stack.pop()
                in_value = bool(stack and stack[-1] == "[")
            i += 1
            continue
        if ch == ",":
            if stack and stack[-1] == "{":
                in_value = False
            i += 1
            continue
        # Collect bare value token
        j = i
        while j < n and bare[j] not in " \t\r\n,[]{}":
            j += 1
        tokens.append(bare[i:j])
        i = max(j, i + 1)
    return tokens


def _parse_raw_toml_to_ast(raw_toml: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Parse raw TOML 1.0.0 text into canonical tagged TOML AST (SPEC-01 §3.4.3, DEC-18).

    Pre-inspects raw text and non-string/non-comment value tokens BEFORE stdlib parsing to refuse:
    - All 5 TOML 1.1.0 extensions (secondless HH:MM time/datetime, \\e, \\xHH, inline-table trailing comma, multiline/comment inline tables) -> WIRE_MEMBER
    - > 20-digit / int64-overflow integers and binary64 float-literal overflow (1e400) -> WIRE_NUMBER
    - :60 leap seconds and > 6 fractional second digits -> WIRE_MEMBER
    Normalizes -0.0 -> "0", lowercase t/space/z -> T/Z, +00:00/-00:00 -> "Z", and strips trailing fractional zeros.
    """
    if not isinstance(raw_toml, str):
        return None, "WIRE_MEMBER"
    bare, scan_err = _prescan_toml_1_0(raw_toml)
    if scan_err is not None or bare is None:
        return None, scan_err or "WIRE_MEMBER"
    val_tokens = _iter_toml_bare_value_tokens(bare)
    for tok in val_tokens:
        if _TOML_BARE_SECONDLESS_TIME_RE.match(tok):
            return None, "WIRE_MEMBER"  # Reject TOML 1.1 secondless HH:MM local time / datetime
        for m in _TOML_BARE_TIME_RE.finditer(tok):
            if m.group(3) == "60":
                return None, "WIRE_MEMBER"
            if m.group(4) is not None and len(m.group(4)) > 6:
                return None, "WIRE_MEMBER"
        if _TOML_BARE_INT_RE.match(tok):
            digits = tok.lstrip("+-").replace("_", "").lstrip("0")
            if len(digits) > 20:
                return None, "WIRE_NUMBER"
        elif _TOML_BARE_RADIX_INT_RE.match(tok):
            pref = tok[:2]
            body = tok[2:].replace("_", "").lstrip("0")
            lim = 16 if pref == "0x" else (22 if pref == "0o" else 64)
            if len(body) > lim:
                return None, "WIRE_NUMBER"
    try:
        parsed = tomllib.loads(raw_toml)
    except tomllib.TOMLDecodeError:
        return None, "WIRE_MEMBER"
    except ValueError:
        return None, "WIRE_NUMBER"
    # Map finite-syntax binary64 float-literal overflow (e.g. 1e400, -1e400) to WIRE_NUMBER
    # while preserving explicit TOML special floats (inf, +inf, -inf, nan, +nan, -nan).
    for tok in val_tokens:
        if _TOML_BARE_FLOAT_RE.match(tok):
            try:
                fv = float(tok.replace("_", ""))
            except ValueError:
                return None, "WIRE_NUMBER"
            if math.isinf(fv):
                return None, "WIRE_NUMBER"
    return _py_toml_to_ast(parsed)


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


def _lexical_prepass(data: bytes | str) -> str | None:
    """Enforce nesting depth <= MAX_JSON_DEPTH at byte level before BOM/UTF-8/DOM parse (SPEC-01 §5 Step 1)."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    depth = 0
    in_str = False
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if in_str:
            if b == 0x5C:
                i += 2
                continue
            if b == 0x22:
                in_str = False
        else:
            if b == 0x22:
                in_str = True
            elif b in (0x7B, 0x5B):
                depth += 1
                if depth > MAX_JSON_DEPTH:
                    return "WIRE_SIZE"
            elif b in (0x7D, 0x5D):
                depth = max(0, depth - 1)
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
    """Decode strict lowercase ASCII hex of exact byte length `nbytes`, else None."""
    return pqc.hex_decode_strict(val, nbytes) if nbytes > 0 else None


def _parse_strict_json(
    raw: bytes | str,
    *,
    forbid_null: bool = False,
    forbid_lf_tab: bool = False,
    allow_negative: bool = False,
    max_bytes: int = MAX_INGRESS_BYTES,
) -> tuple[dict[str, Any] | None, str | None]:
    """SPEC-01 Steps 1-4 (+ optional zero-null / zero-LF-TAB) strict JSON object parser."""
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(raw_bytes) > max_bytes:
        return (None, "WIRE_SIZE")
    # Step 1: byte-level lexical nesting depth BEFORE Step 2 BOM / UTF-8 decode!
    lex_err = _lexical_prepass(raw_bytes)
    if lex_err:
        return (None, lex_err)
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return (None, "WIRE_JSON")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return (None, "WIRE_JSON")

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
    bad_int = False

    def reject_float(s: str) -> float:
        nonlocal bad_float
        bad_float = True
        return float(s)

    def bounded_int(s: str) -> int:
        nonlocal bad_int
        unsigned = s[1:] if s.startswith("-") else s
        # Every valid Uint53 fits 16 digits. Avoid integer conversion for any
        # longer token (including over-20-digit input) while preserving Step 3.
        if len(unsigned) > len(str(MAX_UINT53)):
            bad_int = True
            return 0
        return int(s)

    def reject_constant(s: str) -> Any:
        raise ValueError(f"non-RFC8259 JSON constant: {s}")

    try:
        obj = json.loads(
            text,
            object_pairs_hook=pairs_hook,
            parse_float=reject_float,
            parse_int=bounded_int,
            parse_constant=reject_constant,
        )
    except Exception:
        return (None, "WIRE_JSON")
    if not isinstance(obj, dict):
        return (None, "WIRE_JSON")
    if _has_lone_surrogate_escape(text):
        return (None, "WIRE_STRING")
    if dup_found:
        return (None, "WIRE_DUPLICATE")
    if bad_float or bad_int or _has_bad_number_tokens(text, allow_negative=allow_negative):
        return (None, "WIRE_NUMBER")
    err = _check_depth_and_values(obj, 1, allow_negative=allow_negative, allow_lf_tab=not forbid_lf_tab)
    if err:
        return (None, err)
    if forbid_null:
        error = _signed_null_error(obj)
        if error:
            return None, error
    return obj, None


def _signed_null_error(obj: Any) -> str | None:
    """The signed-record zero-null check also applies to untyped extensions."""
    if obj is None:
        return "WIRE_MEMBER"
    if isinstance(obj, (dict, list)):
        for item in obj.values() if isinstance(obj, dict) else obj:
            err = _signed_null_error(item)
            if err:
                return err
    return None


def _check_depth_and_values(
    val: Any,
    depth: int = 1,
    *,
    allow_negative: bool = True,
    allow_lf_tab: bool = True,
) -> str | None:
    """Step 4 deterministic depth (WIRE_SIZE) -> number (WIRE_NUMBER) -> key/string hygiene (WIRE_STRING) check (SPEC-01 §3.2.4-5)."""
    def _walk_depth(node: Any, d: int) -> str | None:
        if isinstance(node, dict):
            if d > MAX_JSON_DEPTH:
                return "WIRE_SIZE"
            for v in node.values():
                err = _walk_depth(v, d + 1)
                if err:
                    return err
        elif isinstance(node, list):
            if d > MAX_JSON_DEPTH:
                return "WIRE_SIZE"
            for item in node:
                err = _walk_depth(item, d + 1)
                if err:
                    return err
        return None

    def _walk_numbers(node: Any) -> str | None:
        if isinstance(node, dict):
            for v in node.values():
                err = _walk_numbers(v)
                if err:
                    return err
        elif isinstance(node, list):
            for item in node:
                err = _walk_numbers(item)
                if err:
                    return err
        elif isinstance(node, bool) or node is None:
            return None
        elif isinstance(node, int):
            lo = -MAX_UINT53 if allow_negative else 0
            if node < lo or node > MAX_UINT53:
                return "WIRE_NUMBER"
        elif isinstance(node, float):
            return "WIRE_NUMBER"
        return None

    def _walk_strings(node: Any) -> str | None:
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str) or not _check_string_hygiene(k, allow_lf=False, allow_tab=False) or not k.isascii():
                    return "WIRE_STRING"
                err = _walk_strings(v)
                if err:
                    return err
        elif isinstance(node, list):
            for item in node:
                err = _walk_strings(item)
                if err:
                    return err
        elif isinstance(node, str):
            if not _check_string_hygiene(node, allow_lf=allow_lf_tab, allow_tab=allow_lf_tab):
                return "WIRE_STRING"
        return None

    return _walk_depth(val, depth) or _walk_numbers(val) or _walk_strings(val)


def _has_bad_number_tokens(raw_text: str, *, allow_negative: bool = True) -> bool:
    for m in RAW_NUM_TOKEN_RE.finditer(raw_text):
        tok = m.group(1)
        if tok is None:
            continue
        if "." in tok or "e" in tok or "E" in tok:
            return True
        if tok == "-0":
            return True
        if tok.startswith("-") and not allow_negative:
            return True
        unsigned = tok[1:] if tok.startswith("-") else tok
        if len(unsigned) > 1 and unsigned.startswith("0"):
            return True
    return False


def _extract_object_type(obj: dict[str, Any]) -> tuple[str | None, bool]:
    """Return (obj_type, is_wrapped_registry). Supports strictly the 4 wrapped Curator registry {payload, signatures} types."""
    t = obj.get("type")
    if isinstance(t, str):
        return t, False
    if "type" not in obj and isinstance(obj.get("payload"), dict) and isinstance(obj.get("signatures"), dict):
        pt = obj["payload"].get("type")
        if isinstance(pt, str) and pt in WRAPPED_REGISTRY_TYPES:
            return pt, True
    return None, False


def _module_closure_satisfied(ctx: SpecContext, mod_id: str, enabled: set[str]) -> bool:
    """Verify mod_id AND every transitive module in registry/modules.json#requires[] is enabled."""
    if mod_id not in enabled:
        return False
    stack = [mod_id]
    seen: set[str] = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        mmeta = ctx.modules.get(cur)
        if not mmeta:
            return False
        for req in mmeta.get("requires", []):
            if req not in enabled:
                return False
            stack.append(req)
    return True


def _operation_modules_satisfied(ctx: SpecContext, role: dict, op: str, payload: dict,
                                 enabled: set[str]) -> bool:
    """Match only the selected operation and its request discriminators."""
    for rule in role["operation_kind_requires"]:
        if rule["op"] != op:
            continue
        if "broker_kind" in rule and rule["broker_kind"] != payload.get("broker_kind"):
            continue
        if "evidence_mode" in rule and rule["evidence_mode"] != payload.get("evidence_mode"):
            continue
        if "member_present" in rule and rule["member_present"] not in payload:
            continue
        if any(not _module_closure_satisfied(ctx, mid, enabled) for mid in rule["requires_modules"]):
            return False
    return True


SEMVER_MAX_LEN = 256
_SEMVER_U64_MAX_STR = str(MAX_UINT64)
_SEMVER_STRICT_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z"
)
CLOCK_SKEW_MIN = 0
CLOCK_SKEW_MAX = 3600
CHECKPOINT_MAX_AGE_MIN = 60
CHECKPOINT_MAX_AGE_MAX = 2592000
CLIENT_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+(?:p[0-9]+)?\Z")
CLOSING_REFUSAL_CODES = frozenset({"TRUST_LOG_COMPROMISED", "TRUST_REVOKED_PERMANENT"})


def _cmp_dec_str(a: str, b: str) -> int:
    """Compare canonical non-negative ASCII decimal strings without int() conversion (zero 4301-digit DoS)."""
    if len(a) != len(b):
        return 1 if len(a) > len(b) else -1
    if a == b:
        return 0
    return 1 if a > b else -1


def _is_valid_semver_u64_dec(s: str) -> bool:
    """Validate canonical non-negative SemVer numeric identifier <= uint64::MAX (D9-04 / N-4)."""
    if not s or not s.isascii() or not s.isdigit():
        return False
    if len(s) > 1 and s.startswith("0"):
        return False
    return _cmp_dec_str(s, _SEMVER_U64_MAX_STR) <= 0


def _parse_semver_200(ver: Any, *, allow_build: bool = True) -> tuple[str, str, str, str | None] | None:
    """Strict, DoS-safe SemVer 2.0.0 parser (<= 256 chars, numeric components <= uint64::MAX, zero leading-zero numeric prerelease)."""
    if not isinstance(ver, str) or not ver or len(ver) > SEMVER_MAX_LEN:
        return None
    m = _SEMVER_STRICT_RE.match(ver)
    if not m:
        return None
    if not allow_build and m.group(5) is not None:
        return None
    if not (
        _is_valid_semver_u64_dec(m.group(1))
        and _is_valid_semver_u64_dec(m.group(2))
        and _is_valid_semver_u64_dec(m.group(3))
    ):
        return None
    pre = m.group(4)
    if pre is not None:
        for p in pre.split("."):
            if p.isascii() and p.isdigit() and not _is_valid_semver_u64_dec(p):
                return None
    return (m.group(1), m.group(2), m.group(3), pre)


def _compare_prerelease_safe(pa: str | None, pb: str | None) -> int:
    """DoS-safe SemVer 2.0.0 §11 prerelease precedence comparison using (len(tok), tok) for numeric tokens."""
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
        x_num = x.isascii() and x.isdigit()
        y_num = y.isascii() and y.isdigit()
        if x_num and y_num:
            return _cmp_dec_str(x, y)
        if x_num:
            return -1
        if y_num:
            return 1
        return 1 if x > y else -1
    return 1 if len(ia) > len(ib) else -1


def _compare_semver_safe(a: Any, b: Any, *, allow_build: bool = True) -> int | None:
    """Compare two SemVer 2.0.0 strings safely; returns None if either string is invalid SemVer."""
    pa = _parse_semver_200(a, allow_build=allow_build)
    pb = _parse_semver_200(b, allow_build=allow_build)
    if pa is None or pb is None:
        return None
    for xa, xb in zip(pa[:3], pb[:3]):
        c = _cmp_dec_str(xa, xb)
        if c != 0:
            return c
    return _compare_prerelease_safe(pa[3], pb[3])


def _parse_semver_for_compare(ver: str) -> tuple[str, str, str, str | None]:
    """Parse SemVer 2.0.0 string for §11 precedence comparison, ignoring +build metadata."""
    parsed = _parse_semver_200(ver, allow_build=True)
    if parsed is None:
        raise ValueError(f"invalid semver: {ver!r}")
    return parsed


def _compare_semver(a: str, b: str) -> int:
    """Full SemVer 2.0.0 §11 precedence comparison (major, minor, patch, prerelease; ignores +build)."""
    c = _compare_semver_safe(a, b, allow_build=True)
    if c is None:
        raise ValueError("invalid semver comparison")
    return c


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

def _path_matches_pattern(path: tuple[str | int, ...], pat: tuple[str, ...]) -> bool:
    if len(path) != len(pat):
        return False
    for seg, p in zip(path, pat):
        if p == "*":
            if not isinstance(seg, int):
                return False
        elif seg != p:
            return False
    return True


def _path_has_prefix(path: tuple[str | int, ...], prefix: tuple[str, ...]) -> bool:
    if len(path) < len(prefix):
        return False
    return _path_matches_pattern(path[: len(prefix)], prefix)


def _allowed_lf_tab_signed_specs(
    obj: dict[str, Any], obj_type: str
) -> tuple[tuple[tuple[str, ...], ...], tuple[tuple[str, ...], ...], tuple[tuple[str, ...], ...]]:
    """Return (lf_exact_paths, tab_exact_paths, signed_int_prefixes) for exact (obj_type, json_pointer) scoping."""
    lf_paths: list[tuple[str, ...]] = []
    tab_paths: list[tuple[str, ...]] = []
    signed_prefixes: list[tuple[str, ...]] = []
    if obj_type == "curator-skill/2":
        lf_paths.append(("description",))
    elif obj_type == "curator-cli-envelope/2":
        lf_paths.extend([("remedy",), ("warnings", "*", "message")])
    elif obj_type == "curator-run-operation/2":
        lf_paths.extend([("result_envelope", "remedy"), ("result_envelope", "warnings", "*", "message")])
    elif obj_type == "curator-qualification-record/2":
        lf_paths.append(("class_a_watchdog_rules", "*", "exact_prompt"))
    elif obj_type == "curator-projection-plan/2":
        lf_paths.append(("writes", "*", "content_utf8"))
        tab_paths.append(("writes", "*", "content_utf8"))
        signed_prefixes.append(("writes", "*", "entry_value"))
    elif obj_type == "curator-launch-spec/2":
        signed_prefixes.append(("native_trust_projection", "entry_value"))
    elif obj_type == "curator-import-bundle/2":
        lf_paths.extend([("events", "*", "text"), ("events", "*", "arguments_json")])
        tab_paths.append(("events", "*", "text"))
    elif obj_type == "curator-registry-notary/2":
        lf_paths.append(("payload", "claims", "*", "summary"))
    elif obj_type == "curator-registry-entries-page/2":
        lf_paths.append(("entries", "*", "record", "payload", "claims", "*", "summary"))
    elif obj_type == "curator-trust-ticket/2":
        lf_paths.append(("notarizations", "*", "payload", "claims", "*", "summary"))
    elif obj_type == "curator-offline-bundle/2":
        lf_paths.append(("tickets", "*", "notarizations", "*", "payload", "claims", "*", "summary"))
    elif obj_type == "curator-provider-envelope/2":
        role = obj.get("role")
        op = obj.get("operation")
        direction = obj.get("direction")
        verdict = obj.get("verdict")
        if role == "runtime-provider/1" and op == "plan-projection" and direction == "response" and verdict == "admit":
            lf_paths.append(("payload", "projection_plan", "writes", "*", "content_utf8"))
            tab_paths.append(("payload", "projection_plan", "writes", "*", "content_utf8"))
            signed_prefixes.append(("payload", "projection_plan", "writes", "*", "entry_value"))
        elif role == "session-host/1" and op == "deliver" and direction == "request":
            lf_paths.append(("payload", "text"))
            tab_paths.append(("payload", "text"))
        elif (
            (role == "runtime-provider/1" and op in ("plan-launch", "plan-import") and direction == "response" and verdict == "admit")
            or (role == "session-host/1" and op == "spawn" and direction == "request")
        ):
            signed_prefixes.append(("payload", "launch_spec", "native_trust_projection", "entry_value"))
        elif role == "trust-verifier/1" and op == "verify-artifact" and direction == "request":
            lf_paths.append(("payload", "ticket", "notarizations", "*", "payload", "claims", "*", "summary"))
        elif role == "trust-verifier/1" and op == "verify-bundle" and direction == "request":
            lf_paths.append(("payload", "bundle", "tickets", "*", "notarizations", "*", "payload", "claims", "*", "summary"))
    return tuple(lf_paths), tuple(tab_paths), tuple(signed_prefixes)


def _check_typed_lf_tab_and_signed(obj: dict[str, Any], obj_type: str) -> str | None:
    """Post-Step-5 exact (obj_type, json_pointer) EntryValue-only signed int check (WIRE_NUMBER), then LF/TAB allowlisting (WIRE_STRING)."""
    lf_paths, tab_paths, signed_prefixes = _allowed_lf_tab_signed_specs(obj, obj_type)

    def _walk_numbers(node: Any, path: tuple[str | int, ...]) -> str | None:
        if isinstance(node, dict):
            for k, v in node.items():
                err = _walk_numbers(v, path + (k,))
                if err:
                    return err
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                err = _walk_numbers(item, path + (idx,))
                if err:
                    return err
        elif isinstance(node, int) and not isinstance(node, bool):
            if node < 0 and not any(_path_has_prefix(path, pfx) for pfx in signed_prefixes):
                return "WIRE_NUMBER"
        return None

    def _walk_strings(node: Any, path: tuple[str | int, ...]) -> str | None:
        if isinstance(node, dict):
            for k, v in node.items():
                err = _walk_strings(v, path + (k,))
                if err:
                    return err
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                err = _walk_strings(item, path + (idx,))
                if err:
                    return err
        elif isinstance(node, str):
            if "\n" in node and not any(_path_matches_pattern(path, p) for p in lf_paths):
                return "WIRE_STRING"
            if "\t" in node and not any(_path_matches_pattern(path, p) for p in tab_paths):
                return "WIRE_STRING"
        return None

    return _walk_numbers(obj, ()) or _walk_strings(obj, ())


def _is_valid_tagged_digest(ctx: SpecContext, val: str) -> bool:
    if ":" not in val:
        return False
    alg, hx = val.split(":", 1)
    alg_meta = ctx.crypto_algs.get(alg)
    if (
        not alg_meta
        or alg_meta.get("family") != "hash"
        or alg in ("hash160", "hkdf-sha256")
        or not isinstance(alg_meta.get("digest_bytes"), int)
    ):
        return False
    return len(hx) == alg_meta["digest_bytes"] * 2 and bool(re.fullmatch(r"[0-9a-f]+\Z", hx))


def _is_valid_artifact_identity(ctx: SpecContext, ai: dict[str, Any]) -> bool:
    scheme = ai.get("scheme")
    digest = ai.get("digest")
    if not isinstance(scheme, str) or not isinstance(digest, str):
        return False
    smeta = ctx.artifact_schemes.get(scheme)
    if smeta is None:
        return True
    dpat = smeta.get("digest_pattern")
    if isinstance(dpat, str):
        anchored = (dpat[:-1] + r"\Z") if dpat.endswith("$") else dpat
        if not re.fullmatch(anchored, digest):
            return False
    fixed = smeta.get("fixed_params")
    if isinstance(fixed, dict):
        params = ai.get("params")
        if not isinstance(params, dict) or set(params.keys()) != set(fixed.keys()):
            return False
        for pk, pv in fixed.items():
            if type(params[pk]) is not type(pv) or params[pk] != pv:
                return False
    return True


def _absolutize_schema_refs(node: Any, base_url: str, cur_schema_name: str) -> Any:
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            if k == "$ref" and isinstance(v, str):
                if v.startswith("#"):
                    out[k] = f"{base_url}/schemas/{cur_schema_name}{v}"
                elif not v.startswith(("http://", "https://")):
                    out[k] = f"{base_url}/schemas/{v}"
                else:
                    out[k] = v
            else:
                out[k] = _absolutize_schema_refs(v, base_url, cur_schema_name)
        return out
    if isinstance(node, list):
        return [_absolutize_schema_refs(x, base_url, cur_schema_name) for x in node]
    return node


def _resolve_schema_ref(ctx: SpecContext, ref: str, cur_schema_name: str) -> tuple[dict[str, Any] | None, str]:
    base_url = ctx.cfg["spec_base_url"].rstrip("/")
    rel = ref
    if rel.startswith(base_url + "/schemas/"):
        rel = rel[len(base_url + "/schemas/"):]
    if "#" in rel:
        file_part, frag = rel.split("#", 1)
    else:
        file_part, frag = rel, ""
    target_name = Path(file_part).name if file_part else cur_schema_name
    doc: Any = ctx.schemas.get(target_name)
    if doc is None:
        return None, target_name
    if frag:
        for seg in frag.lstrip("/").split("/"):
            if isinstance(doc, dict) and seg in doc:
                doc = doc[seg]
            else:
                return None, target_name
    return (doc if isinstance(doc, dict) else None), target_name


def _validate_semantic_schema_nodes(
    ctx: SpecContext,
    node: Any,
    schema: dict[str, Any],
    cur_schema_name: str,
    known_critical: set[str],
    *,
    prop_name: str | None = None,
) -> str | None:
    """Recursive Step 8 semantic check for RelPosixPath, non-empty dir, TaggedDigest, ArtifactIdentity, Extensions."""
    base_url = ctx.cfg["spec_base_url"].rstrip("/")
    if "$ref" in schema:
        ref = schema["$ref"]
        if ref.endswith("#/$defs/RelPosixPath") and isinstance(node, str):
            if _u151_nfc(node) != node or _validate_rel_path_segments(node) is not None:
                return "WIRE_MEMBER"
            return None
        if ref.endswith("#/$defs/GitTagName") and isinstance(node, str):
            if not _is_valid_git_tag_name(node):
                return "WIRE_MEMBER"
            return None
        if ref.endswith("#/$defs/Semver") and isinstance(node, str):
            if _parse_semver_200(node, allow_build=True) is None:
                return "WIRE_MEMBER"
            return None
        if ref.endswith("#/$defs/SafeName") and isinstance(node, str):
            stem = node.split(".", 1)[0].lower()
            if stem in WINDOWS_RESERVED_DEVICES:
                return "WIRE_MEMBER"
            return None
        if ref.endswith("#/$defs/UnsignedDecimal128") and isinstance(node, str):
            if (
                not node.isascii()
                or not node.isdigit()
                or (len(node) > 1 and node.startswith("0"))
                or len(node) > 39
                or int(node) > MAX_UINT128
            ):
                return "WIRE_MEMBER"
            return None
        if ref.endswith("#/$defs/ResourceKind") and isinstance(node, str):
            if node not in ctx.resource_kinds:
                return "WIRE_MEMBER"
            return None
        if ref.endswith("#/$defs/TaggedDigest") and isinstance(node, str):
            if not _is_valid_tagged_digest(ctx, node):
                return "WIRE_MEMBER"
            return None
        if ref.endswith("#/$defs/ArtifactIdentity") and isinstance(node, dict):
            if not _is_valid_artifact_identity(ctx, node):
                return "WIRE_MEMBER"
            return None
        if ref.endswith("#/$defs/Extensions") and isinstance(node, dict):
            crit = node.get("critical")
            if isinstance(crit, dict):
                for ck in crit:
                    if ck not in known_critical:
                        return "WIRE_MEMBER"
            return None
        target, next_name = _resolve_schema_ref(ctx, ref, cur_schema_name)
        if target is not None:
            return _validate_semantic_schema_nodes(ctx, node, target, next_name, known_critical, prop_name=prop_name)
        return None

    if (
        prop_name == "dir"
        and isinstance(node, str)
        and node != ""
        and schema.get("type") == "string"
        and schema.get("maxLength") == 512
    ):
        if _u151_nfc(node) != node or _validate_rel_path_segments(node) is not None:
            return "WIRE_MEMBER"

    def _sub_valid(sub: dict[str, Any]) -> bool:
        wrapped = _absolutize_schema_refs(sub, base_url, cur_schema_name)
        wrapped = {"$schema": ctx.cfg["schema_draft"], **wrapped}
        return jsonschema.Draft202012Validator(wrapped, registry=ctx.schema_registry).is_valid(node)

    for comb in ("oneOf", "anyOf"):
        branches = schema.get(comb)
        if isinstance(branches, list):
            for br in branches:
                if isinstance(br, dict) and _sub_valid(br):
                    err = _validate_semantic_schema_nodes(ctx, node, br, cur_schema_name, known_critical, prop_name=prop_name)
                    if err:
                        return err

    if isinstance(schema.get("allOf"), list):
        for sub in schema["allOf"]:
            if not isinstance(sub, dict):
                continue
            if "if" in sub:
                if _sub_valid(sub["if"]):
                    if isinstance(sub.get("then"), dict):
                        err = _validate_semantic_schema_nodes(ctx, node, sub["then"], cur_schema_name, known_critical, prop_name=prop_name)
                        if err:
                            return err
                elif isinstance(sub.get("else"), dict):
                    err = _validate_semantic_schema_nodes(ctx, node, sub["else"], cur_schema_name, known_critical, prop_name=prop_name)
                    if err:
                        return err
            else:
                err = _validate_semantic_schema_nodes(ctx, node, sub, cur_schema_name, known_critical, prop_name=prop_name)
                if err:
                    return err

    if isinstance(node, dict):
        pnames = schema.get("propertyNames")
        if isinstance(pnames, dict):
            for k in node.keys():
                err = _validate_semantic_schema_nodes(ctx, k, pnames, cur_schema_name, known_critical)
                if err:
                    return err
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        addl = schema.get("additionalProperties")
        for k, v in node.items():
            if k in props and isinstance(props[k], dict):
                err = _validate_semantic_schema_nodes(ctx, v, props[k], cur_schema_name, known_critical, prop_name=k)
                if err:
                    return err
            elif isinstance(addl, dict):
                err = _validate_semantic_schema_nodes(ctx, v, addl, cur_schema_name, known_critical, prop_name=k)
                if err:
                    return err
    elif isinstance(node, list):
        items_s = schema.get("items")
        if isinstance(items_s, dict):
            for el in node:
                err = _validate_semantic_schema_nodes(ctx, el, items_s, cur_schema_name, known_critical)
                if err:
                    return err
    return None


def run_wire_validate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    if inp.get("non_regular_input"):
        return _refuse("WIRE_SIZE")
    if "raw_hex" in inp:
        raw = bytes.fromhex(inp["raw_hex"])
    elif "raw_text" in inp:
        raw = inp["raw_text"].encode("utf-8")
    else:
        try:
            raw = jcs_encode(inp["doc"], allow_signed_int=True, allow_lf=True, allow_tab=True).encode("utf-8")
        except ValueError as exc:
            return _refuse(str(exc))

    # Steps 1–4 share one strict parser. Step 5 narrows signed integers
    # and LF/TAB exceptions by the resolved object type and pointer.
    maximum = inp.get("max_ingress_bytes", MAX_INGRESS_BYTES)
    if type(maximum) is not int or maximum < 1:
        return _refuse("WIRE_MEMBER")
    obj, parse_error = _parse_strict_json(raw, allow_negative=True, max_bytes=maximum)
    if parse_error is not None:
        return _refuse(parse_error)
    assert obj is not None

    # Step 5: Legacy v1 machine-state sniff (guard Python bool-as-int!) -> canonical "type" -> per-type max_bytes
    sv_raw = obj.get("schema_version")
    if "type" not in obj and "payload" not in obj and isinstance(sv_raw, int) and not isinstance(sv_raw, bool):
        if inp.get("is_machine_state", True):
            return _refuse("LEGACY_STATE_MIGRATION_REQUIRED")
        return _refuse("WIRE_TYPE")

    obj_type, _is_wrapped_registry = _extract_object_type(obj)
    if not isinstance(obj_type, str) or obj_type not in ctx.object_types:
        return _refuse("WIRE_TYPE")
    if inp.get("expected_type") and obj_type != inp["expected_type"]:
        return _refuse("WIRE_TYPE")

    meta = ctx.object_types[obj_type]
    max_obj_bytes = int(inp.get("max_object_bytes", meta["max_bytes"]))
    if (
        "max_object_bytes" not in inp
        and obj_type == "curator-provider-envelope/2"
        and obj.get("role") == "session-host/1"
        and obj.get("operation") != "spawn"
    ):
        max_obj_bytes = min(max_obj_bytes, int(ctx.limits["max_session_host_payload_bytes"]))
    if len(raw) > max_obj_bytes:
        return _refuse("WIRE_SIZE")

    # Post-Step-5: exact (obj_type, json_pointer) EntryValue-only signed int check (WIRE_NUMBER) then LF/TAB allowlisting (WIRE_STRING)
    typed_err = _check_typed_lf_tab_and_signed(obj, obj_type)
    if typed_err:
        return _refuse(typed_err)

    # Step 6: Per-type encoding check driven by registry/object-types.json (SPEC-01 §3.2.6 & §5)
    is_signed_type = bool(meta.get("signed"))
    encoding_kind = meta.get("encoding", "compact_jcs")
    wire_warnings: list[str] = []
    raw_explicit = ("raw_hex" in inp) or ("raw_text" in inp)
    if encoding_kind == "compact_jcs":
        if raw_explicit or inp.get("require_canonical") or is_signed_type:
            try:
                canon = jcs_encode(obj, allow_signed_int=True, allow_lf=True, allow_tab=True).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            if canon != raw:
                return _refuse("WIRE_NOT_CANONICAL")
    elif encoding_kind == "pretty_jcs":
        try:
            canon = jcs_encode(obj, allow_signed_int=True, allow_lf=True, allow_tab=True).encode("utf-8")
            pretty = (jcs_pretty_encode(obj) + "\n").encode("utf-8")
        except ValueError as exc:
            return _refuse(str(exc))
        if raw != canon and raw != pretty:
            if inp.get("require_canonical"):
                return _refuse("WIRE_NOT_CANONICAL")
            wire_warnings.append("LOCK_FORMAT_NON_CANONICAL")
    elif inp.get("require_canonical"):
        try:
            canon = jcs_encode(obj, allow_signed_int=True, allow_lf=True, allow_tab=True).encode("utf-8")
        except ValueError as exc:
            return _refuse(str(exc))
        if canon != raw:
            return _refuse("WIRE_NOT_CANONICAL")

    # Step 7: Module gate with transitive requires[] closure (registry/modules.json)
    enabled = set(inp.get("enabled_modules", ["core"]))
    enabled.add("core")
    allowed_mods = meta.get("modules") if isinstance(meta.get("modules"), list) else [meta["module"]]
    gc_readonly_raw = inp.get("gc_readonly_root_traversal", False)
    if type(gc_readonly_raw) is not bool:
        return _refuse("WIRE_MEMBER")
    gc_readonly = gc_readonly_raw
    gc_import_receipt_exempt = (
        obj_type == "curator-import-receipt/2" and gc_readonly is True
    )
    if not gc_import_receipt_exempt and not any(_module_closure_satisfied(ctx, m, enabled) for m in allowed_mods):
        return _refuse("MODULE_UNSUPPORTED")

    # Step 7b: Module-gated optional member slots, provider roles & embedded provider payload objects
    def _launch_spec_missing_module(ls_doc: dict[str, Any]) -> bool:
        if ls_doc.get("gui") is not None and not _module_closure_satisfied(ctx, "gui-host-v1", enabled):
            return True
        if any(
            ls_doc.get(k) is not None
            for k in ("gateway_route_bindings", "gateway_proxy_auth_binding", "gateway_chain_binding", "gateway_placeholder_bindings")
        ) and not _module_closure_satisfied(ctx, "network-gateway-v1", enabled):
            return True
        ls_cont = ls_doc.get("containment")
        sp = ls_cont.get("sandbox_policy") if isinstance(ls_cont, dict) else None
        return (
            isinstance(sp, dict)
            and sp.get("containment_tier") in ("tier2_os_sandbox", "tier3_microvm")
            and not _module_closure_satisfied(ctx, "sandbox-runtime-v1", enabled)
        )

    if obj_type == "curator-skill/2":
        deps = obj.get("dependencies")
        if isinstance(deps, dict):
            if deps.get("tools") and not _module_closure_satisfied(ctx, "tool-provisioning-v1", enabled):
                return _refuse("MODULE_UNSUPPORTED")
            if deps.get("scripts") and not _module_closure_satisfied(ctx, "script-worker-v1", enabled):
                return _refuse("MODULE_UNSUPPORTED")
            if deps.get("mcp") and not _module_closure_satisfied(ctx, "mcp-v1", enabled):
                return _refuse("MODULE_UNSUPPORTED")
            if deps.get("auth") and not _module_closure_satisfied(ctx, "service-broker-v1", enabled):
                return _refuse("MODULE_UNSUPPORTED")
            if isinstance(deps.get("builds"), list) and deps["builds"]:
                for b in deps["builds"]:
                    drv = b.get("driver") if isinstance(b, dict) else None
                    req_mod = BUILD_DRIVER_MOD_MAP.get(drv) if isinstance(drv, str) else None
                    if req_mod is None:
                        return _refuse("WIRE_MEMBER")
                    if not _module_closure_satisfied(ctx, req_mod, enabled):
                        return _refuse("MODULE_UNSUPPORTED")
    elif obj_type == "curator-skillfile/2":
        if obj.get("tools") and not _module_closure_satisfied(ctx, "tool-provisioning-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        if obj.get("mcp") and not _module_closure_satisfied(ctx, "mcp-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
    elif obj_type == "curator-context-manifest/2":
        req = obj.get("requires")
        if isinstance(req, dict) and req.get("mcp") and not _module_closure_satisfied(ctx, "mcp-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        if isinstance(req, dict) and req.get("auth") and not _module_closure_satisfied(ctx, "service-broker-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
    elif obj_type == "curator-launch-spec/2":
        if _launch_spec_missing_module(obj):
            return _refuse("MODULE_UNSUPPORTED")
    elif obj_type == "curator-provider-envelope/2":
        env_role = obj.get("role")
        env_role_meta = ctx.provider_roles.get(env_role) if isinstance(env_role, str) else None
        req_role_mod = env_role_meta.get("module") if isinstance(env_role_meta, dict) else None
        env_payload = obj.get("payload")
        if isinstance(req_role_mod, str) and req_role_mod != "core":
            if not _module_closure_satisfied(ctx, req_role_mod, enabled):
                if isinstance(env_payload, dict) and env_payload.get("profile") == "seallink_v2":
                    return _refuse("MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})
                return _refuse("MODULE_UNSUPPORTED")
        if isinstance(env_payload, dict):
            if (env_role_meta and obj.get("direction") == "request"
                    and not _operation_modules_satisfied(ctx, env_role_meta, obj.get("operation"), env_payload, enabled)):
                return _refuse("MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})
            if isinstance(env_payload.get("launch_spec"), dict):
                if _launch_spec_missing_module(env_payload["launch_spec"]):
                    return _refuse("MODULE_UNSUPPORTED")
            if env_role == "build-driver/1":
                for sub_k in ("build_dep", "build_receipt"):
                    sub_obj = env_payload.get(sub_k)
                    if isinstance(sub_obj, dict) and "driver" in sub_obj:
                        drv = sub_obj.get("driver")
                        req_mod = BUILD_DRIVER_MOD_MAP.get(drv) if isinstance(drv, str) else None
                        if req_mod is None:
                            return _refuse("WIRE_MEMBER")
                        if not _module_closure_satisfied(ctx, req_mod, enabled):
                            return _refuse("MODULE_UNSUPPORTED")
            elif env_role == "runtime-provider/1":
                if env_payload.get("project_context") is not None and not _module_closure_satisfied(ctx, "project-context-v1", enabled):
                    return _refuse("MODULE_UNSUPPORTED")
    elif obj_type == "curator-lock/2" and gc_readonly is not True:
        lock_entries = obj.get("entries")
        if isinstance(lock_entries, list):
            for ent in lock_entries:
                if not isinstance(ent, dict):
                    continue
                rid = ent.get("resource_id") if isinstance(ent.get("resource_id"), dict) else {}
                rkind = rid.get("kind")
                if ("tool_receipt" in ent or rkind == "tool") and not _module_closure_satisfied(ctx, "tool-provisioning-v1", enabled):
                    return _refuse("MODULE_UNSUPPORTED")
                if ("mcp_pin" in ent or rkind == "mcp") and not _module_closure_satisfied(ctx, "mcp-v1", enabled):
                    return _refuse("MODULE_UNSUPPORTED")
                if rkind == "script" and not _module_closure_satisfied(ctx, "script-worker-v1", enabled):
                    return _refuse("MODULE_UNSUPPORTED")
                if "build_receipt" in ent:
                    drv = ent["build_receipt"].get("driver") if isinstance(ent["build_receipt"], dict) else None
                    req_mod = BUILD_DRIVER_MOD_MAP.get(drv) if isinstance(drv, str) else None
                    if req_mod is None:
                        return _refuse("WIRE_MEMBER")
                    if not _module_closure_satisfied(ctx, req_mod, enabled):
                        return _refuse("MODULE_UNSUPPORTED")
                elif rkind == "build":
                    if not any(_module_closure_satisfied(ctx, bm, enabled) for bm in ("build-go-v1", "build-rust-v1", "build-swiftpm-v1")):
                        return _refuse("MODULE_UNSUPPORTED")

    # Step 8: Signed zero-null ban + Closed Draft 2020-12 Schema validation + Provider-Ops + Recursive Semantic Checks
    if is_signed_type:
        null_error = _signed_null_error(obj)
        if null_error:
            return _refuse(null_error)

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
    validator = ctx.validator_for(f"{schema_name}#{frag}", target_schema)
    if next(validator.iter_errors(obj), None) is not None:
        return _refuse("WIRE_MEMBER")

    known_critical = set(inp.get("known_critical_extensions", []))
    sem_err = _validate_semantic_schema_nodes(ctx, obj, target_schema, schema_name, known_critical)
    if sem_err:
        return _refuse(sem_err)

    # Validate curator-provider-envelope/2#payload against exact op schema or closed ProviderRefusalPayload
    if obj_type == "curator-provider-envelope/2":
        role_meta = ctx.provider_roles.get(obj["role"])
        if role_meta is None:
            return _refuse("PROVIDER_UNREGISTERED")
        op_binding = role_meta.get("operation_schemas", {}).get(obj.get("operation", ""))
        if not isinstance(op_binding, dict):
            return _refuse("WIRE_MEMBER")
        direction = obj["direction"]
        op_ref = op_binding[direction]
        if direction == "response" and obj.get("verdict") == "refuse":
            frag_ref = "#/$defs/ProviderRefusalPayload"
        else:
            # Always validate requests AND admit/close/pending_close responses (including trust-verifier/1!)
            frag_ref = op_ref if op_ref.startswith("#/$defs/") else f"#/$defs/{op_ref}"
        op_schema = {
            "$schema": ctx.cfg["schema_draft"],
            "$ref": f"{ctx.cfg['spec_base_url'].rstrip('/')}/schemas/curator-provider-ops.schema.json{frag_ref}",
        }
        op_val = ctx.validator_for(f"curator-provider-ops.schema.json{frag_ref}", op_schema)
        if next(op_val.iter_errors(obj.get("payload")), None) is not None:
            return _refuse("WIRE_MEMBER")
        op_sem_err = _validate_semantic_schema_nodes(
            ctx, obj.get("payload"), op_schema, "curator-provider-ops.schema.json", known_critical
        )
        if op_sem_err:
            return _refuse(op_sem_err)
        if isinstance(obj.get("payload"), dict) and "trust_anchors" in obj["payload"]:
            ta_err = _validate_trust_anchors_wire(ctx, obj["payload"]["trust_anchors"])
            if ta_err:
                return _refuse(ta_err)
        if isinstance(obj.get("payload"), dict) and "anchor" in obj["payload"]:
            ta_err = _validate_trust_anchors_wire(ctx, [obj["payload"]["anchor"]])
            if ta_err:
                return _refuse(ta_err)
        if (
            direction == "request"
            and obj.get("role") == "trust-verifier/1"
            and obj.get("operation") == "verify-signature"
            and isinstance(obj.get("payload"), dict)
            and isinstance(obj["payload"].get("anchor"), dict)
        ):
            anc_p = obj["payload"]["anchor"]
            if isinstance(obj["payload"].get("signature"), dict):
                sig_p = obj["payload"]["signature"]
                if sig_p.get("key_id") != anc_p.get("key_id") or sig_p.get("alg") != anc_p.get("alg"):
                    return _refuse("CRYPTO_KEY_INVALID")
            elif isinstance(obj["payload"].get("signature_set"), dict):
                ss_pol = obj["payload"]["signature_set"].get("policy")
                if isinstance(ss_pol, dict) and anc_p.get("alg") is not None and anc_p["alg"] != ss_pol.get("alg"):
                    return _refuse("CRYPTO_KEY_INVALID")

    if obj_type in ("curator-config-system/2", "curator-config-machine/2") and "trust_anchors" in obj:
        ta_err = _validate_trust_anchors_wire(ctx, obj["trust_anchors"])
        if ta_err:
            return _refuse(ta_err)

    w3_err = _validate_w3_wire_semantics(ctx, obj, obj_type)
    if w3_err:
        return _refuse(w3_err)

    if obj_type == "curator-provider-envelope/2":
        payload = obj["payload"]
        if obj["role"] == "trust-verifier/1" and obj["direction"] == "request":
            if payload.get("domain_tag") in WRAPPED_REGISTRY_TYPES and payload.get("domain_prefix") != "curator-v2":
                return _refuse("WIRE_MEMBER")
            if payload.get("evidence_mode") in sl.MODES:
                try:
                    sl.interchange_target(payload["artifact_identity"])
                except sl.ContractError as exc:
                    return _refuse(exc.code)
            if "seallink_ticket" in payload:
                ai = payload["artifact_identity"]
                if not ctx.artifact_schemes.get(ai["scheme"], {}).get("seallink_v1_compatible"):
                    return _refuse("WIRE_MEMBER")
                pair = {"scheme": ai["scheme"], "digest": ai["digest"]}
                if h_tag("seallink-artifact-id/1", jcs_encode(pair).encode()).hex() != payload["seallink_ticket"]["target_sha256"]:
                    return _refuse("TICKET_PROOF_INVALID")

    if obj_type == sl.STATE_TYPE and not sl.valid_invocation_state(obj):
        return _refuse("WIRE_MEMBER")
    if obj_type == "curator-trust-state/2":
        for mark in obj["log_high_water_marks"]:
            if mark.get("evidence_mode") == sl.TRANSPARENT and mark["tree_size"] != mark["checkpoint_seq"] - 1:
                return _refuse("WIRE_MEMBER")

    if obj_type == "curator-lock/2":
        lock_body = {k: v for k, v in obj.items() if k != "lock_digest"}
        try:
            lock_canon = jcs_encode(lock_body).encode("utf-8")
        except ValueError as exc:
            return _refuse(str(exc))
        expected_ld = "sha256:" + hashlib.sha256(b"curator-lock-digest/2\x00" + lock_canon).hexdigest()
        if obj.get("lock_digest") != expected_ld:
            return _refuse("CRYPTO_DIGEST_MISMATCH")

    # min_spec_version check (LOCKED W1.4: compare against exact spec-config.json#version unless supported_spec_version supplied)
    min_ver = obj.get("min_spec_version")
    if isinstance(min_ver, str):
        sup_ver = inp.get("supported_spec_version")
        cur_ver = sup_ver if isinstance(sup_ver, str) else str(ctx.cfg.get("version", ""))
        cmp_res = _compare_semver_safe(min_ver, cur_ver, allow_build=True)
        if cmp_res is None or cmp_res > 0:
            return _refuse("MANIFEST_INVALID")

    out_dict: dict[str, Any] = {"type": obj_type}
    if wire_warnings:
        out_dict["warnings"] = wire_warnings
    return _ok(out_dict)


def run_jcs_canonical(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    try:
        out = jcs_encode(inp["doc"])
    except ValueError as exc:
        return _refuse(str(exc))
    return _ok({"jcs": out, "sha256": hashlib.sha256(out.encode("utf-8")).hexdigest()})


def run_jcs_pretty(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    try:
        out = jcs_pretty_encode(inp["doc"]) + "\n"
    except ValueError as exc:
        return _refuse(str(exc))
    return _ok({"jcs_pretty": out, "sha256": hashlib.sha256(out.encode("utf-8")).hexdigest()})


def run_artifact_target_id(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    ai = inp["artifact_identity"]
    # Validate against ArtifactIdentity schema
    schema = {
        "$schema": ctx.cfg["schema_draft"],
        "$ref": f"{ctx.cfg['spec_base_url'].rstrip('/')}/schemas/curator-common.schema.json#/$defs/ArtifactIdentity",
    }
    v = ctx.validator_for("curator-common.schema.json#/$defs/ArtifactIdentity", schema)
    if next(v.iter_errors(ai), None) is not None:
        return _refuse("WIRE_MEMBER")
    # MED-01: enforce digest_pattern and exact fixed_params registered in artifact-schemes.json
    if not _is_valid_artifact_identity(ctx, ai):
        return _refuse("WIRE_MEMBER")
    boundary = inp.get("boundary", "curator")
    if boundary not in ("curator", "seallink"):
        return _refuse("WIRE_MEMBER")
    if boundary == "seallink" and not ctx.artifact_schemes.get(ai["scheme"], {}).get("seallink_v1_compatible"):
        return _refuse("WIRE_MEMBER")
    canonical_pair = jcs_encode({"digest": ai["digest"], "scheme": ai["scheme"]}).encode("utf-8")
    tid = h_tag("seallink-artifact-id/1", canonical_pair).hex()
    return _ok({"target_sha256": tid})


def _validate_ascii_host_and_port(
    hostport: str, *, allow_trailing_dot: bool = True
) -> tuple[str | None, str | None, str | None]:
    """Validate ASCII/Punycode A-label host (or RFC 5952 IPv6) + optional strict ASCII port 1..65535 (no leading zero).
    Returns (err_code, canonical_host, canonical_port_or_empty)."""
    if not hostport or hostport.startswith("-") or "%" in hostport:
        return "SCOPE_SOURCE_INVALID", None, None
    has_port_colon = False
    port_str = ""
    if hostport.startswith("["):
        if "]" not in hostport:
            return "SCOPE_SOURCE_INVALID", None, None
        end_br = hostport.index("]")
        inner = hostport[1:end_br]
        tail = hostport[end_br + 1 :]
        try:
            ip_obj = ipaddress.IPv6Address(inner)
        except ValueError:
            return "SCOPE_SOURCE_INVALID", None, None
        canon_host = f"[{ip_obj.compressed}]"
        if tail:
            if not tail.startswith(":"):
                return "SCOPE_SOURCE_INVALID", None, None
            has_port_colon = True
            port_str = tail[1:]
    else:
        if "[" in hostport or "]" in hostport:
            return "SCOPE_SOURCE_INVALID", None, None
        if ":" in hostport:
            h_raw, port_str = hostport.rsplit(":", 1)
            if ":" in h_raw:
                return "SCOPE_SOURCE_INVALID", None, None
            has_port_colon = True
        else:
            h_raw = hostport
        if not h_raw or not h_raw.isascii():
            return "SCOPE_SOURCE_INVALID", None, None
        try:
            ip4 = ipaddress.IPv4Address(h_raw)
            canon_host = str(ip4)
        except ValueError:
            norm = _validate_ascii_a_label_host(h_raw, allow_trailing_dot=allow_trailing_dot)
            if norm is None:
                return "SCOPE_SOURCE_INVALID", None, None
            canon_host = norm
    if has_port_colon:
        if not ASCII_PORT_RE.match(port_str):
            return "SCOPE_SOURCE_INVALID", None, None
        p_int = int(port_str)
        if p_int < 1 or p_int > 65535:
            return "SCOPE_SOURCE_INVALID", None, None
        return None, canon_host, f":{p_int}"
    return None, canon_host, ""


def _validate_ascii_a_label_host(host: str, *, allow_trailing_dot: bool = True) -> str | None:
    """SPEC-01 §3.2.8 / SPEC-02 §4.2: ASCII/Punycode A-labels ONLY (authoritative Unicode 15.1.0 IdnaMappingTable + RFC 5892 ContextO A.8/A.9 + full 6-rule RFC 5893 Bidi, zero Unicode database)."""
    if not host or not host.isascii():
        return None
    trailing_dot = host.endswith(".")
    if trailing_dot and not allow_trailing_dot:
        return None
    core = host[:-1] if trailing_dot else host
    if not core or len(core) > 253:
        return None
    raw_labels = core.split(".")
    # Reject all-numeric or 0x-hex rightmost DNS labels and numeric IPv4 shorthands (2130706433, 0x7f000001, 0177.0.0.1, 127.1)
    last_lbl = raw_labels[-1]
    if last_lbl.isdigit() or HEX_LABEL_RE.match(last_lbl):
        return None
    if all(lbl.isdigit() or bool(HEX_LABEL_RE.match(lbl)) for lbl in raw_labels):
        return None
    out_labels: list[str] = []
    u_labels: list[str] = []
    for raw_lbl in raw_labels:
        if not raw_lbl or len(raw_lbl) > 63:
            return None
        albl = raw_lbl.lower()
        if albl.startswith("-") or albl.endswith("-"):
            return None
        if not all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in albl):
            return None
        if albl[2:4] == "--" and not albl.startswith("xn--"):
            return None
        if albl.startswith("xn--"):
            body = albl[4:]
            if not body:
                return None
            try:
                decoded = body.encode("ascii").decode("punycode")
            except UnicodeError:
                return None
            if not decoded or decoded.isascii():
                return None
            try:
                reencoded = decoded.encode("punycode").decode("ascii")
            except UnicodeError:
                return None
            if reencoded != body:
                return None
            if _u151_nfc(decoded) != decoded:
                return None
            # Pure-table Unicode 15.1.0 IDNA2008 / NFKC safety (ZERO runtime Unicode database!):
            if any(_u151_is_nfkc_changed(ord(ch)) for ch in decoded):
                return None
            if decoded.startswith("-") or decoded.endswith("-"):
                return None
            if decoded[2:4] == "--":
                return None
            # RFC 5891 §4.2.3.2: no leading combining mark (ccc != 0 or General_Category M*)
            first_cp = ord(decoded[0])
            if _U151_CCC.get(first_cp, 0) != 0 or _u151_is_combining_mark(first_cp):
                return None
            for ch in decoded:
                cp = ord(ch)
                if (
                    cp == 0x2E
                    or cp == 0x7F
                    or cp in (0x2044, 0x2215, 0x3002, 0xFF0F, 0xFFFD)
                    or ch in "/\\@:?#%"
                    or _u151_is_idna_cat_disallowed(cp)
                    or _u151_is_forbidden_format(cp)
                    or not _u151_is_assigned(cp)
                    or not (_u151_is_idna2008_valid(cp) or cp in (0x00DF, 0x03C2))
                ):
                    return None
            u_labels.append(decoded)
        else:
            u_labels.append(albl)
        out_labels.append(albl)

    # RFC 5893 §2 complete 6-rule Bidi validation across EVERY label whenever ANY label in the host contains R, AL, or AN
    label_bcs = [[_u151_bidi_class(ord(ch)) for ch in ulbl] for ulbl in u_labels]
    if any(bc in ("R", "AL", "AN") for bcs in label_bcs for bc in bcs):
        for bcs in label_bcs:
            # Rule 1: first character MUST be L, R, or AL
            if not bcs or bcs[0] not in ("L", "R", "AL"):
                return None
            # Strip trailing NSM for Rules 3 & 6
            end_idx = len(bcs) - 1
            while end_idx >= 0 and bcs[end_idx] == "NSM":
                end_idx -= 1
            if end_idx < 0:
                return None
            if bcs[0] in ("R", "AL"):
                # Rule 2 (RTL): only R, AL, AN, EN, ES, CS, ET, ON, BN, NSM allowed
                if any(bc not in _RFC5893_RTL_ALLOWED for bc in bcs):
                    return None
                # Rule 3 (RTL): ends with R, AL, EN, or AN followed by zero or more NSM
                if bcs[end_idx] not in _RFC5893_RTL_END:
                    return None
                # Rule 4 (RTL): EN and AN MUST NOT co-occur
                if "EN" in bcs and "AN" in bcs:
                    return None
            else:
                # Rule 5 (LTR): only L, EN, ES, CS, ET, ON, BN, NSM allowed
                if any(bc not in _RFC5893_LTR_ALLOWED for bc in bcs):
                    return None
                # Rule 6 (LTR): ends with L or EN followed by zero or more NSM
                if bcs[end_idx] not in _RFC5893_LTR_END:
                    return None

    return ".".join(out_labels) + ("." if trailing_dot else "")


def _has_bad_url_path_segments(path_tail: str, *, forbid_leading_dash: bool = False) -> bool:
    if "?" in path_tail or "#" in path_tail or "%" in path_tail:
        return True
    # Strip AT MOST ONE optional trailing '/' (rejects trailing '//' or '///')
    trimmed = path_tail[:-1] if path_tail.endswith("/") else path_tail
    if not trimmed:
        return False
    segs = trimmed.split("/")
    if any(s in ("", ".", "..") for s in segs):
        return True
    if forbid_leading_dash and any(s.startswith("-") for s in segs):
        return True
    return False


def _validate_endpoint(ctx: SpecContext, ep: str, *, allow_http: bool = False) -> tuple[str | None, str | None]:
    """Closed per-transport endpoint grammar (SPEC-02 CR-MNFT-009, ASCII/A-labels only).

    Returns (refusal_code, extracted_host).
    """
    if not isinstance(ep, str) or not ep or len(ep.encode("utf-8")) > ctx.limits["max_endpoint_bytes"]:
        return "SCOPE_SOURCE_INVALID", None
    if REMOTE_HELPER_RE.match(ep):
        return "TRANSPORT_ENDPOINT_DENIED", None
    if (
        ep.startswith("-")
        or "\\" in ep
        or any(
            ord(c) <= 0x20
            or ord(c) == 0x7F
            or (0x80 <= ord(c) <= 0x9F)
            or _u151_is_forbidden_format(ord(c))
            or not _u151_is_assigned(ord(c))
            for c in ep
        )
    ):
        return "SCOPE_SOURCE_INVALID", None

    m_scheme = SCHEME_RE.match(ep)
    if m_scheme:
        scheme = m_scheme.group(1).lower()
        if scheme == "http" and not allow_http:
            return "TRANSPORT_ENDPOINT_DENIED", None
        if scheme not in ("https", "http", "ssh"):
            return "TRANSPORT_ENDPOINT_DENIED", None
        rest = ep[len(m_scheme.group(0)):]
        authority, *path_parts = rest.split("/", 1)
        path_tail = path_parts[0] if path_parts else ""
        if "%" in authority:
            return "SCOPE_SOURCE_INVALID", None
        if "@" in authority:
            userinfo, hostport = authority.rsplit("@", 1)
            if scheme in ("http", "https") or not SSH_USER_RE.match(userinfo):
                return "SCOPE_SOURCE_INVALID", None
        else:
            hostport = authority
        hp_err, canon_host, _ = _validate_ascii_host_and_port(hostport, allow_trailing_dot=False)
        if hp_err:
            return hp_err, None
        assert canon_host
        if scheme == "ssh" and (not path_tail or not path_tail.rstrip("/")):
            return "SCOPE_SOURCE_INVALID", None
        if _has_bad_url_path_segments(path_tail, forbid_leading_dash=True):
            return "SCOPE_SOURCE_INVALID", None
        if any(c in GIT_PATH_FORBIDDEN_CHARS for c in path_tail):
            return "SCOPE_SOURCE_INVALID", None
        return None, canon_host.strip("[]")

    # Check scp-like SSH form: [user@]host:path (strict SSH userinfo, requires '.' in non-IPv6 host, no trailing dot, no leading '-', no shell metachars, no %)
    if ":" in ep:
        m_scp = SCP_LIKE_RE.match(ep) if "@" not in ep.split(":", 1)[1] else None
        if not m_scp:
            return "SCOPE_SOURCE_INVALID", None
        user, host, path_part = m_scp.group(1), m_scp.group(2), m_scp.group(3)
        if not host.startswith("[") and "." not in host:
            return "SCOPE_SOURCE_INVALID", None
        hp_err, canon_host, port_part = _validate_ascii_host_and_port(host, allow_trailing_dot=False)
        if hp_err:
            return hp_err, None
        if port_part:
            return "SCOPE_SOURCE_INVALID", None
        assert canon_host
        if (
            (user is not None and not SSH_USER_RE.match(user))
            or path_part.startswith(("-", "/"))
            or _has_bad_url_path_segments(path_part, forbid_leading_dash=True)
            or any(c in SSH_PATH_FORBIDDEN_CHARS for c in path_part)
            or (len(host) == 1 and host.isalpha())
            or not path_part
        ):
            return "SCOPE_SOURCE_INVALID", None
        return None, canon_host.strip("[]")

    return "SCOPE_SOURCE_INVALID", None


def _canonical_endpoint(ep: str) -> str:
    """CanonicalEndpoint() normalizer (SPEC-02 CR-MNFT-009, ASCII/A-label + RFC 5952 IPv6)."""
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
        hp_err, canon_host, port_part = _validate_ascii_host_and_port(hostport)
        if hp_err or not canon_host:
            return ep
        default_port = {"https": ":443", "http": ":80", "ssh": ":22"}.get(scheme, "")
        if port_part == default_port:
            port_part = ""
        return f"{scheme}://{userinfo}{canon_host}{port_part}" + (f"/{path_tail}" if path_tail else "")

    m_scp = SCP_LIKE_RE.match(ep)
    if m_scp:
        user, host, path_part = m_scp.group(1), m_scp.group(2), m_scp.group(3)
        u_prefix = f"{user}@" if user else ""
        hp_err, canon_host, _ = _validate_ascii_host_and_port(host)
        if hp_err or not canon_host:
            return ep
        path_clean = path_part.rstrip("/")
        return f"ssh://{u_prefix}{canon_host}/{path_clean}"
    return ep


def run_repo_cache_key(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    ep = inp["endpoint"]
    err, _ = _validate_endpoint(ctx, ep)
    if err:
        return _refuse(err)
    canon = _canonical_endpoint(ep)
    digest = hashlib.sha256(b"curator-repo-cache-key/2\x00" + canon.encode("utf-8")).hexdigest()
    return _ok({"canonical_endpoint": canon, "cache_key": digest})


class _DigestMemberError(Exception):
    pass


def _dreq(cond: bool) -> None:
    if not cond:
        raise _DigestMemberError()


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
        if sk == "endpoint":
            url = inp.get("url", "")
            err, _ = _validate_endpoint(ctx, url)
            if err or not url.lower().startswith("https://"):
                return _refuse(err or "SCOPE_SOURCE_INVALID")
            canon = _canonical_endpoint(url)
            h = hashlib.sha256(b"curator-source-id/2\x00endpoint\x00" + canon.encode("utf-8")).hexdigest()[:32]
            return _ok({"digest": f"endpoint:{h}"})
        if sk == "path":
            raw_path = inp.get("path", "")
            if (
                not isinstance(raw_path, str)
                or not raw_path
                or raw_path.startswith("/")
                or "\x00" in raw_path
                or "\\" in raw_path
            ):
                return _refuse("SCOPE_SOURCE_INVALID")
            norm = raw_path.rstrip("/")
            if not norm or ".." in norm.split("/"):
                return _refuse("SCOPE_SOURCE_INVALID")
            h = hashlib.sha256(b"curator-source-id/2\x00path\x00" + norm.encode("utf-8")).hexdigest()[:32]
            return _ok({"digest": f"path:{h}"})
        return _refuse("SCOPE_SOURCE_INVALID")

    if kind == "l2_inventory":
        raw_entries = inp.get("entries", [])
        canon_entries = []
        dir_count = 0
        for e in raw_entries:
            ek = e["kind"]
            if ek == "D":
                dir_count += 1
                canon_entries.append({"kind": "D", "mode": "0755", "path": e["path"], "size": 0})
            elif ek == "F":
                canon_entries.append({"kind": "F", "mode": e["mode"], "path": e["path"], "size": e["size"]})
            else:
                return _refuse("WIRE_MEMBER")
        canon_entries.sort(key=lambda x: x["path"].encode("utf-8"))
        h = hashlib.sha256(b"curator-l2-inventory/2\x00" + jcs_encode(canon_entries).encode("utf-8")).hexdigest()
        return _ok({"digest": f"sha256:{h}", "dir_count": dir_count})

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
        # Compiled PE custody is local. The portable object binds only the
        # descriptor and its target, independently of the trampoline compiler.
        man.pop("trampoline_sha256", None)
        if "store_refs" in man:
            man["store_refs"] = sorted(man["store_refs"])
        if "exported_commands" in man:
            man["exported_commands"] = sorted(man["exported_commands"], key=lambda x: x["command"])
        if "files" in man:
            man["files"] = sorted(man["files"], key=lambda x: x["path"].encode("utf-8"))
        h = hashlib.sha256(b"curator-generation-digest/2\x00" + jcs_encode(man).encode("utf-8")).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    if kind == "system_digest":
        files_sys = sorted(
            [{"digest": f["digest"], "mode": f["mode"], "path": f["path"]} for f in inp.get("files", []) if f.get("resume_class", "system") == "system"],
            key=lambda x: x["path"].encode("utf-8"),
        )
        payload = {
            "effective_context_digest": inp["effective_context_digest"],
            "files": files_sys,
            "full_mode_skills": sorted(inp.get("full_mode_skills", [])),
        }
        h = hashlib.sha256(b"curator-system-digest/2\x00" + jcs_encode(payload).encode("utf-8")).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    if kind == "capability_digest":
        payload = {
            "build_receipts": sorted([{"artifact_digest": r["artifact_digest"], "id": r["id"]} for r in inp.get("build_receipts", [])], key=lambda x: x["id"]),
            "exported_commands": sorted([{"binary_digest": c["binary_digest"], "command": c["command"], "owner": c["owner"]} for c in inp.get("exported_commands", [])], key=lambda x: x["command"]),
            "files": sorted([{"digest": f["digest"], "mode": f["mode"], "path": f["path"]} for f in inp.get("files", []) if f.get("resume_class", "capability") == "capability"], key=lambda x: x["path"].encode("utf-8")),
            "mcp_pins": sorted([{"approval_digest": m["approval_digest"], "name": m["name"]} for m in inp.get("mcp_pins", [])], key=lambda x: x["name"]),
            "tool_receipts": sorted([{"artifact_digest": t["artifact_digest"], "id": t["id"]} for t in inp.get("tool_receipts", [])], key=lambda x: x["id"]),
        }
        h = hashlib.sha256(b"curator-capability-digest/2\x00" + jcs_encode(payload).encode("utf-8")).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    if kind == "plan_digest":
        spec_doc = dict(inp["launch_spec"])
        spec_doc.pop("plan_digest", None)
        typed_err = _check_typed_lf_tab_and_signed(spec_doc, "curator-launch-spec/2")
        if typed_err:
            return _refuse(typed_err)
        try:
            canon_bytes = jcs_encode(spec_doc, allow_signed_int=True).encode("utf-8")
        except ValueError as exc:
            return _refuse(str(exc))
        h = hashlib.sha256(b"curator-launch-digest/2\x00" + canon_bytes).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    if kind == "effective_context":
        ec = dict(inp["effective_context"])
        h = hashlib.sha256(b"curator-context-digest/2\x00" + jcs_encode(ec).encode("utf-8")).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    if kind == "mcp_approval":
        raw_entries = inp.get("mcp_entries", [])
        if not isinstance(raw_entries, list) or any(
            not isinstance(x, dict) or not isinstance(x.get("name"), str) or not x["name"]
            for x in raw_entries
        ):
            return _refuse("WIRE_MEMBER")
        names = [x["name"] for x in raw_entries]
        if len(names) != len(set(names)):
            return _refuse("WIRE_MEMBER")
        entries = sorted(raw_entries, key=lambda x: x["name"].encode("utf-8"))
        try:
            canon_bytes = jcs_encode(entries).encode("utf-8")
        except ValueError as exc:
            return _refuse(str(exc))
        h = hashlib.sha256(b"curator-mcp-approval/2\x00" + canon_bytes).hexdigest()
        return _ok({"digest": f"sha256:{h}"})

    try:
        if kind == "entry_value":
            syntax = inp.get("syntax")
            if syntax in ("json", "jsonc"):
                _dreq(("value" in inp) != ("json_text" in inp))
                value = inp.get("value")
                if "json_text" in inp:
                    text = inp["json_text"]
                    _dreq(isinstance(text, str))
                    pre_err = _lexical_prepass(text.encode("utf-8"))
                    if pre_err is not None:
                        return _refuse(pre_err)
                    try:
                        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_non_finite)
                    except (ValueError, RecursionError):
                        return _refuse("WIRE_JSON")
                try:
                    val_bytes = _jcs_encode_rfc8785(value).encode("utf-8")
                except ValueError as exc:
                    return _refuse(str(exc))
            elif syntax == "toml":
                has_ast = "toml_ast" in inp
                has_text = "toml_text" in inp
                if has_ast == has_text:
                    return _refuse("WIRE_MEMBER")
                if has_ast:
                    toml_ast = inp.get("toml_ast")
                else:
                    toml_ast, t_err = _parse_raw_toml_to_ast(inp.get("toml_text"))
                    if t_err is not None:
                        return _refuse(t_err)
                ast_err = _validate_toml_ast(toml_ast)
                if ast_err is not None:
                    return _refuse(ast_err)
                try:
                    val_bytes = _jcs_encode_rfc8785(toml_ast).encode("utf-8")
                except ValueError as exc:
                    return _refuse(str(exc))
            elif syntax in ("line_block", "raw"):
                _dreq("raw_text" in inp and isinstance(inp["raw_text"], str))
                val_bytes = inp["raw_text"].replace("\r\n", "\n").encode("utf-8")
            else:
                raise _DigestMemberError()
            h = hashlib.sha256(b"curator-entry-value/2\x00" + syntax.encode("utf-8") + b"\x00" + val_bytes).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "protected_commands":
            payload = {
                "commands": sorted(inp["commands"]),
                "inventory_version": inp["inventory_version"],
                "reserved_prefixes": sorted(inp["reserved_prefixes"]),
                "windows_executable_suffixes": sorted(inp["windows_executable_suffixes"]),
            }
            h = hashlib.sha256(b"curator-protected-commands/2\x00" + jcs_encode(payload).encode("utf-8")).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "home_id":
            obj = {"credential_domain": inp["credential_domain"], "profile": inp["profile"], "runtime_id": inp["runtime_id"]}
            if inp.get("project_id"):
                obj["project_id"] = inp["project_id"]
            if "slot_tag" in inp and inp["slot_tag"] is not None:
                st = inp["slot_tag"]
                _dreq(isinstance(st, str) and len(st) <= 48 and _is_valid_safe_name(st))
                obj["slot_tag"] = st
            h = hashlib.sha256(b"curator-home-id/2\x00" + jcs_encode(obj).encode("utf-8")).hexdigest()[:32]
            return _ok({"digest": h})

        if kind == "consumer_id":
            obj = {"scope": inp["scope"]}
            if inp.get("profile_name"):
                obj["profile_name"] = inp["profile_name"]
            if inp.get("project_id"):
                obj["project_id"] = inp["project_id"]
            if inp.get("worktree_leaf"):
                obj["worktree_leaf"] = inp["worktree_leaf"]
            h = hashlib.sha256(b"curator-consumer-id/2\x00" + jcs_encode(obj).encode("utf-8")).hexdigest()[:32]
            return _ok({"digest": h})

        if kind == "scope_lock":
            root_str = inp["canonical_project_root"]
            h = hashlib.sha256(b"curator-scope-lock/2\x00" + root_str.encode("utf-8")).hexdigest()[:32]
            return _ok({"lock_key": f"scope-project-{h}.lock", "digest": h})

        if kind == "go_scan_surface":
            raw_entries = inp.get("entries", [])
            _dreq(isinstance(raw_entries, list))
            tree_items: list[tuple[str, str]] = []
            entries = []
            for e in raw_entries:
                _dreq(isinstance(e, dict))
                ek = e.get("kind")
                emode = e.get("mode")
                epath = e.get("path")
                esha = e.get("sha256")
                _dreq(ek in ("F", "D") and emode in ("0644", "0755") and isinstance(epath, str) and isinstance(esha, str))
                if ek == "F":
                    _dreq(_decode_hex_exact(esha, 32) is not None)
                else:
                    _dreq(emode == "0755" and esha == "")
                tree_items.append((epath, "file" if ek == "F" else "dir"))
                entries.append({"kind": ek, "mode": emode, "path": epath, "sha256": esha})
            perr = _validate_tree_paths_cr_lock_005(ctx, tree_items)
            if perr is not None:
                return _refuse(perr)
            entries.sort(key=lambda x: x["path"].encode("utf-8"))
            h = hashlib.sha256(b"curator-go-scan-surface/2\x00" + jcs_encode(entries).encode("utf-8")).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "checkpoint_state_id":
            c = inp.get("checkpoint")
            req_fields = (
                "batch_root",
                "batch_size",
                "checkpoint_seq",
                "denials_root",
                "issued_at_unix",
                "log_id",
                "revocation_state_seq",
                "tree_size",
            )
            _dreq(isinstance(c, dict) and all(f in c for f in req_fields))
            assert isinstance(c, dict)
            payload = {f: c[f] for f in req_fields}
            try:
                canon_bytes = jcs_encode(payload).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            return _ok({"digest": h_tag("curator-checkpoint-state-id/2", canon_bytes).hex()})

        if kind == "signing_digest_512":
            rec_type = inp.get("record_type", inp.get("tag"))
            body = inp.get("body")
            _dreq(
                isinstance(rec_type, str)
                and 3 <= len(rec_type) <= 128
                and bool(re.fullmatch(r"(curator|seallink)-[a-z0-9-]+/[1-9][0-9]{0,3}", rec_type))
                and isinstance(body, dict)
            )
            assert isinstance(rec_type, str) and isinstance(body, dict)
            allow_lf = rec_type in ("curator-registry-notary/2", "curator-qualification-record/2")
            if allow_lf:
                signed = {"payload": body} if rec_type == "curator-registry-notary/2" else body
                err = _check_typed_lf_tab_and_signed(signed, rec_type)
                if err:
                    return _refuse(err)
            try:
                canon_bytes = jcs_encode(body, allow_lf=allow_lf).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            dig = h_tag512(rec_type, canon_bytes)
            return _ok({"digest": dig.hex(), "digest_b64url": pqc.b64url_encode(dig)})

        if kind == "cred_id":
            pol = inp.get("policy")
            _dreq(isinstance(pol, dict) and set(pol.keys()) == {"alg", "m", "pks"})
            assert isinstance(pol, dict)
            pol_alg = pol.get("alg")
            m_val = pol.get("m")
            pks = pol.get("pks")
            _dreq(
                pol_alg in PQ_ROLE_ALGORITHMS
                and type(m_val) is int
                and isinstance(pks, list)
                and bool(pks)
            )
            assert isinstance(pks, list) and isinstance(m_val, int) and isinstance(pol_alg, str)
            decoded_pks = _validate_threshold_policy_pks(ctx, pol_alg, pks)
            _dreq(decoded_pks is not None and 1 <= m_val <= len(decoded_pks))
            try:
                canon_bytes = jcs_encode(pol).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            return _ok({"digest": hashlib.sha256(canon_bytes).hexdigest()})

        if kind == "projection_digest":
            plan = inp.get("projection_plan")
            _dreq(isinstance(plan, dict))
            typed_err = _check_typed_lf_tab_and_signed(plan, "curator-projection-plan/2")
            if typed_err:
                return _refuse(typed_err)
            try:
                canon_bytes = jcs_encode(plan, allow_signed_int=True, allow_lf=True, allow_tab=True).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            h = hashlib.sha256(b"curator-projection-digest/2\x00" + canon_bytes).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "toolchain_digest":
            comp = inp.get("compiler")
            plat = inp.get("platform")
            ver = inp.get("version")
            bsha = inp.get("binary_sha256")
            _dreq(
                isinstance(comp, str)
                and bool(comp)
                and isinstance(plat, str)
                and bool(plat)
                and isinstance(ver, str)
                and bool(ver)
                and isinstance(bsha, str)
                and _decode_hex_exact(bsha, 32) is not None
            )
            assert isinstance(comp, str) and isinstance(plat, str) and isinstance(ver, str) and isinstance(bsha, str)
            try:
                canon_bytes = jcs_encode({
                    "binary_sha256": bsha,
                    "compiler": comp,
                    "platform": plat,
                    "version": ver,
                }).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            h = hashlib.sha256(b"curator-toolchain-digest/2\x00" + canon_bytes).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "dependency_pin":
            pin_kind = inp.get("pin_kind")
            pin_id = inp.get("pin_id")
            target = inp.get("target")
            _dreq(isinstance(pin_kind, str) and bool(pin_kind) and isinstance(pin_id, str) and bool(pin_id))
            assert isinstance(pin_kind, str) and isinstance(pin_id, str)
            try:
                if pin_kind in ("approval", "qualification", "system_policy", "workspace_trust", "gateway_profile", "local_model_profile", "auth_adapter"):
                    _dreq(isinstance(target, dict))
                    target_bytes = jcs_encode(target).encode("utf-8")
                elif pin_kind == "hook_inventory":
                    _dreq(isinstance(target, list) and all(isinstance(x, dict) and isinstance(x.get("path"), str) for x in target))
                    assert isinstance(target, list)
                    sorted_hooks = sorted(target, key=lambda x: x["path"].encode("utf-8"))
                    target_bytes = jcs_encode(sorted_hooks).encode("utf-8")
                elif pin_kind == "revocation_hwm":
                    _dreq(isinstance(target, dict) and {"log_id", "revocation_state_seq", "tree_size"}.issubset(target.keys()))
                    assert isinstance(target, dict)
                    hwm_obj = {
                        "log_id": target["log_id"],
                        "revocation_state_seq": target["revocation_state_seq"],
                        "tree_size": target["tree_size"],
                    }
                    target_bytes = jcs_encode(hwm_obj).encode("utf-8")
                elif pin_kind in ("mcp_consent", "project_context", "lock"):
                    _dreq(isinstance(target, str) and bool(target))
                    assert isinstance(target, str)
                    target_bytes = target.encode("utf-8")
                else:
                    raise _DigestMemberError()
            except ValueError as exc:
                return _refuse(str(exc))
            raw = b"curator-dependency-pin/2\x00" + pin_kind.encode("utf-8") + b"\x00" + pin_id.encode("utf-8") + b"\x00" + target_bytes
            return _ok({"digest": f"sha256:{hashlib.sha256(raw).hexdigest()}"})

        if kind == "consent_target":
            scope_kind = inp.get("scope_kind")
            subj = inp.get("subject_target")
            required_keys_map = {
                "system_context": {"effective_context_digest"},
                "machine_base": {"layer_digest"},
                "project_context": {"context_digest", "project_id"},
                "mcp_delta": {"mcp_approval_digest", "scope"},
                "source_build": {"driver", "package_target", "source_tree_digest"},
                "dir_move": {"new_canonical_path", "old_canonical_path", "repo_identity"},
                "auth_delta": {"adapter_digest", "service_id", "skill_id"},
            }
            req_keys = required_keys_map.get(scope_kind)
            _dreq(req_keys is not None and isinstance(subj, dict) and set(subj.keys()) == req_keys)
            assert isinstance(scope_kind, str) and isinstance(subj, dict)
            if scope_kind == "auth_delta":
                _dreq(
                    _is_valid_tagged_digest(ctx, subj["adapter_digest"])
                    and _is_valid_safe_name(subj["service_id"])
                    and _is_valid_safe_name(subj["skill_id"])
                )
            try:
                canon_bytes = jcs_encode(subj).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            raw = b"curator-consent-target/2\x00" + scope_kind.encode("utf-8") + b"\x00" + canon_bytes
            return _ok({"digest": f"sha256:{hashlib.sha256(raw).hexdigest()}"})

        if kind == "admission_key":
            fields = ("session_id", "launch_id", "operation", "operation_id")
            _dreq(all(isinstance(inp.get(f), str) and bool(inp.get(f)) for f in fields))
            raw = (
                b"curator-admission-key/2\x00"
                + inp["session_id"].encode("utf-8") + b"\x00"
                + inp["launch_id"].encode("utf-8") + b"\x00"
                + inp["operation"].encode("utf-8") + b"\x00"
                + inp["operation_id"].encode("utf-8")
            )
            return _ok({"digest": hashlib.sha256(raw).hexdigest()[:32]})

        if kind == "anchor_set_digest":
            anchors = inp.get("trust_anchors")
            _dreq(isinstance(anchors, list) and all(isinstance(a, dict) and isinstance(a.get("key_id"), str) for a in anchors))
            assert isinstance(anchors, list)
            norm_anchors: list[dict[str, Any]] = []
            for a in anchors:
                a_copy = dict(a)
                if "roles" in a_copy:
                    _dreq(isinstance(a_copy["roles"], list) and all(isinstance(r, str) for r in a_copy["roles"]))
                    a_copy["roles"] = sorted(a_copy["roles"])
                norm_anchors.append(a_copy)
            sorted_anchors = sorted(norm_anchors, key=lambda a: a["key_id"].encode("utf-8"))
            try:
                canon_bytes = jcs_encode(sorted_anchors).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            h = hashlib.sha256(b"curator-anchor-set-digest/2\x00" + canon_bytes).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "run_op":
            op_id = inp.get("operation_id")
            owner = inp.get("owner")
            _dreq(
                isinstance(op_id, str)
                and bool(re.fullmatch(r"[A-Za-z0-9._-]{16,128}", op_id))
                and isinstance(owner, str)
                and bool(re.fullmatch(r"(operator|[a-z][a-z0-9._-]{0,63}:[a-z0-9][a-z0-9._-]{0,63})", owner))
            )
            assert isinstance(op_id, str) and isinstance(owner, str)
            h = hashlib.sha256(
                b"curator-run-op/2\x00" + owner.encode("utf-8") + b"\x00" + op_id.encode("utf-8")
            ).hexdigest()[:32]
            return _ok({"digest": f"run-{h}"})

        if kind == "op_id":
            cli_op_id = inp.get("cli_operation_id", inp.get("operation_id"))
            _dreq(isinstance(cli_op_id, str) and bool(re.fullmatch(r"[A-Za-z0-9._-]{16,128}", cli_op_id)))
            assert isinstance(cli_op_id, str)
            if re.fullmatch(r"[0-9a-f]{32,64}", cli_op_id):
                return _ok({"digest": cli_op_id, "derived": False})
            h = hashlib.sha256(b"curator-op-id/2\x00" + cli_op_id.encode("utf-8")).hexdigest()[:32]
            return _ok({"digest": h, "derived": True})

        if kind == "run_request_digest":
            req_doc = inp.get("run_request")
            owner = inp.get("owner")
            wfid = inp.get("workspace_file_id")
            resolved_cwd = inp.get("resolved_cwd")
            pdd = inp.get("policy_defaults_digest")
            op_id = inp.get("operation_id")
            _owner_re = r"(operator|[a-z][a-z0-9._-]{0,63}:[a-z0-9][a-z0-9._-]{0,63})"
            _dreq(
                isinstance(req_doc, dict)
                and req_doc.get("type") == "curator-run-request/2"
                and isinstance(owner, str)
                and bool(re.fullmatch(_owner_re, owner))
                and isinstance(wfid, dict)
                and wfid.get("platform") in ("linux", "darwin", "windows")
                and isinstance(wfid.get("boot_id"), str) and 1 <= len(wfid["boot_id"]) <= 128
                and isinstance(wfid.get("volume_id"), str)
                and bool(re.fullmatch(r"(0|[1-9][0-9]{0,38})", wfid["volume_id"]))
                and int(wfid["volume_id"]) <= MAX_UINT128
                and isinstance(wfid.get("file_id"), str)
                and bool(re.fullmatch(r"(0|[1-9][0-9]{0,38})", wfid["file_id"]))
                and int(wfid["file_id"]) <= MAX_UINT128
                and set(wfid.keys()).issubset({"platform", "boot_id", "volume_id", "file_id", "volume_uuid"})
                and ("volume_uuid" not in wfid or (isinstance(wfid["volume_uuid"], str) and 1 <= len(wfid["volume_uuid"]) <= 128))
                and isinstance(resolved_cwd, str)
                and 1 <= len(resolved_cwd) <= 1024
                and isinstance(pdd, str)
                and _is_valid_tagged_digest(ctx, pdd)
                and isinstance(op_id, str)
                and bool(re.fullmatch(r"[A-Za-z0-9._-]{16,128}", op_id))
            )
            assert isinstance(req_doc, dict) and isinstance(op_id, str) and isinstance(owner, str)
            # SCH-H3-F1 / DEC-25: Validate full RunRequest schema (incl. GitBranchName, SafeName, closed props) + semantic checks + env denylist
            rr_schema: dict[str, Any] = {
                "$schema": ctx.cfg["schema_draft"],
                "$ref": f"{ctx.cfg['spec_base_url'].rstrip('/')}/schemas/curator-session.schema.json#/$defs/RunRequest",
            }
            rr_val = ctx.validator_for("curator-session.schema.json#/$defs/RunRequest", rr_schema)
            if next(rr_val.iter_errors(req_doc), None) is not None:
                return _refuse("WIRE_MEMBER")
            rr_sem_err = _validate_semantic_schema_nodes(
                ctx, req_doc, rr_schema, "curator-session.schema.json", set()
            )
            if rr_sem_err is not None:
                return _refuse(rr_sem_err)
            rr_w3_err = _validate_w3_wire_semantics(ctx, req_doc, "curator-run-request/2")
            if rr_w3_err is not None:
                return _refuse(rr_w3_err)
            if "operation_id" in req_doc:
                _dreq(req_doc["operation_id"] == op_id)
            if "owner" in req_doc:
                _dreq(req_doc["owner"] == owner)
            iss = req_doc.get("issued_at_unix")
            exp = req_doc.get("expires_at_unix")
            _dreq(type(iss) is int and type(exp) is int and 0 <= iss <= exp <= iss + 300 and exp <= MAX_UINT53)
            assert isinstance(iss, int) and isinstance(exp, int)
            # DEC-25: Validate optional now_utc / pruned_before_unix BEFORE ledger lookup (clock_skew_seconds = 0)
            now_u = inp.get("now_utc")
            pruned_u = inp.get("pruned_before_unix")
            if now_u is not None:
                _dreq(type(now_u) is int and 0 <= now_u <= MAX_UINT53)
                if iss > now_u or now_u > exp:
                    return _refuse("SESSION_OPERATION_CONFLICT")
            if pruned_u is not None:
                _dreq(type(pruned_u) is int and 0 <= pruned_u <= MAX_UINT53)
                if iss <= pruned_u or (now_u is not None and pruned_u >= now_u):
                    return _refuse("SESSION_OPERATION_CONFLICT")
            # DEC-25: Exclude issued_at_unix & expires_at_unix alongside operation_id from req_body so retries stay idempotent
            req_body = {
                k: v for k, v in req_doc.items()
                if k not in ("operation_id", "issued_at_unix", "expires_at_unix")
            }
            preimage_obj = {
                "operation_id": op_id,
                "owner": owner,
                "policy_defaults_digest": pdd,
                "request": req_body,
                "resolved_cwd": resolved_cwd,
                "workspace_file_id": wfid,
            }
            try:
                canon_bytes = jcs_encode(preimage_obj).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            h = hashlib.sha256(b"curator-run-request-digest/2\x00" + canon_bytes).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "request_digest":
            op_name = inp.get("operation")
            payload_doc = inp.get("payload")
            _dreq(
                isinstance(op_name, str)
                and bool(op_name)
                and isinstance(payload_doc, dict)
                and ("idempotency_mode" not in inp or type(inp["idempotency_mode"]) is bool)
            )
            assert isinstance(payload_doc, dict)
            # S-3r: WAL idempotency_mode for spawn excludes ephemeral per-attempt pipe transport fields
            if inp.get("idempotency_mode") is True and op_name == "spawn":
                payload_doc = {
                    k: v for k, v in payload_doc.items()
                    if k not in ("env_secret_pipe_name", "env_secret_pipe_nonce")
                }
            # Allow signed safe integers strictly inside EntryValue subtrees (R2 HIGH-02)
            _req_signed_prefixes = (
                ("launch_spec", "native_trust_projection", "entry_value"),
                ("projection_plan", "writes", "*", "entry_value"),
                ("entry_value",),
            )

            def _chk_req_signed(node: Any, path: tuple[str | int, ...]) -> str | None:
                if isinstance(node, dict):
                    for kk, vv in node.items():
                        e = _chk_req_signed(vv, path + (kk,))
                        if e:
                            return e
                elif isinstance(node, list):
                    for ii, item in enumerate(node):
                        e = _chk_req_signed(item, path + (ii,))
                        if e:
                            return e
                elif isinstance(node, int) and not isinstance(node, bool) and node < 0:
                    if not any(_path_has_prefix(path, pfx) for pfx in _req_signed_prefixes):
                        return "WIRE_NUMBER"
                return None

            s_err = _chk_req_signed(payload_doc, ())
            if s_err:
                return _refuse(s_err)
            try:
                canon_bytes = jcs_encode(
                    {"operation": op_name, "payload": payload_doc},
                    allow_signed_int=True,
                    allow_lf=True,
                    allow_tab=True,
                ).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            h = hashlib.sha256(canon_bytes).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "project_context_copy":
            raw_mods = inp.get("modules")
            _dreq(isinstance(raw_mods, list))
            assert isinstance(raw_mods, list)
            norm_mods: list[dict[str, str]] = []
            seen_mod_paths: set[str] = set()
            for mod_item in raw_mods:
                _dreq(isinstance(mod_item, dict) and set(mod_item.keys()) == {"rel_path", "content_digest"})
                rp = mod_item["rel_path"]
                cd = mod_item["content_digest"]
                _dreq(
                    isinstance(rp, str)
                    and bool(rp)
                    and _u151_nfc(rp) == rp
                    and _validate_rel_path_segments(rp) is None
                    and rp not in seen_mod_paths
                    and isinstance(cd, str)
                    and _is_valid_tagged_digest(ctx, cd)
                )
                seen_mod_paths.add(rp)
                norm_mods.append({"content_digest": cd, "rel_path": rp})
            norm_mods.sort(key=lambda x: x["rel_path"].encode("utf-8"))
            try:
                canon_bytes = jcs_encode(norm_mods).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            h = hashlib.sha256(b"curator-project-context-copy/2\x00" + canon_bytes).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "test_id":
            seed_hex = inp.get("seed_hex")
            k_idx = inp.get("k")
            prefix = inp.get("prefix", "")
            _dreq(
                isinstance(seed_hex, str)
                and bool(re.fullmatch(r"[0-9a-f]{32}", seed_hex))
                and type(k_idx) is int
                and 0 <= k_idx <= (1 << 64) - 1
                and isinstance(prefix, str)
                and prefix in ("", "proj-", "ses-")
            )
            assert isinstance(seed_hex, str) and isinstance(k_idx, int) and isinstance(prefix, str)
            h32 = hashlib.sha256(
                b"curator-test-id/2\x00" + seed_hex.encode("ascii") + b"\x00" + struct.pack(">Q", k_idx)
            ).hexdigest()[:32]
            return _ok({"digest": f"{prefix}{h32}"})

        if kind == "test_cap":
            seed_hex = inp.get("seed_hex")
            label = inp.get("label")
            seq_idx = inp.get("seq")
            _dreq(
                isinstance(seed_hex, str)
                and bool(re.fullmatch(r"[0-9a-f]{32}", seed_hex))
                and isinstance(label, str)
                and label in ("read", "control", "broker")
                and type(seq_idx) is int
                and 0 <= seq_idx <= MAX_UINT53
            )
            assert isinstance(seed_hex, str) and isinstance(label, str) and isinstance(seq_idx, int)
            h = hashlib.sha256(
                b"curator-test-cap/2\x00"
                + seed_hex.encode("ascii")
                + b"\x00"
                + label.encode("ascii")
                + b"\x00"
                + str(seq_idx).encode("ascii")
            ).hexdigest()
            return _ok({"digest": h})

        if kind == "model_bundle_sha256":
            dig, derr = _compute_model_bundle_digest(ctx, inp.get("entries"))
            if derr is not None or dig is None:
                return _refuse(derr or "WIRE_MEMBER")
            return _ok({"digest": dig})

        if kind == "gateway_template_digest":
            tpl = inp.get("template")
            _dreq(isinstance(tpl, dict))
            assert isinstance(tpl, dict)
            try:
                canon_bytes = jcs_encode(tpl).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            h = hashlib.sha256(b"curator-gateway-template/2\x00" + canon_bytes).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "route_witness_digest":
            wit = inp.get("witness")
            _dreq(isinstance(wit, dict))
            assert isinstance(wit, dict)
            body = {k: v for k, v in wit.items() if k not in ("signatures", "witness_digest")}
            try:
                canon_bytes = jcs_encode(body).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            h = hashlib.sha256(b"curator-route-witness-digest/2\x00" + canon_bytes).hexdigest()
            return _ok({"digest": f"sha256:{h}"})

        if kind == "gateway_chain_digest":
            cid = inp.get("chain_id")
            chi = inp.get("connect_hop_index")
            hops = inp.get("hops")
            _dreq(
                _is_valid_safe_name(cid)
                and isinstance(hops, list)
                and 1 <= len(hops) <= 4
                and (chi is None or (type(chi) is int and 0 <= chi < len(hops)))
            )
            assert isinstance(cid, str) and isinstance(hops, list)
            _hop_req = {"hop_index", "gateway_id", "gateway_profile_sha256", "driver", "auth_mode"}
            for idx_h, hop in enumerate(hops):
                _dreq(
                    isinstance(hop, dict)
                    and set(hop.keys()) == _hop_req
                    and type(hop["hop_index"]) is int
                    and hop["hop_index"] == idx_h
                    and _is_valid_safe_name(hop["gateway_id"])
                    and _decode_hex_exact(hop["gateway_profile_sha256"], 32) is not None
                    and hop["driver"] in _GATEWAY_DRIVERS
                    and hop["auth_mode"] in _GATEWAY_AUTH_MODES
                )
            return _ok({"digest": _compute_gateway_chain_digest(cid, chi, hops)})

        if kind == "vault_entry_aad":
            svc = inp.get("service")
            acct = inp.get("account_id")
            ver = inp.get("version")
            _dreq(
                isinstance(svc, str)
                and bool(svc)
                and isinstance(acct, str)
                and bool(acct)
                and type(ver) is int
                and 1 <= ver <= MAX_UINT53
            )
            assert isinstance(svc, str) and isinstance(acct, str) and isinstance(ver, int)
            try:
                aad_bytes = b"curator-vault-entry/2\x00" + jcs_encode(
                    {"account_id": acct, "service": svc, "version": ver}
                ).encode("utf-8")
            except ValueError as exc:
                return _refuse(str(exc))
            return _ok({
                "aad_hex": aad_bytes.hex(),
                "digest": f"sha256:{hashlib.sha256(aad_bytes).hexdigest()}",
            })

        if kind == "acquire_idempotency_digest":
            dig = _compute_acquire_idempotency_digest(inp)
            _dreq(dig is not None)
            assert isinstance(dig, str)
            return _ok({"digest": dig})
    except _DigestMemberError:
        return _refuse("WIRE_MEMBER")

    return _refuse("WIRE_MEMBER")


def _parse_v1_strict(raw_text: str) -> tuple[str | None, dict[str, Any] | None, bool]:
    """Run SPEC-01 Steps 1-4 strict parsing on v1 raw_text after stripping at most ONE optional leading UTF-8 BOM."""
    had_bom = raw_text.startswith("\ufeff")
    obj, error = _parse_strict_json(raw_text.removeprefix("\ufeff"))
    return error, obj, had_bom


_FORBIDDEN_PROTO_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_V1_SHELL_SCRIPT_EXTS = (".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1")
_MCP_FORBIDDEN_RUNNERS_RE = re.compile(r"(?:^|[/:@=_.+\-\s])(?:npx|pnpx|bunx|uvx)(?:$|[/:@=_.+\-\s])", re.IGNORECASE)
_MCP_FORBIDDEN_SCHEMES_RE = re.compile(r"://|file:|git\+|https?:|ssh:|ftp:|@(?:http|file|git\+)", re.IGNORECASE)
_MCP_PACKAGE_REF_RE = re.compile(r"^(@[a-z0-9._-]+/)?[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}(==|@)[A-Za-z0-9._+-]{1,128}\Z")
_GIT_TAG_BASE_RE = re.compile(r"^[^-./\x00-\x20\x7f~^:?*\[\\][^\x00-\x20\x7f~^:?*\[\\]*\Z")
_GIT_TAG_PREFIX_RE = re.compile(r"^[a-z0-9_][a-z0-9._/-]{0,63}\Z")
_GIT_TAG_PREFIX_LOCK_RE = re.compile(r"\.[Ll][Oo][Cc][Kk](?:$|/)")
_GIT_TAG_PREFIX_REFS_RE = re.compile(r"^[Rr][Ee][Ff][Ss]/")
_SOURCE_DATE_EPOCH_RE = re.compile(r"^[0-9]+\Z")
_OID_HEX_RE = re.compile(r"^([0-9a-f]{40}|[0-9a-f]{64})\Z")
_SAFE_NAME_STRICT_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,126}[a-z0-9_-])?\Z")
_AGENT_VISIBLE_TEXT_EXTS = (
    ".md", ".markdown", ".txt", ".rst", ".adoc",
    ".json", ".jsonc", ".jsonl", ".yaml", ".yml", ".toml",
    ".xml", ".svg", ".html", ".htm", ".csv", ".tsv",
    ".ini", ".cfg", ".conf", ".prompt", ".tmpl", ".tpl", ".j2", ".jinja", ".jinja2",
)


def _is_valid_safe_name(val: Any) -> bool:
    if not isinstance(val, str) or not _SAFE_NAME_STRICT_RE.match(val):
        return False
    stem = _ascii_lower(val).split(".", 1)[0]
    if stem in WINDOWS_RESERVED_DEVICES:
        return False
    return True


def _is_valid_git_tag_prefix(val: Any) -> bool:
    if not isinstance(val, str) or not _GIT_TAG_PREFIX_RE.match(val):
        return False
    if ".." in val or "//" in val or "/." in val or "./" in val:
        return False
    if _GIT_TAG_PREFIX_LOCK_RE.search(val) or _GIT_TAG_PREFIX_REFS_RE.search(val):
        return False
    return True


def _has_build_env_control_chars(val: str) -> bool:
    return any(
        ord(c) < 0x20
        or (0x7F <= ord(c) <= 0x9F)
        or _u151_is_forbidden_format(ord(c))
        for c in val
    )


def _has_proto_pollution_keys(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _FORBIDDEN_PROTO_KEYS or _has_proto_pollution_keys(v):
                return True
    elif isinstance(obj, list):
        for x in obj:
            if _has_proto_pollution_keys(x):
                return True
    return False


def _is_valid_git_tag_name(tag: Any) -> bool:
    if not isinstance(tag, str) or not (1 <= len(tag) <= 128):
        return False
    if tag == "@":
        return False
    if not _GIT_TAG_BASE_RE.match(tag):
        return False
    if ".." in tag or "@{" in tag or "//" in tag or "/." in tag or "./" in tag:
        return False
    low = _ascii_lower(tag)
    if low.startswith("refs/") or tag.endswith(".") or tag.endswith("/"):
        return False
    if any(seg.endswith(".lock") for seg in low.split("/")):
        return False
    if _u151_nfc(tag) != tag:
        return False
    if any(
        ch.isspace()
        or (0x80 <= ord(ch) <= 0x9F)
        or _u151_is_forbidden_format(ord(ch))
        or not _u151_is_assigned(ord(ch))
        for ch in tag
    ):
        return False
    return True


def _build_source_dir_overlaps_runtime_roots(
    ctx: SpecContext,
    source_dir: str,
    extra_runtime_roots: set[str] | None = None,
) -> bool:
    """CR-MNFT-004: builds[].source_dir MUST NOT equal '.' or overlap any agent-visible/runtime root (casefold + $UpCase)."""
    if source_dir == ".":
        return True
    runtime_roots = set(ctx.closed_skill_package_roots) | {"scripts"} | (extra_runtime_roots or set())
    b_fkeys = _path_fold_keys(source_dir)
    for rr in runtime_roots:
        r_fkeys = _path_fold_keys(rr)
        for (_, bk), (_, rk) in zip(b_fkeys, r_fkeys):
            if bk == rk or bk.startswith(rk + "/") or rk.startswith(bk + "/"):
                return True
    return False


def _is_valid_mcp_package_ref(ref: Any) -> bool:
    if not isinstance(ref, str) or not (1 <= len(ref) <= 256):
        return False
    if not _MCP_PACKAGE_REF_RE.match(ref):
        return False
    if ".." in ref or _MCP_FORBIDDEN_SCHEMES_RE.search(ref) or _MCP_FORBIDDEN_RUNNERS_RE.search(ref):
        return False
    return True


def _is_shell_script_path(path: Any) -> bool:
    return isinstance(path, str) and _ascii_lower(path.rstrip(" .")).endswith(_V1_SHELL_SCRIPT_EXTS)


def _v1_derive_module_id(path: str) -> str:
    low = _ascii_lower(path)
    cleaned = "".join(c if ("a" <= c <= "z" or "0" <= c <= "9" or c in "._-") else "-" for c in low)
    cleaned = cleaned.strip("._-")
    if (
        cleaned
        and len(cleaned) <= 128
        and _SAFE_NAME_STRICT_RE.match(cleaned)
        and cleaned.split(".", 1)[0] not in WINDOWS_RESERVED_DEVICES
    ):
        return cleaned
    return "mod-" + hashlib.sha256(path.encode("utf-8")).hexdigest()[:8]


def _validate_git_endpoint_and_ssrf(ctx: SpecContext, ep: Any) -> str | None:
    if not isinstance(ep, str) or not ep:
        return "SCOPE_SOURCE_INVALID"
    err, host = _validate_endpoint(ctx, ep)
    if err:
        return err
    if host and _ssrf_blocked_for_target(host, None, None, False):
        return "TRANSPORT_ENDPOINT_DENIED"
    return None


def _is_v1_forbidden_mcp(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return True
    if entry.get("transport") == "stdio" or "command" in entry or "args" in entry:
        return True
    srv = entry.get("server")
    if srv is not None:
        if not isinstance(srv, dict):
            return True
        if srv.get("kind") == "stdio" or _is_v1_forbidden_mcp(srv):
            return True
    for k in ("command", "url", "git", "endpoint", "package_ref"):
        v = entry.get(k)
        if isinstance(v, str) and (
            _MCP_FORBIDDEN_RUNNERS_RE.search(v)
            or v.lower().startswith("http://")
            or (k == "package_ref" and _MCP_FORBIDDEN_SCHEMES_RE.search(v))
        ):
            return True
    return False


class _V1ManifestError(Exception):
    pass


def _v1_req(cond: bool) -> None:
    if not cond:
        raise _V1ManifestError()


def _v1_check_str_keys(obj: dict[str, Any], allowed: frozenset[str], str_keys: tuple[str, ...] = ()) -> None:
    _v1_req(all(k in allowed for k in obj))
    for k in str_keys:
        if k in obj:
            _v1_req(isinstance(obj[k], str))


def _v1_validate_mcp_decl(mc: Any) -> dict[str, Any]:
    _v1_req(isinstance(mc, dict))
    _v1_check_str_keys(mc, frozenset({"name", "exposure_class", "server", "auth"}), ("name", "exposure_class"))
    srv = mc.get("server")
    _v1_req(isinstance(srv, dict))
    skind = srv.get("kind")
    if skind == "endpoint":
        _v1_check_str_keys(srv, frozenset({"kind", "endpoint"}), ("kind", "endpoint"))
    elif skind == "package":
        _v1_check_str_keys(srv, frozenset({"kind", "package_ref", "runtime_pin"}), ("kind", "package_ref", "runtime_pin"))
        _v1_req("package_ref" in srv and "runtime_pin" in srv)
        _v1_req(srv["runtime_pin"] in ("uv_wheel", "binary") and _is_valid_mcp_package_ref(srv["package_ref"]))
    else:
        raise _V1ManifestError()
    auth = mc.get("auth")
    _v1_req(isinstance(auth, dict))
    _v1_check_str_keys(auth, frozenset({"mode", "credential_ref_id"}), ("mode", "credential_ref_id"))
    return mc


def _v1_validate_tool_dep(td: Any) -> dict[str, Any]:
    _v1_req(isinstance(td, dict))
    _v1_check_str_keys(td, frozenset({"name", "version", "catalog", "command"}), ("name", "version", "catalog", "command"))
    return td


def _v1_parse_source_def(sdef: Any, *, allow_local: bool) -> tuple[dict[str, Any] | str | None, str | None]:
    """Parse legacy v1 source entry for agent-skill (git-only) or skillfile (git/local)."""
    if isinstance(sdef, str):
        return (sdef, None) if sdef else (None, "SCOPE_SOURCE_INVALID")
    if not isinstance(sdef, dict) or not sdef:
        return (None, "SCOPE_SOURCE_INVALID")
    has_git = ("url" in sdef or "git" in sdef)
    has_path = allow_local and ("path" in sdef)
    if has_git and has_path:
        return (None, "MANIFEST_INVALID")
    if has_git:
        allowed_k = ("kind", "url", "git", "mirrors") if allow_local else ("kind", "url", "git")
        if any(k not in allowed_k for k in sdef) or ("url" in sdef and "git" in sdef):
            return (None, "MANIFEST_INVALID")
        if "kind" in sdef and sdef["kind"] != "git":
            return (None, "SCOPE_SOURCE_INVALID")
        u = sdef.get("url") if "url" in sdef else sdef.get("git")
        if not isinstance(u, str) or not u:
            return (None, "SCOPE_SOURCE_INVALID")
        if not allow_local:
            return (u, None)
        res: dict[str, Any] = {"kind": "git", "url": u}
        if "mirrors" in sdef:
            _v1_req(isinstance(sdef["mirrors"], list) and all(isinstance(m, str) for m in sdef["mirrors"]))
            res["mirrors"] = list(sdef["mirrors"])
        return (res, None)
    if has_path:
        if any(k not in ("kind", "path") for k in sdef):
            return (None, "MANIFEST_INVALID")
        if "kind" in sdef and sdef["kind"] != "local":
            return (None, "SCOPE_SOURCE_INVALID")
        p = sdef["path"]
        if not isinstance(p, str) or not p or _u151_nfc(p) != p or _validate_rel_path_segments(p) is not None:
            return (None, "SCOPE_SOURCE_INVALID")
        return ({"kind": "local", "path": p}, None)
    allowed_all = ("kind", "url", "git", "mirrors", "path") if allow_local else ("kind", "url", "git")
    if any(k not in allowed_all for k in sdef):
        return (None, "MANIFEST_INVALID")
    return (None, "SCOPE_SOURCE_INVALID")


_V1_CAP_OBJ_KEYS = frozenset({"network", "filesystem", "exec", "secrets", "env_read", "prompt_scope"})
_V1_IGNORE_MODES = frozenset({"gitignore", "exclude", "git-exclude", "local", "auto", "none"})
_V1_SCRIPT_EXEC_POLICIES = frozenset({"script-worker-v1", "isolated", "restricted", "sandboxed", "enforced", "default"})
_V1_PROJECT_OBJ_KEYS = frozenset({"alias", "name", "id", "description", "default_profile", "default_harness"})
_V1_MCP_ALLOWED_TRANSPORTS = frozenset({"https", "streamable_http", "streamable-http", "sse", "http", "remote"})
_V1_SHELL_RUNTIMES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "bat", "powershell", "pwsh"})
_OID_SHA1_HEX_RE = re.compile(r"^[0-9a-f]{40}\Z")
_OID_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")


class _V1ShellScriptError(Exception):
    pass


class _V1InterpreterError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _V1EndpointError(Exception):
    pass


def _v1_extract_ref_pin(ref_val: Any) -> tuple[str, str]:
    """Parse real Curator v1 ref object {'kind': 'revision'|'tag'|'branch', 'value': str} or string tag."""
    if isinstance(ref_val, str):
        _v1_req(bool(ref_val) and _is_valid_git_tag_name(ref_val))
        return ("tag", ref_val)
    _v1_req(isinstance(ref_val, dict) and set(ref_val.keys()) == {"kind", "value"})
    rk = ref_val["kind"]
    rv = ref_val["value"]
    _v1_req(isinstance(rk, str) and isinstance(rv, str) and bool(rv))
    if rk == "revision":
        _v1_req(bool(_OID_HEX_RE.match(rv)))
        return ("revision", rv)
    if rk == "tag":
        _v1_req(_is_valid_git_tag_name(rv))
        return ("tag", rv)
    # rk == "branch" or any unknown ref kind MUST refuse MANIFEST_INVALID
    raise _V1ManifestError()


def _v1_extract_locked_commit(lc: Any) -> str:
    """Parse Curator v1 build_repositories.<name>.locked_commit as canonical object OR legacy raw hex string."""
    if isinstance(lc, str):
        _v1_req(bool(_OID_HEX_RE.match(lc)))
        return lc
    _v1_req(isinstance(lc, dict) and set(lc.keys()) == {"object_format", "hex"})
    fmt = lc["object_format"]
    hx = lc["hex"]
    _v1_req(isinstance(fmt, str) and isinstance(hx, str))
    if fmt == "sha1":
        _v1_req(bool(_OID_SHA1_HEX_RE.match(hx)))
        return hx
    if fmt == "sha256":
        _v1_req(bool(_OID_SHA256_HEX_RE.match(hx)))
        return hx
    raise _V1ManifestError()


def _v1_norm_dir(entry: dict[str, Any], *, is_self: bool = False) -> str:
    """Normalize v1 dir/directory fields (accepting '.' as package root '' when source != 'self')."""
    _v1_req(not ("dir" in entry and "directory" in entry))
    d_val = entry.get("dir", entry.get("directory", ""))
    _v1_req(isinstance(d_val, str))
    if d_val == ".":
        if is_self:
            raise _V1ManifestError()
        return ""
    return d_val


def _v1_validate_cap_obj(raw_caps: dict[str, Any]) -> bool:
    if any(ck not in _V1_CAP_OBJ_KEYS for ck in raw_caps):
        return False
    for ck, cv in raw_caps.items():
        if cv == "none":
            continue
        if ck == "filesystem" and cv in ("repo", "home-config"):
            continue
        if ck == "prompt_scope" and isinstance(cv, str) and bool(cv):
            continue
        if not (isinstance(cv, list) and all(isinstance(x, str) and bool(x) for x in cv)):
            return False
    return True


def run_v1_translate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Optional deterministic legacy v1 manifest translator (SPEC-02 CR-MNFT-007, module v1-compat-v1, DEC-11, DEC-17).

    Exact precedence:
      1. v1-compat-v1 enabled -> MODULE_UNSUPPORTED
      2. SPEC-01 Steps 1-4 strict JSON + depth <= 64 (after at most one optional leading UTF-8 BOM) -> WIRE_*
      3. legacy_kind + schema_version + closed key & semantic validation -> MANIFEST_INVALID / SCOPE_SOURCE_INVALID / TRANSPORT_ENDPOINT_DENIED / WIRE_MEMBER
      4. owning feature module checks (build-*-v1 / script-worker-v1 / tool-provisioning-v1 / mcp-v1) -> MODULE_UNSUPPORTED
      5. final v2 wire_validate + translated_sha256 = "sha256:" + hex(SHA256(JCS(translated_v2_doc)))
    """
    enabled = set(inp.get("enabled_modules", ["core", "v1-compat-v1"]))
    enabled.add("core")
    if "v1-compat-v1" not in enabled:
        return _refuse("MODULE_UNSUPPORTED")

    legacy_kind = inp.get("legacy_kind")
    warnings: list[str] = []
    if "raw_text" in inp:
        if not isinstance(inp["raw_text"], str):
            return _refuse("WIRE_JSON")
        p_err, raw_doc, had_bom = _parse_v1_strict(inp["raw_text"])
        if had_bom:
            warnings.append("V1_TRANSLATION_IGNORED_FIELD")
        if p_err:
            return _refuse(p_err)
    else:
        raw_doc = inp.get("raw_doc")
        if not isinstance(raw_doc, dict):
            return _refuse("WIRE_JSON")
        d_err = _check_depth_and_values(raw_doc, 1, allow_negative=False)
        if d_err:
            return _refuse(d_err)

    assert isinstance(raw_doc, dict)
    if _has_proto_pollution_keys(raw_doc):
        return _refuse("MANIFEST_INVALID")
    advisory_keys = frozenset({"locale", "author", "homepage"})
    # Accumulate requirements while translating every container. No absent
    # optional module may mask a later unconditional v1 prohibition.
    required_modules: set[str] = set()

    def _norm_mode(m: Any) -> str:
        if m is None or m in ("context", "full"):
            return "full"
        _v1_req(m == "runtime")
        return "runtime"

    def _check_pin_values(entry: dict[str, Any]) -> None:
        if "range" in entry:
            _v1_req(_is_valid_range_syntax(entry["range"]))
        if "tag" in entry:
            _v1_req(_is_valid_git_tag_name(entry["tag"]))
        if "revision" in entry:
            _v1_req(isinstance(entry["revision"], str) and bool(_OID_HEX_RE.match(entry["revision"])))

    try:
        if legacy_kind == "agents-runtime":
            # Versionless legacy agents/runtime.json fallback is LOCKED to refuse v1_shell_script_unsupported.
            return _refuse("MANIFEST_INVALID", outputs={"reason": "v1_shell_script_unsupported"})

        if legacy_kind == "agent-skill":
            sv = raw_doc.get("schema_version")
            if isinstance(sv, bool) or not isinstance(sv, int) or not (1 <= sv <= 9):
                return _refuse("MANIFEST_INVALID")
            allowed_top = frozenset({
                "schema_version", "name", "version", "min_spec_version", "description",
                "sources", "entrypoints", "capabilities", "dependencies", "skills",
                "system_commands", "builds", "build_commands", "scripts", "tools", "mcp",
                "commands", "build_roots", "build_repositories", "runtime_roots",
                "locale", "author", "homepage", "extensions",
            })
            if any(k not in allowed_top for k in raw_doc):
                return _refuse("MANIFEST_INVALID")
            name = raw_doc["name"] if "name" in raw_doc else inp.get("default_name")
            version = raw_doc["version"] if "version" in raw_doc else "0.0.0"
            _v1_req(isinstance(name, str) and bool(name) and isinstance(version, str) and bool(version))
            out: dict[str, Any] = {
                "type": "curator-skill/2",
                "name": name,
                "version": version,
            }
            for opt_k in ("min_spec_version", "description", "entrypoints", "extensions"):
                if opt_k in raw_doc:
                    out[opt_k] = raw_doc[opt_k]
            if "capabilities" in raw_doc:
                raw_caps = raw_doc["capabilities"]
                if isinstance(raw_caps, list):
                    _v1_req(all(isinstance(c, str) and c in ctx.skill_script_capabilities for c in raw_caps))
                    out["capabilities"] = list(raw_caps)
                elif isinstance(raw_caps, dict):
                    if not _v1_validate_cap_obj(raw_caps):
                        return _refuse("MANIFEST_INVALID")
                    if raw_caps:
                        warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                else:
                    return _refuse("MANIFEST_INVALID")
            for adv in advisory_keys:
                if adv in raw_doc:
                    warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            # Legacy Curator v1 build_roots & runtime_roots: validate disjoint RelPosixPath via _path_fold_keys() (APFS/NTFS-safe!) & drop with advisory warning
            b_roots = raw_doc.get("build_roots")
            r_roots = raw_doc.get("runtime_roots")
            norm_b_roots: set[str] = set()
            norm_r_roots: set[str] = set()
            if b_roots is not None:
                _v1_req(isinstance(b_roots, list))
                for br in b_roots:
                    _v1_req(isinstance(br, str) and br != "." and _u151_nfc(br) == br and _validate_rel_path_segments(br) is None)
                    norm_b_roots.add(br)
                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            if r_roots is not None:
                _v1_req(isinstance(r_roots, list))
                for rr in r_roots:
                    _v1_req(isinstance(rr, str) and _u151_nfc(rr) == rr and _validate_rel_path_segments(rr) is None)
                    norm_r_roots.add(rr)
                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            for br in norm_b_roots:
                b_fkeys = _path_fold_keys(br)
                for rr in norm_r_roots:
                    r_fkeys = _path_fold_keys(rr)
                    for (_, bk), (_, rk) in zip(b_fkeys, r_fkeys):
                        if bk == rk or bk.startswith(rk + "/") or rk.startswith(bk + "/"):
                            return _refuse("MANIFEST_INVALID")

            src_out: dict[str, str] = {}
            if "sources" in raw_doc:
                if not isinstance(raw_doc["sources"], dict):
                    return _refuse("SCOPE_SOURCE_INVALID")
                for sname, sdef in sorted(raw_doc["sources"].items()):
                    if sname == "self":
                        return _refuse("WIRE_MEMBER")
                    parsed_src, src_err = _v1_parse_source_def(sdef, allow_local=False)
                    if src_err is not None or not isinstance(parsed_src, str):
                        return _refuse(src_err or "SCOPE_SOURCE_INVALID")
                    ep_ssrf_err = _validate_git_endpoint_and_ssrf(ctx, parsed_src)
                    if ep_ssrf_err is not None:
                        return _refuse(ep_ssrf_err)
                    src_out[sname] = parsed_src

            # Real Curator v1 build_repositories{} map for go-repository-v1 resolution (validated even if unreferenced! EB-H5)
            build_repos: dict[str, dict[str, Any]] = {}
            if "build_repositories" in raw_doc:
                raw_br = raw_doc["build_repositories"]
                _v1_req(isinstance(raw_br, dict))
                allowed_br_keys = frozenset({
                    "git", "url", "ref", "range", "version", "tag", "revision",
                    "locked_commit", "source_dir", "directory",
                })
                for rname, rdef in sorted(raw_br.items()):
                    _v1_req(isinstance(rname, str) and bool(rname) and isinstance(rdef, dict))
                    _v1_req(all(k in allowed_br_keys for k in rdef))
                    _v1_req(not ("git" in rdef and "url" in rdef))
                    _v1_req(not ("source_dir" in rdef and "directory" in rdef))
                    _v1_req(not ("range" in rdef and "version" in rdef))
                    rurl = rdef.get("git") if "git" in rdef else rdef.get("url")
                    _v1_req(isinstance(rurl, str) and bool(rurl))
                    ep_ssrf_err = _validate_git_endpoint_and_ssrf(ctx, rurl)
                    if ep_ssrf_err is not None:
                        return _refuse(ep_ssrf_err)
                    r_entry: dict[str, Any] = {"repo_url": rurl}
                    if "source_dir" in rdef:
                        sd_val = rdef["source_dir"]
                        _v1_req(
                            isinstance(sd_val, str)
                            and sd_val != ""
                            and sd_val != "."
                            and _u151_nfc(sd_val) == sd_val
                            and _validate_rel_path_segments(sd_val) is None
                        )
                        r_entry["source_dir"] = sd_val
                    elif "directory" in rdef:
                        sd_val = rdef["directory"]
                        _v1_req(
                            isinstance(sd_val, str)
                            and sd_val != ""
                            and sd_val != "."
                            and _u151_nfc(sd_val) == sd_val
                            and _validate_rel_path_segments(sd_val) is None
                        )
                        r_entry["source_dir"] = sd_val
                    flat_pins = [pk for pk in ("range", "version", "tag", "revision") if pk in rdef]
                    pin_dict: dict[str, Any] = {}
                    if "ref" in rdef:
                        _v1_req(not flat_pins)
                        pk, pv = _v1_extract_ref_pin(rdef["ref"])
                        pin_dict[pk] = pv
                    elif flat_pins:
                        _v1_req(len(flat_pins) == 1)
                        pk = flat_pins[0]
                        _v1_req(isinstance(rdef[pk], str) and bool(rdef[pk]))
                        pin_dict["range" if pk == "version" else pk] = rdef[pk]
                    _check_pin_values(pin_dict)
                    if "locked_commit" in rdef:
                        lc_hex = _v1_extract_locked_commit(rdef["locked_commit"])
                        if "revision" in pin_dict and pin_dict["revision"] != lc_hex:
                            raise _V1ManifestError()
                        if pin_dict and "revision" not in pin_dict:
                            warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                        r_entry["revision"] = lc_hex
                    else:
                        r_entry.update(pin_dict)
                    build_repos[rname] = r_entry

            raw_deps = raw_doc.get("dependencies")
            if raw_deps is not None:
                _v1_req(isinstance(raw_deps, dict))
                allowed_dep_keys = frozenset({
                    "skills", "system_commands", "tools", "scripts",
                    "builds", "build_commands", "mcp", "mcp_servers", "commands",
                })
                if (
                    any(k not in allowed_dep_keys for k in raw_deps)
                    or any(
                        overlap_k in raw_deps and overlap_k in raw_doc
                        for overlap_k in ("skills", "system_commands", "tools", "scripts", "mcp")
                    )
                    or (("builds" in raw_deps or "build_commands" in raw_deps) and ("builds" in raw_doc or "build_commands" in raw_doc))
                    or ("builds" in raw_deps and "build_commands" in raw_deps)
                    or ("mcp_servers" in raw_deps and ("mcp" in raw_deps or "mcp" in raw_doc))
                ):
                    return _refuse("MANIFEST_INVALID")
                # DEC-29 / D9-08: real Curator v1 manifests declare exported top-level commands alongside
                # non-empty dependencies.commands (system/skill deps); validate types of both containers here.
                if "commands" in raw_deps:
                    _v1_req(isinstance(raw_deps["commands"], (list, dict)))
                if "commands" in raw_doc:
                    _v1_req(isinstance(raw_doc["commands"], (list, dict)))
            _v1_req(not ("builds" in raw_doc and "build_commands" in raw_doc))

            deps: dict[str, Any] = {}
            raw_skills = raw_deps["skills"] if (isinstance(raw_deps, dict) and "skills" in raw_deps) else raw_doc.get("skills")
            if raw_skills is not None:
                if isinstance(raw_skills, dict):
                    raw_skills_list: list[dict[str, Any]] = []
                    for sk_name, sk_spec in sorted(raw_skills.items()):
                        _v1_req(isinstance(sk_name, str) and bool(sk_name) and isinstance(sk_spec, dict))
                        _v1_req("name" not in sk_spec or sk_spec["name"] == sk_name)
                        raw_skills_list.append({"name": sk_name, **sk_spec})
                else:
                    _v1_req(isinstance(raw_skills, list))
                    raw_skills_list = raw_skills
                if raw_skills_list:
                    tr_skills: list[dict[str, Any]] = []
                    allowed_sk_keys = frozenset({
                        "name", "source", "git", "url", "dir", "directory",
                        "mode", "range", "version", "tag", "ref", "revision",
                    })
                    for s in raw_skills_list:
                        _v1_req(isinstance(s, dict))
                        _v1_req(all(k in allowed_sk_keys for k in s))
                        for str_k in ("name", "source", "git", "url", "dir", "directory", "mode", "range", "version", "tag", "revision"):
                            if str_k in s:
                                _v1_req(isinstance(s[str_k], str))
                        _v1_req(isinstance(s.get("name"), str) and bool(s["name"]))
                        _v1_req(not ("dir" in s and "directory" in s))
                        _v1_req(not ("range" in s and "version" in s))
                        _v1_req(not ("tag" in s and "ref" in s))
                        _v1_req(not ("git" in s and "url" in s))
                        _v1_req(not ("source" in s and ("git" in s or "url" in s)))
                        if "git" in s or "url" in s:
                            git_u = s["git"] if "git" in s else s["url"]
                            _v1_req(bool(git_u))
                            ep_ssrf_err = _validate_git_endpoint_and_ssrf(ctx, git_u)
                            if ep_ssrf_err is not None:
                                return _refuse(ep_ssrf_err)
                            src_name = "inline-" + hashlib.sha256(git_u.encode("utf-8")).hexdigest()[:8]
                            if src_name in src_out and src_out[src_name] != git_u:
                                return _refuse("SCOPE_SOURCE_INVALID")
                            src_out[src_name] = git_u
                        else:
                            src_name = s.get("source")
                            _v1_req(isinstance(src_name, str) and bool(src_name))
                        d_val = _v1_norm_dir(s, is_self=(src_name == "self"))
                        entry: dict[str, Any] = {
                            "name": s["name"],
                            "source": src_name,
                            "dir": d_val,
                            "mode": _norm_mode(s.get("mode")),
                        }
                        if src_name == "self":
                            _v1_req(not any(ck in s for ck in ("range", "version", "tag", "ref", "revision")))
                        else:
                            if "ref" in s:
                                rk, rv = _v1_extract_ref_pin(s["ref"])
                                _v1_req(rk not in entry)
                                entry[rk] = rv
                            if "range" in s:
                                entry["range"] = s["range"]
                            elif "version" in s:
                                entry["range"] = s["version"]
                            if "tag" in s:
                                entry["tag"] = s["tag"]
                            if "revision" in s:
                                _v1_req("revision" not in entry)
                                entry["revision"] = s["revision"]
                            _check_pin_values(entry)
                        tr_skills.append(entry)
                    deps["skills"] = tr_skills

            sc_list: list[dict[str, Any]] = []
            raw_syscmds = raw_deps["system_commands"] if (isinstance(raw_deps, dict) and "system_commands" in raw_deps) else raw_doc.get("system_commands")
            if raw_syscmds is not None:
                _v1_req(isinstance(raw_syscmds, list))
                for sysc in raw_syscmds:
                    _v1_req(isinstance(sysc, dict))
                    _v1_check_str_keys(sysc, frozenset({"name", "hint", "search_policy"}), ("name", "hint", "search_policy"))
                    sc_copy = dict(sysc)
                    if sc_copy.get("hint") == "":
                        sc_copy.pop("hint")
                        warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                    sc_list.append(sc_copy)

            builds: list[dict[str, Any]] = []
            scripts: list[dict[str, Any]] = []
            seen_exported_cmds: set[str] = set()

            def _record_exported_cmd(cmd_s: str) -> None:
                key_c = _ascii_lower(cmd_s)
                if key_c in seen_exported_cmds:
                    raise _V1ManifestError()
                seen_exported_cmds.add(key_c)

            if isinstance(raw_deps, dict) and "builds" in raw_deps:
                raw_builds = raw_deps["builds"]
            elif isinstance(raw_deps, dict) and "build_commands" in raw_deps:
                raw_builds = raw_deps["build_commands"]
            elif "builds" in raw_doc:
                raw_builds = raw_doc["builds"]
            else:
                raw_builds = raw_doc.get("build_commands")
            raw_scripts = raw_deps["scripts"] if (isinstance(raw_deps, dict) and "scripts" in raw_deps) else raw_doc.get("scripts")
            if raw_builds is not None:
                _v1_req(isinstance(raw_builds, list))
            if raw_scripts is not None:
                _v1_req(isinstance(raw_scripts, list))

            def _translate_script_spec(cmd_name: str | None, spec: dict[str, Any], *, typed_cmd: bool) -> None:
                if typed_cmd:
                    allowed_sc = frozenset({
                        "type", "command", "name", "unix_path", "win_path",
                        "entry", "script", "path", "execution_policy",
                        "interpreter", "runtime", "capabilities", "timeout_ms",
                    })
                    str_k = ("type", "command", "name", "unix_path", "win_path", "entry", "script", "path", "interpreter", "runtime")
                    path_fields = ("entry", "script", "path", "unix_path")
                else:
                    allowed_sc = frozenset({
                        "command", "name", "entry", "script", "path",
                        "interpreter", "runtime", "execution_policy", "capabilities", "timeout_ms",
                    })
                    str_k = ("command", "name", "entry", "script", "path", "interpreter", "runtime")
                    path_fields = ("entry", "script", "path")
                _v1_req(all(k in allowed_sc for k in spec))
                for sk in str_k:
                    if sk in spec:
                        _v1_req(isinstance(spec[sk], str))
                _v1_req(not ("command" in spec and "name" in spec))
                _v1_req(not ("interpreter" in spec and "runtime" in spec))
                # Step 3 unconditional security bans (EB-H7) BEFORE Step 4 module gate:
                path_candidates = [spec[ek] for ek in path_fields if ek in spec]
                _v1_req(len(path_candidates) == 1)
                entry_path = path_candidates[0]
                # 1. Unconditionally refuse shell extensions across ALL script path fields
                if _is_shell_script_path(entry_path) or ("win_path" in spec and _is_shell_script_path(spec["win_path"])):
                    raise _V1ShellScriptError()
                # 2. Explicit interpreter/runtime in {"python3", "python3-v1"} required (NEVER default omitted runtime!)
                interp = spec.get("interpreter") if "interpreter" in spec else spec.get("runtime")
                if interp not in ("python3", "python3-v1"):
                    if interp == "":
                        raise _V1InterpreterError("v1_script_interpreter_missing")
                    if interp is None or _ascii_lower(interp) in _V1_SHELL_RUNTIMES:
                        raise _V1ShellScriptError()
                    raise _V1InterpreterError("v1_script_interpreter_unsupported")
                required_modules.add("script-worker-v1")
                if "command" in spec:
                    eff_cmd: Any = spec["command"]
                elif "name" in spec:
                    eff_cmd = spec["name"]
                else:
                    eff_cmd = cmd_name
                if cmd_name is not None:
                    _v1_req(eff_cmd == cmd_name)
                if "win_path" in spec:
                    _v1_req(_u151_nfc(spec["win_path"]) == spec["win_path"]
                            and _validate_rel_path_segments(spec["win_path"]) is None)
                    warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                _v1_req(isinstance(eff_cmd, str) and bool(eff_cmd) and isinstance(entry_path, str) and bool(entry_path))
                _record_exported_cmd(eff_cmd)
                sc_obj: dict[str, Any] = {"command": eff_cmd, "entry": entry_path, "runtime": "python3-v1"}
                if "execution_policy" in spec:
                    ep = spec["execution_policy"]
                    if isinstance(ep, str):
                        _v1_req(ep in _V1_SCRIPT_EXEC_POLICIES)
                        warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                    elif isinstance(ep, dict):
                        # EB-H8: refuse dual-placement of dict execution_policy alongside top-level capabilities/timeout_ms
                        if "capabilities" in spec or "timeout_ms" in spec:
                            raise _V1ManifestError()
                        _v1_req(all(k in ("capabilities", "timeout_ms") for k in ep))
                        if "capabilities" in ep:
                            _v1_req(isinstance(ep["capabilities"], list) and all(isinstance(c, str) and c in ctx.skill_script_capabilities for c in ep["capabilities"]))
                            sc_obj["capabilities"] = list(ep["capabilities"])
                        if "timeout_ms" in ep:
                            _v1_req(type(ep["timeout_ms"]) is int)
                            sc_obj["timeout_ms"] = ep["timeout_ms"]
                    else:
                        raise _V1ManifestError()
                if "capabilities" in spec:
                    _v1_req(isinstance(spec["capabilities"], list) and all(isinstance(c, str) and c in ctx.skill_script_capabilities for c in spec["capabilities"]))
                    sc_obj["capabilities"] = list(spec["capabilities"])
                if "timeout_ms" in spec:
                    _v1_req(type(spec["timeout_ms"]) is int)
                    sc_obj["timeout_ms"] = spec["timeout_ms"]
                scripts.append(sc_obj)

            def _translate_typed_command(cmd_name: str | None, spec: dict[str, Any], *, dependency: bool = False) -> None:
                ctype = spec.get("type")
                if ctype == "build" or (ctype is None and "driver" in spec):
                    drv = spec.get("driver")
                    if drv in ("node-v1", "npm-v1", "pnpm-v1", "yarn-v1"):
                        raise _V1ManifestError()
                    if not isinstance(drv, str) or drv not in BUILD_DRIVER_MOD_MAP:
                        raise _V1ManifestError()
                    required_modules.add(BUILD_DRIVER_MOD_MAP[drv])
                    if drv == "go-repository-v1" and "repository" in spec:
                        allowed_gr = frozenset({
                            "type", "driver", "command", "name", "repository", "target",
                            "source_dir", "package_target", "range", "tag", "revision",
                        })
                        _v1_check_str_keys(spec, allowed_gr, tuple(allowed_gr))
                        _v1_req(not ("command" in spec and "name" in spec))
                        _v1_req(not ("target" in spec and "package_target" in spec))
                        if "command" in spec:
                            eff_cmd: Any = spec["command"]
                        elif "name" in spec:
                            eff_cmd = spec["name"]
                        else:
                            eff_cmd = cmd_name
                        if cmd_name is not None:
                            _v1_req(eff_cmd == cmd_name)
                        repo_key = spec.get("repository")
                        _v1_req(isinstance(eff_cmd, str) and bool(eff_cmd) and isinstance(repo_key, str) and repo_key in build_repos)
                        r_info = build_repos[repo_key]
                        tgt = spec["target"] if "target" in spec else spec.get("package_target")
                        _v1_req(isinstance(tgt, str) and bool(tgt))
                        if "source_dir" in spec:
                            s_dir: Any = spec["source_dir"]
                            _v1_req(isinstance(s_dir, str) and s_dir != "")
                        else:
                            s_dir = r_info.get("source_dir")
                        if s_dir is None:
                            s_dir = tgt[2:] if (tgt.startswith("./") and len(tgt) > 2) else f"repositories/{repo_key}"
                        if (
                            not isinstance(s_dir, str)
                            or not s_dir
                            or _u151_nfc(s_dir) != s_dir
                            or _validate_rel_path_segments(s_dir) is not None
                            or _build_source_dir_overlaps_runtime_roots(ctx, s_dir, norm_r_roots)
                        ):
                            raise _V1ManifestError()
                        b_obj: dict[str, Any] = {
                            "driver": "go-repository-v1",
                            "command": eff_cmd,
                            "source_dir": s_dir,
                            "package_target": tgt,
                            "repo_url": r_info["repo_url"],
                        }
                        # Command-level pin overrides repo-level pin if present; otherwise inherit repo pin
                        cmd_pins = [pk for pk in ("range", "tag", "revision") if pk in spec]
                        if cmd_pins:
                            _v1_req(len(cmd_pins) == 1)
                            b_obj[cmd_pins[0]] = spec[cmd_pins[0]]
                        else:
                            for pk in ("range", "tag", "revision"):
                                if pk in r_info:
                                    b_obj[pk] = r_info[pk]
                        _check_pin_values(b_obj)
                        _record_exported_cmd(eff_cmd)
                        builds.append(b_obj)
                        return
                    allowed_bld_keys = frozenset({
                        "type", "driver", "command", "name", "source_dir",
                        "package_target", "repo_url", "range", "tag", "revision", "modules",
                    })
                    _v1_req(all(k in allowed_bld_keys for k in spec))
                    for sk in ("type", "driver", "command", "name", "source_dir", "package_target", "repo_url", "range", "tag", "revision"):
                        if sk in spec:
                            _v1_req(isinstance(spec[sk], str))
                    _v1_req(not ("command" in spec and "name" in spec))
                    if "modules" in spec:
                        _v1_req(drv == "go-v1" and isinstance(spec["modules"], list) and all(isinstance(m, str) and bool(m) for m in spec["modules"]))
                        warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                    if "source_dir" in spec:
                        b_sdir = spec["source_dir"]
                        if (
                            not isinstance(b_sdir, str)
                            or not b_sdir
                            or _u151_nfc(b_sdir) != b_sdir
                            or _validate_rel_path_segments(b_sdir) is not None
                            or _build_source_dir_overlaps_runtime_roots(ctx, b_sdir, norm_r_roots)
                        ):
                            raise _V1ManifestError()
                    if "command" in spec:
                        eff_cmd = spec["command"]
                    elif "name" in spec:
                        eff_cmd = spec["name"]
                    else:
                        eff_cmd = cmd_name
                    if cmd_name is not None:
                        _v1_req(eff_cmd == cmd_name)
                    if eff_cmd is not None and (not isinstance(eff_cmd, str) or not eff_cmd):
                        raise _V1ManifestError()
                    b_obj = {k: spec[k] for k in ("driver", "source_dir", "package_target", "repo_url", "range", "tag", "revision") if k in spec}
                    if "repo_url" in b_obj:
                        ep_ssrf_err = _validate_git_endpoint_and_ssrf(ctx, b_obj["repo_url"])
                        if ep_ssrf_err is not None:
                            raise _V1EndpointError(ep_ssrf_err)
                    _check_pin_values(b_obj)
                    if isinstance(eff_cmd, str) and eff_cmd:
                        b_obj["command"] = eff_cmd
                        _record_exported_cmd(eff_cmd)
                    builds.append(b_obj)
                    return
                if ctype == "system":
                    allowed_sys = frozenset({"type", "command", "name", "hint", "search_policy"})
                    _v1_check_str_keys(spec, allowed_sys, tuple(allowed_sys))
                    _v1_req(not ("command" in spec and "name" in spec))
                    if "command" in spec:
                        sys_name: Any = spec["command"]
                    elif "name" in spec:
                        sys_name = spec["name"]
                    else:
                        sys_name = cmd_name
                    if cmd_name is not None:
                        _v1_req(sys_name == cmd_name)
                    _v1_req(isinstance(sys_name, str) and bool(sys_name))
                    sys_obj: dict[str, Any] = {"name": sys_name}
                    for opt_sk in ("hint", "search_policy"):
                        if opt_sk in spec:
                            if opt_sk == "hint" and spec["hint"] == "":
                                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                            else:
                                sys_obj[opt_sk] = spec[opt_sk]
                    sc_list.append(sys_obj)
                    return
                if ctype == "skill":
                    # DEC-29 / D9-08: real Curator v1 dependencies.commands type='skill' (provenance ref to another skill's exported command)
                    allowed_sk_cmd = frozenset({"type", "command", "name", "skill", "hint", "required"})
                    _v1_check_str_keys(spec, allowed_sk_cmd, ("type", "command", "name", "skill", "hint"))
                    _v1_req(not ("command" in spec and "name" in spec))
                    if "command" in spec:
                        sk_cmd_name: Any = spec["command"]
                    elif "name" in spec:
                        sk_cmd_name = spec["name"]
                    else:
                        sk_cmd_name = cmd_name
                    if cmd_name is not None:
                        _v1_req(sk_cmd_name == cmd_name)
                    _v1_req(dependency and _is_valid_safe_name(sk_cmd_name))
                    if "skill" in spec:
                        _v1_req(_is_valid_safe_name(spec["skill"]))
                    if "required" in spec:
                        _v1_req(type(spec["required"]) is bool)
                    warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                    return
                if ctype == "script":
                    _translate_script_spec(cmd_name, spec, typed_cmd=True)
                    return
                # Legacy untyped array/dict script entry
                if ctype is None and ("entry" in spec or "script" in spec or "path" in spec):
                    _translate_script_spec(cmd_name, spec, typed_cmd=False)
                    return
                raise _V1ManifestError()

            # Step 3 closed-key & semantic validation on builds, scripts, commands, tools, mcp BEFORE Step 4 module checks!
            if raw_builds:
                for b in raw_builds:
                    _v1_req(isinstance(b, dict))
                    _translate_typed_command(None, {"type": "build", **b} if "type" not in b else b)

            if raw_scripts:
                for sc in raw_scripts:
                    _v1_req(isinstance(sc, dict))
                    _translate_script_spec(None, sc, typed_cmd=False)

            cmd_containers: list[tuple[Any, bool]] = []
            if "commands" in raw_doc:
                cmd_containers.append((raw_doc["commands"], False))
            if isinstance(raw_deps, dict) and "commands" in raw_deps:
                cmd_containers.append((raw_deps["commands"], True))
            for raw_commands, is_dep in cmd_containers:
                if isinstance(raw_commands, dict):
                    for cname, cspec in sorted(raw_commands.items()):
                        _v1_req(isinstance(cname, str) and bool(cname) and isinstance(cspec, dict))
                        _translate_typed_command(cname, cspec, dependency=is_dep)
                else:
                    _v1_req(isinstance(raw_commands, list))
                    for cmd_item in raw_commands:
                        _v1_req(isinstance(cmd_item, dict))
                        _translate_typed_command(None, cmd_item, dependency=is_dep)

            tr_tools: list[dict[str, Any]] = []
            raw_tools = raw_deps["tools"] if (isinstance(raw_deps, dict) and "tools" in raw_deps) else raw_doc.get("tools")
            if raw_tools is not None:
                if isinstance(raw_tools, dict):
                    tools_list: list[dict[str, Any]] = []
                    for tk, tv in sorted(raw_tools.items()):
                        _v1_req(isinstance(tk, str) and bool(tk) and isinstance(tv, dict))
                        _v1_req("name" not in tv or tv["name"] == tk)
                        tools_list.append({"name": tk, **tv})
                else:
                    _v1_req(isinstance(raw_tools, list))
                    tools_list = raw_tools
                if tools_list:
                    required_modules.add("tool-provisioning-v1")
                    tr_tools = [_v1_validate_tool_dep(td) for td in tools_list]
                    for td in tr_tools:
                        tcmd = td["command"] if "command" in td else td.get("name")
                        _v1_req(isinstance(tcmd, str) and tcmd != "")
                        _record_exported_cmd(tcmd)

            tr_mcp: list[dict[str, Any]] = []
            if isinstance(raw_deps, dict) and "mcp" in raw_deps:
                raw_mcp = raw_deps["mcp"]
            elif isinstance(raw_deps, dict) and "mcp_servers" in raw_deps:
                raw_mcp = raw_deps["mcp_servers"]
            else:
                raw_mcp = raw_doc.get("mcp")
            if raw_mcp is not None:
                if isinstance(raw_mcp, dict):
                    mcp_list: list[dict[str, Any]] = []
                    for mk, mv in sorted(raw_mcp.items()):
                        _v1_req(isinstance(mk, str) and bool(mk) and isinstance(mv, dict))
                        _v1_req("name" not in mv or mv["name"] == mk)
                        mcp_list.append({"name": mk, **mv})
                else:
                    _v1_req(isinstance(raw_mcp, list))
                    mcp_list = raw_mcp
                if mcp_list:
                    for mc in mcp_list:
                        if _is_v1_forbidden_mcp(mc):
                            return _refuse("MANIFEST_INVALID")
                    required_modules.add("mcp-v1")
                    for mc in mcp_list:
                        _v1_check_str_keys(mc, frozenset({"name", "required", "hint", "transport", "required_in"}), ("name", "hint", "transport"))
                        if "required" in mc:
                            _v1_req(type(mc["required"]) is bool)
                        if "transport" in mc:
                            _v1_req(_ascii_lower(mc["transport"]) in _V1_MCP_ALLOWED_TRANSPORTS)
                            warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                        if "hint" in mc:
                            warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                        if "required_in" in mc:
                            _v1_req(isinstance(mc["required_in"], list) and all(isinstance(x, str) and bool(x) for x in mc["required_in"]))
                            warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                        tr_mcp.append({k: mc[k] for k in ("name", "required") if k in mc})

            if src_out:
                out["sources"] = src_out
            if sc_list:
                deps["system_commands"] = sc_list
            if builds:
                deps["builds"] = builds
            if scripts:
                deps["scripts"] = scripts
            if tr_tools:
                deps["tools"] = tr_tools
            if tr_mcp:
                deps["mcp"] = tr_mcp
            if deps:
                out["dependencies"] = deps

            if any(not _module_closure_satisfied(ctx, mod, enabled) for mod in sorted(required_modules)):
                return _refuse("MODULE_UNSUPPORTED")
            check = run_wire_validate(ctx, {"doc": out, "enabled_modules": sorted(enabled)})
            if check["verdict"] != "admit":
                return check
            jcs_str = jcs_encode(out, allow_lf=True)
            return _ok({
                "translated_jcs": jcs_str,
                "translated_sha256": "sha256:" + hashlib.sha256(jcs_str.encode("utf-8")).hexdigest(),
                "warnings": sorted(set(warnings)),
            })

        if legacy_kind == "skillfile":
            sv = raw_doc.get("schema_version")
            if isinstance(sv, bool) or sv not in (1, 2, 3):
                return _refuse("MANIFEST_INVALID")
            allowed_top = frozenset({
                "schema_version", "min_spec_version", "sources", "skills",
                "contexts", "tools", "mcp", "mcp_servers", "agents",
                "project", "ignore_mode",
                "locale", "author", "homepage", "extensions",
            })
            if any(k not in allowed_top for k in raw_doc):
                return _refuse("MANIFEST_INVALID")
            if "mcp" in raw_doc and "mcp_servers" in raw_doc:
                return _refuse("MANIFEST_INVALID")
            for adv in advisory_keys:
                if adv in raw_doc:
                    warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            if "agents" in raw_doc:
                _v1_req(isinstance(raw_doc["agents"], list) and all(isinstance(a, str) and bool(a) for a in raw_doc["agents"]))
                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            if "project" in raw_doc:
                proj_v = raw_doc["project"]
                if isinstance(proj_v, str):
                    _v1_req(1 <= len(proj_v) <= 128 and "/" not in proj_v and "\\" not in proj_v)
                elif isinstance(proj_v, dict):
                    _v1_req(all(pk in _V1_PROJECT_OBJ_KEYS for pk in proj_v))
                    for pk, pv in proj_v.items():
                        _v1_req(isinstance(pv, str) and 1 <= len(pv) <= 256)
                        if pk in ("alias", "id"):
                            _v1_req(len(pv) <= 128 and "/" not in pv and "\\" not in pv)
                else:
                    raise _V1ManifestError()
                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            if "ignore_mode" in raw_doc:
                im_v = raw_doc["ignore_mode"]
                _v1_req(isinstance(im_v, str) and im_v in _V1_IGNORE_MODES)
                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            raw_sources = raw_doc.get("sources", {})
            if not isinstance(raw_sources, dict):
                return _refuse("SCOPE_SOURCE_INVALID")
            sources_out: dict[str, Any] = {}
            for sname, sdef in sorted(raw_sources.items()):
                if sname == "self":
                    return _refuse("WIRE_MEMBER")
                parsed_sf, sf_err = _v1_parse_source_def(sdef, allow_local=True)
                if sf_err is not None or parsed_sf is None:
                    return _refuse(sf_err or "SCOPE_SOURCE_INVALID")
                sf_obj = {"kind": "git", "url": parsed_sf} if isinstance(parsed_sf, str) else parsed_sf
                if sf_obj.get("kind") == "git":
                    ep_ssrf_err = _validate_git_endpoint_and_ssrf(ctx, sf_obj["url"])
                    if ep_ssrf_err is not None:
                        return _refuse(ep_ssrf_err)
                    for mir in sf_obj.get("mirrors", []):
                        m_err = _validate_git_endpoint_and_ssrf(ctx, mir)
                        if m_err is not None:
                            return _refuse(m_err)
                sources_out[sname] = sf_obj

            raw_skills_sf = raw_doc.get("skills", [])
            if isinstance(raw_skills_sf, dict):
                raw_skills_list = []
                for k, v in sorted(raw_skills_sf.items()):
                    _v1_req(isinstance(v, dict) and ("name" not in v or v["name"] == k))
                    raw_skills_list.append({"name": k, **v})
            else:
                _v1_req(isinstance(raw_skills_sf, list))
                raw_skills_list = raw_skills_sf

            tr_skills_sf: list[dict[str, Any]] = []
            allowed_sf_sk = frozenset(
                {"name", "source", "dir", "directory", "mode", "range", "version", "tag", "ref", "revision"}
                | ({"url", "git"} if sv == 1 else set())
            )
            str_sf_sk = tuple(k for k in allowed_sf_sk if k != "ref")
            for s in raw_skills_list:
                _v1_req(isinstance(s, dict))
                _v1_check_str_keys(s, allowed_sf_sk, str_sf_sk)
                _v1_req(isinstance(s.get("name"), str))
                _v1_req(not ("dir" in s and "directory" in s))
                _v1_req(not ("range" in s and "version" in s))
                _v1_req(not ("tag" in s and "ref" in s))
                src_name = s.get("source")
                if sv == 1 and ("url" in s or "git" in s):
                    _v1_req(not ("url" in s and "git" in s))
                    inline_u = s.get("url") if "url" in s else s.get("git")
                    _v1_req(isinstance(inline_u, str) and bool(inline_u))
                    ep_ssrf_err = _validate_git_endpoint_and_ssrf(ctx, inline_u)
                    if ep_ssrf_err is not None:
                        return _refuse(ep_ssrf_err)
                    expected_sf_src = {"kind": "git", "url": inline_u}
                    if src_name is None:
                        src_name = "inline-" + hashlib.sha256(inline_u.encode("utf-8")).hexdigest()[:8]
                    else:
                        _v1_req(isinstance(src_name, str) and bool(src_name))
                        if src_name == "self":
                            return _refuse("WIRE_MEMBER")
                        if src_name in sources_out:
                            if sources_out[src_name] != expected_sf_src:
                                return _refuse("SCOPE_SOURCE_INVALID")
                            warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                    # EB-C3 / T-6: refuse SCOPE_SOURCE_INVALID on collision with differing URL/kind (NEVER silent overwrite!)
                    if src_name in sources_out and sources_out[src_name] != expected_sf_src:
                        return _refuse("SCOPE_SOURCE_INVALID")
                    sources_out[src_name] = expected_sf_src
                elif sv == 1 and src_name is None and "default" in sources_out:
                    src_name = "default"
                else:
                    _v1_req(not ("source" in s and ("url" in s or "git" in s)))
                _v1_req(isinstance(src_name, str) and bool(src_name))
                item: dict[str, Any] = {
                    "name": s["name"],
                    "source": src_name,
                    "dir": _v1_norm_dir(s, is_self=False),
                    "mode": _norm_mode(s.get("mode")),
                }
                if "ref" in s:
                    rk, rv = _v1_extract_ref_pin(s["ref"])
                    _v1_req(rk not in item)
                    item[rk] = rv
                if "range" in s:
                    item["range"] = s["range"]
                elif "version" in s:
                    item["range"] = s["version"]
                if "tag" in s:
                    item["tag"] = s["tag"]
                if "revision" in s:
                    _v1_req("revision" not in item)
                    item["revision"] = s["revision"]
                _check_pin_values(item)
                tr_skills_sf.append(item)
            skills_out = sorted(tr_skills_sf, key=lambda x: (x["source"], x["dir"], x["name"]))
            out = {
                "type": "curator-skillfile/2",
                "sources": sources_out,
                "skills": skills_out,
            }
            for opt_k in ("min_spec_version", "extensions"):
                if opt_k in raw_doc:
                    out[opt_k] = raw_doc[opt_k]
            if "contexts" in raw_doc:
                _v1_req(isinstance(raw_doc["contexts"], list))
                if raw_doc["contexts"]:
                    ctx_out = []
                    allowed_ctx_k = frozenset({"name", "source", "dir", "directory", "tag_prefix", "range", "tag", "revision"})
                    for c in raw_doc["contexts"]:
                        _v1_req(isinstance(c, dict))
                        _v1_check_str_keys(c, allowed_ctx_k, tuple(allowed_ctx_k))
                        _v1_req(isinstance(c.get("name"), str) and isinstance(c.get("source"), str))
                        _v1_req(not ("dir" in c and "directory" in c))
                        ci = {"name": c["name"], "source": c["source"], "dir": _v1_norm_dir(c, is_self=False)}
                        for ck in ("tag_prefix", "range", "tag", "revision"):
                            if ck in c:
                                ci[ck] = c[ck]
                        _check_pin_values(ci)
                        ctx_out.append(ci)
                    out["contexts"] = ctx_out
            # Step 4 owning feature module checks -> Step 5 nested item closed-key validation
            if "tools" in raw_doc:
                raw_sf_tools = raw_doc["tools"]
                if isinstance(raw_sf_tools, dict):
                    sf_tools_list = []
                    for tk, tv in sorted(raw_sf_tools.items()):
                        _v1_req(isinstance(tk, str) and bool(tk) and isinstance(tv, dict))
                        _v1_req("name" not in tv or tv["name"] == tk)
                        sf_tools_list.append({"name": tk, **tv})
                else:
                    _v1_req(isinstance(raw_sf_tools, list))
                    sf_tools_list = raw_sf_tools
                if sf_tools_list:
                    required_modules.add("tool-provisioning-v1")
                    out["tools"] = [_v1_validate_tool_dep(td) for td in sf_tools_list]
            raw_sf_mcp = raw_doc.get("mcp") if "mcp" in raw_doc else raw_doc.get("mcp_servers")
            if raw_sf_mcp is not None:
                if isinstance(raw_sf_mcp, dict):
                    sf_mcp_list = []
                    for mk, mv in sorted(raw_sf_mcp.items()):
                        _v1_req(isinstance(mv, dict) and ("name" not in mv or mv["name"] == mk))
                        sf_mcp_list.append({"name": mk, **mv})
                else:
                    _v1_req(isinstance(raw_sf_mcp, list))
                    sf_mcp_list = raw_sf_mcp
                if sf_mcp_list:
                    for mc in sf_mcp_list:
                        if _is_v1_forbidden_mcp(mc):
                            return _refuse("MANIFEST_INVALID")
                    required_modules.add("mcp-v1")
                    out["mcp"] = [_v1_validate_mcp_decl(mc) for mc in sf_mcp_list]
            if any(not _module_closure_satisfied(ctx, mod, enabled) for mod in sorted(required_modules)):
                return _refuse("MODULE_UNSUPPORTED")
            check = run_wire_validate(ctx, {"doc": out, "enabled_modules": sorted(enabled)})
            if check["verdict"] != "admit":
                return check
            jcs_str = jcs_encode(out)
            return _ok({
                "translated_jcs": jcs_str,
                "translated_sha256": "sha256:" + hashlib.sha256(jcs_str.encode("utf-8")).hexdigest(),
                "warnings": sorted(set(warnings)),
            })

        if legacy_kind == "agent-context":
            sv = raw_doc.get("schema_version")
            if isinstance(sv, bool) or sv not in (1, 2, 3, 4, 5):
                return _refuse("MANIFEST_INVALID")
            allowed_top = frozenset({
                "schema_version", "min_spec_version", "name", "version", "weight", "weights",
                "tag_prefix", "modules", "context", "requires", "codex_settings",
                "startup_verification", "locale", "author", "homepage", "extensions",
            })
            if any(k not in allowed_top for k in raw_doc):
                return _refuse("MANIFEST_INVALID")
            if "modules" in raw_doc and "context" in raw_doc:
                return _refuse("MANIFEST_INVALID")
            for adv in advisory_keys:
                if adv in raw_doc:
                    warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            if "weights" in raw_doc:
                wv = raw_doc["weights"]
                _v1_req(
                    isinstance(wv, dict)
                    and all(isinstance(wk, str) and bool(wk) and type(wval) is int and 0 <= wval <= 1000 for wk, wval in wv.items())
                )
                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            if "codex_settings" in raw_doc:
                _v1_req(isinstance(raw_doc["codex_settings"], dict) and len(raw_doc["codex_settings"]) == 0)
                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            if "startup_verification" in raw_doc:
                _v1_req(isinstance(raw_doc["startup_verification"], (bool, list, dict)))
                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            raw_mods = raw_doc.get("modules")
            default_minimal_ctx = False
            if "context" in raw_doc:
                ctx_wrap = raw_doc["context"]
                _v1_req(isinstance(ctx_wrap, dict) and set(ctx_wrap.keys()) == {"modules"})
                raw_mods = ctx_wrap["modules"]
            elif raw_mods is None:
                # DEC-29 / D9-08: minimal Curator v1 agent-context.json {name, schema_version, version}
                # defaults to root module CONTEXT.md
                raw_mods = [{"id": "context", "path": "CONTEXT.md"}]
                default_minimal_ctx = True
            _v1_req(isinstance(raw_doc.get("name"), str) and bool(raw_doc["name"]) and isinstance(raw_mods, list))
            if default_minimal_ctx:
                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
            tr_mods = []
            seen_mod_ids: set[str] = set()
            for m_item in raw_mods:
                _v1_req(isinstance(m_item, dict))
                _v1_check_str_keys(m_item, frozenset({"id", "path", "pinned", "boundary", "environments", "class"}), ("id", "path", "class"))
                _v1_req(isinstance(m_item.get("path"), str) and bool(m_item["path"]))
                _v1_req(not ("class" in m_item and "boundary" in m_item))
                for bk in ("pinned", "boundary"):
                    if bk in m_item:
                        _v1_req(type(m_item[bk]) is bool)
                mod_id = m_item["id"] if "id" in m_item else _v1_derive_module_id(m_item["path"])
                _v1_req(bool(mod_id) and mod_id not in seen_mod_ids)
                seen_mod_ids.add(mod_id)
                tm: dict[str, Any] = {"id": mod_id, "path": m_item["path"]}
                if "pinned" in m_item:
                    tm["pinned"] = m_item["pinned"]
                if "boundary" in m_item:
                    tm["boundary"] = m_item["boundary"]
                elif "class" in m_item:
                    _v1_req(m_item["class"] in ("root", "system"))
                    tm["boundary"] = (m_item["class"] == "system")
                if "environments" in m_item:
                    _v1_req(isinstance(m_item["environments"], list) and all(isinstance(e, str) and bool(e) for e in m_item["environments"]))
                    warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                tr_mods.append(tm)
            out = {
                "type": "curator-context-manifest/2",
                "name": raw_doc["name"],
                "version": raw_doc.get("version", "0.0.0"),
                "modules": tr_mods,
            }
            for opt_k in ("min_spec_version", "weight", "tag_prefix", "extensions"):
                if opt_k in raw_doc:
                    out[opt_k] = raw_doc[opt_k]
            ctx_sources_out: dict[str, str] = {}
            raw_req = raw_doc.get("requires")
            if raw_req is not None:
                _v1_req(isinstance(raw_req, dict))
                if any(k not in ("contexts", "skills", "mcp") for k in raw_req):
                    return _refuse("MANIFEST_INVALID")
                req_out: dict[str, Any] = {}
                if "contexts" in raw_req:
                    raw_rc = raw_req["contexts"]
                    if isinstance(raw_rc, dict):
                        rc_list = []
                        for rk, rv in sorted(raw_rc.items()):
                            _v1_req(isinstance(rk, str) and bool(rk) and isinstance(rv, dict))
                            _v1_req("name" not in rv or rv["name"] == rk)
                            rc_list.append({"name": rk, **rv})
                    else:
                        _v1_req(isinstance(raw_rc, list))
                        rc_list = raw_rc
                    if rc_list:
                        tr_ctxs = []
                        allowed_rc_k = frozenset({
                            "name", "source", "git", "url", "dir", "directory",
                            "weight", "tag_prefix", "range", "version", "tag", "ref", "revision",
                        })
                        for c in rc_list:
                            _v1_req(isinstance(c, dict))
                            _v1_check_str_keys(c, allowed_rc_k, ("name", "source", "git", "url", "dir", "directory", "tag_prefix", "range", "version", "tag", "revision"))
                            _v1_req(isinstance(c.get("name"), str) and bool(c["name"]))
                            _v1_req(not ("dir" in c and "directory" in c))
                            _v1_req(not ("range" in c and "version" in c))
                            _v1_req(not ("tag" in c and "ref" in c))
                            _v1_req(not ("git" in c and "url" in c))
                            _v1_req(not ("source" in c and ("git" in c or "url" in c)))
                            if "weight" in c:
                                _v1_req(type(c["weight"]) is int)
                            if "git" in c or "url" in c:
                                git_u = c["git"] if "git" in c else c["url"]
                                _v1_req(bool(git_u))
                                ep_ssrf_err = _validate_git_endpoint_and_ssrf(ctx, git_u)
                                if ep_ssrf_err is not None:
                                    return _refuse(ep_ssrf_err)
                                src = "inline-" + hashlib.sha256(git_u.encode("utf-8")).hexdigest()[:8]
                                if src in ctx_sources_out and ctx_sources_out[src] != git_u:
                                    return _refuse("SCOPE_SOURCE_INVALID")
                                ctx_sources_out[src] = git_u
                            else:
                                src = c.get("source", "self")
                                _v1_req(isinstance(src, str) and bool(src))
                            ci: dict[str, Any] = {
                                "name": c["name"],
                                "source": src,
                                "dir": _v1_norm_dir(c, is_self=(src == "self")),
                            }
                            for ck in ("weight", "tag_prefix"):
                                if ck in c:
                                    ci[ck] = c[ck]
                            if src == "self":
                                _v1_req(not any(ck in c for ck in ("range", "version", "tag", "ref", "revision")))
                            else:
                                if "ref" in c:
                                    rpk, rpv = _v1_extract_ref_pin(c["ref"])
                                    _v1_req(rpk not in ci)
                                    ci[rpk] = rpv
                                if "range" in c:
                                    ci["range"] = c["range"]
                                elif "version" in c:
                                    ci["range"] = c["version"]
                                if "tag" in c:
                                    ci["tag"] = c["tag"]
                                if "revision" in c:
                                    _v1_req("revision" not in ci)
                                    ci["revision"] = c["revision"]
                                _check_pin_values(ci)
                            tr_ctxs.append(ci)
                        req_out["contexts"] = tr_ctxs
                if "skills" in raw_req:
                    raw_rs = raw_req["skills"]
                    if isinstance(raw_rs, dict):
                        rs_list = []
                        for rk, rv in sorted(raw_rs.items()):
                            _v1_req(isinstance(rk, str) and bool(rk) and isinstance(rv, dict))
                            _v1_req("name" not in rv or rv["name"] == rk)
                            rs_list.append({"name": rk, **rv})
                    else:
                        _v1_req(isinstance(raw_rs, list))
                        rs_list = raw_rs
                    if rs_list:
                        tr_sk = []
                        allowed_rs_k = frozenset({
                            "name", "source", "git", "url", "dir", "directory", "mode",
                            "range", "version", "tag", "ref", "revision",
                            "commands", "capabilities", "files",
                        })
                        for s in rs_list:
                            _v1_req(isinstance(s, dict))
                            _v1_check_str_keys(s, allowed_rs_k, ("name", "source", "git", "url", "dir", "directory", "mode", "range", "version", "tag", "revision"))
                            _v1_req(isinstance(s.get("name"), str) and bool(s["name"]))
                            _v1_req(not ("dir" in s and "directory" in s))
                            _v1_req(not ("range" in s and "version" in s))
                            _v1_req(not ("tag" in s and "ref" in s))
                            _v1_req(not ("git" in s and "url" in s))
                            _v1_req(not ("source" in s and ("git" in s or "url" in s)))
                            if "commands" in s:
                                _v1_req(isinstance(s["commands"], list) and all(isinstance(x, str) and bool(x) for x in s["commands"]))
                                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                            if "capabilities" in s:
                                scv = s["capabilities"]
                                if isinstance(scv, list):
                                    _v1_req(all(isinstance(x, str) and bool(x) for x in scv))
                                elif isinstance(scv, dict):
                                    _v1_req(_v1_validate_cap_obj(scv))
                                else:
                                    raise _V1ManifestError()
                                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                            if "files" in s:
                                _v1_req(isinstance(s["files"], list) and all(isinstance(x, str) and bool(x) and _u151_nfc(x) == x and _validate_rel_path_segments(x) is None for x in s["files"]))
                                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                            if "git" in s or "url" in s:
                                git_u = s["git"] if "git" in s else s["url"]
                                _v1_req(bool(git_u))
                                ep_ssrf_err = _validate_git_endpoint_and_ssrf(ctx, git_u)
                                if ep_ssrf_err is not None:
                                    return _refuse(ep_ssrf_err)
                                src = "inline-" + hashlib.sha256(git_u.encode("utf-8")).hexdigest()[:8]
                                if src in ctx_sources_out and ctx_sources_out[src] != git_u:
                                    return _refuse("SCOPE_SOURCE_INVALID")
                                ctx_sources_out[src] = git_u
                            else:
                                src = s.get("source", "self")
                                _v1_req(isinstance(src, str) and bool(src))
                            si: dict[str, Any] = {
                                "name": s["name"],
                                "source": src,
                                "dir": _v1_norm_dir(s, is_self=(src == "self")),
                                "mode": _norm_mode(s.get("mode")),
                            }
                            if src == "self":
                                _v1_req(not any(ck in s for ck in ("range", "version", "tag", "ref", "revision")))
                            else:
                                if "ref" in s:
                                    rpk, rpv = _v1_extract_ref_pin(s["ref"])
                                    _v1_req(rpk not in si)
                                    si[rpk] = rpv
                                if "range" in s:
                                    si["range"] = s["range"]
                                elif "version" in s:
                                    si["range"] = s["version"]
                                if "tag" in s:
                                    si["tag"] = s["tag"]
                                if "revision" in s:
                                    _v1_req("revision" not in si)
                                    si["revision"] = s["revision"]
                                _check_pin_values(si)
                            tr_sk.append(si)
                        req_out["skills"] = tr_sk
                if "mcp" in raw_req:
                    raw_rm = raw_req["mcp"]
                    if isinstance(raw_rm, dict):
                        rm_list = []
                        for mk, mv in sorted(raw_rm.items()):
                            _v1_req(isinstance(mk, str) and bool(mk) and isinstance(mv, dict))
                            _v1_req("name" not in mv or mv["name"] == mk)
                            rm_list.append({"name": mk, **mv})
                    else:
                        _v1_req(isinstance(raw_rm, list))
                        rm_list = raw_rm
                    if rm_list:
                        for mc in rm_list:
                            if _is_v1_forbidden_mcp(mc):
                                return _refuse("MANIFEST_INVALID")
                        required_modules.add("mcp-v1")
                        tr_rm_mcp: list[dict[str, Any]] = []
                        allowed_rm_pkg_k = frozenset({
                            "name", "source", "git", "url", "dir", "directory",
                            "range", "version", "tag", "ref", "revision",
                        })
                        for mc in rm_list:
                            if "server" in mc:
                                tr_rm_mcp.append(_v1_validate_mcp_decl(mc))
                            else:
                                # DEC-29 / D9-08: real Curator v1 requires.mcp Git package ref {directory, git, range}
                                _v1_req(isinstance(mc, dict))
                                _v1_check_str_keys(mc, allowed_rm_pkg_k, ("name", "source", "git", "url", "dir", "directory", "range", "version", "tag", "revision"))
                                _v1_req(isinstance(mc.get("name"), str) and bool(mc["name"]))
                                _v1_req(not ("dir" in mc and "directory" in mc))
                                _v1_req(not ("range" in mc and "version" in mc))
                                _v1_req(not ("tag" in mc and "ref" in mc))
                                _v1_req(not ("git" in mc and "url" in mc))
                                _v1_req(not ("source" in mc and ("git" in mc or "url" in mc)))
                                if "git" in mc or "url" in mc:
                                    git_u = mc["git"] if "git" in mc else mc["url"]
                                    _v1_req(bool(git_u))
                                    ep_ssrf_err = _validate_git_endpoint_and_ssrf(ctx, git_u)
                                    if ep_ssrf_err is not None:
                                        return _refuse(ep_ssrf_err)
                                    src = "inline-" + hashlib.sha256(git_u.encode("utf-8")).hexdigest()[:8]
                                    if src in ctx_sources_out and ctx_sources_out[src] != git_u:
                                        return _refuse("SCOPE_SOURCE_INVALID")
                                    ctx_sources_out[src] = git_u
                                else:
                                    src = mc.get("source", "self")
                                    _v1_req(isinstance(src, str) and bool(src))
                                mdir = _v1_norm_dir(mc, is_self=(src == "self"))
                                if mdir:
                                    _v1_req(_u151_nfc(mdir) == mdir and _validate_rel_path_segments(mdir) is None)
                                pin_m: dict[str, Any] = {}
                                if src == "self":
                                    _v1_req(bool(mdir))
                                    _v1_req(not any(ck in mc for ck in ("range", "version", "tag", "ref", "revision")))
                                else:
                                    if "ref" in mc:
                                        rpk, rpv = _v1_extract_ref_pin(mc["ref"])
                                        _v1_req(rpk not in pin_m)
                                        pin_m[rpk] = rpv
                                    if "range" in mc:
                                        pin_m["range"] = mc["range"]
                                    elif "version" in mc:
                                        pin_m["range"] = mc["version"]
                                    if "tag" in mc:
                                        pin_m["tag"] = mc["tag"]
                                    if "revision" in mc:
                                        _v1_req("revision" not in pin_m)
                                        pin_m["revision"] = mc["revision"]
                                    _v1_req(len(pin_m) == 1)
                                    _check_pin_values(pin_m)
                                ref_hash12 = hashlib.sha256(
                                    jcs_encode({"dir": mdir, "pin": pin_m, "source": src}).encode("utf-8")
                                ).hexdigest()[:12]
                                pkg_ref = f"@{src}/{mc['name']}@v1ref-{ref_hash12}"
                                _v1_req(_is_valid_mcp_package_ref(pkg_ref))
                                tr_rm_mcp.append({
                                    "name": mc["name"],
                                    "exposure_class": "read_only",
                                    "server": {"kind": "package", "package_ref": pkg_ref, "runtime_pin": "binary"},
                                    "auth": {"mode": "none"},
                                })
                                warnings.append("V1_TRANSLATION_IGNORED_FIELD")
                        req_out["mcp"] = tr_rm_mcp
                if req_out:
                    out["requires"] = req_out
            if ctx_sources_out:
                out["sources"] = ctx_sources_out
            if any(not _module_closure_satisfied(ctx, mod, enabled) for mod in sorted(required_modules)):
                return _refuse("MODULE_UNSUPPORTED")
            check = run_wire_validate(ctx, {"doc": out, "enabled_modules": sorted(enabled)})
            if check["verdict"] != "admit":
                return check
            jcs_str = jcs_encode(out)
            return _ok({
                "translated_jcs": jcs_str,
                "translated_sha256": "sha256:" + hashlib.sha256(jcs_str.encode("utf-8")).hexdigest(),
                "warnings": sorted(set(warnings)),
            })
    except _V1EndpointError as exc:
        return _refuse(str(exc))
    except _V1InterpreterError as exc:
        return _refuse("MANIFEST_INVALID", outputs={"reason": exc.reason})
    except _V1ShellScriptError:
        return _refuse("MANIFEST_INVALID", outputs={"reason": "v1_shell_script_unsupported"})
    except _V1ManifestError:
        return _refuse("MANIFEST_INVALID")

    return _refuse("WIRE_MEMBER")


def _is_default_ignorable(ch: str) -> bool:
    return _u151_is_forbidden_format(ord(ch))


def _validate_rel_path_segments(path: str, *, allow_icon_cr_leaf: bool = False) -> str | None:
    if not path or path.startswith("/") or path.endswith("/"):
        return "TREE_UNSAFE"
    asc = _ascii_lower(path)
    check_str = path[:-1] if (allow_icon_cr_leaf and (asc == "icon\r" or asc.endswith("/icon\r"))) else path
    if any(
        ch in ILLEGAL_PORTABLE_CHARS
        or ord(ch) < 0x20
        or (0x7F <= ord(ch) <= 0x9F)
        or _is_default_ignorable(ch)
        or not _u151_is_assigned(ord(ch))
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
        if _u151_full_casefold(seg) == ".git" or _u151_simple_upper(seg) == ".GIT":
            return "TREE_UNSAFE"
        if seg.endswith(".") or seg.endswith(" "):
            return "TREE_UNSAFE"
        # FS-4 & HIGH-01: Windows reserved device names (full CaseFolding AND NTFS simple uppercase) & 8.3 short names
        first_stem = seg.split(".", 1)[0].rstrip(" ")
        last_stem = seg.rsplit(".", 1)[0]
        if (
            _u151_full_casefold(first_stem) in WINDOWS_RESERVED_DEVICES
            or _u151_simple_upper(first_stem) in WINDOWS_RESERVED_DEVICES_UPPER
            or WINDOWS_83_RE.search(last_stem)
        ):
            return "TREE_UNSAFE"
    return None


def _is_ignorable_os_file(ctx: SpecContext, name: str, *, case_insensitive: bool = True) -> bool:
    """Match ignorable-os-files.json strictly via ASCII-only casefolding (NEVER Unicode full casefolding)."""
    if case_insensitive:
        if _ascii_lower(name) in ctx.ignorable_os_files_lower:
            return True
    elif name in ctx.ignorable_os_files:
        return True
    return any(name.startswith(pref) for pref in ctx.ignorable_os_prefixes)


def _path_fold_keys(nfc_str: str) -> tuple[tuple[int, str], tuple[int, str]]:
    """Pinned Unicode 15.1.0 full CaseFolding + 1-to-1 simple uppercase (NTFS $UpCase, SPEC-01 §3.4.4)."""
    return (
        (0, _u151_nfc(_u151_full_casefold(nfc_str))),
        (1, _u151_nfc(_u151_simple_upper(nfc_str))),
    )


def _validate_tree_paths_cr_lock_005(ctx: SpecContext, items: list[tuple[str, str]]) -> str | None:
    """Validate full CR-LOCK-005 path safety (NFC, segments, no ignorable OS file segments, Unicode 15.1.0 casefold + $UpCase + prefix collisions)."""
    seen_folded: set[tuple[int, str]] = set()
    dir_prefix_raw_by_fold: dict[tuple[int, str], str] = {}
    file_keys_fold: set[tuple[int, str]] = set()
    for path, kind in items:
        if not isinstance(path, str) or kind not in ("file", "dir"):
            return "TREE_UNSAFE"
        if _u151_nfc(path) != path:
            return "TREE_UNSAFE"
        perr = _validate_rel_path_segments(path)
        if perr:
            return perr
        segs = path.split("/")
        if any(_is_ignorable_os_file(ctx, seg, case_insensitive=True) for seg in segs):
            return "TREE_UNSAFE"
        fkeys = _path_fold_keys(path)
        if any(k in seen_folded for k in fkeys):
            return "TREE_UNSAFE"
        if kind == "file" and any(k in dir_prefix_raw_by_fold for k in fkeys):
            return "TREE_UNSAFE"
        if kind == "dir":
            for k in fkeys:
                prev_fold = dir_prefix_raw_by_fold.get(k)
                if k in file_keys_fold or (prev_fold is not None and prev_fold != path):
                    return "TREE_UNSAFE"
                dir_prefix_raw_by_fold[k] = path
        else:
            file_keys_fold.update(fkeys)
        seen_folded.update(fkeys)
        for depth_i in range(1, len(segs)):
            pref = "/".join(segs[:depth_i])
            for pk in _path_fold_keys(pref):
                prev_fold = dir_prefix_raw_by_fold.get(pk)
                if pk in file_keys_fold or (prev_fold is not None and prev_fold != pref):
                    return "TREE_UNSAFE"
                dir_prefix_raw_by_fold[pk] = pref
    return None


def run_dir_tree_digest(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    alg = inp.get("alg", "sha256")
    if alg not in ("sha256", "sha512"):
        return _refuse("CRYPTO_ALG_UNSUPPORTED")
    entries = inp.get("entries")
    if not isinstance(entries, list):
        return _refuse("WIRE_MEMBER")
    source_mode = inp.get("source_mode", "runtime_walk")  # runtime_walk | archive | git
    max_files = inp.get("max_tree_files", ctx.limits["max_tree_files"])
    max_file_bytes = inp.get("max_tree_file_bytes", ctx.limits["max_tree_file_bytes"])
    max_total_bytes = inp.get("max_tree_total_bytes", ctx.limits["max_tree_total_bytes"])

    # Pass 1: validate EVERY walked entry, closed entry keys (A-W03), ancestor collisions & resource bounds BEFORE skipping ignorable OS files
    _DIR_TREE_ENTRY_KEYS = frozenset({"path", "kind", "content", "content_hex", "executable", "nlink"})
    kept: list[tuple[str, str, str, bytes]] = []
    explicit_dirs: set[str] = set()
    inferred_dirs: set[str] = set()
    seen_folded: set[tuple[int, str]] = set()
    dir_prefix_raw_by_fold: dict[tuple[int, str], str] = {}
    file_keys_fold: set[tuple[int, str]] = set()
    walked_count = 0
    walked_bytes = 0

    for e in entries:
        if not isinstance(e, dict) or any(k not in _DIR_TREE_ENTRY_KEYS for k in e):
            return _refuse("WIRE_MEMBER")
        if "path" not in e or not isinstance(e["path"], str):
            return _refuse("WIRE_MEMBER")
        if "content" in e and "content_hex" in e:
            return _refuse("WIRE_MEMBER")
        if "content" in e and not isinstance(e["content"], str):
            return _refuse("WIRE_MEMBER")
        if "content_hex" in e and not isinstance(e["content_hex"], str):
            return _refuse("WIRE_MEMBER")
        kind = e.get("kind", "file")
        path = e["path"]
        name = path.rsplit("/", 1)[-1]
        if kind not in ("file", "dir"):
            return _refuse("TREE_UNSAFE")
        nlink_val = e.get("nlink", 1)
        if kind == "file" and (type(nlink_val) is not int or nlink_val != 1):
            return _refuse("TREE_UNSAFE")
        walked_count += 1
        if walked_count > max_files:
            return _refuse("RESOURCE_LIMIT_EXCEEDED")
        content = b""
        if kind == "file":
            if "content_hex" in e:
                try:
                    content = bytes.fromhex(e["content_hex"])
                except ValueError:
                    return _refuse("WIRE_MEMBER")
            else:
                content = e.get("content", "").encode("utf-8")
            if len(content) > max_file_bytes:
                return _refuse("RESOURCE_LIMIT_EXCEEDED")
            walked_bytes += len(content)
            if walked_bytes > max_total_bytes:
                return _refuse("RESOURCE_LIMIT_EXCEEDED")

        segs = path.split("/")
        # Check ignorable OS file names on EVERY ancestor segment (forbids .DS_Store/evil.txt, ._dir/evil.txt everywhere)
        if any(_is_ignorable_os_file(ctx, seg, case_insensitive=True) for seg in segs[:-1]):
            return _refuse("TREE_UNSAFE")

        is_ig = _is_ignorable_os_file(ctx, name, case_insensitive=True)
        if is_ig:
            if source_mode in ("archive", "git") or kind == "dir":
                return _refuse("TREE_UNSAFE")
            # Validate NFC, full path length, depth, segment hygiene, full-path & ancestor prefix collisions BEFORE skipping!
            if _u151_nfc(path) != path:
                return _refuse("TREE_UNSAFE")
            aerr = _validate_rel_path_segments(path, allow_icon_cr_leaf=True)
            if aerr:
                return _refuse(aerr)
            ig_fkeys = _path_fold_keys(path)
            if any(k in seen_folded or k in dir_prefix_raw_by_fold for k in ig_fkeys):
                return _refuse("TREE_UNSAFE")
            file_keys_fold.update(ig_fkeys)
            seen_folded.update(ig_fkeys)
            for depth_i in range(1, len(segs)):
                pref = "/".join(segs[:depth_i])
                for pk in _path_fold_keys(pref):
                    prev_fold = dir_prefix_raw_by_fold.get(pk)
                    if pk in file_keys_fold or (prev_fold is not None and prev_fold != pref):
                        return _refuse("TREE_UNSAFE")
                    dir_prefix_raw_by_fold[pk] = pref
            if len(segs) > 1:
                inferred_dirs.add("/".join(segs[:-1]))
            continue

        perr = _validate_rel_path_segments(path)
        if perr:
            return _refuse(perr)
        nfc = _u151_nfc(path)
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

        # Check every ancestor directory prefix for full CaseFolding, NTFS simple-upper, or file-vs-dir collisions
        segs = path.split("/")
        for depth_i in range(1, len(segs)):
            pref = "/".join(segs[:depth_i])
            for pk in _path_fold_keys(pref):
                prev_fold = dir_prefix_raw_by_fold.get(pk)
                if pk in file_keys_fold or (prev_fold is not None and prev_fold != pref):
                    return _refuse("TREE_UNSAFE")
                dir_prefix_raw_by_fold[pk] = pref

        if "executable" in e and type(e["executable"]) is not bool:
            return _refuse("WIRE_MEMBER")
        if kind == "dir":
            explicit_dirs.add(path)
            kept.append(("D", path, "0755", b""))
        else:
            mode = "0755" if e.get("executable") is True else "0644"
            kept.append(("F", path, mode, content))

    # Infer parent directories whose ONLY children were filtered runtime-walk ignorable OS files (SPEC-01 §3.4.4)
    for idir in sorted(inferred_dirs):
        if idir not in explicit_dirs:
            kept.append(("D", idir, "0755", b""))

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


PQ_ROLE_ALGORITHMS = frozenset({
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-192s",
    "p256+ml-dsa-65",
})

_CRYPTO_REFUSAL_PRECEDENCE = {
    "CRYPTO_ALG_DENIED": 0,
    "CRYPTO_ALG_UNSUPPORTED": 1,
    "MODULE_UNSUPPORTED": 2,
    "CRYPTO_SUITE_POLICY_DENIED": 3,
    "CRYPTO_KEY_INVALID": 4,
    "CRYPTO_SIGNATURE_INVALID": 5,
    "CRYPTO_DIGEST_MISMATCH": 6,
}


_MUTEX_TRUST_ROLES = frozenset({
    "release_issuer",
    "notary",
    "registry_witness",
    "revocation_authority",
})


def _canonical_pk_materials(alg: str, pk_str: str) -> tuple[tuple[str, ...], ...]:
    """Return canonical key-material tuples for a single public key (cross-alg Ed25519 + composite hybrid decomposition + hex-case + 1-of-1 PQ)."""
    is_pq_b64 = alg in PQ_ROLE_ALGORITHMS or alg == "ssh-mldsa44-ed25519"
    pk_norm = pk_str if is_pq_b64 else pk_str.lower()
    mats: list[tuple[str, ...]] = [("pk", alg, pk_norm)]
    if alg in ("ed25519", "ssh-ed25519"):
        raw = _decode_hex_exact(pk_norm, 32)
        if raw is None or not pqc.ed25519_pubkey_valid(raw):
            return ()
        mats.append(("ed25519_raw", pk_norm))
    elif alg in ("p256", "p384"):
        # SEC 1 decompression checks the length, parity prefix and curve equation.
        # The two valid points with the same x have mutually derivable secrets.
        raw = _decode_hex_exact(pk_norm, 33 if alg == "p256" else 49)
        decompress = pqc.p256_decompress if alg == "p256" else pqc.p384_decompress
        if raw is None or decompress(raw) is None:
            return ()
        mats.append((alg + "_x", raw[1:].hex()))
    elif alg in pqc.MLDSA_PARAMS or alg in pqc.SLHDSA_PARAMS:
        params = pqc.MLDSA_PARAMS.get(alg) or pqc.SLHDSA_PARAMS[alg]
        if pqc.b64url_decode_strict(pk_norm, params["pk_len"]) is None:
            return ()
        if alg == "ml-dsa-65":
            mats.append(("mldsa65_raw", pk_norm))
        elif alg == "ml-dsa-44":
            mats.append(("mldsa44_raw", pk_norm))
    elif alg == "p256+ml-dsa-65":
        raw_comp = pqc.b64url_decode_strict(pk_str, 1985)
        if raw_comp is None or pqc.p256_decompress(raw_comp[:33]) is None:
            return ()
        m65_b64 = pqc.b64url_encode(raw_comp[33:])
        mats.append(("p256_x", raw_comp[1:33].hex()))
        mats.append(("pk", "p256", raw_comp[:33].hex()))
        mats.extend(_canonical_pk_materials("ml-dsa-65", m65_b64))
    elif alg == "ssh-mldsa44-ed25519":
        raw_comp = pqc.b64url_decode_strict(pk_str, 1344)
        if raw_comp is None or not pqc.ed25519_pubkey_valid(raw_comp[1312:]):
            return ()
        mats.extend(_canonical_pk_materials("ml-dsa-44", pqc.b64url_encode(raw_comp[:1312])))
        mats.append(("ed25519_raw", raw_comp[1312:].hex()))
    elif alg == "rsa-pss-3072":
        raw = _decode_hex_exact(pk_norm, 384)
        if raw is None or pqc.rsa_pss_3072_pubkey_n(raw) is None:
            return ()
    else:
        return ()
    if alg in PQ_ROLE_ALGORITHMS:
        equivalent = jcs_encode({"alg": alg, "m": 1, "pks": [pk_str]})
        mats.append(("policy", hashlib.sha256(equivalent.encode("utf-8")).hexdigest()))
    return tuple(mats)


def _nist_collision(seen: set[tuple[str, ...]], materials: tuple[tuple[str, ...], ...]) -> bool:
    return any(m[0] in ("p256_x", "p384_x") and m in seen for m in materials)


def _resolve_anchor_lineages(
    anchors: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]] | None, str | None]:
    """Validate trust_anchors[] uniqueness, strict XOR, cross-form 1-of-1 aliasing, cross-alg Ed25519/hex-case aliasing, role separation, windows, and supersedes_key_id chains.

    Returns (by_key_id_enriched, error_code). Each enriched entry carries:
      - anchor: original anchor dict
      - lineage_root_id: canonical root key_id after collapsing supersedes_key_id chains
      - key_material: primary canonical tuple identifying (alg, pubkey) or ('policy', policy_sha256)
      - key_materials: tuple of all equivalent key-material tuples (including 1-of-1 PQ equiv_pol & ed25519_raw)
    """
    if not isinstance(anchors, list):
        return (None, "CRYPTO_KEY_INVALID")
    by_id: dict[str, dict[str, Any]] = {}
    seen_materials: set[tuple[str, ...]] = set()
    for a in anchors:
        if not isinstance(a, dict):
            return (None, "CRYPTO_KEY_INVALID")
        kid = a.get("key_id")
        if not isinstance(kid, str) or not kid or kid in by_id:
            return (None, "CRYPTO_KEY_INVALID")
        roles = a.get("roles", [])
        if not isinstance(roles, list) or any(not isinstance(r, str) for r in roles):
            return (None, "CRYPTO_KEY_INVALID")
        rset = set(roles)
        if "git_maintainer" in rset and "git_commit_signer" in rset:
            return (None, "CRYPTO_KEY_INVALID")
        if len(rset & _MUTEX_TRUST_ROLES) > 1:
            return (None, "CRYPTO_KEY_INVALID")
        # Validate anchor temporal window fields when present
        nb = a.get("not_before_unix")
        na = a.get("not_after_unix")
        rev = a.get("revoked_at_unix")
        if nb is not None and type(nb) is not int:
            return (None, "CRYPTO_KEY_INVALID")
        if na is not None and type(na) is not int:
            return (None, "CRYPTO_KEY_INVALID")
        if rev is not None and type(rev) is not int:
            return (None, "CRYPTO_KEY_INVALID")
        if nb is not None and na is not None and nb > na:
            return (None, "CRYPTO_KEY_INVALID")
        # Strict XOR: exactly ONE of pubkey OR policy_sha256 MUST be present
        has_pk = "pubkey" in a and a.get("pubkey") is not None
        has_pol = "policy_sha256" in a and a.get("policy_sha256") is not None
        if has_pk == has_pol:
            return (None, "CRYPTO_KEY_INVALID")
        mats: list[tuple[str, ...]] = []
        if has_pk:
            a_alg = a.get("alg")
            a_pk = a.get("pubkey")
            if not isinstance(a_alg, str) or not isinstance(a_pk, str):
                return (None, "CRYPTO_KEY_INVALID")
            canon_mats = _canonical_pk_materials(a_alg, a_pk)
            if not canon_mats:
                return None, "CRYPTO_KEY_INVALID"
            mat: tuple[str, ...] = canon_mats[0]
            mats.extend(canon_mats)
        else:
            a_pol = a.get("policy_sha256")
            if _decode_hex_exact(a_pol, 32) is None:
                return (None, "CRYPTO_KEY_INVALID")
            if "alg" in a and (not isinstance(a["alg"], str) or a["alg"] not in PQ_ROLE_ALGORITHMS):
                return (None, "CRYPTO_KEY_INVALID")
            mat = ("policy", str(a_pol).lower())
            mats.append(mat)
        for m in mats:
            if m in seen_materials:
                return (None, "CRYPTO_KEY_INVALID")
        seen_materials.update(mats)
        by_id[kid] = {"anchor": a, "key_material": mat, "key_materials": tuple(mats)}

    for kid, entry in by_id.items():
        cur = kid
        visited: set[str] = set()
        while True:
            if cur in visited:
                return (None, "CRYPTO_KEY_INVALID")
            visited.add(cur)
            sup = by_id[cur]["anchor"].get("supersedes_key_id")
            if sup is None:
                entry["lineage_root_id"] = cur
                break
            if not isinstance(sup, str) or sup not in by_id:
                return (None, "CRYPTO_KEY_INVALID")
            cur = sup
    return (by_id, None)


def _validate_trust_anchors_wire(ctx: SpecContext, anchors: Any) -> str | None:
    """Validate trust_anchors[] on config load / wire_validate Step 8 via _resolve_anchor_lineages (incl. window checks)."""
    if anchors is None:
        return None
    _, err = _resolve_anchor_lineages(anchors)
    return err


def _parse_ver_tuple(v: str) -> tuple[int, ...]:
    nums = re.findall(r"[0-9]+", v)
    return tuple(int(n) for n in nums[:3])


def _check_anchor_constraints(inp: dict[str, Any], alg: str) -> str | None:
    if inp.get("key_invalid"):
        return "CRYPTO_KEY_INVALID"
    if inp.get("anchor_alg") is not None and inp["anchor_alg"] != alg:
        return "CRYPTO_KEY_INVALID"
    # Enforce anchor_log_id unconditionally even when object_log_id is omitted
    if inp.get("anchor_log_id") is not None and inp.get("object_log_id") != inp["anchor_log_id"]:
        return "CRYPTO_KEY_INVALID"
    # Role separation (D-06 + 4-role trust-log mutual exclusion) + required_role check
    anchor_roles_raw = inp.get("anchor_roles")
    if anchor_roles_raw is not None:
        if not isinstance(anchor_roles_raw, list) or any(not isinstance(r, str) for r in anchor_roles_raw):
            return "CRYPTO_KEY_INVALID"
        rset = set(anchor_roles_raw)
        if "git_maintainer" in rset and "git_commit_signer" in rset:
            return "CRYPTO_KEY_INVALID"
        if len(rset & _MUTEX_TRUST_ROLES) > 1:
            return "CRYPTO_KEY_INVALID"
    req_role = inp.get("required_role")
    if req_role is not None and req_role not in set(anchor_roles_raw or []):
        return "CRYPTO_KEY_INVALID"
    nb = inp.get("not_before_unix", inp.get("not_before"))
    na = inp.get("not_after_unix", inp.get("not_after"))
    rev = inp.get("revoked_at_unix")
    if nb is not None and type(nb) is not int:
        return "CRYPTO_KEY_INVALID"
    if na is not None and type(na) is not int:
        return "CRYPTO_KEY_INVALID"
    if rev is not None and type(rev) is not int:
        return "CRYPTO_KEY_INVALID"
    if nb is not None and na is not None and nb > na:
        return "CRYPTO_KEY_INVALID"
    if "clock_skew_seconds" in inp:
        raw_skew = inp["clock_skew_seconds"]
        if type(raw_skew) is not int or raw_skew < CLOCK_SKEW_MIN or raw_skew > CLOCK_SKEW_MAX:
            return "CONFIG_KNOB_UNKNOWN"
    if "now_utc" in inp and inp["now_utc"] is not None:
        now = inp["now_utc"]
        if type(now) is not int:
            return "CRYPTO_KEY_INVALID"
        skew = inp.get("clock_skew_seconds", 300)
        if nb is not None and now + skew < nb:
            return "CRYPTO_KEY_INVALID"
        if na is not None and now - skew > na:
            return "CRYPTO_KEY_INVALID"
        if rev is not None and now >= rev:
            return "CRYPTO_KEY_INVALID"
    elif rev is not None:
        # Fail closed (SPEC-01 §3.5.4 / SPEC-04): an anchor carrying revoked_at_unix MUST be refused when now_utc is omitted
        return "CRYPTO_KEY_INVALID"
    return None


def _extract_seallink_verified_materials(
    pol: dict[str, Any], sigs: list[dict[str, Any]] | None = None
) -> tuple[tuple[str, ...], ...]:
    """Project a validated policy onto verified indices, or all publisher keys.

    Callers have checked the complete policy, strict index order and bounds.
    Never skip a malformed signer or silently discard a policy identity.
    """
    mats: list[tuple[str, ...]] = [("policy", hashlib.sha256(jcs_encode(pol).encode("utf-8")).hexdigest())]
    keys = pol["pks"]
    selected = keys if sigs is None else (keys[entry["i"]] for entry in sigs)
    for pk in selected:
        mats.extend(_canonical_pk_materials(pol["alg"], pk))
    return tuple(mats)


def _extract_sub_verified_materials(merged: dict[str, Any]) -> tuple[tuple[str, ...], ...]:
    """Use only the fields admitted after anchor substitution, never the original untrusted key."""
    if "signature_set" in merged:
        ss = merged["signature_set"]
        return _extract_seallink_verified_materials(ss["policy"], ss["sigs"])
    if "threshold_policy" in merged:
        tp = merged["threshold_policy"]
        if "sigs" in merged:
            return _extract_seallink_verified_materials(tp, merged["sigs"])
        return _extract_seallink_verified_materials(tp["policy"], tp["sigs"])
    raw_pk = merged.get("pubkey", merged.get("pubkey_hex", merged.get("anchor_pubkey")))
    if raw_pk is not None:
        return _canonical_pk_materials(merged["alg"], raw_pk)
    return ()


VALID_CRYPTO_FAMILIES = frozenset({"lattice", "hash", "hybrid", "classical"})


def _validate_threshold_policy_pks(
    ctx: SpecContext, pol_alg: str, pks: Any
) -> list[bytes] | None:
    """Validate ThresholdPolicy.pks[] strict types, lengths, uniqueness, and SL-IDEN-003 hybrid subkey uniqueness."""
    if not isinstance(pks, list) or not pks:
        return None
    if any(not isinstance(pk_s, str) or not pk_s for pk_s in pks):
        return None
    meta = ctx.crypto_algs.get(pol_alg)
    if not isinstance(meta, dict):
        return None
    max_n = int(meta.get("max_n", 16))
    if len(pks) > max_n or len(set(pks)) != len(pks):
        return None
    exp_pk_len = meta.get("pubkey_bytes")
    if type(exp_pk_len) is not int or exp_pk_len <= 0:
        return None
    decoded_pks: list[bytes] = []
    seen_p256_x: set[bytes] = set()
    seen_mldsa65: set[bytes] = set()
    for pk_s in pks:
        raw_pk = pqc.b64url_decode_strict(pk_s, exp_pk_len)
        if raw_pk is None:
            return None
        if pol_alg == "p256+ml-dsa-65":
            p256_pk = raw_pk[:33]
            mldsa65_pk = raw_pk[33:]
            if pqc.p256_decompress(p256_pk) is None:
                return None
            # SL-IDEN-003: forbid duplicate P-256 x-coordinate (32B) or ML-DSA-65 pubkey within a single ThresholdPolicy
            p256_x = p256_pk[1:33]
            if p256_x in seen_p256_x or mldsa65_pk in seen_mldsa65:
                return None
            seen_p256_x.add(p256_x)
            seen_mldsa65.add(mldsa65_pk)
        decoded_pks.append(raw_pk)
    return decoded_pks


def _quorum_materials(
    ctx: SpecContext, entry: dict[str, Any], anchor: dict[str, Any] | None
) -> tuple[str | None, str, tuple[tuple[str, ...], ...]]:
    """Check the structure and identity of preverified quorum evidence before counting it."""
    invalid = ("CRYPTO_KEY_INVALID", "", ())
    anchor = anchor or {}
    alg = entry.get("alg", anchor.get("alg", ""))
    if not isinstance(alg, str) or ("alg" in anchor and alg != anchor["alg"]):
        return invalid
    if "signature_set" in entry:
        if "threshold_policy" in entry or "sigs" in entry:
            return invalid
        ss = entry["signature_set"]
    elif "threshold_policy" in entry:
        ss = entry["threshold_policy"]
        if "sigs" in entry:
            ss = {"policy": ss, "sigs": entry["sigs"]}
    else:
        if "sigs" in entry or "policy_sha256" in anchor:
            return invalid
        if "pubkey" in entry or "pubkey_hex" in entry:
            if "policy_sha256" in entry or ("pubkey" in entry and "pubkey_hex" in entry):
                return invalid
            pk = entry.get("pubkey", entry.get("pubkey_hex"))
            if not isinstance(pk, str) or not pk or not alg or ("pubkey" in anchor and pk != anchor["pubkey"]):
                return invalid
            materials = _canonical_pk_materials(alg, pk)
            if not materials:
                return invalid
            return None, alg, materials
        if "policy_sha256" in entry:
            if "pubkey" in anchor or _decode_hex_exact(entry["policy_sha256"], 32) is None:
                return invalid
            return None, alg, (("policy", entry["policy_sha256"]),)
        return None, alg, ()
    if "pubkey_hex" in entry or not isinstance(ss, dict) or set(ss) != {"policy", "sigs"}:
        return invalid
    pol, sigs = ss["policy"], ss["sigs"]
    if not isinstance(pol, dict) or set(pol) != {"alg", "m", "pks"}:
        return invalid
    p_alg, m, pks = pol["alg"], pol["m"], pol["pks"]
    if not isinstance(p_alg, str) or p_alg not in PQ_ROLE_ALGORITHMS or type(m) is not int:
        return invalid
    if ("alg" in entry or "alg" in anchor) and alg != p_alg:
        return invalid
    decoded = _validate_threshold_policy_pks(ctx, p_alg, pks)
    if decoded is None or not 1 <= m <= len(decoded):
        return invalid
    digest = hashlib.sha256(jcs_encode(pol).encode("utf-8")).hexdigest()
    for pins in (entry, anchor):
        if "pubkey" in pins and (len(pks) != 1 or pins["pubkey"] != pks[0]):
            return invalid
        if "policy_sha256" in pins and pins["policy_sha256"] != digest:
            return invalid
    if not isinstance(sigs, list):
        return invalid
    previous = -1
    for item in sigs:
        if not isinstance(item, dict) or set(item) - {"i", "sig"}:
            return invalid
        index = item.get("i")
        if type(index) is not int or not previous < index < len(pks):
            return invalid
        if "sig" in item and (not isinstance(item["sig"], str) or not item["sig"]):
            return invalid
        previous = index
    if len(sigs) < m:
        return "CRYPTO_SIGNATURE_INVALID", p_alg, ()
    return None, p_alg, _extract_seallink_verified_materials(pol, sigs)


def _open_and_verify_trust_verifier_bin(
    bin_path_str: Any, expected_sha256: Any
) -> tuple[int | None, str | None]:
    """Enforce W1.3 custody & SHA-256 pin on external --trust-verifier-bin, returning the verified open O_RDONLY fd (zero TOCTOU)."""
    import os
    import stat

    if not isinstance(bin_path_str, str) or not bin_path_str or "\x00" in bin_path_str:
        return None, "PROVIDER_BINARY_UNTRUSTED"
    try:
        if not os.path.isabs(bin_path_str) or ".." in Path(bin_path_str).parts:
            return None, "PROVIDER_BINARY_UNTRUSTED"
    except ValueError:
        return None, "PROVIDER_BINARY_UNTRUSTED"
    if _decode_hex_exact(expected_sha256, 32) is None:
        return None, "PROVIDER_BINARY_UNTRUSTED"

    euid = os.geteuid() if hasattr(os, "geteuid") else 0
    fd: int | None = None
    keep_fd = False
    try:
        # Walk every ancestor directory from / down to parent: owner in {0, euid}, zero non-sticky group/world write
        parent = Path(bin_path_str).parent
        ancestors = list(reversed([parent, *parent.parents]))
        for anc in ancestors:
            lst = os.lstat(anc)
            if stat.S_ISLNK(lst.st_mode):
                if lst.st_uid != 0:
                    return None, "PROVIDER_BINARY_UNTRUSTED"
            elif lst.st_uid not in (0, euid):
                return None, "PROVIDER_BINARY_UNTRUSTED"
            st_dir = os.stat(anc)
            if not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid not in (0, euid):
                return None, "PROVIDER_BINARY_UNTRUSTED"
            if (st_dir.st_mode & 0o022) != 0:
                # Permit sticky root-owned system temp dirs (e.g. Linux /tmp 01777) strictly per SPEC-01 §3.3.3
                if not (st_dir.st_uid == 0 and bool(st_dir.st_mode & stat.S_ISVTX)):
                    return None, "PROVIDER_BINARY_UNTRUSTED"

        # Open target strictly with O_NOFOLLOW | O_NONBLOCK (forbids symlinks & prevents FIFO open hang, F-C1B-02)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(bin_path_str, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "PROVIDER_BINARY_UNTRUSTED"
        if st.st_nlink != 1:
            return None, "PROVIDER_BINARY_UNTRUSTED"
        if st.st_uid not in (0, euid):
            return None, "PROVIDER_BINARY_UNTRUSTED"
        if (st.st_mode & 0o022) != 0 or (st.st_mode & 0o111) == 0:
            return None, "PROVIDER_BINARY_UNTRUSTED"
        h = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            h.update(chunk)
        actual_sha = h.hexdigest()
        if not hmac.compare_digest(actual_sha, str(expected_sha256)):
            return None, "PROVIDER_BINARY_UNTRUSTED"
        lst_after = os.lstat(bin_path_str)
        if stat.S_ISLNK(lst_after.st_mode) or (lst_after.st_dev, lst_after.st_ino) != (st.st_dev, st.st_ino):
            return None, "PROVIDER_BINARY_UNTRUSTED"
        os.lseek(fd, 0, os.SEEK_SET)
        keep_fd = True
        return fd, None
    except (OSError, ValueError):
        return None, "PROVIDER_BINARY_UNTRUSTED"
    finally:
        if fd is not None and not keep_fd:
            try:
                os.close(fd)
            except OSError:
                pass


def _run_bounded_subprocess(
    argv: list[str],
    input_bytes: bytes,
    *,
    timeout_s: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int = 65536,
    pass_fds: tuple[int, ...] = (),
) -> tuple[int | None, bytes, bool, bool]:
    """Run subprocess with env={}, non-blocking deadline-bounded stdin/stdout/stderr, and whole-process-group kill.

    Returns (returncode, stdout_bytes, timed_out, stdout_overflowed).
    """
    import os
    import signal
    import subprocess
    import threading

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={},
        pass_fds=pass_fds,
        start_new_session=True,
    )
    out_chunks: list[bytes] = []
    overflow_flag = [False]

    def _kill_tree() -> None:
        try:
            if hasattr(os, "killpg"):
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    def _write_stdin() -> None:
        assert proc.stdin is not None
        try:
            proc.stdin.write(input_bytes)
            proc.stdin.flush()
        except OSError:
            pass
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass

    def _read_stdout() -> None:
        assert proc.stdout is not None
        total = 0
        try:
            while True:
                chunk = proc.stdout.read(min(65536, max_stdout_bytes + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_stdout_bytes:
                    overflow_flag[0] = True
                    _kill_tree()
                    break
                out_chunks.append(chunk)
        except Exception:
            pass
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass

    def _drain_stderr() -> None:
        assert proc.stderr is not None
        total = 0
        try:
            while True:
                chunk = proc.stderr.read(8192)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_stderr_bytes:
                    break
        except Exception:
            pass
        finally:
            try:
                proc.stderr.close()
            except Exception:
                pass

    t_in = threading.Thread(target=_write_stdin, daemon=True)
    t_out = threading.Thread(target=_read_stdout, daemon=True)
    t_err = threading.Thread(target=_drain_stderr, daemon=True)
    t_out.start()
    t_err.start()
    t_in.start()
    timed_out = False
    try:
        rc = proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree()
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
        rc = None
    t_in.join(timeout=2)
    t_out.join(timeout=2)
    t_err.join(timeout=2)
    return (rc, b"".join(out_chunks), timed_out, overflow_flag[0])


def _delegate_verify_signature(
    ctx: SpecContext,
    inp: dict[str, Any],
    *,
    alg: str,
    digest_b: bytes | None,
    domain_prefix: str,
    signature_set: dict[str, Any] | None = None,
    pk_raw: bytes | None = None,
    sig_raw: bytes | None = None,
    policy_sha256: str | None = None,
    raw_payload_sha512_b: bytes | None = None,
) -> tuple[bool, str | None]:
    """Delegate raw cryptographic signature verification to external pinned --trust-verifier-bin over stdio-json (DEC-02, W1.3)."""
    import os

    tv_bin = getattr(ctx, "trust_verifier_bin", None)
    tv_sha256 = getattr(ctx, "trust_verifier_sha256", None)
    if tv_bin is None:
        return False, "PROVIDER_PROTOCOL_ERROR"
    if domain_prefix not in ("seallink-v1", "seallink-v2", "curator-v2", "git"):
        return False, "CRYPTO_SIGNATURE_INVALID"
    if domain_prefix == "seallink-v2" and alg not in pqc.PQ_SIGNATURE_ALGS:
        return False, "CRYPTO_SIGNATURE_INVALID"
    if domain_prefix == "git":
        if raw_payload_sha512_b is None or len(raw_payload_sha512_b) != 64:
            return False, "CRYPTO_DIGEST_MISMATCH"
    else:
        alg_meta = ctx.crypto_algs.get(alg, {})
        exp_dig_len = 64 if (signature_set is not None or int(alg_meta.get("pq_category", 0)) >= 1) else 32
        if digest_b is None or len(digest_b) != exp_dig_len:
            return False, "CRYPTO_DIGEST_MISMATCH"

    raw_skew: Any = None
    if "clock_skew_seconds" in inp:
        raw_skew = inp["clock_skew_seconds"]
        if type(raw_skew) is not int or raw_skew < CLOCK_SKEW_MIN or raw_skew > CLOCK_SKEW_MAX:
            return False, "CONFIG_KNOB_UNKNOWN"

    # Pre-compile/cache Draft202012Validator instances BEFORE opening & verifying the binary FD (SCH-C1-F1)
    base_url = ctx.cfg["spec_base_url"].rstrip("/")
    env_schema = ctx.schemas["curator-provider-envelope.schema.json"]
    env_val = ctx.validator_for("curator-provider-envelope.schema.json#", env_schema)
    req_op_schema = {
        "$schema": ctx.cfg["schema_draft"],
        "$ref": f"{base_url}/schemas/curator-provider-ops.schema.json#/$defs/TrustVerifierVerifySignatureRequest",
    }
    req_op_val = ctx.validator_for(
        "curator-provider-ops.schema.json#/$defs/TrustVerifierVerifySignatureRequest", req_op_schema
    )
    ref_op_schema = {
        "$schema": ctx.cfg["schema_draft"],
        "$ref": f"{base_url}/schemas/curator-provider-ops.schema.json#/$defs/ProviderRefusalPayload",
    }
    ref_op_val = ctx.validator_for(
        "curator-provider-ops.schema.json#/$defs/ProviderRefusalPayload", ref_op_schema
    )
    resp_op_schema = {
        "$schema": ctx.cfg["schema_draft"],
        "$ref": f"{base_url}/schemas/curator-provider-ops.schema.json#/$defs/TrustVerifierVerifySignatureResponse",
    }
    resp_op_val = ctx.validator_for(
        "curator-provider-ops.schema.json#/$defs/TrustVerifierVerifySignatureResponse", resp_op_schema
    )

    verified_fd, custody_err = _open_and_verify_trust_verifier_bin(tv_bin, tv_sha256)
    if custody_err is not None or verified_fd is None:
        return False, custody_err or "PROVIDER_BINARY_UNTRUSTED"

    try:
        raw_kid = inp.get("key_id")
        if isinstance(raw_kid, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}\Z", raw_kid):
            key_id = raw_kid
        else:
            key_id = "kat-ephemeral-key"

        anchor_roles_raw = inp.get("anchor_roles")
        if isinstance(anchor_roles_raw, list) and anchor_roles_raw:
            roles = list(anchor_roles_raw)
        elif isinstance(inp.get("required_role"), str):
            roles = [inp["required_role"]]
        else:
            roles = ["notary"]

        anchor: dict[str, Any] = {"key_id": key_id, "roles": roles}
        if signature_set is not None:
            if inp.get("anchor_pubkey") is not None:
                anchor["alg"] = alg
                anchor["pubkey"] = inp["anchor_pubkey"]
            else:
                if policy_sha256 is None:
                    return False, "CRYPTO_KEY_INVALID"
                anchor["policy_sha256"] = policy_sha256
                if inp.get("anchor_alg") is not None:
                    anchor["alg"] = inp["anchor_alg"]
        else:
            if pk_raw is None or sig_raw is None:
                return False, "CRYPTO_KEY_INVALID"
            alg_enc = ctx.crypto_algs[alg].get("encoding", "base64url")
            exp_pk_len = ctx.crypto_algs[alg].get("pubkey_bytes") if isinstance(ctx.crypto_algs[alg].get("pubkey_bytes"), int) else None
            pinned_pk_raw = pk_raw
            if "anchor_pubkey" in inp:
                anc_pk_raw = (
                    pqc.b64url_decode_strict(inp["anchor_pubkey"], exp_pk_len)
                    if alg_enc == "base64url"
                    else _decode_hex_exact(inp["anchor_pubkey"], exp_pk_len or -1)
                )
                if anc_pk_raw is None or not hmac.compare_digest(pk_raw, anc_pk_raw):
                    return False, "CRYPTO_KEY_INVALID"
                pinned_pk_raw = anc_pk_raw
            pk_str = pqc.b64url_encode(pinned_pk_raw) if alg_enc == "base64url" else pinned_pk_raw.hex()
            sig_str = pqc.b64url_encode(sig_raw) if alg_enc == "base64url" else sig_raw.hex()
            anchor["alg"] = alg
            anchor["pubkey"] = pk_str

        if _decode_hex_exact(inp.get("anchor_log_id"), 32) is not None:
            anchor["log_id"] = inp["anchor_log_id"]
        nb = inp.get("not_before_unix", inp.get("not_before"))
        na = inp.get("not_after_unix", inp.get("not_after"))
        rev = inp.get("revoked_at_unix")
        if type(nb) is int and nb >= 0:
            anchor["not_before_unix"] = nb
        if type(na) is int and na >= 0:
            anchor["not_after_unix"] = na
        if type(rev) is int and rev >= 0:
            anchor["revoked_at_unix"] = rev

        raw_ms = inp.get("min_suite", "pqc-or-hybrid")
        if not isinstance(raw_ms, str) or raw_ms not in ctx.suite_order:
            return False, "CONFIG_KNOB_UNKNOWN"
        raw_em = inp.get("enabled_modules", ["core"])
        if not isinstance(raw_em, list) or not all(isinstance(x, str) for x in raw_em):
            return False, "CONFIG_KNOB_UNKNOWN"
        crypto_policy: dict[str, Any] = {
            "min_suite": raw_ms,
            "enabled_modules": sorted(set(raw_em) | {"core"}),
        }
        if "min_pq_category" in inp and inp["min_pq_category"] is not None:
            raw_mpq = inp["min_pq_category"]
            valid_cats = (0, 1, 2, 3, 5) if raw_ms == "transitional" else (1, 2, 3, 5)
            if type(raw_mpq) is not int or raw_mpq not in valid_cats:
                return False, "CONFIG_KNOB_UNKNOWN"
            crypto_policy["min_pq_category"] = raw_mpq
        if "denied_algorithms" in inp and inp["denied_algorithms"] is not None:
            raw_da = inp["denied_algorithms"]
            if not isinstance(raw_da, list) or not all(isinstance(x, str) for x in raw_da):
                return False, "CONFIG_KNOB_UNKNOWN"
            if raw_da:
                crypto_policy["denied_algorithms"] = sorted(set(raw_da))
        if "allowed_crypto_families" in inp and inp["allowed_crypto_families"] is not None:
            raw_acf = inp["allowed_crypto_families"]
            if (
                not isinstance(raw_acf, list)
                or not raw_acf
                or not all(isinstance(x, str) and x in VALID_CRYPTO_FAMILIES for x in raw_acf)
                or len(set(raw_acf)) != len(raw_acf)
            ):
                return False, "CONFIG_KNOB_UNKNOWN"
            crypto_policy["allowed_crypto_families"] = list(raw_acf)
        if type(raw_skew) is int and CLOCK_SKEW_MIN <= raw_skew <= CLOCK_SKEW_MAX:
            crypto_policy["clock_skew_seconds"] = raw_skew

        raw_dtag = inp.get("domain_tag")
        if isinstance(raw_dtag, str) and re.fullmatch(r"(curator|seallink)-[a-z0-9-]+/[1-9][0-9]{0,3}\Z", raw_dtag):
            domain_tag = raw_dtag
        elif domain_prefix == "git":
            domain_tag = "curator-git-sshsig/2"
        else:
            domain_tag = {"seallink-v1": "seallink-kat/1", "seallink-v2": "seallink-kat/2",
                          "curator-v2": "curator-kat/2"}[domain_prefix]

        payload: dict[str, Any] = {
            "domain_tag": domain_tag,
            "domain_prefix": domain_prefix,
            "anchor": anchor,
            "crypto_policy": crypto_policy,
        }
        if domain_prefix == "git":
            assert raw_payload_sha512_b is not None
            payload["raw_payload_sha512_hex"] = raw_payload_sha512_b.hex()
        else:
            assert digest_b is not None
            payload["message_bytes_b64"] = pqc.b64url_encode(digest_b)

        if signature_set is not None:
            payload["signature_set"] = signature_set
            if any(
                inp.get(k) is not None
                for k in ("pinned_policy_sha256", "anchor_policy_sha256", "caller_pinned_policy_sha256")
            ) and policy_sha256 is not None:
                payload["pinned_policy_sha256"] = policy_sha256
        else:
            payload["signature"] = {"alg": alg, "key_id": key_id, "sig": sig_str}

        if isinstance(inp.get("required_role"), str):
            payload["required_role"] = inp["required_role"]
        if _decode_hex_exact(inp.get("object_log_id"), 32) is not None:
            payload["object_log_id"] = inp["object_log_id"]
        if "now_utc" in inp and type(inp["now_utc"]) is int and inp["now_utc"] >= 0:
            payload["now_utc"] = inp["now_utc"]
        if isinstance(inp.get("client_version"), str) and CLIENT_VERSION_RE.match(inp["client_version"]):
            payload["client_version"] = inp["client_version"]

        try:
            rd_canon = jcs_encode({"operation": "verify-signature", "payload": payload}).encode("utf-8")
        except ValueError:
            return False, "PROVIDER_PROTOCOL_ERROR"
        req_digest = "sha256:" + hashlib.sha256(rd_canon).hexdigest()
        op_id = hashlib.sha256(req_digest.encode("utf-8")).hexdigest()[:32]
        deadline_ms = 10000
        req_env: dict[str, Any] = {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "trust-verifier/1",
            "provider_id": "delegated-trust-verifier",
            "operation": "verify-signature",
            "operation_id": op_id,
            "deadline_ms": deadline_ms,
            "binding": {"request_digest": req_digest},
            "payload": payload,
        }

        if list(env_val.iter_errors(req_env)) or list(req_op_val.iter_errors(payload)):
            return False, "PROVIDER_PROTOCOL_ERROR"

        max_provider_bytes = int(ctx.limits.get("max_provider_payload_bytes", 4194304))
        exec_argv: list[str]
        exec_pass_fds: tuple[int, ...] = ()
        # HIGH-2 (F-C1B-01 / D9-05): FD-pinned exec on Linux (fail closed if /proc/self/fd unavailable);
        # macOS kernel returns EACCES on execve("/dev/fd/N") (SPEC-00:46 & SPEC-06:24 honest residual same-UID race).
        if sys.platform.startswith("linux"):
            fd_path = f"/proc/self/fd/{verified_fd}"
            if not os.path.exists(fd_path):
                return False, "PROVIDER_BINARY_UNTRUSTED"
            exec_argv = [fd_path]
            exec_pass_fds = (verified_fd,)
        elif sys.platform == "darwin":
            exec_argv = [str(tv_bin)]
        elif os.name == "posix" and os.path.exists(f"/dev/fd/{verified_fd}") and os.access(f"/dev/fd/{verified_fd}", os.X_OK):
            exec_argv = [f"/dev/fd/{verified_fd}"]
            exec_pass_fds = (verified_fd,)
        else:
            return False, "PROVIDER_BINARY_UNTRUSTED"
        try:
            req_bytes = jcs_encode(req_env).encode("utf-8") + b"\n"
            rc_exit, raw_stdout, timed_out, overflowed = _run_bounded_subprocess(
                exec_argv,
                req_bytes,
                timeout_s=deadline_ms / 1000.0 + 5.0,
                max_stdout_bytes=max_provider_bytes,
                pass_fds=exec_pass_fds,
            )
        except Exception:
            return False, "PROVIDER_PROTOCOL_ERROR"
    finally:
        try:
            os.close(verified_fd)
        except OSError:
            pass

    if timed_out or overflowed or rc_exit != 0 or not raw_stdout:
        return False, "PROVIDER_PROTOCOL_ERROR"

    # Strict single-line compact Restricted JCS check (W1.3 -> WIRE_NOT_CANONICAL)
    raw_line = raw_stdout[:-1] if raw_stdout.endswith(b"\n") else raw_stdout
    if not raw_line:
        return False, "PROVIDER_PROTOCOL_ERROR"
    if b"\n" in raw_line or b"\r" in raw_line:
        return False, "WIRE_NOT_CANONICAL"

    resp, perr = _parse_strict_json(raw_line, forbid_null=False)
    if perr is not None or not isinstance(resp, dict):
        return False, "PROVIDER_PROTOCOL_ERROR"
    try:
        canon_resp_bytes = jcs_encode(resp).encode("utf-8")
    except ValueError:
        return False, "WIRE_NOT_CANONICAL"
    if raw_line != canon_resp_bytes:
        return False, "WIRE_NOT_CANONICAL"

    # Reject contradictory verdict == "admit" with refusal_code != None explicitly
    if resp.get("verdict") == "admit" and resp.get("refusal_code") is not None:
        return False, "PROVIDER_PROTOCOL_ERROR"
    if list(env_val.iter_errors(resp)):
        return False, "PROVIDER_PROTOCOL_ERROR"
    if (
        resp.get("type") != "curator-provider-envelope/2"
        or resp.get("direction") != "response"
        or resp.get("role") != "trust-verifier/1"
        or resp.get("operation") != "verify-signature"
        or resp.get("operation_id") != op_id
    ):
        return False, "PROVIDER_PROTOCOL_ERROR"
    # SCH-C1-F2: unconditionally require binding.request_digest == req_digest
    resp_binding = resp.get("binding")
    if not isinstance(resp_binding, dict) or resp_binding.get("request_digest") != req_digest:
        return False, "PROVIDER_PROTOCOL_ERROR"
    # SCH-C1-F2: reject unknown extensions.critical & semantic violations on delegated response envelope
    resp_sem_err = _validate_semantic_schema_nodes(
        ctx, resp, env_schema, "curator-provider-envelope.schema.json", set()
    )
    if resp_sem_err is not None:
        return False, resp_sem_err

    valid_codes = _get_refusal_codes(ctx)
    verdict = resp.get("verdict")
    if verdict == "refuse":
        rc = resp.get("refusal_code")
        if list(ref_op_val.iter_errors(resp.get("payload"))) or not isinstance(rc, str) or rc not in valid_codes:
            return False, "PROVIDER_PROTOCOL_ERROR"
        if rc in CLOSING_REFUSAL_CODES:
            return False, "WIRE_MEMBER"
        pay_sem_err = _validate_semantic_schema_nodes(
            ctx, resp.get("payload"), ref_op_schema, "curator-provider-ops.schema.json", set()
        )
        if pay_sem_err is not None:
            return False, pay_sem_err
        setattr(ctx, "delegated_calls", getattr(ctx, "delegated_calls", 0) + 1)
        return False, rc

    if verdict != "admit":
        return False, "PROVIDER_PROTOCOL_ERROR"

    rpay = resp.get("payload")
    if list(resp_op_val.iter_errors(rpay)) or not isinstance(rpay, dict):
        return False, "PROVIDER_PROTOCOL_ERROR"
    pay_sem_err = _validate_semantic_schema_nodes(
        ctx, rpay, resp_op_schema, "curator-provider-ops.schema.json", set()
    )
    if pay_sem_err is not None:
        return False, pay_sem_err
    if rpay.get("alg") != alg or rpay.get("key_id") != key_id:
        return False, "PROVIDER_PROTOCOL_ERROR"
    # XC-04: verify optional warning_code against registered warning_codes in registry/refusal-codes.json
    if "warning_code" in rpay:
        valid_warnings = _get_warning_codes(ctx)
        wc = rpay.get("warning_code")
        if not isinstance(wc, str) or wc not in valid_warnings:
            return False, "PROVIDER_PROTOCOL_ERROR"

    setattr(ctx, "delegated_calls", getattr(ctx, "delegated_calls", 0) + 1)
    if rpay.get("valid") is True:
        return True, None
    rc = rpay.get("refusal_code")
    if not isinstance(rc, str) or rc not in valid_codes:
        return False, "PROVIDER_PROTOCOL_ERROR"
    if rc in CLOSING_REFUSAL_CODES:
        return False, "WIRE_MEMBER"
    return False, rc


def _check_sig_alg_policy(ctx: SpecContext, inp: dict[str, Any], alg: str, extra_alg: str | None = None) -> tuple[str | None, dict[str, Any] | None]:
    """Exact SPEC-01 §5 / SPEC-04 CR-PLCY-010 signature algorithm, suite, and crypto-family policy ladder."""
    min_suite = inp.get("min_suite", "pqc-or-hybrid")
    if not isinstance(min_suite, str) or min_suite not in ctx.suite_order:
        return "CONFIG_KNOB_UNKNOWN", None
    raw_denied = inp.get("denied_algorithms", [])
    if not isinstance(raw_denied, list) or not all(isinstance(x, str) for x in raw_denied):
        return "CONFIG_KNOB_UNKNOWN", None
    denied = set(raw_denied)
    raw_enabled = inp.get("enabled_modules", ["core"])
    if not isinstance(raw_enabled, list) or not all(isinstance(x, str) for x in raw_enabled):
        return "CONFIG_KNOB_UNKNOWN", None
    enabled = set(raw_enabled)
    enabled.add("core")
    min_pq_cat: int | None = None
    if "min_pq_category" in inp and inp["min_pq_category"] is not None:
        raw_mpq = inp["min_pq_category"]
        valid_cats = (0, 1, 2, 3, 5) if min_suite == "transitional" else (1, 2, 3, 5)
        if type(raw_mpq) is not int or raw_mpq not in valid_cats:
            return "CONFIG_KNOB_UNKNOWN", None
        min_pq_cat = raw_mpq
    allowed_families: set[str] | None = None
    if "allowed_crypto_families" in inp and inp["allowed_crypto_families"] is not None:
        raw_fams = inp["allowed_crypto_families"]
        if (
            not isinstance(raw_fams, list)
            or not raw_fams
            or not all(isinstance(f, str) and f in VALID_CRYPTO_FAMILIES for f in raw_fams)
            or len(set(raw_fams)) != len(raw_fams)
        ):
            return "CONFIG_KNOB_UNKNOWN", None
        allowed_families = set(raw_fams)
    if alg in denied or (extra_alg is not None and extra_alg in denied):
        return "CRYPTO_ALG_DENIED", None
    meta = ctx.crypto_algs.get(alg)
    if not meta or meta.get("family") != "signature" or meta.get("not_yet_available") or meta.get("status") == "reserved_open":
        return "CRYPTO_ALG_UNSUPPORTED", None
    if not _module_closure_satisfied(ctx, meta["module"], enabled):
        return "MODULE_UNSUPPORTED", None
    if ctx.suite_order[meta["suite_tier"]] < ctx.suite_order[min_suite]:
        return "CRYPTO_SUITE_POLICY_DENIED", None
    if min_pq_cat is not None and int(meta.get("pq_category", 0)) < min_pq_cat:
        return "CRYPTO_SUITE_POLICY_DENIED", None
    if allowed_families is not None and meta.get("crypto_family") not in allowed_families:
        return "CRYPTO_SUITE_POLICY_DENIED", None
    return None, meta


def _check_strict_bools(inp: dict[str, Any], keys: tuple[str, ...]) -> bool:
    """Return True iff every present key in `keys` is a strict JSON boolean (never truthy string/int coercion; R2 NEW-H2)."""
    return all(type(inp[k]) is bool for k in keys if k in inp)


_OWNERSHIP_BOOL_KEYS: dict[str, tuple[str, ...]] = {
    "entry_ownership": ("duplicate_key_in_coowned_file", "syntax_unpreservable"),
    "command_check": ("locked_inventory_pin_present",),
    "currentness": ("lock_wait_expired", "lock_corrupt", "marker_corrupt", "marker_drifted", "manifest_lock_mismatch"),
}

_POLICY_EVAL_BOOL_KEYS: dict[str, tuple[str, ...]] = {
    "system_policy_layer": (
        "system_owner_untrusted", "windows_programdata_env_mismatch",
        "test_system_config_with_real_policy_present", "forbid_overlays",
        "permissions_locked", "bypass_qualified", "network_sensitive_egress",
        "gateway_locked", "allow_local_models", "system_allow_local_models",
        "allow_destructive_bypass", "system_allow_destructive_bypass_locked",
        "destructive_bypass_qualified", "no_defaults",
        "sandbox_enabled", "sandbox_required_for_bypass", "workspace_hygiene_ok",
        "real_secret_in_sandbox", "allow_destructive_bypass_in_sandbox",
        "machine_allow_destructive_bypass_in_sandbox", "profile_allow_destructive_bypass_in_sandbox",
        "slot_auth_mode_supported", "placeholder_oauth_qualified", "slot_uses_vendor_oauth",
        "mcp_mode_c_active", "mcp_mode_c_waived",
    ),
    "compose_knobs": ("lower_is_cli", "locked"),
    "consent_check": ("config_preconfirm_attempted", "requires_consent", "headless", "explicit_digest_flag_matches"),
    "revocation_rollback": ("witness_signed", "read_only"),
    "session_import_policy": ("system_locked", "cross_vendor", "network_sensitive_egress", "target_vendor_unapproved", "operator_confirmed"),
    "worktree_trust": ("parent_project_trusted", "two_way_git_link_valid", "common_git_dir_file_id_matches", "mcp_or_scripts_delta_unapproved"),
}

_PROVIDER_GATE_BOOL_KEYS: dict[str, tuple[str, ...]] = {
    "register_provider": ("provider_unregistered", "require_sha256", "ancestry_writable"),
    "env_and_secret_check": ("raw_secret_in_carrier", "gui_host_enabled"),
    "broker_tombstone": ("revocation_tombstone_active", "backing_store_unreadable"),
    "session_converter_gate": (
        "containment_available", "converter_accessed_source_home", "converter_wrote_target_home",
        "official_import_supported", "source_session_running", "target_native_session_id_exists",
        "receipt_digest_mismatch", "receipt_missing_core_fields",
    ),
    "session_host_op": ("enforce_auth", "has_gateway_placeholder_bindings"),
}

_HOME_LAUNCH_BOOL_KEYS: dict[str, tuple[str, ...]] = {
    "home_origin_check": (
        "legacy_v1_marker", "exported_command_missing", "placeholder_oauth_qualified",
        "uses_vendor_oauth", "ephemeral", "track_parent", "exclusive_home_lease_held",
        "headless", "allow_slot_cloning", "explicit_slot_selected",
    ),
    "credential_domain_check": ("unattended",),
    "gateway_and_passthrough": (
        "network_route_unavailable", "route_qualified", "witness_present", "hook_setup_invalid",
        "exclusive_root_context_requested", "root_context_canary_passed",
        "mcp_suppression_required", "mcp_suppression_qualified",
        "repo_hook_suppression_required", "repo_hook_suppression_qualified",
        "core_synthesized_no_proxy", "permission_escalation_env_present",
    ),
    "lease_and_exec": (
        "host_admin_authenticated",
        "spawn_retry_exact_match",
        "existing_start_receipt",
        "launch_id_already_used",
        "force_prune",
        "pinned_generation_revoked",
        "session_key_held",
        "workspace_branch_in_use",
        "workspace_key_collision",
        "workspace_identity_changed",
        "workspace_claim_held",
        "concurrent_home_safe",
        "exclusive_home_lease_held",
        "exclusive_claim_conflict",
        "generation_addressed_projection",
        "pinned_generation_missing",
        "resume_system_lock_changed",
        "resume_capability_changed",
        "explicit_rebind_generation",
        "dependency_pin_changed",
        "plan_digest_mismatch",
        "workspace_file_id_changed",
        "gateway_chain_binding_mismatch",
        "update_creates_new_generation_under_live_lease",
        "resume_reference_only_changed",
    ),
}

_CLI_GATE_BOOL_KEYS: dict[str, tuple[str, ...]] = {
    "headless_and_confirm": ("non_interactive_flag", "tty_all_three", "requires_confirm", "digest_bound_consent", "yes_flag", "confirm_digest_matches"),
    "enumeration_gate": ("complete",),
    "child_exit_classify": ("has_refusal_envelope", "has_fd4_refusal_record"),
    "project_and_resume_parse": ("root_file_id_changed", "outcome_unknown", "last_flag"),
    "claims_check": ("same_user",),
}

_PROFILE_GATE_BOOL_KEYS: dict[str, tuple[str, ...]] = {
    "tool_provision": ("uses_builtin_catalog", "explicit_system_catalog_pin", "is_sdist"),
    "script_worker": ("script_in_sealed_store", "site_packages_user_writable", "containment_required", "containment_available"),
    "build_go": ("go_mod_godebug", "uses_cgo", "allow_audited_vendor_asm", "containment_required", "containment_available", "mount_namespace_isolated"),
    "build_swiftpm": (
        "has_package_resolved", "mount_namespace_isolated", "uses_swiftpm_plugin",
        "allow_network_connections", "uses_binary_target", "uses_unsafe_flags",
        "uses_swift_macro", "source_signed", "containment_available",
    ),
    "build_rust": ("has_cargo_patch", "has_cargo_replace", "has_cargo_lock", "source_signed", "mount_namespace_isolated", "containment_available"),
    "mcp_gate": ("inline_project_server", "explicit_force_confirmed", "mode_c_active", "mode_c_waived", "slot_auth_mode_supported"),
    "project_context_gate": ("workspace_trusted", "explicit_approve"),
    "gui_host": (
        "codesign_valid", "asar_valid", "isolated_instance_ok", "check_project_ok",
        "gateway_mode", "tier2_containment", "peer_uid_lookup_supported",
        "broker_dlp_verified", "login_shell_leak_detected", "post_update_relaunch_unverified",
    ),
    "network_gateway": (
        "sensitive_egress", "allow_gateway_templates", "confirm_digest_matches", "headless",
        "harness_build_qualified", "require_zone_echo", "browser_pid_check_supported",
        "allow_local_models", "system_enabled_local_models", "system_allow_attached_local_model",
        "force", "has_executable_field", "live_rederive_mismatch", "request_cap_valid",
    ),
    "model_fetcher": (
        "sensitive_egress", "external_plugin", "binary_trusted", "containment_available", "gc_roots_readable",
    ),
    "harness_qual": (
        "qualification_record_present", "live_probe_mismatch", "requested_bypass",
        "bypass_verified", "backward_compat_certified", "placeholder_oauth_qualified", "uses_vendor_oauth",
    ),
    "attended_ssh": ("policy_enabled", "headless", "tty_available", "builtin_fido_provider", "variant_qualified"),
    "sandbox_runtime": (
        "post_start_verified", "home_lease_inherited", "worktree_shared_git_rw",
        "real_secret_in_sandbox", "slot_auth_mode_supported", "mcp_mode_c_active", "mcp_mode_c_waived",
        "allow_destructive_bypass_in_sandbox", "machine_allow_destructive_bypass_in_sandbox",
        "profile_allow_destructive_bypass_in_sandbox", "destructive_bypass_qualified",
    ),
    "custody_signer": (
        "caller_signature_valid", "caller_debugged_or_unhardened", "caller_peer_cred_matches",
        "raw_hash_sign_attempted", "caller_policy_authorized", "headless",
        "aad_matches", "nonce_derived_from_version",
    ),
    "service_broker": (
        "peer_pid_namespace_matches", "endpoint_bound", "cap_hash_matches",
        "auth_delta_confirmed", "interactive_login_required", "headless", "raw_secret_in_carrier",
    ),
    "seallink_interop": (
        "forbid_ward", "has_recipient_auth_proof", "has_recipient_manifest", "auth_proof_in_manifest",
        "tls_spki_verified", "transport_binding_verified", "dialed_from_local_config", "receipt_verified",
        "grant_present", "grant_revoked", "depth2_preprovisioned", "depth2_member_entry_proof",
        "depth2_child_seal_key_separated", "has_stop_coin",
        "is_bearer_session", "pinned_ward_origin_matches", "live_revision_matches", "guardian_keys_disjoint",
        "raw_message_digest_matches", "frame_sha256_matches", "fenced_journal_active", "cas_witness_active",
    ),
}

_TRUST_PROOF_BOOL_KEYS: dict[str, tuple[str, ...]] = {
    "provider_verdict": ("read_only", "require_complete_veto", "other_source_unavailable"),
    "merkle_consistency": ("witness_signed", "read_only"),
    "smt256_verify": ("local_tombstone_active", "read_only"),
    "gatekeeper_eval": ("verifier_unreachable", "offline_bundle", "bundle_key_pinned"),
    "verify_trust_ticket": ("read_only",),
}


def run_crypto_policy(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    if not _check_strict_bools(inp, ("read_only", "simulated_log_compromised", "key_invalid", "digest_mismatch")):
        return _refuse("WIRE_MEMBER")
    # Multi-signature rollover mode (SPEC-01 §3.5.4 deterministic refusal precedence + lineage quorum)
    if "multi_signatures" in inp:
        if "clock_skew_seconds" in inp:
            raw_skew = inp["clock_skew_seconds"]
            if type(raw_skew) is not int or raw_skew < CLOCK_SKEW_MIN or raw_skew > CLOCK_SKEW_MAX:
                return _refuse("CONFIG_KNOB_UNKNOWN")
        sigs_list = inp.get("multi_signatures")
        if not isinstance(sigs_list, list) or not sigs_list:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        raw_threshold = inp.get("threshold", 1)
        if type(raw_threshold) is not int or raw_threshold < 1:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        threshold = raw_threshold
        lineage_map: dict[str, dict[str, Any]] | None = None
        if "trust_anchors" in inp:
            lineage_map, lin_err = _resolve_anchor_lineages(inp["trust_anchors"])
            if lin_err:
                return _refuse(lin_err)
        seen_lineages: set[str] = set()
        seen_materials: set[tuple[str, ...]] = set()
        verified_count = 0
        all_warnings: set[str] = set()
        refusals: list[str] = []
        shared_keys = (
            "min_suite", "min_pq_category", "denied_algorithms", "allowed_crypto_families",
            "enabled_modules", "read_only", "required_role", "object_log_id", "now_utc",
            "clock_skew_seconds", "digest_hex", "domain_prefix",
        )
        sub_allowlist = (
            "key_id", "alg", "sig", "sig_hex",
            "signature_set", "threshold_policy", "sigs", "client_version",
        )
        sub_no_anchor_extra = ("pubkey", "pubkey_hex")
        for idx_s, sub in enumerate(sigs_list):
            if not isinstance(sub, dict):
                refusals.append("CRYPTO_SIGNATURE_INVALID")
                continue
            merged: dict[str, Any] = {k: inp[k] for k in shared_keys if k in inp}
            for k in sub_allowlist:
                if k in sub:
                    merged[k] = sub[k]
            if lineage_map is None:
                for k in sub_no_anchor_extra:
                    if k in sub:
                        merged[k] = sub[k]
                if "pinned_policy_sha256" in inp:
                    merged["pinned_policy_sha256"] = inp["pinned_policy_sha256"]
                if "anchor_pubkey" in inp:
                    merged["anchor_pubkey"] = inp["anchor_pubkey"]
            kid = sub.get("key_id")
            if lineage_map is not None:
                if not isinstance(kid, str) or kid not in lineage_map:
                    refusals.append("CRYPTO_KEY_INVALID")
                    continue
                anc = lineage_map[kid]["anchor"]
                # Unconditionally overwrite all anchor-pinned fields from anc (NEVER setdefault!)
                merged["anchor_roles"] = anc.get("roles", [])
                if "alg" in anc and anc["alg"] is not None:
                    merged["anchor_alg"] = anc["alg"]
                else:
                    merged.pop("anchor_alg", None)
                if "pubkey" in anc and anc["pubkey"] is not None:
                    merged["pubkey"] = anc["pubkey"]
                    merged["anchor_pubkey"] = anc["pubkey"]
                    merged.pop("pubkey_hex", None)
                    merged.pop("pinned_policy_sha256", None)
                else:
                    merged.pop("pubkey", None)
                    merged.pop("pubkey_hex", None)
                    merged.pop("anchor_pubkey", None)
                if "policy_sha256" in anc and anc["policy_sha256"] is not None:
                    merged["pinned_policy_sha256"] = anc["policy_sha256"]
                else:
                    merged.pop("pinned_policy_sha256", None)
                if "log_id" in anc and anc["log_id"] is not None:
                    merged["anchor_log_id"] = anc["log_id"]
                else:
                    merged.pop("anchor_log_id", None)
                for tf in ("not_before_unix", "not_after_unix", "revoked_at_unix"):
                    if tf in anc and anc[tf] is not None:
                        merged[tf] = anc[tf]
                    else:
                        merged.pop(tf, None)
                if "pinned_policy_sha256" in inp:
                    merged["caller_pinned_policy_sha256"] = inp["pinned_policy_sha256"]
            # DEC-28: In heterogeneous PQ+classical rollovers, classical pq_category==0 sub-entries verify over classical_digest_hex (32B)
            if "classical_digest_hex" in inp and "signature_set" not in merged and "threshold_policy" not in merged:
                eff_sub_alg = merged.get("alg") or merged.get("anchor_alg")
                sub_meta = ctx.crypto_algs.get(eff_sub_alg) if isinstance(eff_sub_alg, str) else None
                if isinstance(sub_meta, dict) and int(sub_meta.get("pq_category", 0)) == 0:
                    merged["digest_hex"] = inp["classical_digest_hex"]
            res = run_crypto_policy(ctx, merged)
            if res["verdict"] == "admit":
                for w in res.get("outputs", {}).get("warnings", []):
                    all_warnings.add(w)
                sub_mats = _extract_sub_verified_materials(merged)
                if (
                    any(k in merged for k in ("signature_set", "threshold_policy", "pubkey", "pubkey_hex", "anchor_pubkey"))
                    and not sub_mats
                ):
                    return _refuse("CRYPTO_KEY_INVALID")
                if lineage_map is not None and isinstance(kid, str):
                    lin_root = lineage_map[kid]["lineage_root_id"]
                    mats = tuple(set(lineage_map[kid]["key_materials"]) | set(sub_mats))
                else:
                    lin_root = str(kid or f"sig-{idx_s}")
                    mats = sub_mats
                if lin_root not in seen_lineages and _nist_collision(seen_materials, mats):
                    return _refuse("CRYPTO_KEY_INVALID")
                if lin_root not in seen_lineages and not any(m in seen_materials for m in mats):
                    seen_lineages.add(lin_root)
                    seen_materials.update(mats)
                    verified_count += 1
            else:
                refusals.append(res["refusal_code"] or "CRYPTO_SIGNATURE_INVALID")
        if verified_count >= threshold:
            return _ok({"verified_count": verified_count, "warnings": sorted(all_warnings)})
        if refusals:
            best = min(refusals, key=lambda c: _CRYPTO_REFUSAL_PRECEDENCE.get(c, 99))
            return _refuse(best)
        return _refuse("CRYPTO_SIGNATURE_INVALID")

    # Core-native armored Git SSHSIG verification mode (DEC-16, SPEC-01 §3.5.3; never invokes git verify-commit/verify-tag)
    if "git_object_utf8" in inp or "git_object_b64" in inp:
        if "clock_skew_seconds" in inp:
            raw_skew = inp["clock_skew_seconds"]
            if type(raw_skew) is not int or raw_skew < CLOCK_SKEW_MIN or raw_skew > CLOCK_SKEW_MAX:
                return _refuse("CONFIG_KNOB_UNKNOWN")
        if "domain_prefix" in inp and inp["domain_prefix"] != "git":
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        if "git_object_utf8" in inp:
            if not isinstance(inp["git_object_utf8"], str):
                return _refuse("CRYPTO_SIGNATURE_INVALID")
            raw_obj = inp["git_object_utf8"].encode("utf-8")
        else:
            ok_b64, raw_obj = _decode_canonical_padded_b64(inp.get("git_object_b64"))
            if not ok_b64:
                return _refuse("CRYPTO_SIGNATURE_INVALID")

        kind = inp.get("git_object_kind")
        if kind not in ("commit", "tag"):
            return _refuse("CRYPTO_SIGNATURE_INVALID")

        def _decode_pinned_git_pk(meta_obj: dict[str, Any]) -> tuple[bytes | None, bool]:
            alg_enc = meta_obj.get("encoding", "base64url")
            exp_pk_len = meta_obj.get("pubkey_bytes") if isinstance(meta_obj.get("pubkey_bytes"), int) else None
            pk_a: bytes | None = None
            pk_b: bytes | None = None
            if "pubkey" in inp:
                pk_a = (
                    pqc.b64url_decode_strict(inp["pubkey"], exp_pk_len)
                    if alg_enc == "base64url"
                    else _decode_hex_exact(inp["pubkey"], exp_pk_len or -1)
                )
                if pk_a is None:
                    return None, True
            if "anchor_pubkey" in inp:
                pk_b = (
                    pqc.b64url_decode_strict(inp["anchor_pubkey"], exp_pk_len)
                    if alg_enc == "base64url"
                    else _decode_hex_exact(inp["anchor_pubkey"], exp_pk_len or -1)
                )
                if pk_b is None:
                    return None, True
            if pk_a is not None and pk_b is not None:
                if not hmac.compare_digest(pk_a, pk_b):
                    return None, True
                return pk_a, False
            return (pk_a if pk_a is not None else pk_b), False

        expected_alg = inp.get("alg")
        meta: dict[str, Any] | None = None
        expected_pk_raw: bytes | None = None
        if expected_alg is not None:
            if not isinstance(expected_alg, str) or not expected_alg:
                return _refuse("CRYPTO_ALG_UNSUPPORTED")
            alg_err, meta = _check_sig_alg_policy(ctx, inp, expected_alg)
            if alg_err or meta is None:
                return _refuse(alg_err or "CRYPTO_ALG_UNSUPPORTED")
            anc_err = _check_anchor_constraints(inp, expected_alg)
            if anc_err:
                return _refuse(anc_err)
            expected_pk_raw, bad_pin = _decode_pinned_git_pk(meta)
            # A-B14: check mandatory trust-anchor pin BEFORE armor extraction (fail fast CRYPTO_KEY_INVALID)
            if bad_pin or expected_pk_raw is None:
                return _refuse("CRYPTO_KEY_INVALID")
        else:
            # A-B14: fail fast if no trust-anchor pubkey pin was supplied at all
            if ("pubkey" not in inp or not isinstance(inp["pubkey"], str)) and (
                "anchor_pubkey" not in inp or not isinstance(inp["anchor_pubkey"], str)
            ):
                return _refuse("CRYPTO_KEY_INVALID")
        extracted = pqc.extract_git_armored_sshsig(raw_obj, kind)
        if extracted is None:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        m_git, armor_text = extracted
        parsed_sig = pqc.parse_sshsig_armor(armor_text)
        if parsed_sig is None:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        if parsed_sig["namespace"] != "git" or parsed_sig["reserved"] != b"" or parsed_sig["hash_algorithm"] != "sha512":
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        eff_alg = parsed_sig["alg"]
        # NEW-C1A-M3: check denied_algorithms BEFORE eff_alg != expected_alg so denied armor algorithm returns CRYPTO_ALG_DENIED
        raw_denied_git = inp.get("denied_algorithms", [])
        if not isinstance(raw_denied_git, list) or not all(isinstance(x, str) for x in raw_denied_git):
            return _refuse("CONFIG_KNOB_UNKNOWN")
        if eff_alg in set(raw_denied_git):
            return _refuse("CRYPTO_ALG_DENIED")
        if parsed_sig.get("unsupported"):
            return _refuse("CRYPTO_ALG_UNSUPPORTED")
        if expected_alg is not None and eff_alg != expected_alg:
            return _refuse("CRYPTO_KEY_INVALID")
        if meta is None:
            alg_err, meta = _check_sig_alg_policy(ctx, inp, eff_alg)
            if alg_err or meta is None:
                return _refuse(alg_err or "CRYPTO_ALG_UNSUPPORTED")
            anc_err = _check_anchor_constraints(inp, eff_alg)
            if anc_err:
                return _refuse(anc_err)
            expected_pk_raw, bad_pin = _decode_pinned_git_pk(meta)
            if bad_pin:
                return _refuse("CRYPTO_KEY_INVALID")
        pk_from_sig = parsed_sig["pubkey_raw"]
        sig_from_sig = parsed_sig["sig_raw"]
        # Mandatory trust-anchor pinning (C1A-H1): NEVER verify solely against embedded SSHSIG pubkey
        if expected_pk_raw is None or not hmac.compare_digest(pk_from_sig, expected_pk_raw):
            return _refuse("CRYPTO_KEY_INVALID")
        if "client_version" in inp and inp["client_version"] is not None:
            obs_ver = inp["client_version"]
            if not isinstance(obs_ver, str) or len(obs_ver) > 32 or not CLIENT_VERSION_RE.match(obs_ver):
                return _refuse("CRYPTO_SIGNATURE_INVALID")
            if meta.get("min_client_version"):
                _, req_ver = meta["min_client_version"].split(">=", 1)
                if _parse_ver_tuple(obs_ver) < _parse_ver_tuple(req_ver):
                    return _refuse("CRYPTO_SIGNATURE_INVALID")
        payload_sha512 = hashlib.sha512(m_git).digest()
        if getattr(ctx, "trust_verifier_bin", None) is not None:
            ok_sig, sig_err = _delegate_verify_signature(
                ctx,
                inp,
                alg=eff_alg,
                digest_b=None,
                domain_prefix="git",
                pk_raw=pk_from_sig,
                sig_raw=sig_from_sig,
                raw_payload_sha512_b=payload_sha512,
            )
        else:
            ok_sig, sig_err = pqc.verify_git_sshsig_sha512_bytes(
                eff_alg, pk_from_sig, sig_from_sig, payload_sha512, namespace="git"
            )
        if not ok_sig:
            return _refuse(sig_err or "CRYPTO_SIGNATURE_INVALID")
        warnings = ["CRYPTO_CLASSICAL_LEGACY_WARNING"] if meta["suite_tier"] == "transitional" else []
        return _ok({
            "alg": eff_alg,
            "suite_tier": meta["suite_tier"],
            "warnings": warnings,
            "git_object_kind": kind,
            "payload_sha512_hex": payload_sha512.hex(),
        })

    # SealLink ThresholdPolicy verification mode (SPEC-01 §3.5.3, SPEC-04 §4.3)
    if "signature_set" in inp or "threshold_policy" in inp:
        if "signature_set" in inp:
            ss = inp.get("signature_set")
            if not isinstance(ss, dict) or set(ss.keys()) != {"policy", "sigs"}:
                return _refuse("CRYPTO_KEY_INVALID")
            pol = ss.get("policy")
            sigs = ss.get("sigs")
        else:
            tp = inp.get("threshold_policy")
            if isinstance(tp, dict) and "policy" in tp and "sigs" in tp and "sigs" not in inp:
                pol = tp.get("policy")
                sigs = tp.get("sigs")
            else:
                pol = tp
                sigs = inp.get("sigs")
        if not isinstance(pol, dict) or set(pol.keys()) != {"alg", "m", "pks"}:
            return _refuse("CRYPTO_KEY_INVALID")
        pol_alg = pol.get("alg")
        alg = inp.get("alg", pol_alg)
        if not isinstance(alg, str) or not isinstance(pol_alg, str):
            return _refuse("CRYPTO_ALG_UNSUPPORTED")

        read_only = inp.get("read_only", False) is True
        alg_err, meta = _check_sig_alg_policy(ctx, inp, alg, extra_alg=pol_alg)
        if alg_err or meta is None:
            return _refuse(alg_err or "CRYPTO_ALG_UNSUPPORTED")
        # DEC-03: SealLinkThresholdPolicy allows strictly the 6 PQRoleAlgorithm values
        if pol_alg != alg or pol_alg not in PQ_ROLE_ALGORITHMS:
            return _refuse("CRYPTO_KEY_INVALID")

        anc_err = _check_anchor_constraints(inp, pol_alg)
        if anc_err:
            return _refuse(anc_err)

        m_val = pol.get("m")
        pks = pol.get("pks")
        if type(m_val) is not int or not isinstance(pks, list) or not pks:
            return _refuse("CRYPTO_KEY_INVALID")
        # NEW-C1A-M2 + SL-IDEN-003: strict string check before set(), length check, and hybrid subkey uniqueness
        decoded_pks = _validate_threshold_policy_pks(ctx, pol_alg, pks)
        if decoded_pks is None or m_val < 1 or m_val > len(decoded_pks):
            return _refuse("CRYPTO_KEY_INVALID")

        # signatures.policy is NEVER self-authenticating: must pin via policy_sha256 AND/OR single-key anchor_pubkey;
        # if multiple pins are supplied (e.g., anchor.policy_sha256 + pinned_policy_sha256), ALL supplied pins MUST match!
        policy_sha256 = hashlib.sha256(jcs_encode(pol).encode("utf-8")).hexdigest()

        has_any_pin = False
        for ph in (
            inp.get("pinned_policy_sha256"),
            inp.get("anchor_policy_sha256"),
            inp.get("caller_pinned_policy_sha256"),
        ):
            if ph is not None:
                has_any_pin = True
                if _decode_hex_exact(ph, 32) is None or not hmac.compare_digest(policy_sha256, ph):
                    return _refuse("CRYPTO_KEY_INVALID")
        if "anchor_pubkey" in inp:
            anchor_pk = inp["anchor_pubkey"]
            has_any_pin = True
            if not isinstance(anchor_pk, str) or m_val != 1 or len(pks) != 1 or not hmac.compare_digest(pks[0], anchor_pk):
                return _refuse("CRYPTO_KEY_INVALID")
        if not has_any_pin:
            return _refuse("CRYPTO_KEY_INVALID")

        # Validate sigs[] structure: len >= m, <= n, strictly ascending i in [0, len(pks)-1]
        if not isinstance(sigs, list) or len(sigs) < m_val or len(sigs) > len(pks):
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        exp_sig_len = meta.get("sig_bytes") if isinstance(meta.get("sig_bytes"), int) else None
        parsed_sigs: list[tuple[int, bytes]] = []
        prev_idx = -1
        for s_ent in sigs:
            if not isinstance(s_ent, dict) or set(s_ent.keys()) != {"i", "sig"}:
                return _refuse("CRYPTO_SIGNATURE_INVALID")
            s_idx = s_ent.get("i")
            s_val = s_ent.get("sig")
            if type(s_idx) is not int or s_idx < 0 or s_idx >= len(pks) or s_idx <= prev_idx:
                return _refuse("CRYPTO_SIGNATURE_INVALID")
            prev_idx = s_idx
            raw_sig = pqc.b64url_decode_strict(s_val, exp_sig_len)
            if raw_sig is None:
                return _refuse("CRYPTO_SIGNATURE_INVALID")
            parsed_sigs.append((s_idx, raw_sig))

        # Verify EVERY signature entry in sigs[] cryptographically over 64-byte signing_digest_512 = H_tag512 (DEC-28)
        digest_b = _decode_hex_exact(inp.get("digest_hex"), 64)
        if digest_b is None:
            return _refuse("CRYPTO_DIGEST_MISMATCH")
        domain_prefix = inp.get("domain_prefix", "seallink-v1")
        if getattr(ctx, "trust_verifier_bin", None) is not None:
            ok_sig, sig_err = _delegate_verify_signature(
                ctx,
                inp,
                alg=pol_alg,
                digest_b=digest_b,
                domain_prefix=domain_prefix,
                signature_set={"policy": pol, "sigs": sigs},
                policy_sha256=policy_sha256,
            )
            if not ok_sig:
                return _refuse(sig_err or "CRYPTO_SIGNATURE_INVALID")
        else:
            for s_idx, raw_sig in parsed_sigs:
                ok_sig, sig_err = pqc.verify_signature_bytes(pol_alg, decoded_pks[s_idx], raw_sig, digest_b, domain_prefix=domain_prefix)
                if not ok_sig:
                    return _refuse(sig_err or "CRYPTO_SIGNATURE_INVALID")

        if inp.get("digest_mismatch"):
            return _refuse("CRYPTO_DIGEST_MISMATCH")
        if inp.get("simulated_log_compromised"):
            return _refuse("TRUST_LOG_COMPROMISED", verdict="pending_close" if read_only else "close")
        warnings = ["CRYPTO_CLASSICAL_LEGACY_WARNING"] if meta["suite_tier"] == "transitional" else []
        return _ok({
            "alg": pol_alg,
            "suite_tier": meta["suite_tier"],
            "warnings": warnings,
            "policy_sha256": policy_sha256,
            "verified_sigs": len(parsed_sigs),
        })

    alg = inp.get("alg")
    if not isinstance(alg, str) or not alg:
        return _refuse("CRYPTO_ALG_UNSUPPORTED")
    read_only = inp.get("read_only", False) is True

    # Exact SPEC-01 §5 / SPEC-04 CR-PLCY-010 precedence: ALG_DENIED -> ALG_UNSUPPORTED -> MODULE_UNSUPPORTED -> SUITE -> KEY -> SIG -> DIGEST -> LOG_COMPROMISED
    alg_err, meta = _check_sig_alg_policy(ctx, inp, alg)
    if alg_err or meta is None:
        return _refuse(alg_err or "CRYPTO_ALG_UNSUPPORTED")

    anc_err = _check_anchor_constraints(inp, alg)
    if anc_err:
        return _refuse(anc_err)

    # Forbid policy_sha256-only anchor on bare single signature (requires signature_set)
    if inp.get("pinned_policy_sha256") is not None or inp.get("anchor_policy_sha256") is not None:
        return _refuse("CRYPTO_KEY_INVALID")

    # Strict canonical base64url (mti_pq) or hex (legacy-ecc-v1) decoding & exact lengths
    alg_enc = meta.get("encoding", "base64url")
    exp_pk_len = meta.get("pubkey_bytes") if isinstance(meta.get("pubkey_bytes"), int) else None
    pk_raw: bytes | None = None
    sig_raw: bytes | None = None
    if alg_enc == "base64url" and "pubkey_hex" in inp:
        return _refuse("CRYPTO_KEY_INVALID")
    pk_str: str | None = None
    if "pubkey" in inp:
        pk_str = inp["pubkey"]
        pk_raw = pqc.b64url_decode_strict(pk_str, exp_pk_len) if alg_enc == "base64url" else _decode_hex_exact(pk_str, exp_pk_len or -1)
        if pk_raw is None:
            return _refuse("CRYPTO_KEY_INVALID")
    elif "pubkey_hex" in inp and isinstance(meta.get("pubkey_bytes"), int):
        pk_str = inp["pubkey_hex"]
        pk_raw = _decode_hex_exact(pk_str, meta["pubkey_bytes"])
        if pk_raw is None:
            return _refuse("CRYPTO_KEY_INVALID")
    # HIGH-1 (C1A-H1): strictly enforce anchor_pubkey in ALL single-sig branches
    # (direct raw_payload_sha512_hex, digest_hex, and recursive multi_signatures without trust_anchors).
    if "anchor_pubkey" in inp:
        anchor_pk_raw = (
            pqc.b64url_decode_strict(inp["anchor_pubkey"], exp_pk_len)
            if alg_enc == "base64url"
            else _decode_hex_exact(inp["anchor_pubkey"], exp_pk_len or -1)
        )
        if anchor_pk_raw is None:
            return _refuse("CRYPTO_KEY_INVALID")
        if pk_raw is None:
            pk_raw = anchor_pk_raw
            pk_str = inp["anchor_pubkey"]
        elif not hmac.compare_digest(pk_raw, anchor_pk_raw):
            return _refuse("CRYPTO_KEY_INVALID")
    if pk_str is not None and not _canonical_pk_materials(alg, pk_str):
        return _refuse("CRYPTO_KEY_INVALID")

    if alg_enc == "base64url" and "sig_hex" in inp:
        return _refuse("CRYPTO_SIGNATURE_INVALID")
    if "sig" in inp:
        exp_sig_len = meta.get("sig_bytes") if isinstance(meta.get("sig_bytes"), int) else None
        sig_raw = pqc.b64url_decode_strict(inp["sig"], exp_sig_len) if alg_enc == "base64url" else _decode_hex_exact(inp["sig"], exp_sig_len or -1)
        if sig_raw is None:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
    elif "sig_hex" in inp and isinstance(meta.get("sig_bytes"), int):
        sig_raw = _decode_hex_exact(inp["sig_hex"], meta["sig_bytes"])
        if sig_raw is None:
            return _refuse("CRYPTO_SIGNATURE_INVALID")

    if "client_version" in inp and inp["client_version"] is not None:
        obs_ver = inp["client_version"]
        if not isinstance(obs_ver, str) or len(obs_ver) > 32 or not CLIENT_VERSION_RE.match(obs_ver):
            return _refuse("CRYPTO_SIGNATURE_INVALID")
    if meta.get("min_client_version") and inp.get("domain_prefix") != "git":
        req_tool, req_ver = meta["min_client_version"].split(">=", 1)
        obs_ver = inp.get("client_version")
        if not isinstance(obs_ver, str) or len(obs_ver) > 32 or not CLIENT_VERSION_RE.match(obs_ver):
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        if _parse_ver_tuple(obs_ver) < _parse_ver_tuple(req_ver):
            return _refuse("CRYPTO_SIGNATURE_INVALID")
    elif meta.get("min_client_version") and inp.get("client_version") is not None:
        _, req_ver = meta["min_client_version"].split(">=", 1)
        if _parse_ver_tuple(inp["client_version"]) < _parse_ver_tuple(req_ver):
            return _refuse("CRYPTO_SIGNATURE_INVALID")

    # Fail-closed real cryptographic verification via curator_pqc whenever digest_hex or raw_payload_sha512_hex is supplied!
    if "raw_payload_sha512_hex" in inp or inp.get("domain_prefix") == "git":
        if inp.get("domain_prefix") != "git" or "digest_hex" in inp:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        if pk_raw is None:
            return _refuse("CRYPTO_KEY_INVALID")
        if sig_raw is None:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        sha512_b = _decode_hex_exact(inp.get("raw_payload_sha512_hex"), 64)
        if sha512_b is None:
            return _refuse("CRYPTO_DIGEST_MISMATCH")
        if getattr(ctx, "trust_verifier_bin", None) is not None:
            ok_sig, sig_err = _delegate_verify_signature(
                ctx,
                inp,
                alg=alg,
                digest_b=None,
                domain_prefix="git",
                pk_raw=pk_raw,
                sig_raw=sig_raw,
                raw_payload_sha512_b=sha512_b,
            )
        else:
            ok_sig, sig_err = pqc.verify_git_sshsig_sha512_bytes(alg, pk_raw, sig_raw, sha512_b, namespace="git")
        if not ok_sig:
            return _refuse(sig_err or "CRYPTO_SIGNATURE_INVALID")
    elif "digest_hex" in inp:
        if pk_raw is None:
            return _refuse("CRYPTO_KEY_INVALID")
        if sig_raw is None:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        # DEC-28: 64-byte signing_digest_512 for pq_category >= 1; 32-byte digest_32B for pq_category == 0
        exp_dig_len = 64 if int(meta.get("pq_category", 0)) >= 1 else 32
        digest_b = _decode_hex_exact(inp["digest_hex"], exp_dig_len)
        if digest_b is None:
            return _refuse("CRYPTO_DIGEST_MISMATCH")
        domain_prefix = inp.get("domain_prefix", "seallink-v1")
        if getattr(ctx, "trust_verifier_bin", None) is not None:
            ok_sig, sig_err = _delegate_verify_signature(
                ctx,
                inp,
                alg=alg,
                digest_b=digest_b,
                domain_prefix=domain_prefix,
                pk_raw=pk_raw,
                sig_raw=sig_raw,
            )
        else:
            ok_sig, sig_err = pqc.verify_signature_bytes(alg, pk_raw, sig_raw, digest_b, domain_prefix=domain_prefix)
        if not ok_sig:
            return _refuse(sig_err or "CRYPTO_SIGNATURE_INVALID")

    if inp.get("digest_mismatch"):
        return _refuse("CRYPTO_DIGEST_MISMATCH")
    if inp.get("simulated_log_compromised"):
        return _refuse("TRUST_LOG_COMPROMISED", verdict="pending_close" if read_only else "close")

    warnings = ["CRYPTO_CLASSICAL_LEGACY_WARNING"] if meta["suite_tier"] == "transitional" else []
    return _ok({"alg": alg, "suite_tier": meta["suite_tier"], "warnings": warnings})


def _origin(url: str) -> tuple[str, str, int] | None:
    if (
        not isinstance(url, str)
        or not url
        or "\\" in url
        or any(
            ord(c) <= 0x20
            or ord(c) == 0x7F
            or (0x80 <= ord(c) <= 0x9F)
            or _u151_is_forbidden_format(ord(c))
            or not _u151_is_assigned(ord(c))
            for c in url
        )
    ):
        return None
    m_scheme = SCHEME_RE.match(url)
    if not m_scheme:
        return None
    scheme = m_scheme.group(1).lower()
    if scheme not in ("http", "https"):
        return None
    rest = url[len(m_scheme.group(0)):]
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in authority or "%" in authority:
        return None
    hp_err, canon_host, port_part = _validate_ascii_host_and_port(authority)
    if hp_err or not canon_host:
        return None
    port = int(port_part[1:]) if port_part else (443 if scheme == "https" else 80)
    return scheme, canon_host.strip("[]"), port


_SSRF_BLOCKED_V4 = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_SSRF_ALLOWED_V6_GLOBAL = ipaddress.IPv6Network("2000::/3")
_SSRF_BLOCKED_V6 = (
    ipaddress.IPv6Network("2001::/23"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("2002::/16"),
    ipaddress.IPv6Network("3fff::/20"),
)


def _is_ssrf_blocked_ip(ip_str: str) -> bool:
    """Closed RFC 6890 global-unicast-only SSRF guard (SPEC-02 §4.3.3; zero Python ip.is_global drift)."""
    if not isinstance(ip_str, str) or not ip_str or "%" in ip_str:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in net for net in _SSRF_BLOCKED_V4)
    # IPv6: strictly closed global-unicast allowlist 2000::/3 minus {2001::/23, 2001:db8::/32, 2002::/16, 3fff::/20}
    if ip not in _SSRF_ALLOWED_V6_GLOBAL:
        return True
    return any(ip in net for net in _SSRF_BLOCKED_V6)


def _ssrf_blocked_for_target(host: str, single_ip: Any, multi_ips: Any, allow_private: bool) -> bool:
    if allow_private:
        return False
    # Static hostname SSRF denylist (SPEC-02 §4.3.3 & SPEC-01 §5 Step 8: localhost, *.localhost, zone-id %)
    host_norm = host.lower().rstrip(".")
    if host_norm == "localhost" or host_norm.endswith(".localhost") or "%" in host:
        return True
    # Always inspect IP-literal hosts even when resolved_ip/resolved_ips are omitted!
    try:
        ipaddress.ip_address(host)
        if _is_ssrf_blocked_ip(host):
            return True
    except ValueError:
        pass
    if single_ip is not None:
        if not isinstance(single_ip, str) or _is_ssrf_blocked_ip(single_ip):
            return True
    if multi_ips is not None:
        if not isinstance(multi_ips, list) or len(multi_ips) == 0:
            return True
        for ip_item in multi_ips:
            if not isinstance(ip_item, str) or _is_ssrf_blocked_ip(ip_item):
                return True
    return False


def _endpoint_in_allowlist(origin_tuple: tuple[str, str, int], allowed_endpoints: list[str] | None) -> bool:
    if allowed_endpoints is None:
        return True
    scheme, host, port = origin_tuple
    if host.endswith("."):
        return False
    host_l = host.lower()
    for ep in allowed_endpoints:
        if not isinstance(ep, str) or not ep:
            continue
        if "://" in ep:
            ao = _origin(ep)
            if ao is not None and not ao[1].endswith(".") and (ao[0], ao[1].lower(), ao[2]) == (scheme, host_l, port):
                return True
        else:
            # Bare-host allowlist entry: forbid trailing dot and pin strictly to (https, host, 443)
            if ep.endswith("."):
                continue
            if scheme == "https" and port == 443 and host_l == ep.lower().strip("[]"):
                return True
    return False


def _strip_transport_proxy_env(env: dict[str, Any]) -> dict[str, Any]:
    """Unconditionally strip all proxy env vars (HTTP/HTTPS/ALL/NO/SOCKS/FTP_PROXY, both cases) before spawning transport helpers (D7-CRIT-11, B-13)."""
    return {k: v for k, v in env.items() if not isinstance(k, str) or _ascii_lower(k) not in PROXY_ENV_LOWER}


def _has_leaked_transport_proxy_env(env_or_keys: Any) -> bool:
    """Return True if any proxy env var (HTTP/HTTPS/ALL/NO/SOCKS/FTP_PROXY, ASCII case-insensitive) leaked into transport child env (D7-CRIT-11, B-13)."""
    if isinstance(env_or_keys, dict):
        keys = env_or_keys.keys()
    elif isinstance(env_or_keys, list):
        keys = env_or_keys
    else:
        return True
    return any(isinstance(k, str) and _ascii_lower(k) in PROXY_ENV_LOWER for k in keys)


def _expected_ssh_host_key_alias(url: str) -> str | None:
    """Compute OpenSSH HostKeyAlias for SSH Git endpoints: <host> on port 22, [<host>]:<port> on port != 22 (D7-HIGH-16)."""
    if not isinstance(url, str) or not url:
        return None
    if url.lower().startswith("ssh://"):
        rest = url[6:]
        authority = rest.split("/", 1)[0]
        hostport = authority.rsplit("@", 1)[-1]
        hp_err, canon_host, port_part = _validate_ascii_host_and_port(hostport, allow_trailing_dot=False)
        if hp_err or not canon_host:
            return None
        bare_host = canon_host.strip("[]").lower()
        port = int(port_part[1:]) if port_part else 22
        return bare_host if port == 22 else f"[{bare_host}]:{port}"
    m_scp = SCP_LIKE_RE.match(url)
    if m_scp:
        raw_host = m_scp.group(2)
        hp_err, canon_host, port_part = _validate_ascii_host_and_port(raw_host, allow_trailing_dot=False)
        if hp_err or not canon_host or port_part:
            return None
        return canon_host.strip("[]").lower()
    return None


def run_http_redirects(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    if not _check_strict_bools(inp, ("allow_http", "allow_private_ip", "initial_has_credentials", "credential_bearing_body")):
        return _refuse("WIRE_MEMBER")
    if "transport_child_env" in inp and _has_leaked_transport_proxy_env(inp["transport_child_env"]):
        return _refuse("ENV_RESERVED_NAME")
    stall_ms = inp.get("stall_ms", ctx.limits["default_stall_timeout_ms"])
    overall_ms = inp.get("overall_ms", ctx.limits["default_overall_timeout_ms"])
    if type(stall_ms) is not int or type(overall_ms) is not int or stall_ms <= 0 or overall_ms <= 0:
        return _refuse("CONFIG_KNOB_UNKNOWN")

    orig_url = inp["initial_url"]
    if isinstance(orig_url, str) and REMOTE_HELPER_RE.match(orig_url):
        return _refuse("TRANSPORT_ENDPOINT_DENIED")
    orig_scheme = urlsplit(orig_url).scheme.lower()
    if orig_scheme and orig_scheme not in ("http", "https"):
        return _refuse("TRANSPORT_ENDPOINT_DENIED")
    orig_origin = _origin(orig_url)
    if orig_origin is None:
        return _refuse("SCOPE_SOURCE_INVALID")
    allow_http = inp.get("allow_http", False) is True
    if orig_origin[0] == "http" and not allow_http:
        return _refuse("TRANSPORT_ENDPOINT_DENIED")
    allow_private = inp.get("allow_private_ip", False) is True
    if _ssrf_blocked_for_target(
        orig_origin[1],
        inp.get("initial_resolved_ip"),
        inp.get("initial_resolved_ips"),
        allow_private,
    ):
        return _refuse("TRANSPORT_ENDPOINT_DENIED")
    allowed_endpoints = inp.get("allowed_endpoints")
    if not _endpoint_in_allowlist(orig_origin, allowed_endpoints):
        return _refuse("TRANSPORT_ENDPOINT_DENIED")

    hops = inp.get("hops", [])
    max_redirs = inp.get("max_redirects", ctx.limits["max_http_redirects"])
    if type(max_redirs) is not int or max_redirs < 0:
        return _refuse("WIRE_MEMBER")
    if len(hops) > max_redirs:
        return _refuse("TRANSPORT_ENDPOINT_DENIED")

    has_creds = inp.get("initial_has_credentials", True) is True
    has_cred_body = inp.get("credential_bearing_body", False) is True
    creds_active = has_creds
    saw_https = orig_origin[0] == "https"
    hop_states: list[bool] = []

    for hop in hops:
        status = hop["status"]
        target = hop["location"]
        if isinstance(target, str) and REMOTE_HELPER_RE.match(target):
            return _refuse("TRANSPORT_ENDPOINT_DENIED")
        target_scheme = urlsplit(target).scheme.lower()
        if target_scheme and target_scheme not in ("http", "https"):
            return _refuse("TRANSPORT_ENDPOINT_DENIED")
        target_origin = _origin(target)
        if target_origin is None:
            return _refuse("SCOPE_SOURCE_INVALID")
        # Latch saw_https to forbid both https -> http AND mid-chain http -> https -> http downgrade!
        if saw_https and target_origin[0] != "https":
            return _refuse("TRANSPORT_ENDPOINT_DENIED")
        if target_origin[0] == "https":
            saw_https = True
        if _ssrf_blocked_for_target(
            target_origin[1],
            hop.get("resolved_ip"),
            hop.get("resolved_ips"),
            allow_private,
        ):
            return _refuse("TRANSPORT_ENDPOINT_DENIED")
        if not _endpoint_in_allowlist(target_origin, allowed_endpoints):
            return _refuse("TRANSPORT_ENDPOINT_DENIED")
        cross_origin = target_origin != orig_origin
        if cross_origin:
            if status in (307, 308) and has_cred_body:
                return _refuse("TRANSPORT_ENDPOINT_DENIED")
            creds_active = False
        hop_states.append(creds_active)

    out_res: dict[str, Any] = {"final_credentials_sent": creds_active, "hop_credentials_sent": hop_states}
    if isinstance(inp.get("inherited_env"), dict):
        out_res["sanitized_transport_env"] = _strip_transport_proxy_env(inp["inherited_env"])
    return _ok(out_res)


def run_no_proxy_match(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function Core-evaluated NO_PROXY matcher (SPEC-02 §4.3.4; exact apex, leading-dot subdomain-only, optional :port, bans * and CIDR)."""
    no_proxy = inp.get("no_proxy", "")
    if not isinstance(no_proxy, str) or not no_proxy.isascii() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in no_proxy):
        return _refuse("CONFIG_KNOB_UNKNOWN")

    if "target_url" in inp and "target_host" not in inp:
        to = _origin(inp["target_url"])
        if to is None or to[1].endswith("."):
            return _refuse("SCOPE_SOURCE_INVALID")
        t_host = to[1].lower()
        t_port = to[2]
    else:
        raw_thost = inp.get("target_host")
        raw_tport = inp.get("target_port", 443)
        if not isinstance(raw_thost, str) or not raw_thost:
            return _refuse("SCOPE_SOURCE_INVALID")
        if type(raw_tport) is not int or not (1 <= raw_tport <= 65535):
            return _refuse("SCOPE_SOURCE_INVALID")
        hp_input = f"[{raw_thost}]" if (":" in raw_thost and not raw_thost.startswith("[")) else raw_thost
        hp_err, canon_thost, port_part = _validate_ascii_host_and_port(hp_input, allow_trailing_dot=False)
        if hp_err or not canon_thost or port_part:
            return _refuse("SCOPE_SOURCE_INVALID")
        t_host = canon_thost.strip("[]").lower()
        t_port = raw_tport

    parsed_rules: list[tuple[bool, str, int | None, str]] = []
    for raw_item in no_proxy.split(","):
        item = raw_item.strip(" ")
        if not item:
            continue
        if "*" in item or "/" in item or " " in item:
            return _refuse("CONFIG_KNOB_UNKNOWN")
        if item.startswith("["):
            hp_err, canon_h, port_part = _validate_ascii_host_and_port(item, allow_trailing_dot=False)
            if hp_err or not canon_h:
                return _refuse("CONFIG_KNOB_UNKNOWN")
            r_host = canon_h.strip("[]").lower()
            r_port = int(port_part[1:]) if port_part else None
            norm_rule = f"[{r_host}]" + (f":{r_port}" if r_port is not None else "")
            parsed_rules.append((False, r_host, r_port, norm_rule))
        else:
            is_suffix = item.startswith(".")
            body = item[1:] if is_suffix else item
            if not body or body.startswith("."):
                return _refuse("CONFIG_KNOB_UNKNOWN")
            hp_err, canon_h, port_part = _validate_ascii_host_and_port(body, allow_trailing_dot=False)
            if hp_err or not canon_h:
                return _refuse("CONFIG_KNOB_UNKNOWN")
            r_host = canon_h.strip("[]").lower()
            if is_suffix:
                if canon_h.startswith("["):
                    return _refuse("CONFIG_KNOB_UNKNOWN")
                try:
                    ipaddress.ip_address(r_host)
                    return _refuse("CONFIG_KNOB_UNKNOWN")
                except ValueError:
                    pass
            r_port = int(port_part[1:]) if port_part else None
            norm_rule = ("." if is_suffix else "") + r_host + (f":{r_port}" if r_port is not None else "")
            parsed_rules.append((is_suffix, r_host, r_port, norm_rule))

    for is_suffix, r_host, r_port, norm_rule in parsed_rules:
        if r_port is not None and r_port != t_port:
            continue
        if is_suffix:
            if t_host != r_host and t_host.endswith("." + r_host):
                return _ok({"bypass_proxy": True, "matched_rule": norm_rule})
        else:
            if t_host == r_host:
                return _ok({"bypass_proxy": True, "matched_rule": norm_rule})

    return _ok({"bypass_proxy": False, "matched_rule": None})


def _parse_strict_semver(s: str) -> tuple[int, int, int, str | None] | None:
    """Parse SemVer excluding build metadata tags (+build are never candidates per D-08; numeric components <= uint64::MAX per D9-04)."""
    if not isinstance(s, str) or not s or len(s) > SEMVER_MAX_LEN:
        return None
    m = SEMVER_RE.match(s)
    if not m or m.group(5) is not None:
        return None
    if not (
        _is_valid_semver_u64_dec(m.group(1))
        and _is_valid_semver_u64_dec(m.group(2))
        and _is_valid_semver_u64_dec(m.group(3))
    ):
        return None
    pre = m.group(4)
    if pre is not None:
        parts = pre.split(".")
        if any(
            (not p) or (p.isascii() and p.isdigit() and not _is_valid_semver_u64_dec(p))
            for p in parts
        ):
            return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), pre


def _compare_semver_tuple(a: tuple[int, int, int, str | None], b: tuple[int, int, int, str | None]) -> int:
    if a[:3] != b[:3]:
        return 1 if a[:3] > b[:3] else -1
    return _compare_prerelease_safe(a[3], b[3])


def _parse_comparator(tok: str) -> tuple[str, int, int, int, str | None, int] | None:
    if not isinstance(tok, str) or not tok or len(tok) > SEMVER_MAX_LEN:
        return None
    for op in (">=", "<=", ">", "<", "=", "^", "~"):
        if tok.startswith(op):
            raw = tok[len(op):]
            break
    else:
        op = ""
        raw = tok
    if not raw:
        return None
    if "-" in raw:
        bp = _parse_strict_semver(raw)
        if bp is None:
            return None
        return op, bp[0], bp[1], bp[2], bp[3], 3
    parts = raw.split(".")
    if not (1 <= len(parts) <= 3) or any(not _is_valid_semver_u64_dec(p) for p in parts):
        return None
    parts_len = len(parts)
    bmaj = int(parts[0])
    bmin = int(parts[1]) if parts_len >= 2 else 0
    bpat = int(parts[2]) if parts_len == 3 else 0
    return op, bmaj, bmin, bpat, None, parts_len


def _tokenize_semver_range(rng: str) -> list[str] | None:
    """Tokenize SemVer range strictly on ASCII SP (0x20) per SPEC-02 §4.1 ABNF (D9-01 / N-3)."""
    if not isinstance(rng, str) or not rng:
        return None
    if rng in ("latest", "*"):
        return [rng]
    if "||" in rng or " - " in rng:
        return None
    if rng[0] == " " or rng[-1] == " ":
        return None
    if any(ch != " " and (ch.isspace() or ord(ch) < 0x20 or (0x7F <= ord(ch) <= 0x9F)) for ch in rng):
        return None
    tokens = [t for t in rng.split(" ") if t]
    return tokens if tokens else None


def _is_valid_range_syntax(rng: str) -> bool:
    tokens = _tokenize_semver_range(rng)
    if not tokens:
        return False
    if len(tokens) == 1 and tokens[0] in ("latest", "*"):
        return True
    return all(_parse_comparator(t) is not None for t in tokens)


def _matches_comparator(
    cand: tuple[int, int, int, str | None],
    tok: str,
    *,
    check_prerelease_optin: bool = True,
) -> bool:
    """Evaluate one SemVer range comparator including partial versions (SPEC-02 §4.1)."""
    parsed = _parse_comparator(tok)
    if parsed is None:
        return False
    op, bmaj, bmin, bpat, bpre, parts_len = parsed
    maj, mn, pat, pre = cand
    bp = (bmaj, bmin, bpat, bpre)

    if check_prerelease_optin and pre is not None and (bpre is None or (maj, mn, pat) != (bmaj, bmin, bpat)):
        return False

    if op == "<":
        if bpre is None:
            # SPEC-02 §4.1: exclusive upper bounds compare against <X.Y.Z-0 (so <3 / <3.0.0 excludes 3.0.0-rc.1)
            return (maj, mn, pat) < (bmaj, bmin, bpat)
        return _compare_semver_tuple(cand, bp) < 0
    if op == "<=":
        if parts_len == 1:
            return (maj, mn, pat) < (bmaj + 1, 0, 0)
        if parts_len == 2:
            return (maj, mn, pat) < (bmaj, bmin + 1, 0)
        return _compare_semver_tuple(cand, bp) <= 0
    if op == ">":
        if parts_len == 1:
            return _compare_semver_tuple(cand, (bmaj + 1, 0, 0, None)) >= 0
        if parts_len == 2:
            return _compare_semver_tuple(cand, (bmaj, bmin + 1, 0, None)) >= 0
        return _compare_semver_tuple(cand, bp) > 0
    if op == ">=":
        return _compare_semver_tuple(cand, bp) >= 0
    if op == "~":
        if _compare_semver_tuple(cand, bp) < 0:
            return False
        if parts_len == 1:
            return maj == bmaj
        return maj == bmaj and mn == bmin
    if op == "^":
        if _compare_semver_tuple(cand, bp) < 0:
            return False
        if parts_len == 1:
            return maj == bmaj
        if bmaj > 0:
            return maj == bmaj
        if bmin > 0:
            return maj == 0 and mn == bmin
        if parts_len == 2:
            return maj == 0 and mn == 0
        return (maj, mn, pat) == (0, 0, bpat)
    # Bare or '=' (SPEC-02 §4.1: bare X -> >=X.0.0 <(X+1).0.0-0, bare X.Y -> >=X.Y.0 <X.(Y+1).0-0)
    if parts_len == 1 and op == "":
        return _compare_semver_tuple(cand, bp) >= 0 and (maj, mn, pat) < (bmaj + 1, 0, 0)
    if parts_len == 2 and op == "":
        return _compare_semver_tuple(cand, bp) >= 0 and (maj, mn, pat) < (bmaj, bmin + 1, 0)
    return (maj, mn, pat, pre) == bp


def _matches_range(cand: tuple[int, int, int, str | None], rng: str) -> bool:
    if rng in ("latest", "*"):
        return cand[3] is None
    tokens = _tokenize_semver_range(rng)
    if not tokens:
        return False
    parsed = [_parse_comparator(t) for t in tokens]
    if any(p is None for p in parsed):
        return False
    # SPEC-02 §4.1: compound prerelease opt-in across the entire comparator set
    if cand[3] is not None:
        if not any(p is not None and p[4] is not None and (p[1], p[2], p[3]) == cand[:3] for p in parsed):
            return False
    return all(_matches_comparator(cand, t, check_prerelease_optin=False) for t in tokens)


def run_git_resolve_and_delta(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    if not _check_strict_bools(inp, ("allow_private_ip", "dir_missing_or_symlink", "remote_unreachable", "skill_md_present")):
        return _refuse("WIRE_MEMBER")
    if "transport_child_env" in inp and _has_leaked_transport_proxy_env(inp["transport_child_env"]):
        return _refuse("ENV_RESERVED_NAME")
    url = inp.get("url", "")
    dir_sel = inp.get("dir", "")
    ep_err, host = _validate_endpoint(ctx, url)
    if ep_err:
        return _refuse(ep_err)
    if "ssh_host_key_alias" in inp:
        exp_alias = _expected_ssh_host_key_alias(url)
        if exp_alias is None or inp["ssh_host_key_alias"] != exp_alias:
            return _refuse("SCOPE_SOURCE_INVALID")
    raw_ssh_opts = inp.get("ssh_path_options", [])
    if not isinstance(raw_ssh_opts, list):
        return _refuse("SCOPE_SOURCE_INVALID")
    for opt_val in raw_ssh_opts:
        if (
            not isinstance(opt_val, str)
            or not opt_val
            or opt_val.startswith(("-", "="))
            or "\\" in opt_val
            or "${" in opt_val
            or any(ch in SSH_PATH_FORBIDDEN_CHARS for ch in opt_val)
            or any(
                ch.isspace()
                or ord(ch) <= 0x20
                or (0x7F <= ord(ch) <= 0x9F)
                or _u151_is_forbidden_format(ord(ch))
                or not _u151_is_assigned(ord(ch))
                for ch in opt_val
            )
            or _u151_nfc(opt_val) != opt_val
        ):
            return _refuse("SCOPE_SOURCE_INVALID")
    if host and _ssrf_blocked_for_target(
        host,
        inp.get("resolved_ip"),
        inp.get("resolved_ips"),
        inp.get("allow_private_ip", False) is True,
    ):
        return _refuse("TRANSPORT_ENDPOINT_DENIED")
    if dir_sel:
        if (
            not isinstance(dir_sel, str)
            or _u151_nfc(dir_sel) != dir_sel
            or _validate_rel_path_segments(dir_sel) is not None
            or inp.get("dir_missing_or_symlink")
        ):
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

    mode = inp.get("resolution_mode", "resolve")
    if mode not in ("resolve", "locked_install", "update"):
        return _refuse("WIRE_MEMBER")
    if mode != "locked_install" and inp.get("expected_tag_commit") and inp.get("observed_tag_commit"):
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

    if mode == "locked_install":
        # The transport fetches only by OID. No tag lookup or fallback is allowed.
        lock = inp.get("old_lock_member") or {}
        if lock.get("dir", "") != dir_sel:
            return _refuse("LOCK_INTEGRITY_FAILED")
        oid = lock.get("commit")
        digest = lock.get("tree_digest")
        if (not isinstance(oid, str) or not _OID_HEX_RE.fullmatch(oid)
                or not isinstance(digest, str) or not _is_valid_tagged_digest(ctx, digest)):
            return _refuse("LOCK_INTEGRITY_FAILED")
        material = inp.get("commit_trees", {}).get(oid)
        if material is None:
            return _refuse("TRANSPORT_UNAVAILABLE")
        tree = run_dir_tree_digest(ctx, {"alg": digest.split(":")[0], "entries": material, "source_mode": "git"})
        if tree["verdict"] != "admit":
            return tree
        if tree["outputs"]["tree_digest"] != digest:
            return _refuse("CRYPTO_DIGEST_MISMATCH")
        return _ok({"resolved_commit": oid, "tree_digest": digest, "tag_resolved": False, "lock_rewritten": False})

    constraint = inp.get("constraint")
    if constraint is None:
        constraint = {}
    if not isinstance(constraint, dict):
        return _refuse("MANIFEST_INVALID")
    tags = inp.get("repo_tags", {})
    resolved_commit = None
    if "revision" in constraint:
        rev_val = constraint["revision"]
        if not isinstance(rev_val, str) or not _OID_HEX_RE.match(rev_val):
            return _refuse("MANIFEST_INVALID")
        resolved_commit = rev_val
    elif "tag" in constraint:
        t = constraint["tag"]
        if not _is_valid_git_tag_name(t):
            return _refuse("MANIFEST_INVALID")
        if t not in tags:
            return _refuse("SCOPE_RESOLUTION_CONFLICT")
        resolved_commit = tags[t]
        pinned = inp.get("expected_tag_commit")
        if (inp.get("old_lock_member") or {}).get("tag") == t:
            pinned = inp["old_lock_member"].get("commit")
            if not isinstance(pinned, str) or not _OID_HEX_RE.fullmatch(pinned):
                return _refuse("LOCK_INTEGRITY_FAILED")
        if pinned is not None and pinned != resolved_commit:
            return _refuse("TRANSPORT_TAG_BINDING_FAILED")
    elif "range" in constraint:
        rng = constraint["range"]
        if not _is_valid_range_syntax(rng):
            return _refuse("MANIFEST_INVALID")
        prefix = inp.get("tag_prefix", "")
        if not isinstance(prefix, str) or (prefix and not _is_valid_git_tag_prefix(prefix)):
            return _refuse("MANIFEST_INVALID")
        candidates = []
        seen_ver_oid: dict[tuple[int, int, int, str | None], str] = {}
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
                prev_oid = seen_ver_oid.get(parsed)
                if prev_oid is not None and prev_oid != oid:
                    return _refuse("SCOPE_RESOLUTION_CONFLICT")
                seen_ver_oid[parsed] = oid
                candidates.append((parsed, tname, oid))
        if not candidates:
            return _refuse("SCOPE_RESOLUTION_CONFLICT")
        matching = [c for c in candidates if _matches_range(c[0], rng)]
        if not matching:
            return _refuse("SCOPE_RESOLUTION_CONFLICT")
        matching.sort(key=cmp_to_key(lambda a, b: _compare_semver_tuple(a[0], b[0])))
        resolved_commit = matching[-1][2]

    # Delta computation including dir (G02-C01)
    delta_status = "unchanged"
    old = inp.get("old_lock_member")
    if old is not None:
        if old.get("dir", "") != dir_sel or old.get("commit") != resolved_commit or old.get("version") != inp.get("new_version"):
            delta_status = "moved"

    manifest_mode = "manifest" if manifest_name is not None else "manifestless"
    out_git: dict[str, Any] = {
        "resolved_commit": resolved_commit,
        "manifest_mode": manifest_mode,
        "delta_status": delta_status,
        "confirm_triggered": delta_status == "moved",
    }
    if isinstance(inp.get("inherited_env"), dict):
        out_git["sanitized_transport_env"] = _strip_transport_proxy_env(inp["inherited_env"])
    return _ok(out_git)


def _semver_to_str(sv: tuple[int, int, int, str | None] | None) -> str | None:
    if sv is None:
        return None
    base = f"{sv[0]}.{sv[1]}.{sv[2]}"
    return f"{base}-{sv[3]}" if sv[3] is not None else base


def _cmp_candidate(
    a: tuple[str, tuple[int, int, int, str | None] | None],
    b: tuple[str, tuple[int, int, int, str | None] | None],
) -> int:
    """Compare two resolved candidates (oid, semver_or_None) deterministically."""
    a_has = a[1] is not None
    b_has = b[1] is not None
    if a_has != b_has:
        return 1 if a_has else -1
    if a[1] is not None and b[1] is not None:
        c = _compare_semver_tuple(a[1], b[1])
        if c != 0:
            return c
    if a[0] == b[0]:
        return 0
    return 1 if a[0] > b[0] else -1


def run_dependency_resolve(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function greedy dependency resolver (SPEC-02 §4.1.3: 'source': 'self', ^X.Y.Z, canonical lock order, all 6 conflict reasons)."""
    roots = inp.get("roots")
    sources = inp.get("sources")
    if not isinstance(roots, list) or not isinstance(sources, dict):
        return _refuse("WIRE_MEMBER")

    # Validate sources structure
    for sid, sdoc in sources.items():
        if not isinstance(sid, str) or not sid or sid == "self" or not isinstance(sdoc, dict):
            return _refuse("SCOPE_SOURCE_INVALID")
        tags_map = sdoc.get("tags", {})
        if not isinstance(tags_map, dict) or any(not isinstance(tk, str) or not isinstance(tv, str) for tk, tv in tags_map.items()):
            return _refuse("SCOPE_SOURCE_INVALID")

    def _validate_dir(d: Any) -> str | None:
        if not isinstance(d, str):
            return "SCOPE_SOURCE_INVALID"
        if d == "":
            return None
        if _u151_nfc(d) != d or _validate_rel_path_segments(d) is not None:
            return "SCOPE_SOURCE_INVALID"
        return None

    def _extract_constraint(decl: dict[str, Any], *, is_self: bool) -> tuple[dict[str, str] | None, str | None]:
        present = [k for k in ("range", "tag", "revision") if k in decl and decl[k] is not None]
        if is_self:
            if present:
                return None, "MANIFEST_INVALID"
            return {}, None
        if len(present) != 1:
            return None, "MANIFEST_INVALID"
        ck = present[0]
        cv = decl[ck]
        if not isinstance(cv, str) or not cv:
            return None, "MANIFEST_INVALID"
        if ck == "range" and not _is_valid_range_syntax(cv):
            return None, "MANIFEST_INVALID"
        if ck == "tag" and not _is_valid_git_tag_name(cv):
            return None, "MANIFEST_INVALID"
        if ck == "revision" and not _OID_HEX_RE.match(cv):
            return None, "MANIFEST_INVALID"
        return {ck: cv}, None

    def _scan_source_semver_tags(sid: str, prefix: str) -> tuple[list[tuple[tuple[int, int, int, str | None], str, str]] | None, bool]:
        """Return (parsed_tags, has_ambiguous_version_tag)."""
        tags_map = sources[sid].get("tags", {})
        out_list: list[tuple[tuple[int, int, int, str | None], str, str]] = []
        seen_ver_oid: dict[tuple[int, int, int, str | None], str] = {}
        for tname, oid in tags_map.items():
            if prefix:
                if not tname.startswith(prefix):
                    continue
                stripped = tname[len(prefix):]
            else:
                stripped = tname
            sv = stripped[1:] if stripped.startswith("v") else stripped
            parsed = _parse_strict_semver(sv)
            if parsed is not None:
                prev_oid = seen_ver_oid.get(parsed)
                if prev_oid is not None and prev_oid != oid:
                    return None, True
                seen_ver_oid[parsed] = oid
                out_list.append((parsed, tname, oid))
        return out_list, False

    def _eval_constraint_set(
        res_name: str,
        clist: list[dict[str, Any]],
    ) -> tuple[list[tuple[str, tuple[int, int, int, str | None] | None]] | None, str | None, str | None]:
        """Evaluate intersection C of all constraints on res_name.

        Returns (candidates_list, refusal_code, conflict_reason).
        """
        first = clist[0]
        base_id = (first["kind"], first["source_id"], first["dir"])
        for c in clist[1:]:
            if (c["kind"], c["source_id"], c["dir"]) != base_id:
                return None, "SCOPE_RESOLUTION_CONFLICT", "source_or_dir_mismatch"

        sid = first["source_id"]
        if sid not in sources:
            return None, "SCOPE_SOURCE_INVALID", None
        src_doc = sources[sid]
        tags_map = src_doc.get("tags", {})
        commits_map = src_doc.get("commits")

        # 1. Check exact constraints first: conflicting_exact_constraints takes strict precedence over no_matching_version (SPEC-02 §4.1.3)
        exact_oids: set[str] = set()
        missing_exact = False
        for c in clist:
            cons = c["constraint"]
            if "revision" in cons:
                oid = cons["revision"]
                exact_oids.add(oid)
                if isinstance(commits_map, dict) and oid not in commits_map:
                    missing_exact = True
            elif "tag" in cons:
                tname = cons["tag"]
                if tname not in tags_map:
                    missing_exact = True
                else:
                    exact_oids.add(tags_map[tname])
        if len(exact_oids) > 1:
            return None, "SCOPE_RESOLUTION_CONFLICT", "conflicting_exact_constraints"

        # 1b. Scan source SemVer tags for every revision/range constraint BEFORE missing_exact so
        # ambiguous_version_tag takes strict precedence over no_matching_version (SPEC-02 §4.1.3).
        scanned_by_prefix: dict[str, list[tuple[tuple[int, int, int, str | None], str, str]]] = {}
        for c in clist:
            cons = c["constraint"]
            if "revision" in cons or "range" in cons:
                prefix = c["tag_prefix"]
                if prefix not in scanned_by_prefix:
                    parsed_tags, ambig = _scan_source_semver_tags(sid, prefix)
                    if ambig:
                        return None, "SCOPE_RESOLUTION_CONFLICT", "ambiguous_version_tag"
                    assert parsed_tags is not None
                    scanned_by_prefix[prefix] = parsed_tags

        if missing_exact:
            return None, "SCOPE_RESOLUTION_CONFLICT", "no_matching_version"

        # 2. Compute per-constraint candidate maps: oid -> best matching semver tuple (or None)
        per_constraint_maps: list[dict[str, tuple[int, int, int, str | None] | None]] = []
        for c in clist:
            cons = c["constraint"]
            prefix = c["tag_prefix"]
            if "revision" in cons:
                oid = cons["revision"]
                # Attach highest semver tag pointing to oid (if any) for deterministic version reporting
                best_sv: tuple[int, int, int, str | None] | None = None
                for psv, _, toid in scanned_by_prefix[prefix]:
                    if toid == oid and (best_sv is None or _compare_semver_tuple(psv, best_sv) > 0):
                        best_sv = psv
                per_constraint_maps.append({oid: best_sv})
            elif "tag" in cons:
                tname = cons["tag"]
                oid = tags_map[tname]
                stripped = tname[len(prefix):] if (prefix and tname.startswith(prefix)) else tname
                sv_s = stripped[1:] if stripped.startswith("v") else stripped
                psv = _parse_strict_semver(sv_s)
                per_constraint_maps.append({oid: psv})
            elif "range" in cons:
                rng = cons["range"]
                cmap: dict[str, tuple[int, int, int, str | None] | None] = {}
                for psv, _, toid in scanned_by_prefix[prefix]:
                    if _matches_range(psv, rng):
                        prev = cmap.get(toid)
                        if prev is None or _compare_semver_tuple(psv, prev) > 0:
                            cmap[toid] = psv
                per_constraint_maps.append(cmap)

        common_oids = set(per_constraint_maps[0].keys())
        for cm in per_constraint_maps[1:]:
            common_oids &= set(cm.keys())
        if not common_oids:
            return None, "SCOPE_RESOLUTION_CONFLICT", "no_matching_version"

        out_cands: list[tuple[str, tuple[int, int, int, str | None] | None]] = []
        for oid in sorted(common_oids):
            best_sv = None
            for cm in per_constraint_maps:
                sv = cm.get(oid)
                if sv is not None and (best_sv is None or _compare_semver_tuple(sv, best_sv) > 0):
                    best_sv = sv
            out_cands.append((oid, best_sv))
        out_cands.sort(key=cmp_to_key(_cmp_candidate))
        return out_cands, None, None

    # Active state
    # Unforgeable root sentinel (distinct from a skill named "root"; rendered as "root" ONLY in refusal requirers)
    _ROOT_SENTINEL = object()
    # constraints[name]: list of constraint dicts {"requirer", "kind", "source_id", "dir", "tag_prefix", "mode", "constraint"}
    constraints: dict[str, list[dict[str, Any]]] = {}
    selected: dict[str, tuple[str, tuple[int, int, int, str | None] | None]] = {}
    selected_meta: dict[str, tuple[str, str, str]] = {}  # name -> (kind, source_id, dir)
    children: dict[str, list[str]] = {}  # parent_name -> sorted child names
    pending: set[tuple[str, str, str]] = set()  # (source_id, dir, name)
    root_names: list[str] = []

    def _fmt_req(req: Any) -> str:
        return "root" if req is _ROOT_SENTINEL else str(req)

    # Step 1: validate and enqueue roots
    for r in roots:
        if not isinstance(r, dict):
            return _refuse("MANIFEST_INVALID")
        rname = r.get("name")
        rsid = r.get("source_id", r.get("source"))
        rdir = r.get("dir", "")
        rkind = r.get("kind", "skill")
        rmode = r.get("mode", "full")
        rpref = r.get("tag_prefix", "")
        if not isinstance(rname, str) or not rname or not isinstance(rsid, str) or not rsid or rsid == "self":
            return _refuse("MANIFEST_INVALID")
        if rmode not in ("full", "runtime") or not isinstance(rkind, str) or not isinstance(rpref, str) or (rpref and not _is_valid_git_tag_prefix(rpref)):
            return _refuse("MANIFEST_INVALID")
        derr = _validate_dir(rdir)
        if derr:
            return _refuse(derr)
        cons, cerr = _extract_constraint(r, is_self=False)
        if cerr or cons is None:
            return _refuse(cerr or "MANIFEST_INVALID")
        c_entry = {
            "requirer": _ROOT_SENTINEL,
            "kind": rkind,
            "source_id": rsid,
            "dir": rdir,
            "tag_prefix": rpref,
            "mode": rmode,
            "constraint": cons,
        }
        constraints.setdefault(rname, []).append(c_entry)
        pending.add((rsid, rdir, rname))
        if rname not in root_names:
            root_names.append(rname)

    def _conflict(reason: str, res_name: str, extra_reqs: list[str] | None = None) -> dict[str, Any]:
        reqs = sorted({_fmt_req(c["requirer"]) for c in constraints.get(res_name, [])} | set(extra_reqs or ()))
        return _refuse("SCOPE_RESOLUTION_CONFLICT", outputs={"reason": reason, "resource": res_name, "requirers": reqs})

    def _cycle_conflict(cyc_start: str, cyc_nodes: list[str]) -> dict[str, Any]:
        reqs = sorted({
            _fmt_req(c["requirer"])
            for node in cyc_nodes
            for c in constraints.get(node, [])
        })
        return _refuse("SCOPE_RESOLUTION_CONFLICT", outputs={"reason": "dependency_cycle", "resource": cyc_start, "requirers": reqs})

    def _find_cycle() -> tuple[str, list[str]] | None:
        state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
        stack: list[str] = []

        def _dfs(u: str) -> tuple[str, list[str]] | None:
            state[u] = 1
            stack.append(u)
            for v in sorted(children.get(u, [])):
                st = state.get(v, 0)
                if st == 1:
                    idx = stack.index(v)
                    return v, stack[idx:]
                if st == 0 and v in selected:
                    cyc = _dfs(v)
                    if cyc is not None:
                        return cyc
            stack.pop()
            state[u] = 2
            return None

        for rn in sorted(root_names):
            if rn in selected and state.get(rn, 0) == 0:
                cyc = _dfs(rn)
                if cyc is not None:
                    return cyc
        return None

    def _prune_unreachable() -> set[str]:
        nonlocal pending
        reachable: set[str] = set()
        queue = [rn for rn in root_names if rn in constraints]
        while queue:
            u = queue.pop()
            if u in reachable:
                continue
            reachable.add(u)
            for ch in children.get(u, []):
                if ch not in reachable:
                    queue.append(ch)
        stale_nodes = (set(selected.keys()) | set(children.keys()) | set(constraints.keys())) - reachable
        if not stale_nodes:
            return set()
        for stale in stale_nodes:
            selected.pop(stale, None)
            selected_meta.pop(stale, None)
            children.pop(stale, None)
            constraints.pop(stale, None)
        pending = {t for t in pending if t[2] not in stale_nodes}
        # Strip emitted constraints belonging to pruned unreachable nodes from every surviving target
        stripped_targets: set[str] = set()
        for target_name in list(constraints.keys()):
            before_len = len(constraints[target_name])
            kept = [
                c for c in constraints[target_name]
                if c["requirer"] is _ROOT_SENTINEL or c["requirer"] not in stale_nodes
            ]
            if len(kept) < before_len:
                stripped_targets.add(target_name)
            constraints[target_name] = kept
        return stripped_targets

    def _apply_parent_edges(
        parent_name: str,
        parent_sid: str,
        parent_oid: str,
        dep_list: list[dict[str, Any]],
        *,
        is_reselect: bool,
    ) -> dict[str, Any] | None:
        # Remove old constraints emitted by parent_name; track affected children
        old_children = list(children.get(parent_name, []))
        old_child_set = set(old_children)
        for ch in old_children:
            if ch in constraints:
                constraints[ch] = [c for c in constraints[ch] if c["requirer"] != parent_name]

        new_children: list[str] = []
        new_child_constraints: dict[str, list[dict[str, Any]]] = {}
        for dep in dep_list:
            if not isinstance(dep, dict):
                return _refuse("MANIFEST_INVALID")
            dname = dep.get("name")
            dsrc = dep.get("source")
            ddir = dep.get("dir", "")
            dkind = dep.get("kind", "skill")
            dmode = dep.get("mode", "full")
            dpref = dep.get("tag_prefix", "")
            if not isinstance(dname, str) or not dname or not isinstance(dsrc, str) or not dsrc:
                return _refuse("MANIFEST_INVALID")
            if dmode not in ("full", "runtime") or not isinstance(dkind, str) or not isinstance(dpref, str) or (dpref and not _is_valid_git_tag_prefix(dpref)):
                return _refuse("MANIFEST_INVALID")
            is_self = dsrc == "self"
            if is_self and (not isinstance(ddir, str) or not ddir):
                return _refuse("MANIFEST_INVALID")
            derr = _validate_dir(ddir)
            if derr:
                return _refuse(derr)
            cons, cerr = _extract_constraint(dep, is_self=is_self)
            if cerr or cons is None:
                return _refuse(cerr or "MANIFEST_INVALID")
            eff_sid = parent_sid if is_self else dsrc
            eff_cons = {"revision": parent_oid} if is_self else cons
            c_entry = {
                "requirer": parent_name,
                "kind": dkind,
                "source_id": eff_sid,
                "dir": ddir,
                "tag_prefix": dpref,
                "mode": dmode,
                "constraint": eff_cons,
            }
            constraints.setdefault(dname, []).append(c_entry)
            new_child_constraints.setdefault(dname, []).append(c_entry)
            if dname not in new_children:
                new_children.append(dname)

        children[parent_name] = sorted(new_children)

        # Immediately prune unreachable nodes FIRST on downward re-selection (R1 C-1 / SCH-H2-F1),
        # collecting all surviving reachable nodes that lost a ghost-pin constraint from pruned nodes.
        stripped_targets = _prune_unreachable() if is_reselect else set()

        # Evaluate EVERY surviving selected node in (old_child_set | stripped_targets) BEFORE enqueuing
        # new children or running _find_cycle(): any identity switch or upward jump immediately refuses backtracking_required!
        for ch in sorted((old_child_set | stripped_targets) & set(selected.keys())):
            if constraints.get(ch):
                cands_ch, rcode, creason = _eval_constraint_set(ch, constraints[ch])
                if rcode is not None:
                    if creason is not None:
                        return _conflict(creason, ch)
                    return _refuse(rcode)
                assert cands_ch is not None
                ch_meta = (constraints[ch][0]["kind"], constraints[ch][0]["source_id"], constraints[ch][0]["dir"])
                if selected_meta.get(ch) != ch_meta:
                    return _conflict("backtracking_required", ch)
                new_best_ch = cands_ch[-1]
                if _cmp_candidate(new_best_ch, selected[ch]) > 0:
                    return _conflict("backtracking_required", ch)
                if new_best_ch != selected[ch]:
                    _, ch_sid, ch_dir = selected_meta[ch]
                    pending.add((ch_sid, ch_dir, ch))

        # Enqueue all new/updated children
        for dname, cl in new_child_constraints.items():
            for c_entry in cl:
                pending.add((c_entry["source_id"], c_entry["dir"], dname))
        return None

    # Step 2: Deterministic greedy fixed-point loop
    max_iters = 4096
    iters = 0
    while pending:
        iters += 1
        if iters > max_iters:
            return _conflict("dependency_cycle", sorted(pending)[0][2])
        cur_sid, cur_dir, cur_name = min(pending)
        # Queue Coalescing Rule: drain all pending tuples for cur_name and evaluate all accumulated constraints[cur_name] together.
        pending = {t for t in pending if t[2] != cur_name}
        clist = constraints.get(cur_name)
        if not clist:
            continue

        cands, rcode, creason = _eval_constraint_set(cur_name, clist)
        if rcode is not None:
            if creason is not None:
                return _conflict(creason, cur_name)
            return _refuse(rcode)
        assert cands is not None
        best = cands[-1]
        cur_kind = clist[0]["kind"]
        eff_sid = clist[0]["source_id"]
        eff_dir = clist[0]["dir"]

        prev_sel = selected.get(cur_name)
        if prev_sel is not None:
            if selected_meta.get(cur_name) != (cur_kind, eff_sid, eff_dir):
                return _conflict("backtracking_required", cur_name)
            cmp_res = _cmp_candidate(best, prev_sel)
            if cmp_res > 0:
                return _conflict("backtracking_required", cur_name)
            if cmp_res == 0:
                # Still re-check cycles after edge additions
                cyc = _find_cycle()
                if cyc is not None:
                    return _cycle_conflict(cyc[0], cyc[1])
                continue

        selected[cur_name] = best
        selected_meta[cur_name] = (cur_kind, eff_sid, eff_dir)

        # Inspect manifest at (eff_sid, best.oid, eff_dir)
        commits_map = sources[eff_sid].get("commits", {})
        commit_dirs = commits_map.get(best[0], {}) if isinstance(commits_map, dict) else {}
        manifest = commit_dirs.get(eff_dir) if isinstance(commit_dirs, dict) else None
        dep_list: list[dict[str, Any]] = []
        if manifest is not None:
            if not isinstance(manifest, dict):
                return _refuse("MANIFEST_INVALID")
            mname = manifest.get("name")
            if mname is not None and mname != cur_name:
                return _refuse("MANIFEST_INVALID")
            raw_deps = manifest.get("dependencies", [])
            if not isinstance(raw_deps, list):
                return _refuse("MANIFEST_INVALID")
            dep_list = raw_deps

        edge_err = _apply_parent_edges(cur_name, eff_sid, best[0], dep_list, is_reselect=(prev_sel is not None))
        if edge_err is not None:
            return edge_err

        cyc = _find_cycle()
        if cyc is not None:
            return _cycle_conflict(cyc[0], cyc[1])

    # Final reachability prune and canonical curator-lock/2 ordering: (kind, source_id, dir, name)
    _prune_unreachable()
    resolved_entries: list[dict[str, Any]] = []
    for name, (oid, sv) in selected.items():
        kind, sid, d = selected_meta[name]
        clist = constraints.get(name, [])
        eff_mode = "full" if any(c["mode"] == "full" for c in clist) else "runtime"
        reqs = sorted({str(c["requirer"]) for c in clist if c["requirer"] is not _ROOT_SENTINEL})
        resolved_entries.append({
            "kind": kind,
            "source_id": sid,
            "dir": d,
            "name": name,
            "commit": oid,
            "version": _semver_to_str(sv),
            "mode": eff_mode,
            "requirers": reqs,
        })
    resolved_entries.sort(key=lambda e: (e["kind"].encode("utf-8"), e["source_id"].encode("utf-8"), e["dir"].encode("utf-8"), e["name"].encode("utf-8")))
    return _ok({"entries": resolved_entries})


def _norm_cmd(name: str, platform: str) -> str:
    low = name.translate(_ASCII_LOWER_TABLE)
    if platform == "windows":
        for suf in WINDOWS_EXEC_SUFFIXES:
            if low.endswith(suf):
                return low[:-len(suf)]
    return low


def run_ownership_and_commands(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    op = inp.get("op")
    if not _check_strict_bools(inp, _OWNERSHIP_BOOL_KEYS.get(op, ()) if isinstance(op, str) else ()):
        return _refuse("WIRE_MEMBER")
    if op == "marker_check":
        raw_owned = inp.get("owned_paths", [])
        if not isinstance(raw_owned, list):
            return _refuse("TREE_UNSAFE")
        owned: set[str] = set()
        owned_seen_folded: set[tuple[int, str]] = set()
        owned_dir_prefix_raw_by_fold: dict[tuple[int, str], str] = {}
        owned_file_keys_fold: set[tuple[int, str]] = set()
        for op_path in raw_owned:
            if not isinstance(op_path, str) or _u151_nfc(op_path) != op_path:
                return _refuse("TREE_UNSAFE")
            perr = _validate_rel_path_segments(op_path)
            if perr:
                return _refuse(perr)
            if op_path in owned:
                return _refuse("TREE_UNSAFE")
            fkeys = _path_fold_keys(op_path)
            if any(k in owned_seen_folded for k in fkeys) or any(k in owned_dir_prefix_raw_by_fold for k in fkeys):
                return _refuse("TREE_UNSAFE")
            owned.add(op_path)
            owned_seen_folded.update(fkeys)
            owned_file_keys_fold.update(fkeys)
            osegs = op_path.split("/")
            for depth_i in range(1, len(osegs)):
                pref = "/".join(osegs[:depth_i])
                for pk in _path_fold_keys(pref):
                    prev_fold = owned_dir_prefix_raw_by_fold.get(pk)
                    if pk in owned_file_keys_fold or (prev_fold is not None and prev_fold != pref):
                        return _refuse("TREE_UNSAFE")
                    owned_dir_prefix_raw_by_fold[pk] = pref

        actual = inp.get("actual_entries", [])
        if not isinstance(actual, list):
            return _refuse("TREE_UNSAFE")
        actual_seen_folded: set[tuple[int, str]] = set()
        actual_dir_prefix_raw_by_fold: dict[tuple[int, str], str] = {}
        actual_file_keys_fold: set[tuple[int, str]] = set()
        for item in actual:
            if not isinstance(item, dict):
                return _refuse("TREE_UNSAFE")
            p = item.get("path")
            kind = item.get("kind", "file")
            nlink = item.get("nlink", 1)
            # Reject kind != "file" and nlink != 1 unconditionally for EVERY entry (owned or unowned)
            if kind != "file" or type(nlink) is not int or nlink != 1:
                return _refuse("TREE_UNSAFE")
            if not isinstance(p, str) or _u151_nfc(p) != p:
                return _refuse("TREE_UNSAFE")
            segs = p.split("/")
            name = segs[-1]
            if any(_is_ignorable_os_file(ctx, seg, case_insensitive=True) for seg in segs[:-1]):
                return _refuse("TREE_UNSAFE")
            is_ig = _is_ignorable_os_file(ctx, name, case_insensitive=True)
            perr = _validate_rel_path_segments(p, allow_icon_cr_leaf=is_ig)
            if perr:
                return _refuse(perr)
            fkeys = _path_fold_keys(p)
            if any(k in actual_seen_folded for k in fkeys) or any(k in actual_dir_prefix_raw_by_fold for k in fkeys):
                return _refuse("TREE_UNSAFE")
            actual_seen_folded.update(fkeys)
            actual_file_keys_fold.update(fkeys)
            for depth_i in range(1, len(segs)):
                pref = "/".join(segs[:depth_i])
                for pk in _path_fold_keys(pref):
                    prev_fold = actual_dir_prefix_raw_by_fold.get(pk)
                    if pk in actual_file_keys_fold or (prev_fold is not None and prev_fold != pref):
                        return _refuse("TREE_UNSAFE")
                    actual_dir_prefix_raw_by_fold[pk] = pref
            if p not in owned:
                # Cross-check unowned/ignorable entries against owned paths for casefold/prefix collisions
                if any(k in owned_seen_folded for k in fkeys) or any(k in owned_dir_prefix_raw_by_fold for k in fkeys):
                    return _refuse("TREE_UNSAFE")
                for depth_i in range(1, len(segs)):
                    pref = "/".join(segs[:depth_i])
                    for pk in _path_fold_keys(pref):
                        prev_owned = owned_dir_prefix_raw_by_fold.get(pk)
                        if pk in owned_file_keys_fold or (prev_owned is not None and prev_owned != pref):
                            return _refuse("TREE_UNSAFE")
                if is_ig:
                    continue
                return _refuse("OWNERSHIP_CONFLICT")
        return _ok({"verified_count": len(owned)})

    if op == "entry_ownership":
        if inp.get("duplicate_key_in_coowned_file"):
            return _refuse("OWNERSHIP_CONFLICT")
        def _k(x: Any) -> Any:
            return tuple(x) if isinstance(x, list) else x
        owned_keys = {_k(k) for k in inp.get("owned_keys", [])}
        existing_keys = {_k(k) for k in inp.get("existing_keys", [])}
        target_key = _k(inp["write_key"])
        if target_key in existing_keys and target_key not in owned_keys:
            return _refuse("OWNERSHIP_CONFLICT")
        if inp.get("syntax_unpreservable"):
            return _refuse("OWNERSHIP_CONFLICT")
        return _ok({"entry_admitted": inp["write_key"]})

    if op == "command_check":
        platform = inp.get("platform", "darwin")
        if platform not in ("linux", "darwin", "windows"):
            return _refuse("WIRE_MEMBER")
        locked_inv = inp.get("locked_inventory")
        lipp = inp.get("locked_inventory_pin_present", False)
        if lipp and locked_inv is None:
            return _refuse("PROTECTED_INVENTORY_UNAVAILABLE")
        cur_inv = inp.get("current_inventory", [])
        if not isinstance(cur_inv, list) or any(not isinstance(x, str) for x in cur_inv):
            return _refuse("WIRE_MEMBER")
        if locked_inv is not None and (
            not isinstance(locked_inv, list) or any(not isinstance(x, str) for x in locked_inv)
        ):
            return _refuse("WIRE_MEMBER")
        protected = {_norm_cmd(x, platform) for x in cur_inv}
        if locked_inv is not None:
            protected |= {_norm_cmd(x, platform) for x in locked_inv}
        exports = inp.get("exports", [])
        if not isinstance(exports, list):
            return _refuse("WIRE_MEMBER")
        seen_owners: dict[str, str] = {}
        for exp in exports:
            if not isinstance(exp, dict):
                return _refuse("WIRE_MEMBER")
            raw_cmd = exp.get("command")
            pkg = exp.get("owner")
            if not isinstance(raw_cmd, str) or not isinstance(pkg, str) or not raw_cmd or not pkg:
                return _refuse("WIRE_MEMBER")
            cmd = _norm_cmd(raw_cmd, platform)
            if platform == "windows" and "." in raw_cmd:
                return _refuse("PROTECTED_CMD_COLLISION")
            if platform != "windows" and any(_ascii_lower(raw_cmd).endswith(suf) for suf in WINDOWS_EXEC_SUFFIXES):
                return _refuse("PROTECTED_CMD_COLLISION")
            if cmd in protected or any(cmd.startswith(pref) for pref in MANAGER_NAMESPACE_PREFIXES):
                return _refuse("PROTECTED_CMD_COLLISION")
            if cmd in seen_owners:
                return _refuse("PROTECTED_CMD_COLLISION")
            if (
                not _SAFE_NAME_STRICT_RE.match(raw_cmd)
                or ".." in raw_cmd
                or raw_cmd.split(".", 1)[0].lower() in WINDOWS_RESERVED_DEVICES
            ):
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
    def _retain() -> dict[str, Any]:
        return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "retain_journal"})

    # ST-C1-F2: Enforce strict type(x) is bool across ALL boolean inputs (defeating bool("false") == True)
    _TOP_BOOL_KEYS = (
        "holder_alive",
        "parent_dir_file_id_matches",
        "no_follow_ok",
        "is_dir",
        "target_present",
        "file_id_matches",
        "worktree_admin_present",
        "created_by_core",
        "branch_at_base_commit",
        "branch_checked_out_elsewhere",
        "rekeyed_to_file_id",
        "lock_reason_matches",
        "branch_matches",
        "branch_is_symbolic_ref",
        "session_ref_is_symbolic_ref",
        "staging_file_id_matches",
        "sealed_before_verify",
        "l3_digest_matches",
        "generation_manifest_matches",
        "all_files_and_binaries_match",
        "create_new",
        "preimage_matches",
        "target_equals_staging",
        "staging_present",
    )
    _STEP_BOOL_KEYS = (
        "parent_dir_file_id_matches",
        "no_follow_ok",
        "is_dir",
        "committed",
        "target_present",
        "file_id_matches",
        "staging_file_id_matches",
        "staging_intact",
        "preimage_matches",
        "target_equals_staging",
        "sealed_before_verify",
        "generation_manifest_matches",
        "all_files_and_binaries_match",
    )
    for bk in _TOP_BOOL_KEYS:
        if bk in inp and type(inp[bk]) is not bool:
            return _refuse("WIRE_MEMBER")

    def _nlink_ok(obj: dict[str, Any], *, default_is_dir: bool = False) -> bool:
        nlink_val = obj.get("nlink", 1)
        if type(nlink_val) is not int:
            return False
        is_dir = obj.get("is_dir", default_is_dir)
        if type(is_dir) is not bool:
            return False
        return nlink_val >= 1 if is_dir else nlink_val == 1

    # Holder-liveness guard FIRST (SPEC-03 §4.8): never mutate or delete a journal while its holder is alive!
    holder_alive = inp.get("holder_alive", False)
    if holder_alive:
        return _retain()

    parent_ok = inp.get("parent_dir_file_id_matches", True)
    if not parent_ok:
        return _retain()

    canonical_step_ops = ("replace", "create", "delete_file", "delete_tree", "publish_dir")
    canonical_phases = ("prepared", "staging_written", "preimage_verified", "committing", "committed", "cleaned")

    # worktree_create crash recovery (SPEC-03 §4.4, §4.8, D7-HIGH-09, ST-C1):
    # Dispatched BEFORE generic len(steps) > 1 so multi-step worktree_create ALWAYS executes full 3-step git rollback!
    if inp.get("operation") == "worktree_create":
        wt_phase = inp.get("phase", "preimage_verified")
        if wt_phase not in canonical_phases:
            return _refuse("WIRE_MEMBER")
        if "steps" in inp:
            wt_steps = inp["steps"]
            if not isinstance(wt_steps, list) or not (1 <= len(wt_steps) <= 256):
                return _refuse("WIRE_MEMBER")
            if any(not isinstance(s, dict) or s.get("op") not in canonical_step_ops for s in wt_steps):
                return _refuse("WIRE_MEMBER")
            for s in wt_steps:
                for sbk in _STEP_BOOL_KEYS:
                    if sbk in s and type(s[sbk]) is not bool:
                        return _refuse("WIRE_MEMBER")
            wt_lin: int | None = None
            if len(wt_steps) > 1:
                wt_lin = inp.get("linearization_step_index")
                if type(wt_lin) is not int or not (0 <= wt_lin < len(wt_steps)) or wt_lin > 255:
                    return _refuse("WIRE_MEMBER")
            if wt_phase in ("prepared", "staging_written"):
                if any(s.get("committed", False) is True for s in wt_steps):
                    return _retain()
            elif wt_phase == "committed":
                if any(s.get("committed", False) is not True for s in wt_steps):
                    return _retain()
            elif wt_phase in ("preimage_verified", "committing"):
                seen_uncomm = False
                wt_comm_cnt = 0
                for s in wt_steps:
                    if s.get("committed", False) is True:
                        if seen_uncomm:
                            return _retain()
                        wt_comm_cnt += 1
                    else:
                        seen_uncomm = True
                # Never destructively roll back when steps have partially committed or crossed linearization_step_index
                if wt_comm_cnt > 0:
                    return _retain()
            for s_idx, s in enumerate(wt_steps):
                sop = s["op"]
                if s.get("parent_dir_file_id_matches", True) is not True or s.get("no_follow_ok", True) is not True:
                    return _retain()
                if s.get("target_present", False) is True and s.get("file_id_matches", False) is not True:
                    return _retain()
                step_is_dir = sop in ("delete_tree", "publish_dir") or (s_idx == 0 and sop == "create")
                if not _nlink_ok(s, default_is_dir=step_is_dir):
                    return _retain()
                if (
                    wt_phase in ("staging_written", "preimage_verified", "committing")
                    and sop == "replace"
                    and s.get("staging_file_id_matches", True) is not True
                ):
                    return _retain()
                if (
                    wt_phase == "committed"
                    and sop not in ("delete_file", "delete_tree")
                    and s.get("staging_file_id_matches", True) is not True
                ):
                    return _retain()
        if inp.get("no_follow_ok", True) is not True:
            return _retain()
        wt_target_present = inp.get("target_present", False)
        # ST-C1-F2: Fail-closed file_id_matches default (False); in ANY phase, target_present && file_id_matches != True MUST retain journal!
        wt_file_id_matches = inp.get("file_id_matches", False)
        if wt_target_present and wt_file_id_matches is not True:
            return _retain()
        if wt_target_present and not _nlink_ok(inp, default_is_dir=True):
            return _retain()
        if wt_phase == "cleaned":
            return _ok({"journal_retained": False, "action": "clean_noop"})
        if wt_phase == "committed":
            if (
                not wt_target_present
                or wt_file_id_matches is not True
                or inp.get("staging_file_id_matches", True) is not True
            ):
                return _retain()
            return _ok({"journal_retained": False, "action": "clean_committed"})
        wt_admin_present = inp.get("worktree_admin_present", wt_target_present)
        created_by_core = inp.get("created_by_core", False)
        branch_at_base = inp.get("branch_at_base_commit", False)
        branch_elsewhere = inp.get("branch_checked_out_elsewhere", False)
        rekeyed = inp.get("rekeyed_to_file_id", False)
        lock_reason_ok = inp.get("lock_reason_matches", False)
        branch_ok = inp.get("branch_matches", False)
        branch_is_symref = inp.get("branch_is_symbolic_ref", False)
        session_ref_is_symref = inp.get("session_ref_is_symbolic_ref", False)
        wt_present_or_admin = wt_target_present or wt_admin_present
        # ST-C1-F2: Require porcelain lock_reason & branch confirmation before unlock_before_remove=True
        if wt_present_or_admin and (lock_reason_ok is not True or branch_ok is not True):
            return _retain()
        should_delete_branch = (
            wt_present_or_admin
            and wt_phase != "prepared"
            and created_by_core
            and branch_at_base
            and not branch_elsewhere
        )
        # ST-C1-F1: Refuse symbolic-ref targets before update-ref --no-deref -d
        if (should_delete_branch and branch_is_symref) or session_ref_is_symref:
            return _retain()
        return _ok({
            "journal_retained": False,
            "action": "rollback_staging",
            "unlock_before_remove": wt_present_or_admin,
            "delete_branch": should_delete_branch,
            "delete_session_ref": True,
            "clear_claim_kind": "file_id" if rekeyed else "parent_leaf",
        })

    # Multi-step journal linearization_step_index roll-forward / rollback (SPEC-03 §4.8) — dispatched BEFORE single-step CP-8/9/10!
    if isinstance(inp.get("steps"), list) and len(inp["steps"]) > 1:
        ms_phase = inp.get("phase", "preimage_verified")
        if ms_phase not in canonical_phases:
            return _refuse("WIRE_MEMBER")
        steps = inp["steps"]
        if not (2 <= len(steps) <= 256):
            return _refuse("WIRE_MEMBER")
        lin_idx = inp.get("linearization_step_index")
        if type(lin_idx) is not int or not (0 <= lin_idx < len(steps)) or lin_idx > 255:
            return _refuse("WIRE_MEMBER")
        if any(not isinstance(s, dict) or s.get("op") not in canonical_step_ops for s in steps):
            return _refuse("WIRE_MEMBER")
        for s in steps:
            for sbk in _STEP_BOOL_KEYS:
                if sbk in s and type(s[sbk]) is not bool:
                    return _refuse("WIRE_MEMBER")
        if ms_phase == "cleaned":
            if any(not s.get("parent_dir_file_id_matches", True) or not s.get("no_follow_ok", True) for s in steps):
                return _retain()
            return _ok({"journal_retained": False, "action": "clean_noop"})

        if ms_phase in ("prepared", "staging_written"):
            if any(s.get("committed") for s in steps):
                return _retain()
            for s in steps:
                sop = s["op"]
                is_del = sop in ("delete_file", "delete_tree")
                if (
                    not s.get("parent_dir_file_id_matches", True)
                    or not s.get("no_follow_ok", True)
                    or not _nlink_ok(s, default_is_dir=(sop in ("delete_tree", "publish_dir")))
                ):
                    return _retain()
                if is_del:
                    if s.get("target_present", True) and not s.get("file_id_matches", True):
                        return _retain()
                else:
                    if ms_phase == "staging_written" and not s.get("staging_file_id_matches", True):
                        return _retain()
                    if sop == "create":
                        if s.get("target_present", False) or not s.get("staging_intact", True):
                            return _retain()
                    else:
                        if not s.get("preimage_matches", True) or not s.get("staging_intact", True):
                            return _retain()
            return _ok({"journal_retained": False, "action": "rollback_all_staging"})

        if ms_phase == "committed":
            for s in steps:
                sop = s["op"]
                if (
                    not s.get("committed")
                    or not s.get("parent_dir_file_id_matches", True)
                    or not s.get("no_follow_ok", True)
                    or not _nlink_ok(s, default_is_dir=(sop in ("delete_tree", "publish_dir")))
                ):
                    return _retain()
                if sop in ("delete_file", "delete_tree"):
                    if s.get("target_present", False):
                        return _retain()
                elif (
                    not s.get("target_present", True)
                    or not s.get("staging_file_id_matches", True)
                    or not s.get("target_equals_staging", True)
                ):
                    return _retain()
            return _ok({"journal_retained": False, "action": "clean_committed"})

        # ms_phase in ("preimage_verified", "committing"): committed steps MUST form a contiguous prefix [0..k-1]
        seen_uncommitted = False
        for s in steps:
            if s.get("committed"):
                if seen_uncommitted:
                    return _retain()
            else:
                seen_uncommitted = True
        committed_count = sum(1 for s in steps if s.get("committed"))
        if committed_count == 0:
            for s in steps:
                sop = s["op"]
                is_del = sop in ("delete_file", "delete_tree")
                if (
                    not s.get("parent_dir_file_id_matches", True)
                    or not s.get("no_follow_ok", True)
                    or not _nlink_ok(s, default_is_dir=(sop in ("delete_tree", "publish_dir")))
                ):
                    return _retain()
                if is_del:
                    if s.get("target_present", True) and not s.get("file_id_matches", True):
                        return _retain()
                else:
                    if not s.get("staging_file_id_matches", True):
                        return _retain()
                    if sop == "create":
                        if s.get("target_present", False) or not s.get("staging_intact", True):
                            return _retain()
                    else:
                        if not s.get("preimage_matches", True) or not s.get("staging_intact", True):
                            return _retain()
            return _ok({"journal_retained": False, "action": "rollback_all_staging"})
        # Never roll forward destructive steps if linearization_step_index itself is NOT yet committed (0 < k <= lin_idx)
        if committed_count <= lin_idx:
            return _retain()
        # Post-linearization (k > lin_idx): validate committed prefix AND every remaining uncommitted step
        for s in steps:
            sop = s["op"]
            if (
                not s.get("parent_dir_file_id_matches", True)
                or not s.get("no_follow_ok", True)
                or not _nlink_ok(s, default_is_dir=(sop in ("delete_tree", "publish_dir")))
            ):
                return _retain()
            if s.get("committed"):
                if sop in ("delete_file", "delete_tree"):
                    if s.get("target_present", False):
                        return _retain()
                elif (
                    not s.get("target_present", True)
                    or not s.get("staging_file_id_matches", True)
                    or not s.get("target_equals_staging", True)
                ):
                    return _retain()
            else:
                if sop in ("delete_file", "delete_tree"):
                    if s.get("target_present", True) and not s.get("file_id_matches", True):
                        return _retain()
                elif sop == "create":
                    if (
                        s.get("target_present", False)
                        or not s.get("staging_intact", True)
                        or not s.get("staging_file_id_matches", True)
                    ):
                        return _retain()
                elif sop == "publish_dir":
                    if (
                        not s.get("staging_file_id_matches", True)
                        or not s.get("sealed_before_verify", False)
                        or not s.get("generation_manifest_matches", False)
                        or not s.get("all_files_and_binaries_match", False)
                    ):
                        return _retain()
                elif (
                    not s.get("preimage_matches", True)
                    or not s.get("staging_intact", True)
                    or not s.get("staging_file_id_matches", True)
                ):
                    return _retain()
        if committed_count == len(steps):
            return _ok({"journal_retained": False, "action": "finalize_committed"})
        return _ok({"journal_retained": False, "action": "roll_forward_remaining_steps"})

    # CP-8: store_publish with mandatory parent_dir_file_id, staging_file_id, target_present, sealed_before_verify, O_NOFOLLOW, and nlink guards
    if inp.get("operation") == "store_publish":
        if "phase" in inp and inp["phase"] not in canonical_phases:
            return _refuse("WIRE_MEMBER")
        sp = inp.get("store_publish_phase")
        if sp == "staged_sealed":
            if (
                not inp.get("staging_file_id_matches", True)
                or not inp.get("no_follow_ok", True)
                or not _nlink_ok(inp)
            ):
                return _retain()
            return _ok({"journal_retained": False, "action": "clean_staging"})
        if sp == "thawed_for_rename":
            if inp.get("target_present", False):
                if (
                    not inp.get("staging_file_id_matches", True)
                    or not inp.get("no_follow_ok", True)
                    or not _nlink_ok(inp)
                    or not inp.get("sealed_before_verify", False)
                ):
                    return _retain()
                if inp.get("l3_digest_matches"):
                    return _ok({"journal_retained": False, "action": "reseal_before_l3_and_clean"})
                return _refuse("STORE_INTEGRITY_FAILED", outputs={"journal_retained": False, "action": "quarantine"})
            if (
                not inp.get("staging_file_id_matches", True)
                or not inp.get("no_follow_ok", True)
                or not _nlink_ok(inp)
            ):
                return _retain()
            return _ok({"journal_retained": False, "action": "clean_staging"})
        if sp == "renamed_unsealed":
            if (
                not inp.get("target_present", False)
                or not inp.get("staging_file_id_matches", True)
                or not inp.get("no_follow_ok", True)
                or not _nlink_ok(inp)
                or not inp.get("sealed_before_verify", False)
            ):
                return _retain()
            if inp.get("l3_digest_matches"):
                return _ok({"journal_retained": False, "action": "reseal_before_l3_and_clean"})
            return _refuse("STORE_INTEGRITY_FAILED", outputs={"journal_retained": False, "action": "quarantine"})
        if sp == "sealed":
            if (
                not inp.get("target_present", False)
                or not inp.get("staging_file_id_matches", True)
                or not inp.get("no_follow_ok", True)
                or not _nlink_ok(inp)
            ):
                return _retain()
            return _ok({"journal_retained": False, "action": "clean_committed"})
        return _refuse("WIRE_MEMBER")

    # CP-9: store_gc / delete_file / delete_tree (phase enum validated FIRST, then no_follow_ok even when target_present=False!)
    if inp.get("operation") == "store_gc" or inp.get("step_op") in ("delete_file", "delete_tree"):
        cp9_phase = inp.get("phase", "preimage_verified")
        if cp9_phase not in canonical_phases:
            return _refuse("WIRE_MEMBER")
        if not inp.get("no_follow_ok", True):
            return _retain()
        if cp9_phase == "cleaned":
            return _ok({"journal_retained": False, "action": "clean_noop"})
        if cp9_phase == "committed":
            if inp.get("target_present", False):
                return _retain()
            return _ok({"journal_retained": False, "action": "clean_committed"})
        if cp9_phase not in ("preimage_verified", "committing"):
            return _retain()
        if not inp.get("target_present", False):
            return _ok({"journal_retained": False, "action": "finalize_committed"})
        if (
            not inp.get("file_id_matches", True)
            or not _nlink_ok(inp, default_is_dir=(inp.get("step_op") == "delete_tree"))
        ):
            return _retain()
        return _ok({"journal_retained": False, "action": "complete_delete_and_clean"})

    # CP-10: generation_publish / publish_dir (phase enum validated FIRST; default_is_dir=True; fail-closed sealed_before_verify/manifest/files=False)
    if inp.get("operation") == "generation_publish" or inp.get("step_op") == "publish_dir":
        cp10_phase = inp.get("phase", "preimage_verified")
        if cp10_phase not in canonical_phases:
            return _refuse("WIRE_MEMBER")
        if cp10_phase == "cleaned":
            if not inp.get("no_follow_ok", True):
                return _retain()
            return _ok({"journal_retained": False, "action": "clean_noop"})
        if cp10_phase == "committed":
            if (
                not inp.get("target_present", False)
                or not inp.get("staging_file_id_matches", True)
                or not inp.get("no_follow_ok", True)
                or not _nlink_ok(inp, default_is_dir=True)
            ):
                return _retain()
            return _ok({"journal_retained": False, "action": "clean_committed"})
        if cp10_phase not in ("preimage_verified", "committing"):
            return _retain()
        if inp.get("target_present", False):
            if (
                not inp.get("staging_file_id_matches", True)
                or not inp.get("no_follow_ok", True)
                or not _nlink_ok(inp, default_is_dir=True)
                or not inp.get("sealed_before_verify", False)
                or not inp.get("generation_manifest_matches", False)
                or not inp.get("all_files_and_binaries_match", False)
            ):
                return _retain()
            return _ok({"journal_retained": False, "action": "reseal_generation_and_clean"})
        if (
            inp.get("staging_file_id_matches", True)
            and inp.get("no_follow_ok", True)
            and _nlink_ok(inp, default_is_dir=True)
        ):
            return _ok({"journal_retained": False, "action": "rollback_staging"})
        return _retain()

    phase = inp.get("phase")
    if phase not in canonical_phases:
        return _refuse("WIRE_MEMBER")
    if phase == "cleaned":
        if not inp.get("no_follow_ok", True):
            return _retain()
        return _ok({"journal_retained": False, "action": "clean_noop"})
    if "target_present" not in inp or type(inp["target_present"]) is not bool:
        return _refuse("WIRE_MEMBER")
    create_new = inp.get("create_new", False)
    target_present = inp["target_present"]
    file_id_matches = inp.get("file_id_matches", True)
    staging_file_id_matches = inp.get("staging_file_id_matches", True)
    preimage_matches = inp.get("preimage_matches", True)
    target_equals_staging = inp.get("target_equals_staging", False)
    no_follow_ok = inp.get("no_follow_ok", True)
    nlink = inp.get("nlink", 1)
    is_dir = inp.get("is_dir", False)
    staging_present = inp.get("staging_present", False)

    if not no_follow_ok:
        return _retain()

    # POSIX link()+unlink() create-new crash window (SPEC-03 §4.8): nlink == 2 while staging link still exists -> safely unlink staging & finalize
    if (
        create_new
        and phase in ("preimage_verified", "committing")
        and target_present
        and staging_present
        and target_equals_staging
        and staging_file_id_matches
        and not is_dir
        and type(nlink) is int
        and nlink == 2
    ):
        return _ok({"journal_retained": False, "action": "finalize_committed"})

    if not _nlink_ok(inp):
        return _retain()

    # CP-6: committed journal evaluated FIRST (works identically for overwrite AND create_new!)
    if phase == "committed":
        if not target_present or not staging_file_id_matches:
            return _retain()
        return _ok({"journal_retained": False, "action": "clean_committed"})

    # CRIT-06: CP-5 post-rename target has staging_file_id (NOT old target_file_id!), AND create-new expects absent target pre-rename!
    if phase in ("preimage_verified", "committing") and target_present and target_equals_staging:
        if staging_file_id_matches:
            return _ok({"journal_retained": False, "action": "finalize_committed"})
        return _retain()

    if create_new:
        if target_present:
            return _retain()
    else:
        if not target_present or not file_id_matches:
            return _retain()

    if phase == "prepared":
        if not create_new and not preimage_matches:
            return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "operator_inspect"})
        if staging_present:
            # CP-2: staging_file_id is NOT yet recorded in phase == "prepared" (SPEC-03 §4.4)
            return _ok({"journal_retained": False, "action": "clean_staging"})
        return _ok({"journal_retained": False, "action": "clean_noop"})
    if phase == "staging_written":
        if not staging_file_id_matches:
            return _retain()
        if create_new or preimage_matches:
            return _ok({"journal_retained": False, "action": "rollback_staging"})
        return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "operator_inspect"})
    if phase in ("preimage_verified", "committing"):
        if not staging_file_id_matches:
            return _retain()
        if create_new or preimage_matches:
            return _ok({"journal_retained": False, "action": "rollback_staging"})
        return _refuse("LOCK_INTEGRITY_FAILED", outputs={"journal_retained": True, "action": "operator_inspect"})
    return _refuse("WIRE_MEMBER")


def _get_refusal_codes(ctx: SpecContext) -> frozenset[str]:
    cached = getattr(ctx, "_refusal_codes_cache", None)
    if cached is not None:
        return cached
    doc = load_json(ctx.root / "registry" / "refusal-codes.json")
    codes = frozenset(
        c["code"]
        for c in doc.get("codes", [])
        if isinstance(c, dict) and isinstance(c.get("code"), str)
    )
    setattr(ctx, "_refusal_codes_cache", codes)
    return codes


def _get_warning_codes(ctx: SpecContext) -> set[str]:
    codes: set[str] | None = getattr(ctx, "_warning_codes_cache", None)
    if codes is None:
        raw = load_json(ctx.root / "registry" / "refusal-codes.json").get("warning_codes", [])
        codes = {e["code"] for e in raw if isinstance(e, dict) and isinstance(e.get("code"), str)}
        setattr(ctx, "_warning_codes_cache", codes)
    return codes


def run_verdict_compose(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Compose Observation + Admission + Mandatory Obligations (SPEC-01 CR-WIRE-008, D6-CRIT-06, D7-CRIT-01, W1.4 CT-H7)."""
    checks = inp.get("checks", [])
    if not isinstance(checks, list):
        return _refuse("WIRE_MEMBER")
    raw_ro = inp.get("read_only", False)
    raw_cf = inp.get("simulate_close_commit_failure", False)
    raw_top_cf = inp.get("commit_failed", False)
    if not isinstance(raw_ro, bool) or not isinstance(raw_cf, bool) or not isinstance(raw_top_cf, bool):
        return _refuse("WIRE_MEMBER")
    read_only = raw_ro
    commit_fails = raw_cf or raw_top_cf
    valid_codes = _get_refusal_codes(ctx)

    valid_verdicts = ("admit", "refuse", "close", "pending_close")
    valid_observations = ("present", "absent", "unavailable")
    close_obligations: list[dict[str, Any]] = []
    pending_obligations: list[dict[str, Any]] = []
    first_close_code: str | None = None
    first_pending_code: str | None = None
    first_refuse_code: str | None = None

    for ch in checks:
        if not isinstance(ch, dict):
            return _refuse("WIRE_MEMBER")
        if "observation" in ch:
            if ch["observation"] not in valid_observations:
                return _refuse("WIRE_MEMBER")
        if "commit_failed" in ch and not isinstance(ch["commit_failed"], bool):
            return _refuse("WIRE_MEMBER")
        v = ch.get("verdict")
        if v not in valid_verdicts:
            return _refuse("WIRE_MEMBER")
        code = ch.get("refusal_code")
        if v in ("refuse", "close", "pending_close"):
            if not isinstance(code, str) or code not in valid_codes:
                return _refuse("WIRE_MEMBER")
            # Closing-code parity (W1.4 CT-H7): closing codes MUST NOT downgrade to refuse,
            # and non-closing codes MUST NOT emit close/pending_close!
            if v == "refuse" and code in CLOSING_REFUSAL_CODES:
                return _refuse("WIRE_MEMBER")
            if v in ("close", "pending_close") and code not in CLOSING_REFUSAL_CODES:
                return _refuse("WIRE_MEMBER")
        if ch.get("observation") == "unavailable" and v == "admit":
            if code is not None:
                if not isinstance(code, str) or code not in valid_codes or code in CLOSING_REFUSAL_CODES:
                    return _refuse("WIRE_MEMBER")
                eff_code = code
            else:
                eff_code = "TRUST_VERIFICATION_UNAVAILABLE"
            if first_refuse_code is None:
                first_refuse_code = eff_code
            continue
        if v == "admit" and code is not None:
            return _refuse("WIRE_MEMBER")
        if v == "close":
            if first_close_code is None:
                first_close_code = code
            if read_only:
                st = "pending_readonly"
            elif commit_fails or ch.get("commit_failed", False):
                st = "commit_failed"
            else:
                st = "committed"
            close_obligations.append({
                "kind": "durable_close",
                "scope": ch.get("scope", "artifact"),
                "refusal_code": code,
                "status": st,
            })
        elif v == "pending_close":
            if first_pending_code is None:
                first_pending_code = code
            st = "pending_readonly" if read_only else "pending_close"
            pending_obligations.append({
                "kind": "durable_close",
                "scope": ch.get("scope", "artifact"),
                "refusal_code": code,
                "status": st,
            })
        elif v == "refuse" and first_refuse_code is None:
            first_refuse_code = code

    total_obligations = len(close_obligations) + len(pending_obligations)
    if close_obligations:
        # HIGH-07: If ANY durable_close obligation failed to commit, NEVER return verdict="close" — refuse OUTCOME_UNKNOWN (exit 6)!
        any_commit_failed = any(o["status"] == "commit_failed" for o in close_obligations)
        if any_commit_failed and not read_only:
            return _refuse(
                "OUTCOME_UNKNOWN",
                verdict="refuse",
                outputs={
                    "obligations_count": total_obligations,
                    "obligation_status": "commit_failed",
                    "secondary_refusal_code": first_close_code or first_pending_code or first_refuse_code,
                    "exit_code": 6,
                },
            )
        verdict = "pending_close" if read_only else "close"
        return _refuse(
            first_close_code or first_refuse_code or "TRUST_REVOKED_PERMANENT",
            verdict=verdict,
            outputs={
                "obligations_count": total_obligations,
                "obligation_status": close_obligations[0]["status"],
                "secondary_refusal_code": first_refuse_code,
            },
        )
    if pending_obligations:
        # D6-CRIT-06: close > pending_close > refuse > admit; NEVER fall through to admit!
        return _refuse(
            first_pending_code or first_refuse_code or "TRUST_REVOKED_PERMANENT",
            verdict="pending_close",
            outputs={
                "obligations_count": total_obligations,
                "obligation_status": "pending_readonly" if read_only else "pending_close",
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
    op = inp.get("op")
    if not _check_strict_bools(inp, _POLICY_EVAL_BOOL_KEYS.get(op, ()) if isinstance(op, str) else ()):
        return _refuse("WIRE_MEMBER")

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
        if not isinstance(posture, str) or posture not in ("standard", "hardened"):
            return _refuse("CONFIG_KNOB_UNKNOWN")
        raw_mapping = inp.get("permissions_mapping", "qualified")
        if not isinstance(raw_mapping, str) or raw_mapping not in ("native", "qualified"):
            return _refuse("CONFIG_KNOB_UNKNOWN")
        launch_class = inp.get("launch_class", "interactive")
        if not isinstance(launch_class, str) or launch_class not in ("interactive", "headless", "hosted"):
            return _refuse("CONFIG_KNOB_UNKNOWN")
        net_route = inp.get("network_route", "gateway" if posture == "hardened" else "direct")
        if not isinstance(net_route, str) or net_route not in ("direct", "proxy", "gateway"):
            return _refuse("CONFIG_KNOB_UNKNOWN")
        net_policy = inp.get("network_policy", "strict")
        if not isinstance(net_policy, str) or net_policy not in ("optimistic", "strict"):
            return _refuse("CONFIG_KNOB_UNKNOWN")
        if posture == "hardened" and inp.get("allowed_endpoints") == []:
            return _refuse("ARTIFACT_POLICY_DENIED")

        # CRIT-04: Monotone narrowing against System Policy applies UNCONDITIONALLY regardless of locks[]!
        # D13-02 (§5 Rule 4): Resolve monotone permissions.level (bypass < sandboxed_bypass < prompt) across
        # system -> machine -> profile -> project -> cli STRICTLY BEFORE runtime sandboxed_bypass checks!
        perm_rank = {"bypass": 0, "sandboxed_bypass": 1, "prompt": 2}
        sys_perm = inp.get("system_permissions_level")
        locked = inp.get("permissions_locked", False) is True
        mach_perm = inp.get("machine_permissions_level")
        prof_perm = inp.get("profile_permissions_level")
        proj_perm = inp.get("project_permissions_level")
        cli_perm = inp.get("cli_permissions_level")

        for candidate in (sys_perm, mach_perm, prof_perm, proj_perm, cli_perm):
            if candidate is not None and candidate not in perm_rank:
                return _refuse("CONFIG_KNOB_UNKNOWN")

        sys_floor = sys_perm if sys_perm is not None else ("prompt" if posture == "hardened" else None)
        eff_perm = sys_floor or "prompt"
        origin = "system-locked" if (sys_perm and locked) else ("system" if sys_perm else "builtin")
        overridden_layers: list[str] = []

        for layer_name, layer_val in (("machine", mach_perm), ("profile", prof_perm), ("project", proj_perm)):
            if layer_val is None:
                continue
            if sys_floor is not None and perm_rank[layer_val] < perm_rank[sys_floor]:
                overridden_layers.append(layer_name)
            elif locked and sys_floor is not None and layer_val != sys_floor:
                overridden_layers.append(layer_name)
            elif origin != "builtin" and perm_rank[layer_val] < perm_rank[eff_perm]:
                overridden_layers.append(layer_name)
            elif layer_val != eff_perm:
                eff_perm = layer_val
                origin = layer_name
        if cli_perm is not None:
            if (sys_floor is not None and perm_rank[cli_perm] < perm_rank[sys_floor]) or (locked and sys_floor is not None and cli_perm != sys_floor):
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            eff_perm = cli_perm
            origin = "cli"

        # D13-07 Deterministic Refusal Precedence:
        # 1) SLOT_AUTH_MODE_UNSUPPORTED > 2) AUTH_SCOPED_ENV_REFUSED > 3) SANDBOX_REQUIRED_FOR_BYPASS
        slot_mode = inp.get("slot_auth_mode")
        if slot_mode is not None:
            sup_modes = [slot_mode] if inp.get("slot_auth_mode_supported", True) else []
            sm_err, sm_reason = _check_slot_auth_mode_compat(
                slot_mode,
                sup_modes,
                placeholder_oauth_qualified=inp.get("placeholder_oauth_qualified", False),
                uses_vendor_oauth=inp.get("slot_uses_vendor_oauth", False),
            )
            if sm_err is not None:
                return _refuse(sm_err, outputs={"reason": sm_reason})
        # Safe Absence (HIGH-03): sandbox.required_for_bypass applies ONLY when sandbox-runtime-v1 is enabled and activates it!
        enabled_mods = set(inp.get("enabled_modules", ["core"]))
        if (
            eff_perm == "bypass"
            and inp.get("sandbox_required_for_bypass", False)
            and _module_closure_satisfied(ctx, "sandbox-runtime-v1", enabled_mods)
        ):
            return _refuse("SANDBOX_REQUIRED_FOR_BYPASS", outputs={"reason": "tier2_sandbox_inactive"})
        sb_err, sb_reason = _check_sandbox_bypass_gate(
            inp,
            eff_perm=eff_perm,
            tier=inp.get("sandbox_containment_tier"),
            posture=posture,
            default_egress=inp.get("sandbox_default_egress"),
            slot_mode=slot_mode,
            mode_c_active=bool(inp.get("mcp_mode_c_active")),
            mode_c_waived=bool(inp.get("mcp_mode_c_waived")),
            sandbox_enabled=bool(inp.get("sandbox_enabled", True)),
        )
        if sb_err is not None:
            return _refuse(sb_err, outputs={"reason": sb_reason} if sb_reason else None)

        if posture == "hardened" and inp.get("allow_destructive_bypass"):
            return _refuse("POLICY_WIDENING_FORBIDDEN")

        # Two-axis permissions & launch class (G01-C51, D-34)
        mapping = "qualified" if posture == "hardened" else raw_mapping
        if eff_perm == "bypass" and (mapping == "qualified" or launch_class == "hosted"):
            if not inp.get("bypass_qualified", False):
                return _refuse("QUALIFICATION_REQUIRED")

        # Network policy consistency (CR-PLCY-005)
        if inp.get("gateway_locked") and inp.get("cli_network_gateway") is not None and inp["cli_network_gateway"] != inp.get("network_gateway"):
            return _refuse("POLICY_WIDENING_FORBIDDEN")
        sensitive = posture == "hardened" or inp.get("network_sensitive_egress", False)
        if sensitive and net_route == "direct":
            return _refuse("NETWORK_ROUTE_CONFLICT")
        if (posture == "hardened" or sensitive) and net_policy == "optimistic":
            return _refuse("NETWORK_ROUTE_CONFLICT")
        if inp.get("allow_local_models") and not inp.get("system_allow_local_models", not sensitive):
            return _refuse("POLICY_WIDENING_FORBIDDEN")
        if inp.get("allow_destructive_bypass"):
            if (
                eff_perm != "bypass"
                or inp.get("owner", "operator") != "operator"
                or launch_class != "interactive"
                or inp.get("system_allow_destructive_bypass_locked")
            ):
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            if not inp.get("destructive_bypass_qualified"):
                return _refuse("QUALIFICATION_REQUIRED")
        eff_harness = inp.get("cli_harness")
        if eff_harness is None:
            if launch_class != "interactive" or inp.get("owner", "operator") != "operator" or inp.get("no_defaults"):
                return _refuse("CLI_USAGE_ERROR")
            eff_harness = inp.get("project_default_harness") or inp.get("machine_default_harness")

        # Instruction floor (W1.4 CT-H8: fail closed on omitted, empty, or invalid observed_instruction_version!)
        min_ver = inp.get("min_instruction_version")
        obs_ver = inp.get("observed_instruction_version")
        if min_ver is not None:
            if _parse_semver_200(min_ver, allow_build=True) is None:
                return _refuse("CONFIG_KNOB_UNKNOWN")
            cmp_res = _compare_semver_safe(obs_ver, min_ver, allow_build=True)
            if cmp_res is None or cmp_res < 0:
                return _refuse("BOUNDARY_VERSION_BELOW_FLOOR")

        out_sp: dict[str, Any] = {
            "effective_permissions_level": eff_perm,
            "origin": origin,
            "overridden_layers": overridden_layers,
        }
        if eff_harness is not None:
            out_sp["effective_harness"] = eff_harness
        return _ok(out_sp)

    if op == "implicit_bind":
        # G11-C28: shallow, unborn, or home-rooted local Git repo
        repo_edge = inp.get("repo_edge_case")  # "shallow" | "unborn" | "home_rooted" | None
        policy = inp.get("implicit_bind_policy", "degrade-warn")
        if repo_edge and policy == "strict-refuse":
            return _refuse("TRUST_BIND_REQUIRED")
        warnings = ["IMPLICIT_BIND_DEGRADED"] if repo_edge else []
        return _ok({"repo_identity_kind": "directory" if repo_edge else "git", "warnings": warnings})

    if op == "compose_knobs":
        # Evaluate any knob in registry/knobs.json across all 9 monotone operators with strict type/bounds & segment-aware glob validation (SPEC-04 §3.3)
        raw_addr = inp.get("address")
        if not isinstance(raw_addr, list) or len(raw_addr) != 2 or not all(isinstance(x, str) for x in raw_addr):
            return _refuse("CONFIG_KNOB_UNKNOWN")
        addr = (raw_addr[0], raw_addr[1])
        kmeta = ctx.knobs.get(addr)
        if kmeta is None:
            return _refuse("CONFIG_KNOB_UNKNOWN")
        direction = kmeta["monotone_direction"]
        ktype = kmeta["type"]
        h_val = inp.get("higher")
        l_val = inp.get("lower")
        is_cli = inp.get("lower_is_cli", False) is True
        locked = inp.get("locked", False) is True

        def _valid_disposable_glob(p: str) -> bool:
            if not isinstance(p, str) or not (2 <= len(p) <= 128):
                return False
            if "\\" in p or "**" in p or ".." in p or "?" in p or "[" in p or "]" in p or p == "*":
                return False
            if not SAFE_DISPOSABLE_GLOB_RE.match(p):
                return False
            if ".git" in _ascii_lower(p):
                return False
            segs = p.split("/")
            if any(s in ("", ".", "..") for s in segs):
                return False
            return True

        def _valid_knob_val(val: Any) -> bool:
            if ktype == "enum":
                return isinstance(val, str) and val in kmeta["values"]
            if ktype == "integer":
                return type(val) is int and kmeta["min"] <= val <= kmeta["max"]
            if ktype == "boolean":
                return type(val) is bool
            if ktype == "string":
                return isinstance(val, str) and bool(val)
            if ktype == "nullable_string":
                if not isinstance(val, str) or not val:
                    return False
                if direction == "ascending_semver":
                    return _parse_semver_200(val, allow_build=True) is not None
                return True
            if ktype in ("string_set", "nullable_string_set"):
                if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                    return False
                if addr == ("crypto", "allowed_crypto_families"):
                    return bool(val) and len(set(val)) == len(val) and set(val) <= VALID_CRYPTO_FAMILIES
                if addr in (("env", "passthrough_allowlist"), ("env", "integration_allowlist")):
                    return True
                if addr == ("workspace", "disposable_patterns"):
                    return all(_valid_disposable_glob(x) for x in val)
                if addr in (("network", "allowed_model_hosts"), ("network", "internal_no_proxy_suffixes")):
                    return all(_is_valid_psl_host_rule(x) for x in val)
                if addr == ("network", "allowed_gateway_origins"):
                    return all(_is_valid_https_origin(x) for x in val)
                if addr == ("network", "local_file_allowed_roots"):
                    return all(_model_path(x) is not None for x in val)
                if addr == ("network", "allowed_model_fetchers"):
                    return all(_FETCHER_ID.fullmatch(x) for x in val)
                if addr == ("sandbox", "allowed_service_brokers"):
                    return all(_is_valid_safe_name(x) for x in val)
                return all(bool(x) for x in val)
            return False

        # Validate BOTH higher and lower unconditionally when non-None (even if the other is None!)
        if h_val is not None and not _valid_knob_val(h_val):
            return _refuse("CONFIG_KNOB_UNKNOWN")
        if l_val is not None and not _valid_knob_val(l_val):
            return _refuse("CONFIG_KNOB_UNKNOWN")
        # Cross-check env.passthrough_allowlist AND env.integration_allowlist against syntax + all denylist/reserved/proxy/credential registries (EB-H6-F1, NEW-EB-L1)
        if addr == ("env", "passthrough_allowlist"):
            for ev_name in (h_val or []) + (l_val or []):
                env_err = _validate_passthrough_env_name(ctx, ev_name)
                if env_err is not None:
                    return _refuse(env_err)
        elif addr == ("env", "integration_allowlist"):
            for ev_pat in (h_val or []) + (l_val or []):
                env_err = _validate_integration_env_pattern(ctx, ev_pat)
                if env_err is not None:
                    return _refuse(env_err)

        if h_val is None:
            return _ok({"effective": l_val, "overridden": False})
        if l_val is None:
            if ktype == "nullable_string_set" and is_cli and "lower" in inp:
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            return _ok({"effective": h_val, "overridden": False})
        if direction == "ascending":
            if ktype == "enum":
                vals = kmeta["values"]
                weaker = vals.index(l_val) < vals.index(h_val)
            else:
                weaker = l_val < h_val
            if weaker or (locked and l_val != h_val):
                if is_cli:
                    return _refuse("POLICY_WIDENING_FORBIDDEN")
                return _ok({"effective": h_val, "overridden": True})
            return _ok({"effective": l_val, "overridden": False})
        if direction == "descending":
            weaker = l_val > h_val
            if weaker or (locked and l_val != h_val):
                if is_cli:
                    return _refuse("POLICY_WIDENING_FORBIDDEN")
                return _ok({"effective": h_val, "overridden": True})
            return _ok({"effective": l_val, "overridden": False})
        if direction == "true_wins":
            weaker = h_val and not l_val
            if weaker or (locked and l_val != h_val):
                if is_cli:
                    return _refuse("POLICY_WIDENING_FORBIDDEN")
                return _ok({"effective": h_val, "overridden": True})
            return _ok({"effective": h_val or l_val, "overridden": False})
        if direction == "false_wins":
            weaker = (not h_val) and l_val
            if weaker or (locked and l_val != h_val):
                if is_cli:
                    return _refuse("POLICY_WIDENING_FORBIDDEN")
                return _ok({"effective": h_val, "overridden": True})
            return _ok({"effective": h_val and l_val, "overridden": False})
        if direction == "superset_only":
            eff = sorted(set(h_val) | set(l_val))
            weaker = not set(h_val).issubset(set(l_val))
            if is_cli and (weaker or (locked and set(l_val) != set(h_val))):
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            if locked and set(l_val) != set(h_val):
                return _ok({"effective": sorted(set(h_val)), "overridden": True})
            return _ok({"effective": eff, "overridden": weaker})
        if direction == "subset_of_system_patterns":
            def _seg_subsumed(lseg: str, hseg: str) -> bool:
                if lseg == hseg or hseg == "*":
                    return True
                if "*" not in lseg:
                    pat = "^" + ".*".join(re.escape(part) for part in hseg.split("*")) + r"\Z"
                    return bool(re.match(pat, lseg))
                if hseg.count("*") == 1:
                    h_pre, h_suf = hseg.split("*")
                    return (
                        lseg.startswith(h_pre)
                        and lseg.endswith(h_suf)
                        and len(lseg) >= len(h_pre) + len(h_suf)
                    )
                return False

            def _pat_subsumed(lp: str, hp: str) -> bool:
                if addr in (("network", "allowed_model_hosts"), ("network", "internal_no_proxy_suffixes")):
                    return _psl_host_subsumed(lp, hp)
                if addr == ("network", "local_file_allowed_roots"):
                    return _model_path(lp) == _model_path(hp) or _under_model_root(lp, [hp])
                if addr == ("sandbox", "allowed_service_brokers"):
                    return lp == hp
                l_segs = lp.split("/")
                h_segs = hp.split("/")
                if len(l_segs) != len(h_segs):
                    return False
                return all(_seg_subsumed(ls, hs) for ls, hs in zip(l_segs, h_segs))

            admitted_l = [p for p in l_val if any(_pat_subsumed(p, hp) for hp in h_val)]
            weaker = len(admitted_l) < len(l_val)
            if is_cli and (weaker or (locked and set(l_val) != set(h_val))):
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            if locked and set(l_val) != set(h_val):
                return _ok({"effective": sorted(set(h_val)), "overridden": True})
            return _ok({"effective": sorted(set(admitted_l)), "overridden": weaker})
        if direction == "fixed_by_system_if_set":
            if l_val != h_val:
                if is_cli:
                    return _refuse("POLICY_WIDENING_FORBIDDEN")
                return _ok({"effective": h_val, "overridden": True})
            return _ok({"effective": h_val, "overridden": False})
        if direction == "ascending_semver":
            cmp_res = _compare_semver_safe(l_val, h_val, allow_build=True)
            assert cmp_res is not None
            weaker = cmp_res < 0
            if weaker or (locked and l_val != h_val):
                if is_cli:
                    return _refuse("POLICY_WIDENING_FORBIDDEN")
                return _ok({"effective": h_val, "overridden": True})
            return _ok({"effective": l_val, "overridden": False})
        else:
            if locked and l_val != h_val:
                if is_cli:
                    return _refuse("POLICY_WIDENING_FORBIDDEN")
                return _ok({"effective": h_val, "overridden": True})
            return _ok({"effective": l_val, "overridden": False})

    if op == "shared_home_gc":
        # A dry scan is conservative when a richer manager left a dormant
        # module or a foreign host. Unreadable roots prohibit a sweep.
        if inp["complete"] is not True:
            return _refuse("STATE_CONTENTION", outputs={"effects": []})
        roots = set(inp["dormant_references"])
        roots.update(inp["active_leases"].values())
        roots.update(inp["generation_pins"])
        return _ok({"protected": sorted(roots), "collectible": sorted(set(inp["store"]) - roots),
                    "retained_leases": sorted(inp["active_leases"]), "effects": []})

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
        # Symmetric 6-axis witness-signed equivocation check FIRST, THEN rollback check (PR-REGS-004, SPEC-04 §4.4, W1.1)!
        if not inp.get("witness_signed", True):
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        raw_p_rev = inp.get("persisted_revocation_seq", inp.get("persisted_seq", 0))
        raw_o_rev = inp.get("observed_revocation_seq", inp.get("observed_seq", 0))
        if type(raw_p_rev) is not int or raw_p_rev < 0 or type(raw_o_rev) is not int or raw_o_rev < 0:
            return _refuse("TICKET_PROOF_INVALID")
        p_rev = raw_p_rev
        o_rev = raw_o_rev
        raw_p_ckpt = inp.get("persisted_checkpoint_seq", p_rev)
        raw_o_ckpt = inp.get("observed_checkpoint_seq", o_rev)
        if type(raw_p_ckpt) is not int or raw_p_ckpt < 0 or type(raw_o_ckpt) is not int or raw_o_ckpt < 0:
            return _refuse("TICKET_PROOF_INVALID")
        p_ckpt = raw_p_ckpt
        o_ckpt = raw_o_ckpt
        p_den = inp.get("persisted_denials_root", inp.get("persisted_root"))
        o_den = inp.get("observed_denials_root", inp.get("observed_root"))
        p_croot = inp.get("persisted_checkpoints_root", p_den)
        o_croot = inp.get("observed_checkpoints_root", o_den)
        p_ts = inp.get("persisted_tree_size")
        o_ts = inp.get("observed_tree_size")
        if p_ts is not None and (type(p_ts) is not int or p_ts < 0):
            return _refuse("TICKET_PROOF_INVALID")
        if o_ts is not None and (type(o_ts) is not int or o_ts < 0):
            return _refuse("TICKET_PROOF_INVALID")
        p_br = inp.get("persisted_batch_root")
        o_br = inp.get("observed_batch_root")
        has_ts = p_ts is not None and o_ts is not None
        has_croot = p_croot is not None and o_croot is not None
        has_den = p_den is not None and o_den is not None
        ts_diff = has_ts and (o_ts != p_ts)
        br_diff = p_br is not None and o_br is not None and o_br != p_br
        # Axis 1: o_ckpt == p_ckpt with any differing (o_croot, o_den, o_rev, o_ts, o_br)
        ax1_same_ckpt_diff = (o_ckpt == p_ckpt) and (
            (has_croot and o_croot != p_croot)
            or (has_den and o_den != p_den)
            or (o_rev != p_rev)
            or ts_diff
            or br_diff
        )
        # Axis 2: o_rev == p_rev with o_den != p_den
        ax2_same_rev_diff_den = (o_rev == p_rev) and has_den and (o_den != p_den)
        # Axis 3 (Symmetric, CT-H1): strict checkpoint_seq order vs tree_size / revocation_state_seq in EITHER direction
        ax3_ckpt_order_bad = (
            (o_ckpt > p_ckpt) and ((has_ts and o_ts <= p_ts) or (o_rev < p_rev))
        ) or (
            (o_ckpt < p_ckpt) and ((has_ts and o_ts >= p_ts) or (o_rev > p_rev))
        )
        # Axis 4: o_ts == p_ts with o_croot != p_croot
        ax4_same_ts_diff_croot = has_ts and (o_ts == p_ts) and has_croot and (o_croot != p_croot)
        # Axis 5 (Symmetric, CT-H1): o_ts != p_ts with o_croot == p_croot
        ax5_diff_ts_same_croot = has_ts and (o_ts != p_ts) and has_croot and (o_croot == p_croot)
        # Axis 6 (Symmetric, CT-H1): o_rev != p_rev with o_den == p_den
        ax6_diff_rev_same_den = (o_rev != p_rev) and has_den and (o_den == p_den)
        if (
            ax1_same_ckpt_diff
            or ax2_same_rev_diff_den
            or ax3_ckpt_order_bad
            or ax4_same_ts_diff_croot
            or ax5_diff_ts_same_croot
            or ax6_diff_rev_same_den
        ):
            verdict = "pending_close" if inp.get("read_only") else "close"
            return _refuse("TRUST_LOG_COMPROMISED", verdict=verdict)
        if o_ckpt < p_ckpt or o_rev < p_rev:
            return _refuse("REVOCATION_STATE_ROLLBACK")
        return _ok({"new_hwm_seq": max(p_rev, o_rev), "new_checkpoint_seq": max(p_ckpt, o_ckpt)})

    if op == "session_import_policy":
        # Monotone 3-value session_import.cross_vendor: allow < confirm < deny (standard=allow, hardened=confirm)
        order = {"allow": 0, "confirm": 1, "deny": 2}
        posture = inp.get("posture", "standard")
        if posture not in ("standard", "hardened"):
            return _refuse("CONFIG_KNOB_UNKNOWN")
        default_val = "confirm" if posture == "hardened" else "allow"
        sys_val = inp.get("system_cross_vendor")
        locked = inp.get("system_locked", False) is True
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
        # B-17: network.sensitive_egress with direct target route or unapproved vendor UNAMBIGUOUSLY refuses SESSION_IMPORT_EGRESS_DENIED
        if inp.get("network_sensitive_egress") and (inp.get("target_route") == "direct" or inp.get("target_vendor_unapproved")):
            return _refuse("SESSION_IMPORT_EGRESS_DENIED")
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
            return _refuse("IDENTITY_CHANGED")
        if inp.get("mcp_or_scripts_delta_unapproved"):
            return _refuse("INTERACTION_REQUIRED")
        return _ok({"trust_scope": "location_only", "worktree_derived": True})

    return _refuse("WIRE_MEMBER")


def _ascii_upper(s: str) -> str:
    """ASCII-only uppercase fold (SPEC-06 §4.3; never Unicode-folds 'ß' or 'ı')."""
    return "".join(chr(ord(c) - 32) if "a" <= c <= "z" else c for c in s)


_W3_NON_RE2_RE = re.compile(r"\(\?[=!<]|\\[1-9]")


def _ascii_star_glob_match(s: str, pat: str) -> bool:
    """Exact ASCII '*' glob match (SPEC-05 §3.2; zero regex, '?' and '[...]' are literal)."""
    parts = pat.split("*")
    if len(parts) == 1:
        return s == pat
    if not s.startswith(parts[0]):
        return False
    pos = len(parts[0])
    for mid in parts[1:-1]:
        idx = s.find(mid, pos)
        if idx == -1:
            return False
        pos = idx + len(mid)
    tail = parts[-1]
    return s.endswith(tail) and (len(s) - len(tail) >= pos)


def _decode_canonical_padded_b64(val: Any) -> tuple[bool, bytes]:
    """Verify strict canonical padded RFC 4648 base64 (zero whitespace, canonical padding/bits)."""
    if not isinstance(val, str) or any(ch.isspace() for ch in val):
        return False, b""
    try:
        raw_b = base64.b64decode(val, validate=True)
    except Exception:
        return False, b""
    if base64.b64encode(raw_b).decode("ascii") != val:
        return False, b""
    return True, raw_b


_WIN_CMD_FORBIDDEN = frozenset('!^%${}"&|<>\r\n\x00\x1a*?')
_WIN_83_ANY_RE = re.compile(r"~[0-9]+")

def _has_ctrl_or_bidi(s: str) -> bool:
    return any(
        ord(c) < 0x20
        or (0x7F <= ord(c) <= 0x9F)
        or _u151_is_forbidden_format(ord(c))
        or not _u151_is_assigned(ord(c))
        for c in s
    )

def _validate_win_path_hygiene(p: str, *, is_manager_home: bool) -> str | None:
    # DEC-27 / EB-C1: strict Windows path hygiene (unconditionally refuse non-ASCII, ADS ':',
    # Ctrl-Z, wildcards, C0/C1/Bidi/Cf, shared temp/UNC/NT/8.3/%WINDIR%, and trailing slashes).
    if not p or any(ord(ch) > 0x7F for ch in p):
        return "TREE_UNSAFE"
    if _has_ctrl_or_bidi(p) or any(ch in _WIN_CMD_FORBIDDEN for ch in p):
        return "TREE_UNSAFE"
    if p.endswith(("\\", "/")):
        return "TREE_UNSAFE"
    low = _ascii_lower(p)
    if low.startswith(("\\??\\", "\\\\?\\", "\\\\.\\", "\\\\")) or "\\??\\" in low or "\\\\?\\unc\\" in low:
        return "TREE_UNSAFE"
    low_slash = low.replace("\\", "/")
    if low_slash.startswith("/"):
        sd_norm = posixpath.normpath(re.sub(r"^/+", "/", low_slash))
        if any(sd_norm == pref or sd_norm.startswith(pref + "/") for pref in SHARED_TMP_PREFIXES):
            return "TREE_UNSAFE"
    body = low_slash[2:] if (len(low_slash) >= 2 and low_slash[0].isascii() and low_slash[0].isalpha() and low_slash[1] == ":") else low_slash
    cleaned_body = "/".join(s if s in ("", ".", "..") else s.rstrip(". ") for s in body.split("/"))
    body_norm = posixpath.normpath(re.sub(r"^/+", "/", cleaned_body)) if cleaned_body.startswith("/") else posixpath.normpath(cleaned_body)
    if (
        body_norm in ("/windows/temp", "windows/temp", "/appdata/local/temp", "appdata/local/temp")
        or body_norm.startswith(("/windows/temp/", "windows/temp/", "/appdata/local/temp/", "appdata/local/temp/"))
        or "/windows/temp/" in body_norm
        or body_norm.endswith("/windows/temp")
        or "/appdata/local/temp/" in body_norm
        or body_norm.endswith("/appdata/local/temp")
    ):
        return "TREE_UNSAFE"
    if is_manager_home:
        if not (len(p) >= 4 and p[0].isascii() and p[0].isalpha() and p[1:3] == ":\\") or "/" in p:
            return "TREE_UNSAFE"
        if ":" in p[2:]:
            return "TREE_UNSAFE"
        segs_h = p[3:].split("\\")
        for seg in segs_h:
            if seg in ("", ".", "..") or seg.endswith(".") or seg.endswith(" "):
                return "TREE_UNSAFE"
            if _WIN_83_ANY_RE.search(seg):
                return "TREE_UNSAFE"
            first_stem = seg.split(".", 1)[0].rstrip(" ")
            if _ascii_lower(first_stem) in WINDOWS_RESERVED_DEVICES:
                return "TREE_UNSAFE"
    else:
        if ":" in p:
            return "TREE_UNSAFE"
        for seg in p.split("/"):
            if _WIN_83_ANY_RE.search(seg):
                return "TREE_UNSAFE"
    return None

def _descriptor_paths_valid(ctx: SpecContext, doc: dict[str, Any]) -> bool:
    """Only template positions may contain substitutions. All other paths are literal."""
    kind = doc["kind"]
    if "target_path" in doc and _validate_win_path_hygiene(doc["target_path"], is_manager_home=True):
        return False
    if kind == "generation_wheel":
        arg = doc["fixed_argv"][-1]
        parts = arg.split("\\")
        return len(parts) == 4 and _is_valid_safe_name(parts[2])
    if kind == "project_bin_wheel":
        arg = doc["fixed_argv"][-1]
        return _validate_win_path_hygiene(arg, is_manager_home=True) is None and _is_valid_safe_name(arg.split("\\")[-2])
    if kind == "generation_binary":
        relative = doc["store_rel_path"]
    elif kind == "generation_script_worker":
        relative = doc["fixed_argv"][-1].removeprefix("${CURATOR_STORE_ROOT}\\")
    else:
        absolute = doc["target_path"] if kind == "project_bin" else doc["fixed_argv"][-1]
        if _validate_win_path_hygiene(absolute, is_manager_home=True):
            return False
        _, sep, relative = absolute.partition("\\store\\")
        if not sep:
            return False
    parts = relative.split("\\", 2)
    if len(parts) != 3 or not _is_valid_tagged_digest(ctx, parts[0] + ":" + parts[1]):
        return False
    rel = parts[2].replace("\\", "/")
    if kind.endswith("script_worker") and (not rel.startswith("scripts/") or _is_shell_script_path(rel)):
        return False
    return (_validate_win_path_hygiene(rel, is_manager_home=False) is None
            and _validate_rel_path_segments(rel) is None and "/" not in relative)


_GATEWAY_DRIVERS = frozenset({
    "oauth2-device-gateway",
    "local-loopback-backend",
    "external-uds-gateway",
    "static-secret-gateway",
    "policy-proxy",
})
_GATEWAY_AUTH_MODES = frozenset({
    "none",
    "oauth2_device_public",
    "mtls_external",
    "static_secret",
    "delegation_proof",
})
_GATEWAY_PLACEHOLDER_ENV_VARS = frozenset({
    "ANTHROPIC_AUTH_TOKEN",
    "CURATOR_GATEWAY_PLACEHOLDER_KEY",
    "OPENCODE_CONFIG_CONTENT",
})
_GATEWAY_NATIVE_AUTH_HEADERS = frozenset({
    "authorization",
    "x-api-key",
    "chatgpt-account-id",
    "x-goog-api-key",
})
_TELEMETRY_SINK_FIELDS = frozenset({
    "ts_utc", "schema_version", "session_id", "launch_id", "profile", "slot_tag",
    "harness", "gateway_id", "hop_index", "model", "http_status", "input_tokens",
    "output_tokens", "cache_read_tokens", "cache_write_tokens", "latency_ms",
    "rate_limited", "refusal_code",
})
_CUSTODY_TIER_ORDER = {
    "tier0_ephemeral_memory": 0,
    "tier1_same_uid_scripting": 1,
    "tier1_5_vault_proxy_no_export": 2,
    "tier2_app_bound_keychain": 3,
    "tier3_hardware_non_exportable": 4,
}
_SEALLINK_V1_ALGS = frozenset({"bip340", "p256", "ed25519", "ssh-ed25519", "fido2-es256", "fido2-eddsa"})
_SEALLINK_V1_OBJECT_TYPES = frozenset({
    "seallink-invocation/1",
    "seallink-session-open/1",
    "seallink-grant/1",
    "seallink-receipt/1",
    "seallink-guardian-approval/1",
})
_SYMBOLIC_RO_MOUNT_RE = re.compile(
    r"^\$\{(STORE_RO|SESSION_PROJECTION_RO|HOME_SLOT_ROOT|WORKSPACE_ROOT)\}"
    r"(/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*))*\Z"
)
_SYMBOLIC_RW_MOUNT_RE = re.compile(
    r"^\$\{(WORKSPACE_ROOT|HOME_SLOT_ROOT|TEMP_ROOT)\}"
    r"(/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*|\.[A-Za-z0-9_-][A-Za-z0-9._-]*))*\Z"
)
_CURATOR_V2_MTI_ALGS = frozenset({
    "ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
    "slh-dsa-sha2-128s", "slh-dsa-sha2-192s",
    "p256+ml-dsa-65", "ssh-mldsa44-ed25519",
})
_APPROVED_ADAPTER_TPL_RE = re.compile(r"\$\{([^}]+)\}")
_APPROVED_ADAPTER_VAR_RE = re.compile(r"^(ENDPOINT:[a-z][a-z0-9_-]{0,47}|DUMMY_CARRIER|SERVICE_ID|SESSION_ID|BASE_URL)\Z")
_INTER_HOP_HANDLE_RE = re.compile(r"^(fd:([5-9]|[1-5][0-9]|6[0-4])|scm_rights:1|named_pipe:[^#\x00]+#[0-9a-f]{64})\Z")
_HHMM_RE = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])\Z")


def _compute_gateway_chain_digest(
    chain_id: str,
    connect_hop_index: int | None,
    hops: list[dict[str, Any]],
) -> str:
    """Compute pinned curator-gateway-chain/2 SHA-256 hex digest (PROFILE-network-gateway-v1 PR-NGTW-007)."""
    preimage = jcs_encode({
        "chain_id": chain_id,
        "connect_hop_index": connect_hop_index,
        "hops": hops,
    }).encode("utf-8")
    return hashlib.sha256(b"curator-gateway-chain/2\x00" + preimage).hexdigest()


def _compute_acquire_idempotency_digest(payload: dict[str, Any]) -> str | None:
    """Compute curator-acquire-idempotency/2 digest over stable acquire fields excluding ephemeral channel handles."""
    req_strs = ("session_id", "launch_id", "operation_id", "gateway_id", "driver", "phase", "runtime_id", "data_plane_mode")
    ft = payload.get("fencing_token")
    if (
        type(ft) is not int
        or ft < 1
        or ft > MAX_UINT53
        or payload.get("driver") not in _GATEWAY_DRIVERS
        or any(not isinstance(payload.get(k), str) or not payload[k] for k in req_strs)
    ):
        return None
    stable: dict[str, Any] = {k: payload[k] for k in req_strs}
    stable["fencing_token"] = ft
    for opt_k in ("provider_key", "local_model_profile_id"):
        if payload.get(opt_k) is not None:
            stable[opt_k] = payload[opt_k]
    uo = payload.get("upstream_override")
    if uo is not None:
        if (
            not isinstance(uo, dict)
            or uo.get("transport") not in ("uds-http", "loopback-http-header-cap")
            or any(not isinstance(uo.get(uk), str) or not uo[uk] for uk in ("endpoint", "downstream_lease_id", "host_header", "cap_header"))
        ):
            return None
        csc = uo.get("cap_secret_channel")
        if csc is not None and (not isinstance(csc, dict) or csc.get("purpose") != "gateway_hop_cap"):
            return None
        stable["upstream_override_stable"] = {
            "cap_header": uo["cap_header"],
            "cap_purpose": "gateway_hop_cap",
            "downstream_lease_id": uo["downstream_lease_id"],
            "endpoint": uo["endpoint"],
            "host_header": uo["host_header"],
            "transport": uo["transport"],
        }
    return hashlib.sha256(b"curator-acquire-idempotency/2\x00" + jcs_encode(stable).encode("utf-8")).hexdigest()


def _check_sandbox_policy_w3(
    cspec: dict[str, Any],
    *,
    resolved_roots: dict[str, Any] | None = None,
    resolved_endpoints: dict[str, Any] | None = None,
) -> tuple[str | None, str | None]:
    """Enforce ContainmentSpec.sandbox_policy cross-field invariants, symbolic mount hygiene, endpoint resolution, and session-state isolation."""
    sp = cspec.get("sandbox_policy")
    if not isinstance(sp, dict):
        return None, None
    tier = sp.get("containment_tier")
    if tier in ("tier2_os_sandbox", "tier3_microvm") and cspec.get("required") is not True:
        return "SANDBOX_PROFILE_INVALID", "containment_field_mismatch"
    net_pol = sp.get("network_policy") or {}
    if bool(cspec.get("network_isolated")) != (net_pol.get("default_egress") == "deny"):
        return "SANDBOX_PROFILE_INVALID", "containment_field_mismatch"
    ro_all = list(sp.get("symbolic_ro_mounts") or []) + list(cspec.get("ro_paths") or [])
    rw_all = list(sp.get("symbolic_rw_mounts") or []) + list(cspec.get("rw_paths") or [])
    exposure_paths = ro_all + rw_all
    if isinstance(resolved_roots, dict):
        exposure_paths.extend(str(rv) for rv in resolved_roots.values())
    for p in exposure_paths:
        low = _ascii_lower(p)
        if ".caps.json" in low or "sessions" in low.split("/"):
            return "SANDBOX_PROFILE_INVALID", "session_state_exposed_in_sandbox"
    if any(not _SYMBOLIC_RO_MOUNT_RE.match(p) for p in ro_all) or any(not _SYMBOLIC_RW_MOUNT_RE.match(p) for p in rw_all):
        return "SANDBOX_PROFILE_INVALID", "concrete_path_in_plan"
    seen_cids: set[str] = set()
    for ep in net_pol.get("allowed_endpoints") or []:
        cid = ep.get("channel_id") if isinstance(ep, dict) else None
        if not isinstance(cid, str) or cid in seen_cids:
            return "SANDBOX_PROFILE_INVALID", "duplicate_endpoint_channel_id"
        seen_cids.add(cid)
        if ep.get("endpoint_ref") != f"${{ENDPOINT:{cid}}}" or (
            resolved_endpoints is not None
            and (not isinstance(resolved_endpoints.get(cid), str) or "${" in resolved_endpoints[cid])
        ):
            return "SANDBOX_PROFILE_INVALID", "unresolved_endpoint_placeholder"
    return None, None


def _check_custody_sign_payload_w3(
    ctx: SpecContext,
    *,
    profile: str,
    object_type: str,
    algorithm: str,
    jcs_payload_b64: Any,
    key_role: str,
    domain_separator: str | None = None,
    preimage_mode: str | None = None,
) -> tuple[bytes | None, str | None, str | None]:
    """Validate custody-signer/1 sign payload JCS, registered object_type schema, and unconditional profile separation (HIGH-01)."""
    ok_b64, raw_pb = _decode_canonical_padded_b64(jcs_payload_b64)
    if not ok_b64:
        return None, "WIRE_MEMBER", None
    parsed_p, p_err = _parse_strict_json(raw_pb, allow_negative=False, max_bytes=262144)
    if p_err is not None or not isinstance(parsed_p, dict) or parsed_p.get("type") != object_type:
        return None, (p_err or "WIRE_MEMBER"), None
    try:
        if jcs_encode(parsed_p).encode("utf-8") != raw_pb:
            return None, "WIRE_NOT_CANONICAL", None
    except ValueError as exc:
        return None, str(exc), None
    if profile == "seallink_v2":
        if (algorithm not in sl.SIGNING_KEYS or object_type not in sl.SIGNING_ROLES
                or key_role != sl.SIGNING_ROLES[object_type] or domain_separator not in (None, "seallink-v2")
                or preimage_mode not in (None, "h_tag512_64")):
            return None, "CUSTODY_CALLER_UNAUTHORIZED", "signer_profile_role_mismatch"
        try:
            sl.signing_digest(parsed_p)
        except sl.ContractError as exc:
            return None, exc.code, None
        return raw_pb, None, None
    meta = ctx.object_types.get(object_type)
    if meta is not None:
        schema_ref = meta["schema"]
        schema_path_part, _, frag = schema_ref.partition("#")
        schema_name = Path(schema_path_part).name
        if frag:
            if "payload" in (ctx.schemas[schema_name].get("$defs", {}).get(frag.removeprefix("/$defs/"), {}).get("required") or ()):
                frag = f"{frag}/properties/payload"
            target_schema: dict[str, Any] = {
                "$schema": ctx.cfg["schema_draft"],
                "$ref": f"{ctx.cfg['spec_base_url'].rstrip('/')}/schemas/{schema_name}#{frag}",
            }
        else:
            target_schema = ctx.schemas[schema_name]
        if next(ctx.validator_for(f"{schema_name}#{frag}", target_schema).iter_errors(parsed_p), None) is not None:
            return None, "WIRE_MEMBER", None
    prof_bad = (
        (
            profile == "seallink_v1"
            and (
                algorithm not in _SEALLINK_V1_ALGS
                or object_type not in _SEALLINK_V1_OBJECT_TYPES
                or (domain_separator is not None and domain_separator != "seallink-v1")
                or (preimage_mode is not None and preimage_mode not in ("h_tag_32", "guardian_slot_bound"))
            )
        )
        or (
            profile == "curator_v2"
            and (
                algorithm in ("bip340", "fido2-es256", "fido2-eddsa")
                or not object_type.startswith("curator-")
                or object_type == "curator-trust-ticket-ref/2"
                or (domain_separator is not None and domain_separator not in ("curator-v2", "git"))
                or (object_type in REGISTRY_SIGNING_ROLES and (
                    key_role != REGISTRY_SIGNING_ROLES[object_type]
                    or domain_separator == "git" or preimage_mode == "git_sshsig"
                ))
                or (preimage_mode is not None and preimage_mode not in ("h_tag512_64", "git_sshsig"))
            )
        )
    )
    if prof_bad or profile not in ("seallink_v1", "curator_v2"):
        return None, "CUSTODY_CALLER_UNAUTHORIZED", "signer_profile_role_mismatch"
    return raw_pb, None, None


def _check_auth_adapter_w3(adapter: dict[str, Any]) -> tuple[str | None, str | None]:
    """Validate curator-auth-adapter/2 path prefix dot-segments, foreign URL ban, and approved template_vars."""
    for p in adapter.get("allowed_path_prefixes") or []:
        if not isinstance(p, str) or _has_dot_path_segment(p):
            return "WIRE_MEMBER", None
    tvars = adapter.get("template_vars")
    if isinstance(tvars, dict):
        for val in tvars.values():
            if "://" in val or val.startswith("//"):
                return "AUTH_ADAPTER_ORIGIN_FORBIDDEN", "foreign_absolute_url"
            for m in _APPROVED_ADAPTER_TPL_RE.finditer(val):
                if not _APPROVED_ADAPTER_VAR_RE.match(m.group(1)):
                    return "AUTH_ADAPTER_ORIGIN_FORBIDDEN", "unapproved_template_variable"
    return None, None


def _check_slot_auth_mode_compat(
    slot_auth_mode: Any,
    supported_modes: Any,
    *,
    placeholder_oauth_qualified: bool = False,
    uses_vendor_oauth: bool = False,
) -> tuple[str | None, str | None]:
    """Validate four-mode HomeSlot slot_auth_mode harness qualification (SPEC-06 D13-06)."""
    sup = set(supported_modes) if isinstance(supported_modes, (list, set, tuple)) else set()
    if slot_auth_mode == "symlink_subscription" and "symlink_subscription" not in sup:
        return "SLOT_AUTH_MODE_UNSUPPORTED", "symlink_subscription_unqualified"
    if slot_auth_mode == "copy_api_token" and "copy_api_token" not in sup:
        return "SLOT_AUTH_MODE_UNSUPPORTED", "copy_api_token_unqualified"
    if slot_auth_mode == "brokered_placeholder" and uses_vendor_oauth and not placeholder_oauth_qualified:
        return "SLOT_AUTH_MODE_UNSUPPORTED", "placeholder_oauth_unqualified"
    return None, None


def _check_sandbox_bypass_gate(
    inp: dict[str, Any],
    *,
    eff_perm: str,
    tier: str | None,
    posture: str,
    default_egress: str | None,
    slot_mode: str | None,
    mode_c_active: bool,
    mode_c_waived: bool,
    sandbox_enabled: bool = True,
    check_bypass_preconditions: bool = True,
) -> tuple[str | None, str | None]:
    """Enforce D13-02/D13-07 Mode C, sandboxed_bypass preconditions, and destructive bypass double opt-in."""
    tier2_active = tier in ("tier2_os_sandbox", "tier3_microvm") and sandbox_enabled
    if mode_c_active and tier2_active and posture == "hardened" and not mode_c_waived:
        return "AUTH_SCOPED_ENV_REFUSED", "mode_c_refused_in_tier2_hardened"
    if not check_bypass_preconditions:
        return None, None
    if eff_perm == "sandboxed_bypass":
        if not tier2_active:
            return "SANDBOX_REQUIRED_FOR_BYPASS", "tier2_sandbox_inactive"
        if default_egress != "deny":
            return "SANDBOX_REQUIRED_FOR_BYPASS", "network_egress_not_denied"
        ws = inp.get("workspace_root")
        hdir = inp.get("home_dir")
        croot = inp.get("curator_root")
        ws_bad = (
            inp.get("workspace_hygiene_ok", True) is False
            or (
                isinstance(ws, str)
                and (
                    ws.rstrip("/") in ("", "$HOME", "~")
                    or "/.curator" in ws
                    or (isinstance(hdir, str) and ws.rstrip("/") == hdir.rstrip("/"))
                    or (isinstance(croot, str) and (ws.rstrip("/") == croot.rstrip("/") or ws.rstrip("/").startswith(croot.rstrip("/") + "/")))
                )
            )
            or inp.get("worktree_shared_git_rw") is True
        )
        if ws_bad:
            return "SANDBOX_REQUIRED_FOR_BYPASS", "workspace_hygiene_failed"
        if inp.get("real_secret_in_sandbox") is True or slot_mode in ("copy_api_token", "symlink_subscription") or mode_c_active:
            return "SANDBOX_REQUIRED_FOR_BYPASS", "real_secret_in_sandbox"
        if inp.get("bypass_qualified") is False:
            return "QUALIFICATION_REQUIRED", None
    if inp.get("allow_destructive_bypass_in_sandbox") is True:
        if posture == "hardened":
            return "SANDBOX_REQUIRED_FOR_BYPASS", "destructive_bypass_forbidden_in_hardened"
        if not (inp.get("machine_allow_destructive_bypass_in_sandbox") is True and inp.get("profile_allow_destructive_bypass_in_sandbox") is True):
            return "SANDBOX_REQUIRED_FOR_BYPASS", "destructive_bypass_double_opt_in_missing"
        if eff_perm != "sandboxed_bypass":
            return "SANDBOX_REQUIRED_FOR_BYPASS", "tier2_sandbox_inactive"
        if inp.get("destructive_bypass_qualified") is not True:
            return "QUALIFICATION_REQUIRED", None
    return None, None


def _check_env_secret_frame_w3(
    obj: dict[str, Any],
    *,
    expected_op_id: str | None = None,
    expected_env_vars: set[str] | None = None,
    expected_ph_env_vars: set[str] | None = None,
    expected_ph_files: set[str] | None = None,
) -> str | None:
    """Validate single-FD multiplexed curator-env-secret-frame/2 (base64, zero NUL, 1-to-1 bindings, disjointness)."""
    es = obj.get("env_secrets_b64") or {}
    for b64_val in es.values():
        ok_b64, raw_b = _decode_canonical_padded_b64(b64_val)
        if not ok_b64 or b"\x00" in raw_b:
            return "WIRE_MEMBER"
    gp = obj.get("gateway_placeholders")
    ev_keys: set[str] = set()
    seen_fp: set[str] = set()
    if gp is not None:
        op_id = obj.get("operation_id")
        if not isinstance(op_id, str) or gp.get("operation_id") != op_id or (expected_op_id is not None and op_id != expected_op_id):
            return "WIRE_MEMBER"
        ev_map = gp.get("env_vars_b64") or {}
        for k, b64_val in ev_map.items():
            if k not in _GATEWAY_PLACEHOLDER_ENV_VARS or k in es:
                return "WIRE_MEMBER"
            ok_b64, raw_b = _decode_canonical_padded_b64(b64_val)
            if not ok_b64 or b"\x00" in raw_b:
                return "WIRE_MEMBER"
        ev_keys = set(ev_map.keys())
        for fp in gp.get("file_projections") or []:
            rp = fp["target_relpath"]
            if rp in seen_fp or _validate_rel_path_segments(rp) is not None:
                return "WIRE_MEMBER"
            ok_b64, raw_b = _decode_canonical_padded_b64(fp["content_b64"])
            if not ok_b64 or b"\x00" in raw_b:
                return "WIRE_MEMBER"
            seen_fp.add(rp)
    if (
        (expected_env_vars is not None and set(es.keys()) != expected_env_vars)
        or (expected_ph_env_vars is not None and ev_keys != expected_ph_env_vars)
        or (expected_ph_files is not None and seen_fp != expected_ph_files)
    ):
        return "WIRE_MEMBER"
    return None


def _check_rpm_policy(
    rpm_policy: dict[str, Any],
    model: str | None,
    local_hhmm: str,
    current_rpm: int,
    estimated_queue_wait_ms: int,
) -> tuple[dict[str, Any] | None, tuple[str, str] | None]:
    """Evaluate local pre-upstream rpm_policy with midnight wrap, per_model_rpm > window > default_rpm precedence."""
    now_h, now_m = local_hhmm.split(":")
    now_min = int(now_h) * 60 + int(now_m)
    eff_rpm = int(rpm_policy["default_rpm"])
    for win in rpm_policy.get("windows") or []:
        sh, sm = win["start"].split(":")
        eh, em = win["end"].split(":")
        s_min = int(sh) * 60 + int(sm)
        e_min = int(eh) * 60 + int(em)
        active = (s_min <= now_min < e_min) if s_min <= e_min else (now_min >= s_min or now_min < e_min)
        if active:
            eff_rpm = int(win["rpm"])
            break
    per_model = rpm_policy.get("per_model_rpm") or {}
    if isinstance(model, str) and model in per_model:
        eff_rpm = int(per_model[model])
    if current_rpm >= eff_rpm:
        if rpm_policy.get("on_limit") == "refuse_429":
            return None, ("GATEWAY_RATE_LIMITED", "rpm_limit_refused_429")
        if estimated_queue_wait_ms > int(rpm_policy["max_queue_wait_ms"]):
            return None, ("GATEWAY_RATE_LIMITED", "rpm_queue_timeout")
        return {"effective_rpm": eff_rpm, "queued": True}, None
    return {"effective_rpm": eff_rpm, "queued": False}, None


def _kmp_redact_multi_secret(text: str, secrets: list[str]) -> tuple[str, int]:
    """Deterministic multi-secret KMP redaction over response streams (PROFILE-network-gateway-v1 PR-NGTW-008)."""
    total = 0
    out = text
    for pat in sorted({s for s in secrets if s}, key=lambda s: (-len(s), s)):
        m = len(pat)
        lps = [0] * m
        j = 0
        for i in range(1, m):
            while j > 0 and pat[i] != pat[j]:
                j = lps[j - 1]
            if pat[i] == pat[j]:
                j += 1
                lps[i] = j
        pieces: list[str] = []
        last_copy = 0
        q = 0
        i = 0
        n = len(out)
        while i < n:
            while q > 0 and out[i] != pat[q]:
                q = lps[q - 1]
            if out[i] == pat[q]:
                q += 1
            if q == m:
                start = i - m + 1
                pieces.append(out[last_copy:start])
                pieces.append("[REDACTED]")
                total += 1
                last_copy = i + 1
                q = 0
            i += 1
        if pieces:
            pieces.append(out[last_copy:])
            out = "".join(pieces)
    return out, total


def _check_launch_spec_w3(ls: dict[str, Any], extra_reserved_fds: set[int] | None = None) -> str | None:
    """Validate LaunchSpec TTL bounds, unique env_secret_bindings[].env_var (ST-M3), gateway_chain_binding, gateway_placeholder_bindings, sandbox_policy, and pairwise FD disjointness (5..64)."""
    issued = ls.get("issued_at_unix")
    expires = ls.get("expires_at_unix")
    if not (issued <= expires <= issued + 300):
        return "WIRE_MEMBER"
    seen_fds: set[int] = set(extra_reserved_fds or ())
    fd_candidates: list[Any] = []
    tic = ls.get("turn_input_channel")
    if isinstance(tic, dict) and "fd" in tic:
        fd_candidates.append(tic["fd"])
    cref = ls.get("credential_ref")
    if isinstance(cref, dict) and "fd" in cref:
        fd_candidates.append(cref["fd"])
    esbs = ls.get("env_secret_bindings")
    seen_env_vars: set[str] = set()
    if isinstance(esbs, list):
        for b in esbs:
            if isinstance(b, dict):
                ev = b.get("env_var")
                if isinstance(ev, str):
                    ev_u = _ascii_upper(ev)
                    if ev_u in _GATEWAY_PROXY_AUTH_VARS or ev_u == "NO_PROXY":
                        return "ENV_RESERVED_NAME"
                    if ev_u in seen_env_vars:
                        return "WIRE_MEMBER"
                    seen_env_vars.add(ev_u)
                if "fd" in b:
                    fd_candidates.append(b["fd"])
    gpab = ls.get("gateway_proxy_auth_binding")
    if isinstance(gpab, dict):
        proxy_names = {_ascii_upper(name) for name in gpab["proxy_env_vars"]}
        if proxy_names & ({_ascii_upper(k) for k in ls["env"]} | seen_env_vars):
            return "NETWORK_ROUTE_CONFLICT"
        if len(proxy_names) != len(gpab["proxy_env_vars"]):
            return "WIRE_MEMBER"
        if "fd" in gpab:
            fd_candidates.append(gpab["fd"])
    gcb = ls.get("gateway_chain_binding")
    if isinstance(gcb, dict):
        hops = gcb["hops"]
        cid = gcb["chain_id"]
        chi = gcb["connect_hop_index"]
        if len(hops) == 1 and cid != hops[0]["gateway_id"]:
            return "WIRE_MEMBER"
        if any(h["hop_index"] != idx for idx, h in enumerate(hops)):
            return "WIRE_MEMBER"
        if chi is not None and chi >= len(hops):
            return "WIRE_MEMBER"
        if hops[-1]["driver"] == "policy-proxy":
            return "GATEWAY_CHAIN_INVALID"
        hop_ids = [h["gateway_id"] for h in hops]
        if len(set(hop_ids)) != len(hop_ids):
            return "GATEWAY_CHAIN_CYCLE"
        if gcb["chain_digest_sha256"] != _compute_gateway_chain_digest(cid, chi, hops):
            return "CRYPTO_DIGEST_MISMATCH"
        head_id = hops[0]["gateway_id"]
        if any(rb["gateway_id"] != head_id for rb in ls.get("gateway_route_bindings") or []):
            return "WIRE_MEMBER"
        gw_pin_ids = [p["id"] for p in ls.get("dependency_pins") or [] if p.get("kind") == "gateway_profile"]
        if len(gw_pin_ids) != len(hop_ids) or set(gw_pin_ids) != set(hop_ids):
            return "WIRE_MEMBER"
    gpbs = ls.get("gateway_placeholder_bindings")
    if isinstance(gpbs, list):
        seen_ph_pairs: set[tuple[str, str]] = set()
        seen_ph_env: set[str] = set()
        seen_ph_files: set[str] = set()
        for pb in gpbs:
            pfx = pb["provider_prefix"]
            if _has_dot_path_segment(pfx):
                return "WIRE_MEMBER"
            pair = (pfx, _ascii_lower(pb["expected_wire_header"]))
            if pair in seen_ph_pairs:
                return "WIRE_MEMBER"
            seen_ph_pairs.add(pair)
            if pb["delivery_kind"] == "env_var":
                ev_u = _ascii_upper(pb["env_var"])
                if ev_u in seen_ph_env or ev_u in seen_env_vars:
                    return "WIRE_MEMBER"
                seen_ph_env.add(ev_u)
            else:
                rp = pb["target_relpath"]
                if rp in seen_ph_files:
                    return "WIRE_MEMBER"
                seen_ph_files.add(rp)
    if isinstance(ls.get("containment"), dict):
        sp_err, _ = _check_sandbox_policy_w3(ls["containment"])
        if sp_err:
            return sp_err
    for fd in fd_candidates:
        if type(fd) is not int or fd < 5 or fd > 64 or fd in seen_fds:
            return "WIRE_MEMBER"
        seen_fds.add(fd)
    return None


def _check_url_ssrf_w3(url: Any) -> str | None:
    """Enforce strict lowercase https:// URL grammar (no trailing '.', '_', '?', '#', '%', '..') + RFC 6890/hostname SSRF guard."""
    if (
        not isinstance(url, str)
        or not url.startswith("https://")
        or "\\" in url
        or "?" in url
        or "#" in url
        or "%" in url
        or any(
            ord(c) <= 0x20
            or ord(c) == 0x7F
            or (0x80 <= ord(c) <= 0x9F)
            or _u151_is_forbidden_format(ord(c))
            or not _u151_is_assigned(ord(c))
            for c in url
        )
    ):
        return "WIRE_MEMBER"
    rest = url[8:]
    authority, *path_parts = rest.split("/", 1)
    path_tail = path_parts[0] if path_parts else ""
    if not authority or "@" in authority or "_" in authority:
        return "WIRE_MEMBER"
    hp_err, canon_host, _ = _validate_ascii_host_and_port(authority, allow_trailing_dot=False)
    if hp_err or not canon_host:
        return "WIRE_MEMBER"
    if _has_bad_url_path_segments(path_tail, forbid_leading_dash=False):
        return "WIRE_MEMBER"
    host = canon_host.strip("[]")
    if _ssrf_blocked_for_target(host, None, None, False):
        return "TRANSPORT_ENDPOINT_DENIED"
    return None


_HANGUL_FILLER_CPS = frozenset({0x115F, 0x1160, 0x3164, 0xFFA0})
# SPEC-02 CR-MNFT-004A: the whitespace set is pinned, not locale dependent.
_XML_WS = r"[ \t\r\n\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]"
_XML_BREAKOUT_RE = re.compile(
    rf"<{_XML_WS}*/{_XML_WS}*([A-Za-z_]|>)"
    rf"|<{_XML_WS}+[A-Za-z_]"
    rf"""|<[A-Za-z_][A-Za-z0-9._:-]*({_XML_WS}|[/>="']|$)"""
    r"|<!\[CDATA\[|\]\]>|<!--|-->|<\?|\?>|<!(?:DOCTYPE|ENTITY)\b",
    re.ASCII | re.IGNORECASE,
)
_PROJ_XML_SURFACE_RE = re.compile(r"<\s*/?\s*(?:available_skills|skill|description)\b", re.IGNORECASE)
_PROJ_XML_FORBIDDEN_SYNTAX_RE = re.compile(
    r"<!\[CDATA\[|\]\]>|<!--|-->|<\?|\?>|<!(?:DOCTYPE|ENTITY)\b",
    re.IGNORECASE,
)
_PROJ_XML_ANY_TAG_RE = re.compile(r"<(?:/|!|\?|\s*/|\s*[A-Za-z_])")
_ALLOWED_PROJ_XML_TAGS = frozenset({
    "available_skills", "skill", "name", "description",
    "location", "path", "version", "commands", "command",
})
_ALLOWED_PROJ_XML_CHILDREN: dict[str | None, frozenset[str]] = {
    None: frozenset({"available_skills"}),
    "available_skills": frozenset({"skill"}),
    "skill": frozenset({"name", "description", "location", "path", "version", "commands"}),
    "commands": frozenset({"command"}),
    "name": frozenset(),
    "description": frozenset(),
    "location": frozenset(),
    "path": frozenset(),
    "version": frozenset(),
    "command": frozenset(),
}
_XML_PREDEF_ENTITIES = ("&amp;", "&lt;", "&gt;", "&quot;", "&apos;")
_XML_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9._:-]*")


def _classify_hidden_unicode(cp: int) -> str | None:
    """Classify invisible/spoofing Unicode scalar values using pinned Unicode 15.1.0 tables (DEC-23 / F-C2-02c)."""
    if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
        return "variation_selector"
    if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp == 0x061C:
        return "bidi_override"
    if cp in (0xFEFF, 0x00AD, 0x2800) or (0x200B <= cp <= 0x200F) or (0x2060 <= cp <= 0x2064):
        return "zero_width_or_bom"
    if 0xE0000 <= cp <= 0xE007F:
        return "unicode_tag"
    if cp in _HANGUL_FILLER_CPS:
        return "hangul_filler"
    if (0x00 <= cp < 0x20 and cp not in (0x09, 0x0A)) or (0x7F <= cp <= 0x9F) or cp in (0x2028, 0x2029):
        return "control_char"
    if _u151_is_default_ignorable(cp) or _in_ranges(cp, _U151_CF_STARTS, _U151_CF_ENDS):
        return "default_ignorable_or_format"
    return None


def _scan_xml_escaped_span(text: str, start: int, end: int) -> bool:
    """Verify every &, <, >, \", ' in text[start:end] is properly escaped strictly as &amp;/&lt;/&gt;/&quot;/&apos; (forbidding numeric refs &#60;/&#x3C; per N-12) with zero hidden Unicode."""
    i = start
    while i < end:
        ch = text[i]
        if ch in ("<", ">", '"', "'"):
            return False
        if ch == "&":
            matched_ent = None
            for ent in _XML_PREDEF_ENTITIES:
                if text.startswith(ent, i) and i + len(ent) <= end:
                    matched_ent = ent
                    break
            if matched_ent is None:
                return False
            i += len(matched_ent)
            continue
        if _classify_hidden_unicode(ord(ch)) is not None:
            return False
        i += 1
    return True


def _validate_projection_xml_escaping(text: str) -> bool:
    """Executable DEC-23 XML-escaping & strict hierarchy check for ProjectionPlan XML skill prompt surfaces.

    Full-entry scope (triggered whenever _PROJ_XML_SURFACE_RE matches):
    - Forbids hidden Unicode (incl. U+2028/U+2029/U+2800) and forbidden XML constructs anywhere in the entry.
    - Forbids ANY XML tag outside the single root <available_skills>...</available_skills> block
      (neither before <available_skills> nor after </available_skills>).
    Block-interior scope (inside the single <available_skills> root):
    - Enforces strict tag hierarchy (_ALLOWED_PROJ_XML_CHILDREN) and strict 5-entity escaping
      (&amp;, &lt;, &gt;, &quot;, &apos; — numeric character references &#60;/&#x3C; are forbidden).
    """
    if not _PROJ_XML_SURFACE_RE.search(text):
        return True
    if any(_classify_hidden_unicode(ord(ch)) is not None for ch in text):
        return False
    if _PROJ_XML_FORBIDDEN_SYNTAX_RE.search(text):
        return False
    n = len(text)
    i = 0
    stack: list[str] = []
    avail_blocks = 0
    while i < n:
        if not stack:
            m = _PROJ_XML_ANY_TAG_RE.search(text, i)
            if m is None:
                break
            i = m.start()
        # Now at a tag opener '<' (outer or nested) OR inside an active XML block
        if text[i] == "<":
            if text.startswith(("<!--", "<![CDATA[", "<!", "<?"), i):
                return False
            if text.startswith("</", i):
                j = i + 2
                im = _XML_IDENT_RE.match(text, j)
                if im is None:
                    return False
                tname = im.group(0)
                j = im.end()
                while j < n and text[j] in (" ", "\t", "\n"):
                    j += 1
                if j >= n or text[j] != ">":
                    return False
                if not stack or stack[-1] != tname:
                    return False
                stack.pop()
                i = j + 1
                continue
            j = i + 1
            im = _XML_IDENT_RE.match(text, j)
            if im is None:
                return False
            tname = im.group(0)
            parent = stack[-1] if stack else None
            if tname not in _ALLOWED_PROJ_XML_CHILDREN.get(parent, frozenset()):
                return False
            if tname == "available_skills":
                if stack or avail_blocks >= 1:
                    return False
                avail_blocks += 1
            j = im.end()
            self_closing = False
            while j < n:
                while j < n and text[j] in (" ", "\t", "\n"):
                    j += 1
                if j >= n:
                    return False
                if text[j] == ">":
                    j += 1
                    break
                if text.startswith("/>", j):
                    self_closing = True
                    j += 2
                    break
                am = _XML_IDENT_RE.match(text, j)
                if am is None:
                    return False
                j = am.end()
                while j < n and text[j] in (" ", "\t", "\n"):
                    j += 1
                if j >= n or text[j] != "=":
                    return False
                j += 1
                while j < n and text[j] in (" ", "\t", "\n"):
                    j += 1
                if j >= n or text[j] not in ('"', "'"):
                    return False
                qch = text[j]
                j += 1
                val_start = j
                q_end = text.find(qch, val_start)
                if q_end == -1:
                    return False
                if not _scan_xml_escaped_span(text, val_start, q_end):
                    return False
                j = q_end + 1
            else:
                return False
            if not self_closing:
                stack.append(tname)
            i = j
            continue
        # Text node inside active XML block
        nxt = text.find("<", i + 1)
        span_end = n if nxt == -1 else nxt
        if not _scan_xml_escaped_span(text, i, span_end):
            return False
        i = span_end
    return len(stack) == 0 and avail_blocks == 1


def _check_entry_value_xml(val: Any) -> bool:
    """Recursively validate every string value inside writes[].entry_value via _validate_projection_xml_escaping (HIGH-7)."""
    if isinstance(val, str):
        return _validate_projection_xml_escaping(val)
    if isinstance(val, list):
        return all(_check_entry_value_xml(item) for item in val)
    if isinstance(val, dict):
        return all(_check_entry_value_xml(k) and _check_entry_value_xml(v) for k, v in val.items())
    return True


def _check_projection_plan_xml_w2(plan: Any) -> str | None:
    if not isinstance(plan, dict):
        return None
    for wr in plan.get("writes") or []:
        if not isinstance(wr, dict):
            continue
        if isinstance(wr.get("content_utf8"), str):
            if not _validate_projection_xml_escaping(wr["content_utf8"]):
                return "WIRE_MEMBER"
        elif isinstance(wr.get("content_base64"), str):
            ok_b64, raw_b = _decode_canonical_padded_b64(wr["content_base64"])
            if not ok_b64:
                return "WIRE_MEMBER"
            is_valid_utf8 = True
            try:
                decoded_txt = raw_b.decode("utf-8")
            except UnicodeDecodeError:
                is_valid_utf8 = False
                decoded_txt = raw_b.decode("utf-8", errors="replace")
            if not is_valid_utf8 and (wr.get("syntax") != "raw" or _PROJ_XML_SURFACE_RE.search(decoded_txt)):
                return "WIRE_MEMBER"
            if not _validate_projection_xml_escaping(decoded_txt):
                return "WIRE_MEMBER"
        elif "entry_value" in wr:
            if not _check_entry_value_xml(wr["entry_value"]):
                return "WIRE_MEMBER"
    return None


_DEFAULTS_DENIED_ARGS = frozenset({
    "--dangerously-skip-permissions", "--allow-dangerously-skip-permissions",
    "--dangerously-bypass-approvals-and-sandbox", "--permission-mode", "--permissions",
    "--bypass-permissions", "--sandbox", "--no-sandbox", "-s", "--ask-for-approval", "-a",
    "--full-auto", "--yolo", "--config", "-c", "--settings", "--mcp", "--mcp-config",
    "--mcp-server", "--strict-mcp-config", "--allowed-tools", "--disallowed-tools",
})
_GATEWAY_FORBIDDEN_HEADERS = frozenset({
    "authorization", "x-api-key", "x-goog-api-key", "cookie", "set-cookie", "host", "connection",
    "content-length", "content-encoding", "transfer-encoding", "proxy-authorization",
    "proxy-connection", "te", "trailer", "upgrade", "chatgpt-account-id",
})
_PSL = load_json(ROOT / "data" / "public-suffix-list.json")
_PSL_RULES = frozenset(_PSL["icann_suffixes"] + _PSL["private_suffixes"])
_PSL_WILDCARD_PARENTS = frozenset(r[2:] for r in _PSL_RULES if r.startswith("*."))
_PSL_STRICT_ANCESTORS = frozenset(
    ".".join(parts[i:])
    for r in _PSL_RULES
    if not r.startswith("!")
    for parts in ((r[2:] if r.startswith("*.") else r).split("."),)
    for i in range(1, len(parts) - 1)
)
_FETCHER_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_LLAMA_SWITCHES = frozenset({"--mlock", "--no-mmap"})
_LLAMA_VALUES = {
    **dict.fromkeys(("--threads", "-t", "--threads-batch", "-tb", "--batch-size", "-b",
                    "--ubatch-size", "-ub"), r"[1-9][0-9]{0,5}"),
    "--n-predict": r"-[12]|0|[1-9][0-9]{0,8}", "-n": r"-[12]|0|[1-9][0-9]{0,8}",
    "--top-k": r"0|[1-9][0-9]{0,5}",
    "--top-p": r"0(\.[0-9]{1,6})?|1(\.0{1,6})?",
    "--min-p": r"0(\.[0-9]{1,6})?|1(\.0{1,6})?",
    "--repeat-penalty": r"(0|[1-9][0-9]?)(\.[0-9]{1,6})?",
    "--mirostat": r"[012]", "--seed": r"0|[1-9][0-9]{0,8}",
    "--numa": r"distribute|isolate|numactl", "--prio": r"[0-3]",
}
_PSL_HOST_RULE_RE = re.compile(
    r"^\.?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z"
)
_GATEWAY_PROXY_AUTH_VARS = frozenset({
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
})


def _is_valid_psl_host_rule(rule: Any) -> bool:
    """Validate lowercase DNS hostname or leading-dot suffix against bare public suffixes and IP literals."""
    if not isinstance(rule, str) or not _PSL_HOST_RULE_RE.fullmatch(rule):
        return False
    host = rule.removeprefix(".")
    labels = host.split(".")
    if labels[-1] == "localhost" or _validate_ascii_a_label_host(host, allow_trailing_dot=False) is None:
        return False
    if host in _PSL_WILDCARD_PARENTS or (rule.startswith(".") and host in _PSL_STRICT_ANCESTORS):
        return False
    # Only a rule matching every label can make this whole host a
    # public suffix. An exception overrides its matching wildcard.
    if "!" + host in _PSL_RULES:
        return True
    return host not in _PSL_RULES and "*." + ".".join(labels[1:]) not in _PSL_RULES


def _psl_host_subsumed(sub: str, sup: str) -> bool:
    """Return True iff DNS host/suffix rule `sub` equals or is a strict subdomain of leading-dot suffix `sup`."""
    return sub == sup or (sup.startswith(".") and sub.endswith(sup))


def _psl_host_rules_overlap(a: str, b: str) -> bool:
    """Return True iff two PSL host/suffix rules overlap (exact match or leading-dot containment in either direction)."""
    return a.lstrip(".") == b.lstrip(".") or _psl_host_subsumed(a, b) or _psl_host_subsumed(b, a)


def _has_dot_path_segment(path: str) -> bool:
    """Return True iff a slash-delimited URL path contains '.' or '..' traversal segments."""
    return any(seg in (".", "..") for seg in path.split("/"))


def _is_valid_https_origin(val: Any) -> bool:
    """Return True iff val is a strict https:// origin (no path, query, fragment, userinfo, or SSRF IP)."""
    if not isinstance(val, str) or not val.startswith("https://"):
        return False
    if "?" in val or "#" in val or "/" in val[8:]:
        return False
    return _check_url_ssrf_w3(val) is None


def _valid_tuning_args(args: Any) -> bool:
    """Compile only complete, typed tuning options. Never consume a value as a switch."""
    if not isinstance(args, list) or len(args) > 32 or any(not isinstance(a, str) for a in args):
        return False
    tokens = iter(args)
    for token in tokens:
        if token in _LLAMA_SWITCHES:
            continue
        flag, sep, value = token.partition("=")
        pattern = _LLAMA_VALUES.get(flag)
        if pattern is None:
            return False
        if not sep:
            value = next(tokens, "")
        if re.fullmatch(pattern, value) is None:
            return False
    return True


def _loopback_origin(url: Any, *, tls: bool = False) -> bool:
    """Only a literal loopback authority and optional canonical TCP port."""
    if not isinstance(url, str):
        return False
    scheme = "https" if tls else "http"
    return bool(re.fullmatch(scheme + r"://(127\.0\.0\.1|\[::1\])(:[1-9][0-9]{0,4})?", url) and _origin(url))


def _model_url_error(url: Any, allowed: list[str] | None) -> str | None:
    error = _check_url_ssrf_w3(url)
    if error:
        return error
    origin = _origin(url)
    if origin is None or (allowed is not None and not any(_psl_host_subsumed(origin[1], h) for h in allowed)):
        return "TRANSPORT_ENDPOINT_DENIED"
    return None


def _model_path(path: Any) -> str | None:
    """Compare absolute drive paths with either spelling of the separator."""
    if not isinstance(path, str):
        return None
    if re.match(r"^[a-zA-Z]:[/\\]", path):
        path = path.replace("/", "\\")
    return None if _is_shared_tmp_path(path) else path.replace("\\", "/")


def _under_model_root(path: Any, roots: Any) -> bool:
    target = _model_path(path)
    if not target or not isinstance(roots, list):
        return False
    normalized = [_model_path(root) for root in roots]
    return None not in normalized and any(target.startswith(root + "/") for root in normalized if root)


def _model_source_error(source: dict[str, Any], allowed: list[str] | None = None,
                        roots: list[str] | None = None) -> str | None:
    """Step 8 for catalog and fetch sources. Only fetch requests have a root ceiling."""
    if "path" in source:
        if not _model_path(source["path"]) or (roots is not None and not _under_model_root(source["path"], roots)):
            return "TRANSPORT_ENDPOINT_DENIED"
    for key in ("url", "torrent_url"):
        if key in source:
            err = _model_url_error(source[key], allowed)
            if err:
                return err
    if source["fetcher"] == "huggingface" and allowed is not None and not any(
        _psl_host_subsumed("huggingface.co", h) for h in allowed
    ):
        return "TRANSPORT_ENDPOINT_DENIED"
    if "magnet" in source:
        found = False
        for param in source["magnet"].split("&")[1:]:
            key, _, value = param.partition("=")
            if key not in ("tr", "dn", "xl"):
                return "TRANSPORT_ENDPOINT_DENIED"
            if key != "tr":
                continue
            tracker = unquote(value)
            if not tracker.startswith("https://") or _model_url_error(tracker, allowed):
                return "TRANSPORT_ENDPOINT_DENIED"
            found = True
        if not found:
            return "TRANSPORT_ENDPOINT_DENIED"
    if "path" not in source and allowed == []:
        return "TRANSPORT_ENDPOINT_DENIED"
    return None


def _validate_local_model_endpoint(ep: Any, *, wire_mode: bool = False) -> str | None:
    """Validate attached local-model endpoint: strict loopback http://127.0.0.1 / [::1] (no userinfo) or safe UDS <= 96B."""
    if not isinstance(ep, str) or not ep:
        return "WIRE_MEMBER" if wire_mode else "TRANSPORT_ENDPOINT_DENIED"
    if ep.startswith("/"):
        if _is_shared_tmp_path(ep):
            return "WIRE_MEMBER" if wire_mode else "TRANSPORT_ENDPOINT_DENIED"
        if len(ep.encode("utf-8")) > 96:
            return "WIRE_MEMBER" if wire_mode else "RESOURCE_LIMIT_EXCEEDED"
        return None
    if not _loopback_origin(ep):
        return "TRANSPORT_ENDPOINT_DENIED"
    return None


def _check_gateway_headers(
    inject_hdr: Any,
    extra_hdrs: Any,
    cap_hdr: Any,
    zone_hdr: str | None = None,
) -> str | None:
    """Validate one ASCII-insensitive namespace for all injected headers."""
    names = [cap_hdr or "X-Curator-Cap", inject_hdr, zone_hdr, *(extra_hdrs or {})]
    seen = set(_GATEWAY_FORBIDDEN_HEADERS)
    for name in names:
        if name is not None:
            normalized = _ascii_lower(name)
            if normalized in seen:
                return "WIRE_MEMBER"
            seen.add(normalized)
    return None


def _compute_model_bundle_digest(ctx: SpecContext, entries: Any) -> tuple[str | None, str | None]:
    """Compute canonical curator-model-bundle-sha256/2 sorted strictly ascending by UTF-8 rel_path; duplicate rel_path refuses WIRE_MEMBER."""
    if not isinstance(entries, list) or not entries:
        return None, "WIRE_MEMBER"
    seen: set[str] = set()
    norm: list[dict[str, Any]] = []
    for ent in entries:
        if not isinstance(ent, dict) or set(ent) != {"bytes", "rel_path", "sha256"}:
            return None, "WIRE_MEMBER"
        rp = ent.get("rel_path")
        b = ent.get("bytes")
        sh = ent.get("sha256")
        if (
            not isinstance(rp, str)
            or _u151_nfc(rp) != rp
            or _validate_rel_path_segments(rp) is not None
            or rp in seen
            or type(b) is not int
            or b < 1
            or b > MAX_UINT53
            or not isinstance(sh, str)
            or not _OID_SHA256_HEX_RE.match(sh)
        ):
            return None, "WIRE_MEMBER"
        seen.add(rp)
        norm.append({"bytes": b, "rel_path": rp, "sha256": sh})
    if _validate_tree_paths_cr_lock_005(ctx, [(e["rel_path"], "file") for e in norm]):
        return None, "WIRE_MEMBER"
    norm.sort(key=lambda e: e["rel_path"].encode("utf-8"))
    h = hashlib.sha256(b"curator-model-bundle-sha256/2\x00" + jcs_encode(norm).encode("utf-8")).hexdigest()
    return f"sha256:{h}", None


def _wire_signature_sets(obj: dict[str, Any], obj_type: str):
    """Visit typed signature sets only, leaving opaque data and extensions alone."""
    if obj_type in WRAPPED_REGISTRY_TYPES:
        yield obj["signatures"]
    elif obj_type == "curator-registry-entries-page/2":
        for entry in obj["entries"]:
            if "record" in entry:
                yield entry["record"]["signatures"]
    elif obj_type == "curator-trust-ticket/2":
        yield obj["release"]["signatures"]
        for record in obj["notarizations"] + obj.get("state_records", []):
            yield record["signatures"]
    elif obj_type == "curator-offline-bundle/2":
        for ticket in obj["tickets"]:
            yield from _wire_signature_sets(ticket, "curator-trust-ticket/2")
    elif (obj_type == "curator-provider-envelope/2" and obj["direction"] == "request"
          and obj["role"] == "trust-verifier/1"):
        payload = obj["payload"]
        if "signature_set" in payload:
            yield payload["signature_set"]
        for key in ("ticket", "bundle"):
            if key in payload:
                yield from _wire_signature_sets(payload[key], payload[key]["type"])


def _validate_w3_wire_semantics(ctx: SpecContext, obj: dict[str, Any], obj_type: str) -> str | None:
    """Wave 3 Step 8 wire semantics (runs strictly AFTER closed Draft 2020-12 JSON Schema validation).

    Enforces cross-field invariants that JSON Schema cannot express:
    binding.request_digest, SessionHostSpawnRequest token distinctness & FD disjointness,
    LaunchSpec TTL/FDs, RunOperationRecord key derivation, EnvSecretFrame base64/NUL hygiene,
    ClaimsIndex unique lease_id / derived key parity / total sort order, and MCP/ToolProvider SSRF + uniqueness.
    """
    if _has_proto_pollution_keys(obj):
        return "WIRE_MEMBER"
    if obj_type == "curator-launch-descriptor/1":
        if not _descriptor_paths_valid(ctx, obj):
            return "WIRE_MEMBER"
        return None
    for signature_set in _wire_signature_sets(obj, obj_type):
        policy = signature_set["policy"]
        keys = _validate_threshold_policy_pks(ctx, policy["alg"], policy["pks"])
        if keys is None or policy["m"] > len(keys):
            return "CRYPTO_KEY_INVALID"
        indices = [entry["i"] for entry in signature_set["sigs"]]
        if indices != sorted(set(indices)) or indices[-1] >= len(keys):
            return "CRYPTO_KEY_INVALID"
        if len(indices) < policy["m"]:
            return "CRYPTO_SIGNATURE_INVALID"
    if obj_type == "curator-provider-envelope/2":
        binding = obj.get("binding")
        payload = obj["payload"]
        direction = obj.get("direction")
        role = obj.get("role")
        operation = obj.get("operation")
        # T-3 (SPEC-05:44): recompute binding.request_digest strictly on direction == "request" (response echoes request digest!)
        if direction == "request" and isinstance(binding, dict) and "request_digest" in binding:
            try:
                rd_canon = jcs_encode(
                    {"operation": obj["operation"], "payload": payload},
                    allow_signed_int=True,
                    allow_lf=True,
                    allow_tab=True,
                ).encode("utf-8")
            except ValueError as exc:
                return str(exc)
            if binding["request_digest"] != "sha256:" + hashlib.sha256(rd_canon).hexdigest():
                return "WIRE_MEMBER"
        if direction == "request" and role == "session-host/1" and operation == "spawn":
            if (
                not isinstance(binding, dict)
                or payload.get("operation_id") != obj.get("operation_id")
                or binding.get("session_id") != payload.get("session_id")
                or binding.get("launch_id") != payload.get("launch_id")
                or binding.get("fencing_token") != payload.get("fencing_token")
            ):
                return "WIRE_MEMBER"
            # ST-H4 & ST-M3: host_admin_token, read_capability_token, control_capability_token, and env_secret_pipe_nonce MUST be pairwise distinct
            spawn_tokens = [
                payload.get("host_admin_token"),
                payload.get("read_capability_token"),
                payload.get("control_capability_token"),
            ]
            if "env_secret_pipe_nonce" in payload:
                spawn_tokens.append(payload["env_secret_pipe_nonce"])
            if any(not isinstance(t, str) for t in spawn_tokens) or len(spawn_tokens) != len(set(spawn_tokens)):
                return "WIRE_MEMBER"
            extra_fds: set[int] = {payload["env_secret_fd"]} if "env_secret_fd" in payload else set()
            ls = payload["launch_spec"]
            if ls.get("launch_id") != payload.get("launch_id") or ("session_id" in ls and ls["session_id"] != payload.get("session_id")):
                return "WIRE_MEMBER"
            # ST-M3: binding.plan_digest == launch_spec.plan_digest whenever binding.plan_digest is present
            if "plan_digest" in binding and binding["plan_digest"] != ls.get("plan_digest"):
                return "WIRE_MEMBER"
            ls_err = _check_launch_spec_w3(ls, extra_reserved_fds=extra_fds)
            if ls_err:
                return ls_err
        elif direction == "request" and role == "session-host/1" and operation in ("deliver", "send", "keys", "stop", "reconcile"):
            if (
                not isinstance(binding, dict)
                or payload.get("operation_id") != obj.get("operation_id")
                or binding.get("session_id") != payload.get("session_id")
                or binding.get("fencing_token") != payload.get("fencing_token")
                or (operation != "reconcile" and binding.get("launch_id") != payload.get("launch_id"))
                or (operation == "reconcile" and "launch_id" in binding and "launch_id" in payload and binding["launch_id"] != payload["launch_id"])
            ):
                return "WIRE_MEMBER"
            if operation == "reconcile" and payload.get("host_admin_token") == payload.get("control_capability_token"):
                return "WIRE_MEMBER"
            if operation == "send":
                ok_b64, _ = _decode_canonical_padded_b64(payload.get("bytes_b64"))
                if not ok_b64:
                    return "WIRE_MEMBER"
        elif direction == "request" and role == "session-host/1" and operation == "attach":
            # ST-H3: attach[read_only=false] MUST carry binding matching (session_id, launch_id, fencing_token); any optional binding on read_only=true is cross-checked too
            if payload.get("read_only") is False:
                if (
                    not isinstance(binding, dict)
                    or binding.get("session_id") != payload.get("session_id")
                    or binding.get("launch_id") != payload.get("launch_id")
                    or binding.get("fencing_token") != payload.get("fencing_token")
                ):
                    return "WIRE_MEMBER"
            elif isinstance(binding, dict):
                for bk in ("session_id", "launch_id", "fencing_token"):
                    if bk in binding and bk in payload and binding[bk] != payload[bk]:
                        return "WIRE_MEMBER"
        elif direction == "request" and role == "session-host/1":
            # ST-H3: cross-check optional binding fields against payload on read ops (status, read-tail, events)
            if isinstance(binding, dict):
                for bk in ("session_id", "launch_id", "fencing_token"):
                    if bk in binding and bk in payload and binding[bk] != payload[bk]:
                        return "WIRE_MEMBER"
        elif direction == "request" and role == "credential-broker/1":
            # DEC-21 / A-B08: Enforce binding.{session_id, launch_id, request_digest} strictly on the 3 mutating session-scoped ops
            if operation in ("prepare-lease", "revoke-lease", "resolve-env-secret"):
                if (
                    not isinstance(binding, dict)
                    or "request_digest" not in binding
                    or binding.get("session_id") != payload.get("session_id")
                    or binding.get("launch_id") != payload.get("launch_id")
                ):
                    return "WIRE_MEMBER"
                if operation == "prepare-lease":
                    bat = payload.get("broker_admin_token")
                    cap_sha = payload.get("session_capability_token_sha256")
                    if (
                        not isinstance(bat, str)
                        or not isinstance(cap_sha, str)
                        or bat == cap_sha
                        or hashlib.sha256(bat.encode("ascii")).hexdigest() == cap_sha
                    ):
                        return "WIRE_MEMBER"
        elif direction == "request" and role == "build-driver/1" and operation == "build":
            b_env = payload.get("build_env")
            if not isinstance(b_env, dict) or any(
                not isinstance(k, str) or not isinstance(v, str) or _has_build_env_control_chars(v)
                for k, v in b_env.items()
            ):
                return "ARTIFACT_POLICY_DENIED"
            cspec = payload.get("containment_spec")
            cprof = cspec.get("profile") if isinstance(cspec, dict) else None
            pid_b = obj.get("provider_id")
            if cprof == "build-go-v1" or pid_b in ("build-go-v1", "go-v1", "go-repository-v1") or "go_compiler" in payload:
                for req_k, req_v in GO_REQUIRED_BUILD_ENV.items():
                    if b_env.get(req_k) != req_v:
                        return "ARTIFACT_POLICY_DENIED"
                if any(k not in GO_HERMETIC_BUILD_ENV_ALLOWLIST for k in b_env):
                    return "ARTIFACT_POLICY_DENIED"
                b_path_keys: tuple[str, ...] = ("HOME", "TMPDIR", "TEMP", "TMP", "GOCACHE", "GOMODCACHE")
            elif cprof == "build-rust-v1" or pid_b in ("build-rust-v1", "rust-v1"):
                if any(k not in RUST_HERMETIC_BUILD_ENV_ALLOWLIST for k in b_env):
                    return "ARTIFACT_POLICY_DENIED"
                if "SOURCE_DATE_EPOCH" in b_env and not _SOURCE_DATE_EPOCH_RE.match(b_env["SOURCE_DATE_EPOCH"]):
                    return "ARTIFACT_POLICY_DENIED"
                b_path_keys = ("CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME", "TMPDIR", "TEMP", "TMP")
            elif cprof == "build-swiftpm-v1" or pid_b in ("build-swiftpm-v1", "swiftpm-v1"):
                if any(k not in SWIFTPM_HERMETIC_BUILD_ENV_ALLOWLIST for k in b_env):
                    return "ARTIFACT_POLICY_DENIED"
                if "SOURCE_DATE_EPOCH" in b_env and not _SOURCE_DATE_EPOCH_RE.match(b_env["SOURCE_DATE_EPOCH"]):
                    return "ARTIFACT_POLICY_DENIED"
                b_path_keys = ("SWIFTPM_CACHE_DIR", "TMPDIR", "TEMP", "TMP")
            else:
                all_build_allow = GO_HERMETIC_BUILD_ENV_ALLOWLIST | RUST_HERMETIC_BUILD_ENV_ALLOWLIST | SWIFTPM_HERMETIC_BUILD_ENV_ALLOWLIST
                if any(k not in all_build_allow for k in b_env):
                    return "ARTIFACT_POLICY_DENIED"
                if "SOURCE_DATE_EPOCH" in b_env and not _SOURCE_DATE_EPOCH_RE.match(b_env["SOURCE_DATE_EPOCH"]):
                    return "ARTIFACT_POLICY_DENIED"
                b_path_keys = (
                    "HOME", "TMPDIR", "TEMP", "TMP", "GOCACHE", "GOMODCACHE",
                    "CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME", "SWIFTPM_CACHE_DIR",
                )
            for bpk in b_path_keys:
                if bpk in b_env and _is_blocked_scratch_dir(b_env[bpk]):
                    return "CONTAINMENT_UNAVAILABLE"
            if _is_blocked_scratch_dir(payload.get("scratch_dir")):
                return "CONTAINMENT_UNAVAILABLE"
            return None
        elif direction == "request" and role == "tool-provider/1" and operation == "fetch":
            dl_url = payload["download_url"]
            u_err = _check_url_ssrf_w3(dl_url)
            if u_err:
                return u_err
            dl_orig = _origin(dl_url)
            if dl_orig is None or not _endpoint_in_allowlist(dl_orig, payload.get("allowed_hosts")):
                return "TRANSPORT_ENDPOINT_DENIED"
            return None
        elif direction == "request" and role == "trust-verifier/1" and operation == "sync-state":
            return _check_url_ssrf_w3(payload["endpoint"])
        elif direction == "request" and role in ("network-gateway/1", "sandbox-runtime/1", "custody-signer/1", "service-broker/1"):
            def _fenced_mismatch(need_launch: bool) -> bool:
                return (
                    not isinstance(binding, dict)
                    or payload.get("operation_id") != obj.get("operation_id")
                    or binding.get("session_id") != payload.get("session_id")
                    or binding.get("fencing_token") != payload.get("fencing_token")
                    or (need_launch and binding.get("launch_id") != payload.get("launch_id"))
                )

            if role == "network-gateway/1" and operation in ("acquire", "release"):
                if _fenced_mismatch(operation == "acquire"):
                    return "WIRE_MEMBER"
                if operation == "acquire":
                    uo = payload.get("upstream_override")
                    src = payload.get("secret_return_channel")
                    uo_bad = (
                        (payload["driver"] == "policy-proxy" and not isinstance(uo, dict))
                        or (isinstance(src, dict) and src.get("channel") == "file_0600" and _is_shared_tmp_path(src["handle_or_ref"]))
                    )
                    if isinstance(uo, dict):
                        ep = uo["endpoint"]
                        csc = uo["cap_secret_channel"]
                        if uo["transport"] == "loopback-http-header-cap" and not _loopback_origin(ep, tls=False):
                            return "TRANSPORT_ENDPOINT_DENIED"
                        uo_bad = (
                            uo_bad
                            or bool(_check_gateway_headers(None, None, uo.get("cap_header")))
                            or (uo["transport"] == "uds-http" and (not ep.startswith("/") or _is_shared_tmp_path(ep) or len(ep.encode("utf-8")) > ctx.limits["uds_max_bytes"]))
                            or (uo["transport"] == "loopback-http-header-cap" and uo["host_header"] != ep.split("://", 1)[1])
                            or (csc["channel"] == "inherited_fd" and not _INTER_HOP_HANDLE_RE.match(csc["handle_or_ref"]))
                            or (csc["channel"] == "file_0600" and _is_shared_tmp_path(csc["handle_or_ref"]))
                        )
                    if uo_bad:
                        return "WIRE_MEMBER"
                    if "idempotency_request_digest" in payload:
                        if _compute_acquire_idempotency_digest(payload) != payload["idempotency_request_digest"]:
                            return "CRYPTO_DIGEST_MISMATCH"
            elif role == "sandbox-runtime/1" and operation in ("plan-sandbox", "wrap-exec"):
                if operation == "wrap-exec" and _fenced_mismatch(True):
                    return "WIRE_MEMBER"
                sp_err, _ = _check_sandbox_policy_w3(
                    payload["containment_spec"],
                    resolved_roots=payload.get("resolved_roots") if operation == "wrap-exec" else None,
                    resolved_endpoints=payload.get("resolved_endpoints") if operation == "wrap-exec" else None,
                )
                if sp_err:
                    return sp_err
            elif role == "custody-signer/1" and operation == "sign":
                if payload.get("operation_id") != obj.get("operation_id"):
                    return "WIRE_MEMBER"
                _, cs_err, _ = _check_custody_sign_payload_w3(
                    ctx,
                    profile=payload["profile"],
                    object_type=payload["object_type"],
                    algorithm=payload["algorithm"],
                    jcs_payload_b64=payload["jcs_payload_b64"],
                    key_role=payload["key_role"],
                    domain_separator=payload.get("domain_separator"),
                    preimage_mode=payload.get("preimage_mode"),
                )
                if cs_err:
                    return cs_err
            elif role == "service-broker/1" and operation in ("register-session", "acquire-endpoint", "revoke-session"):
                src = payload.get("secret_return_channel")
                bat_bad = operation == "register-session" and (
                    payload["broker_admin_token"] == payload["session_capability_token_sha256"]
                    or hashlib.sha256(payload["broker_admin_token"].encode("ascii")).hexdigest() == payload["session_capability_token_sha256"]
                )
                if (
                    _fenced_mismatch(operation != "revoke-session")
                    or bat_bad
                    or (isinstance(src, dict) and src.get("channel") == "file_0600" and _is_shared_tmp_path(src["handle_or_ref"]))
                ):
                    return "WIRE_MEMBER"
        elif direction == "request" and role == "model-fetcher/1":
            if operation in ("fetch", "cancel") and payload.get("operation_id") != obj.get("operation_id"):
                return "WIRE_MEMBER"
            if "staging_dir" in payload and _model_path(payload["staging_dir"]) is None:
                return "WIRE_MEMBER"
            hosts = payload.get("allowed_model_hosts")
            roots = payload.get("local_file_allowed_roots", [])
            if any(not _is_valid_psl_host_rule(rule) for rule in hosts or []) or any(_model_path(r) is None for r in roots):
                return "WIRE_MEMBER"
            if operation == "fetch":
                source = payload["source"]
                if payload["fetcher"] != source["fetcher"]:
                    return "WIRE_MEMBER"
                files = payload["expected_files"]
                _, error = _compute_model_bundle_digest(ctx, files)
                if error:
                    return error
                error = _model_source_error(source, hosts, roots)
                if error:
                    return error
                if sum(f["bytes"] for f in files) > payload["max_bytes_quota"]:
                    return "RESOURCE_LIMIT_EXCEEDED"
        elif direction == "response":
            valid_codes = _get_refusal_codes(ctx)
            verdict = obj.get("verdict")
            rc = obj.get("refusal_code")
            if verdict in ("refuse", "close", "pending_close"):
                if not isinstance(rc, str) or rc not in valid_codes:
                    return "WIRE_MEMBER"
                if verdict == "refuse" and rc in CLOSING_REFUSAL_CODES:
                    return "WIRE_MEMBER"
            if verdict != "refuse":
                if role == "trust-verifier/1" and operation == "verify-signature":
                    if payload.get("valid") is False:
                        prc = payload.get("refusal_code")
                        if not isinstance(prc, str) or prc not in valid_codes or prc in CLOSING_REFUSAL_CODES:
                            return "WIRE_MEMBER"
                    if "warning_code" in payload:
                        valid_warnings = _get_warning_codes(ctx)
                        pwc = payload.get("warning_code")
                        if not isinstance(pwc, str) or pwc not in valid_warnings:
                            return "WIRE_MEMBER"
                elif role == "trust-verifier/1" and operation in ("verify-artifact", "verify-bundle", "check-revocation", "sync-state"):
                    obs = payload.get("observation")
                    adm = payload.get("admission")
                    obls = payload.get("obligations", [])
                    if verdict == "admit":
                        if adm != "admit":
                            return "WIRE_MEMBER"
                    elif verdict in ("close", "pending_close"):
                        if (
                            adm != "refuse"
                            or not obls
                            or not any(isinstance(o, dict) and o.get("refusal_code") == rc for o in obls)
                        ):
                            return "WIRE_MEMBER"
                if role == "tool-provider/1" and operation == "resolve" and "download_url" in payload:
                    return _check_url_ssrf_w3(payload["download_url"])
                if role == "model-fetcher/1" and operation == "fetch":
                    staged = payload["staged_files"]
                    digest, error = _compute_model_bundle_digest(ctx, staged)
                    if error:
                        return error
                    if digest != payload["bundle_sha256"] or sum(f["bytes"] for f in staged) != payload["total_bytes"]:
                        return "MODEL_DIGEST_MISMATCH"
                if (
                    any(
                        desc["channel"] == "file_0600" and _is_shared_tmp_path(desc["handle_or_ref"])
                        for desc in payload.get("secret_channel_descriptors", [])
                    )
                    or (role == "custody-signer/1" and operation == "sign" and payload["profile"] == "curator_v2" and "alg" not in payload)
                ):
                    return "WIRE_MEMBER"
                if role == "network-gateway/1" and operation in ("acquire", "status"):
                    uds = payload.get("uds_socket_path")
                    if uds is not None and (_is_shared_tmp_path(uds) or len(uds.encode("utf-8")) > ctx.limits["uds_max_bytes"]):
                        return "WIRE_MEMBER"
                    if _check_gateway_headers(None, None, payload.get("capability_header")):
                        return "WIRE_MEMBER"
                    if any(_has_dot_path_segment(p) for p in payload.get("provider_prefixes", {}).values()):
                        return "WIRE_MEMBER"
                    for name in ("reverse_proxy_url", "connect_proxy_url"):
                        if name in payload and not _loopback_origin(
                            payload[name], tls=payload.get("data_plane_mode") == "loopback-https-ephemeral"
                        ):
                            return "TRANSPORT_ENDPOINT_DENIED"
                if role == "runtime-provider/1" and operation in ("plan-launch", "plan-import") and isinstance(payload.get("launch_spec"), dict):
                    if isinstance(binding, dict) and "plan_digest" in binding and binding["plan_digest"] != payload["launch_spec"].get("plan_digest"):
                        return "WIRE_MEMBER"
                    return _check_launch_spec_w3(payload["launch_spec"])
                if role == "runtime-provider/1" and operation == "plan-projection" and isinstance(payload.get("projection_plan"), dict):
                    xml_err = _check_projection_plan_xml_w2(payload["projection_plan"])
                    if xml_err:
                        return xml_err
                if role == "session-host/1" and operation == "read-tail":
                    ok_b64, _ = _decode_canonical_padded_b64(payload.get("tail_b64"))
                    if not ok_b64:
                        return "WIRE_MEMBER"
                if role == "credential-broker/1" and operation == "resolve-env-secret":
                    if "secret_value_b64" in payload:
                        ok_b64, raw_b = _decode_canonical_padded_b64(payload["secret_value_b64"])
                        if not ok_b64 or b"\x00" in raw_b:
                            return "WIRE_MEMBER"
        return None

    if obj_type == "curator-launch-spec/2":
        return _check_launch_spec_w3(obj)

    if obj_type == "curator-projection-plan/2":
        return _check_projection_plan_xml_w2(obj)

    if obj_type == "curator-session-capability/2":
        cap_toks = [obj["read_capability_token"], obj["control_capability_token"]]
        if "broker_capability_token" in obj:
            cap_toks.append(obj["broker_capability_token"])
        if len(cap_toks) != len(set(cap_toks)):
            return "WIRE_MEMBER"
        return None

    if obj_type == "curator-run-operation/2":
        expected_key = "run-" + hashlib.sha256(
            b"curator-run-op/2\x00" + obj["owner"].encode("utf-8") + b"\x00" + obj["operation_id"].encode("utf-8")
        ).hexdigest()[:32]
        if obj["run_op_key"] != expected_key:
            return "WIRE_MEMBER"
        # SCH-H3 / DEC-25: timestamp monotonicity, issued_at_unix > pruned_before_unix & ledger parity
        created_at = obj["created_at_unix"]
        if "updated_at_unix" in obj and obj["updated_at_unix"] < created_at:
            return "WIRE_MEMBER"
        if "issued_at_unix" in obj and obj["issued_at_unix"] > created_at:
            return "WIRE_MEMBER"
        if "pruned_before_unix" in obj and created_at < obj["pruned_before_unix"]:
            return "WIRE_MEMBER"
        if "issued_at_unix" in obj and "pruned_before_unix" in obj:
            if obj["issued_at_unix"] <= obj["pruned_before_unix"]:
                return "WIRE_MEMBER"
        # SCH-H3-F2 / F-C3-01: recursive curator-cli-envelope/2 semantic check, top-level & data fencing_token/operation_id parity & result_digest
        state = obj["state"]
        if "result_envelope" in obj:
            res_env = obj["result_envelope"]
            env_sem_err = _validate_w3_wire_semantics(ctx, res_env, "curator-cli-envelope/2")
            if env_sem_err is not None:
                return env_sem_err
            if "fencing_token" in res_env and res_env["fencing_token"] != obj.get("fencing_token"):
                return "WIRE_MEMBER"
            res_data = res_env.get("data")
            if isinstance(res_data, dict):
                if "operation_id" in res_data and res_data["operation_id"] != obj["operation_id"]:
                    return "WIRE_MEMBER"
                if state == "completed":
                    for fld in ("session_id", "launch_id", "fencing_token"):
                        if fld in obj and fld in res_data and obj[fld] != res_data[fld]:
                            return "WIRE_MEMBER"
            try:
                res_canon = jcs_encode(res_env, allow_lf=True).encode("utf-8")
            except ValueError as exc:
                return str(exc)
            expected_res_d = "sha256:" + hashlib.sha256(b"curator-run-result-digest/2\x00" + res_canon).hexdigest()
            if obj.get("result_digest") != expected_res_d:
                return "WIRE_MEMBER"
        return None

    if obj_type == "curator-run-request/2":
        # SCH-H3: RunRequest TTL bounds (<= 300s) and env/integration_env allowlist & secret checks
        iss = obj.get("issued_at_unix")
        exp = obj.get("expires_at_unix")
        if type(iss) is not int or type(exp) is not int or not (iss <= exp <= iss + 300):
            return "WIRE_MEMBER"
        reserved_upper = {
            _ascii_upper(str(v))
            for v in (
                set(ctx.env_allowlist.get("reserved_model_credential_vars", []))
                | set(ctx.env_allowlist.get("core_never_exports_to_child", []))
                | set(ctx.env_allowlist.get("core_synthesized_vars", []))
                | set(ctx.env_allowlist.get("core_only_ca_vars", []))
                | set(ctx.env_allowlist.get("network_route_managed_vars", []))
                | set(ctx.env_allowlist.get("allowlist_gui_host", []))
            )
        }
        suffixes_upper = tuple(_ascii_upper(str(s)) for s in ctx.env_allowlist.get("reserved_model_credential_suffixes", []))
        deny_patterns_upper = tuple(_ascii_upper(str(p)) for p in ctx.env_allowlist.get("explicit_denylist_patterns", []))
        integ_patterns_upper = tuple(_ascii_upper(str(p)) for p in ctx.env_allowlist.get("integration_reserved_patterns", []))
        non_integ_deny_upper = tuple(p for p in deny_patterns_upper if p not in integ_patterns_upper)
        env_map = obj.get("env") or {}
        integ_map = obj.get("integration_env") or {}
        env_keys_upper: set[str] = set()
        for k in env_map:
            ku = _ascii_upper(str(k))
            env_keys_upper.add(ku)
            if (
                ku in reserved_upper
                or any(ku.endswith(s) for s in suffixes_upper)
                or any(_ascii_star_glob_match(ku, pat) for pat in deny_patterns_upper + integ_patterns_upper)
            ):
                return "ENV_RESERVED_NAME"
        for k in integ_map:
            ku = _ascii_upper(str(k))
            if (
                ku in env_keys_upper
                or ku in reserved_upper
                or any(ku.endswith(s) for s in suffixes_upper)
                or any(_ascii_star_glob_match(ku, pat) for pat in non_integ_deny_upper)
            ):
                return "ENV_RESERVED_NAME"
        return None

    if obj_type == "curator-consumed-launches/2":
        # ST-M1: enforce strict ascending (issued_at_unix, launch_id) order, unique launch_id, and valid timestamps
        pruned_before = obj["pruned_before_unix"]
        seen_lids: set[str] = set()
        sort_keys: list[tuple[int, str]] = []
        for ent in obj["entries"]:
            lid = ent["launch_id"]
            iss = ent["issued_at_unix"]
            cons = ent["consumed_at_unix"]
            if lid in seen_lids:
                return "WIRE_MEMBER"
            seen_lids.add(lid)
            if iss <= pruned_before or cons < iss or cons > iss + 300:
                return "WIRE_MEMBER"
            sort_keys.append((iss, lid))
        if sort_keys != sorted(sort_keys):
            return "WIRE_MEMBER"
        return None

    if obj_type == "curator-env-secret-frame/2":
        return _check_env_secret_frame_w3(obj)

    if obj_type == "curator-auth-adapter/2":
        aa_err, _ = _check_auth_adapter_w3(obj)
        return aa_err

    if obj_type == "curator-home-marker/2":
        if "root_profile" in obj and obj["root_profile"] != obj["provisioning_origin"]["profile_name"]:
            return "WIRE_MEMBER"
        return None

    if obj_type == "curator-claims-index/2":
        seen_tuples: set[tuple[str, str, str]] = set()
        seen_key_modes: dict[tuple[str, str], set[str]] = {}
        sort_tuples: list[tuple[str, str, str]] = []
        common_boot_id: str | None = None
        for c in obj["claims"]:
            kk, k, lid, cmode = c["key_kind"], c["key"], c["lease_id"], c["mode"]
            tup = (kk, k, lid)
            if tup in seen_tuples:
                return "WIRE_MEMBER"
            seen_tuples.add(tup)
            # ST-H2: Reject conflicting exclusive entries on the same (key_kind, key)
            kpair = (kk, k)
            prev_modes = seen_key_modes.get(kpair)
            if prev_modes is not None:
                if cmode == "exclusive" or "exclusive" in prev_modes:
                    return "WIRE_MEMBER"
                prev_modes.add(cmode)
            else:
                seen_key_modes[kpair] = {cmode}
            if kk == "file_id":
                wf = c["workspace_file_id"]
                if k != f"file_id:{wf['platform']}:{wf['volume_id']}:{wf['file_id']}":
                    return "WIRE_MEMBER"
                bid = wf["boot_id"]
                if common_boot_id is None:
                    common_boot_id = bid
                elif bid != common_boot_id:
                    return "WIRE_MEMBER"
            elif kk == "parent_leaf":
                pf = c["parent_dir_file_id"]
                if k != f"parent_leaf:{pf['platform']}:{pf['volume_id']}:{pf['file_id']}:{c['leaf_hex']}":
                    return "WIRE_MEMBER"
                bid = pf["boot_id"]
                if common_boot_id is None:
                    common_boot_id = bid
                elif bid != common_boot_id:
                    return "WIRE_MEMBER"
            sort_tuples.append(tup)
        if sort_tuples != sorted(sort_tuples):
            return "WIRE_MEMBER"
        return None

    if obj_type in ("curator-skillfile/2", "curator-skill/2", "curator-context-manifest/2"):
        if obj_type == "curator-skillfile/2":
            for sname, sdef in (obj.get("sources") or {}).items():
                if isinstance(sdef, dict) and sdef.get("kind") == "git":
                    ep_err = _validate_git_endpoint_and_ssrf(ctx, sdef.get("url"))
                    if ep_err:
                        return ep_err
                    for mir in sdef.get("mirrors") or []:
                        m_err = _validate_git_endpoint_and_ssrf(ctx, mir)
                        if m_err:
                            return m_err
            for sel in list(obj.get("skills") or []) + list(obj.get("contexts") or []):
                if "range" in sel and not _is_valid_range_syntax(sel["range"]):
                    return "MANIFEST_INVALID"
            mcps = obj.get("mcp")
        elif obj_type == "curator-skill/2":
            desc = obj.get("description")
            if isinstance(desc, str):
                if any(_classify_hidden_unicode(ord(ch)) is not None for ch in desc) or _XML_BREAKOUT_RE.search(desc):
                    return "MANIFEST_INVALID"
            for sname, sep in (obj.get("sources") or {}).items():
                ep_err = _validate_git_endpoint_and_ssrf(ctx, sep)
                if ep_err:
                    return ep_err
            deps = obj.get("dependencies") or {}
            for sd in deps.get("skills") or []:
                ssrc = sd.get("source", "")
                if isinstance(ssrc, str) and ("://" in ssrc or ":" in ssrc):
                    ep_err = _validate_git_endpoint_and_ssrf(ctx, ssrc)
                    if ep_err:
                        return ep_err
                if "range" in sd and not _is_valid_range_syntax(sd["range"]):
                    return "MANIFEST_INVALID"
            seen_cmds_w2: set[str] = set()
            for bd in deps.get("builds") or []:
                b_sdir = bd.get("source_dir")
                if isinstance(b_sdir, str) and _build_source_dir_overlaps_runtime_roots(ctx, b_sdir):
                    return "MANIFEST_INVALID"
                if "repo_url" in bd:
                    ep_err = _validate_git_endpoint_and_ssrf(ctx, bd["repo_url"])
                    if ep_err:
                        return ep_err
                if "range" in bd and not _is_valid_range_syntax(bd["range"]):
                    return "MANIFEST_INVALID"
                bcmd = bd.get("command")
                if isinstance(bcmd, str):
                    bc_low = _ascii_lower(bcmd)
                    if bc_low in seen_cmds_w2:
                        return "MANIFEST_INVALID"
                    seen_cmds_w2.add(bc_low)
            for scd in deps.get("scripts") or []:
                scmd = scd.get("command")
                if isinstance(scmd, str):
                    sc_low = _ascii_lower(scmd)
                    if sc_low in seen_cmds_w2:
                        return "MANIFEST_INVALID"
                    seen_cmds_w2.add(sc_low)
            for td in deps.get("tools") or []:
                tcmd = td.get("command") if "command" in td else td.get("name")
                if isinstance(tcmd, str):
                    tc_low = _ascii_lower(tcmd)
                    if tc_low in seen_cmds_w2:
                        return "MANIFEST_INVALID"
                    seen_cmds_w2.add(tc_low)
            mcps = deps.get("mcp")
        else:
            for sname, sep in (obj.get("sources") or {}).items():
                ep_err = _validate_git_endpoint_and_ssrf(ctx, sep)
                if ep_err:
                    return ep_err
            reqs = obj.get("requires") or {}
            for ritem in list(reqs.get("contexts") or []) + list(reqs.get("skills") or []):
                rsrc = ritem.get("source", "")
                if isinstance(rsrc, str) and ("://" in rsrc or ":" in rsrc):
                    ep_err = _validate_git_endpoint_and_ssrf(ctx, rsrc)
                    if ep_err:
                        return ep_err
                if "range" in ritem and not _is_valid_range_syntax(ritem["range"]):
                    return "MANIFEST_INVALID"
            mcps = reqs.get("mcp")
            for a_ent in reqs.get("auth") or []:
                if isinstance(a_ent, dict) and a_ent.get("type") == "curator-auth-adapter/2":
                    aa_err, _ = _check_auth_adapter_w3(a_ent)
                    if aa_err:
                        return aa_err
        if isinstance(mcps, list):
            seen_names: set[str] = set()
            for m in mcps:
                nm = m["name"]
                if nm in seen_names:
                    return "WIRE_MEMBER"
                seen_names.add(nm)
                srv = m.get("server")
                if isinstance(srv, dict):
                    if srv.get("kind") == "endpoint":
                        u_err = _check_url_ssrf_w3(srv["endpoint"])
                        if u_err:
                            return u_err
                    elif srv.get("kind") == "package":
                        if not _is_valid_mcp_package_ref(srv.get("package_ref")):
                            return "WIRE_MEMBER"
        return None

    if obj_type in ("curator-config-system/2", "curator-config-machine/2", "curator-config-profile/2"):
        for ep in obj.get("registry_endpoints") or []:
            u_err = _check_url_ssrf_w3(ep)
            if u_err:
                return u_err
        if obj_type == "curator-config-system/2":
            mbc = obj.get("machine_base_context")
            if isinstance(mbc, dict) and "source_endpoint" in mbc:
                ep_err = _validate_git_endpoint_and_ssrf(ctx, mbc["source_endpoint"])
                if ep_err:
                    return ep_err
            for ipat in obj.get("integration_env_patterns") or []:
                env_err = _validate_integration_env_pattern(ctx, ipat)
                if env_err:
                    return env_err
            for pvar in obj.get("passthrough_env_ceiling") or []:
                env_err = _validate_passthrough_env_name(ctx, pvar)
                if env_err:
                    return env_err
            gp = obj.get("gateway_policies") or {}
            seen_gw_names: set[str] = set(gp.keys())
            for pol in gp.values():
                for alias in pol["aliases"]:
                    if alias in seen_gw_names:
                        return "WIRE_MEMBER"
                    seen_gw_names.add(alias)
            for cid in obj.get("gateway_chains") or {}:
                if cid in seen_gw_names:
                    return "GATEWAY_CHAIN_INVALID"
        elif obj_type == "curator-config-machine/2":
            ovs = obj.get("overlays")
            if isinstance(ovs, dict):
                for ov_k in ("process", "operator"):
                    ov = ovs.get(ov_k)
                    if isinstance(ov, dict) and "source_endpoint" in ov:
                        ep_err = _validate_git_endpoint_and_ssrf(ctx, ov["source_endpoint"])
                        if ep_err:
                            return ep_err
            for tc in obj.get("transport_credentials") or []:
                co = tc.get("canonical_origin") if isinstance(tc, dict) else None
                if isinstance(co, str) and "://" in co:
                    co_hp = co.split("://", 1)[1].split("/", 1)[0]
                    hp_err, canon_h, _ = _validate_ascii_host_and_port(co_hp, allow_trailing_dot=False)
                    if hp_err or not canon_h:
                        return "SCOPE_SOURCE_INVALID"
                    if _ssrf_blocked_for_target(canon_h.strip("[]"), None, None, False):
                        return "TRANSPORT_ENDPOINT_DENIED"
        knobs_obj = obj.get("knobs")
        knobs_env = knobs_obj.get("env") if isinstance(knobs_obj, dict) else None
        if isinstance(knobs_env, dict):
            for pvar in knobs_env.get("passthrough_allowlist") or []:
                env_err = _validate_passthrough_env_name(ctx, pvar)
                if env_err:
                    return env_err
            for ipat in knobs_env.get("integration_allowlist") or []:
                env_err = _validate_integration_env_pattern(ctx, ipat)
                if env_err:
                    return env_err
        knobs_net = knobs_obj.get("network") if isinstance(knobs_obj, dict) else None
        if isinstance(knobs_net, dict):
            for hk in ("allowed_model_hosts", "internal_no_proxy_suffixes"):
                for hrule in knobs_net.get(hk) or []:
                    if not _is_valid_psl_host_rule(hrule):
                        return "WIRE_MEMBER"
            for orig_u in knobs_net.get("allowed_gateway_origins") or []:
                u_err = _check_url_ssrf_w3(orig_u)
                if u_err:
                    return u_err
            for lroot in knobs_net.get("local_file_allowed_roots") or []:
                if _model_path(lroot) is None:
                    return "WIRE_MEMBER"
        return None

    if obj_type == "curator-import-bundle/2":
        for ev in obj.get("events") or []:
            ev_body = {k: v for k, v in ev.items() if k != "content_sha256"}
            try:
                ev_canon = jcs_encode(ev_body, allow_lf=True, allow_tab=True).encode("utf-8")
            except ValueError as exc:
                return str(exc)
            if ev.get("content_sha256") != hashlib.sha256(ev_canon).hexdigest():
                return "CRYPTO_DIGEST_MISMATCH"
        return None

    if obj_type == "curator-lock/2":
        lock_scope = obj.get("scope")
        seen_rids: set[tuple[str, str, str, str]] = set()
        sort_rids: list[tuple[bytes, bytes, bytes, bytes]] = []
        seen_mcp_names: set[str] = set()
        for ent in obj["entries"]:
            sp = ent.get("source_pin")
            if isinstance(sp, dict) and "endpoint" in sp:
                ep_err = _validate_git_endpoint_and_ssrf(ctx, sp["endpoint"])
                if ep_err:
                    return ep_err
            ds = ent.get("declared_source")
            if isinstance(ds, dict) and "endpoint" in ds:
                ep_err = _validate_git_endpoint_and_ssrf(ctx, ds["endpoint"])
                if ep_err:
                    return ep_err
            reqs = ent.get("requirers")
            if isinstance(reqs, list):
                if "$root" in reqs or reqs != sorted(reqs):
                    return "WIRE_MEMBER"
            req_obj = ent.get("requested")
            if isinstance(req_obj, dict):
                if "range" in req_obj and not _is_valid_range_syntax(req_obj["range"]):
                    return "MANIFEST_INVALID"
                by_req = req_obj.get("by_requirer")
                if isinstance(by_req, dict):
                    for rc_ent in by_req.values():
                        if isinstance(rc_ent, dict) and "range" in rc_ent:
                            if not _is_valid_range_syntax(rc_ent["range"]):
                                return "MANIFEST_INVALID"
            mp = ent.get("mcp_pin")
            rid = ent["resource_id"]
            if rid.get("scope") != lock_scope:
                return "WIRE_MEMBER"
            rid_key = (rid["kind"], rid["source_id"], rid["dir"], rid["name"])
            if rid_key in seen_rids:
                return "WIRE_MEMBER"
            seen_rids.add(rid_key)
            sort_rids.append((
                rid["kind"].encode("utf-8"),
                rid["source_id"].encode("utf-8"),
                rid["dir"].encode("utf-8"),
                rid["name"].encode("utf-8"),
            ))
            if isinstance(mp, dict) or rid["kind"] == "mcp":
                nm = rid["name"]
                if nm in seen_mcp_names:
                    return "WIRE_MEMBER"
                seen_mcp_names.add(nm)
            if isinstance(mp, dict):
                if mp["server_kind"] == "endpoint":
                    u_err = _check_url_ssrf_w3(mp["endpoint_url"])
                    if u_err:
                        return u_err
                elif mp["server_kind"] == "package":
                    if not _is_valid_mcp_package_ref(mp.get("package_ref")):
                        return "WIRE_MEMBER"
        if sort_rids != sorted(sort_rids):
            return "WIRE_MEMBER"
        return None

    if obj_type == "curator-journal/2":
        def _lock_key_rank(lk: str) -> int:
            if lk == "trust.lock":
                return 0
            if lk.startswith("home-"):
                return 1
            if lk == "claims.lock":
                return 2
            if lk.startswith(("scope-", "catalogs/", "gateways/")):
                return 3
            if lk in ("local-model.lock", "store.lock"):
                return 4
            if lk == "generation.lock":
                return 5
            return 99

        lks = obj["lock_keys"]
        for lk in lks:
            lk_stem = lk[:-5] if lk.endswith(".lock") else lk
            if _ascii_lower(lk_stem.split(".", 1)[0]) in WINDOWS_RESERVED_DEVICES:
                return "WIRE_MEMBER"
            if lk_stem.startswith("scope-profile-"):
                pname = lk_stem[len("scope-profile-"):]
                if _ascii_lower(pname.split(".", 1)[0]) in WINDOWS_RESERVED_DEVICES:
                    return "WIRE_MEMBER"
        ranked = [(_lock_key_rank(lk), lk.encode("utf-8")) for lk in lks]
        if any(r == 99 for r, _ in ranked) or any(ranked[i] >= ranked[i + 1] for i in range(len(ranked) - 1)):
            return "WIRE_MEMBER"
        if "linearization_step_index" in obj:
            lidx = obj["linearization_step_index"]
            if type(lidx) is not int or not (0 <= lidx < len(obj["steps"])) or lidx > 255:
                return "WIRE_MEMBER"
        return None

    if obj_type == "curator-cli-envelope/2":
        valid_codes = _get_refusal_codes(ctx)
        valid_warnings = _get_warning_codes(ctx)
        verdict = obj.get("verdict")
        verb = obj.get("verb")
        ec = obj.get("exit_code")
        command = ctx.commands.get(verb)
        if not command or not command["supports_json"]:
            return "WIRE_MEMBER"
        rc = obj.get("refusal_code")
        sec_rc = obj.get("secondary_refusal_code")
        if rc is not None and (not isinstance(rc, str) or rc not in valid_codes):
            return "WIRE_MEMBER"
        if sec_rc is not None and (not isinstance(sec_rc, str) or sec_rc not in valid_codes):
            return "WIRE_MEMBER"
        for w in obj.get("warnings") or []:
            if not isinstance(w, dict) or w.get("code") not in valid_warnings:
                return "WIRE_MEMBER"
        obls = obj.get("obligations") or []
        if verdict == "admit":
            data = obj.get("data")
            if verb in ("exec", "run", "resume", "profile exec") and isinstance(data, dict) and data.get("classified_as") == "child_exit":
                if ec != data.get("child_exit_code"):
                    return "WIRE_MEMBER"
        if verdict == "refuse":
            if rc in CLOSING_REFUSAL_CODES:
                return "WIRE_MEMBER"
        if verdict in ("close", "pending_close"):
            if not any(isinstance(o, dict) and o.get("refusal_code") == rc for o in obls):
                return "WIRE_MEMBER"
        if verdict in ("refuse", "close", "pending_close"):
            rc_meta = ctx.refusal_codes.get(rc) if isinstance(rc, str) else None
            exp_ec = rc_meta.get("cli_exit_code") if rc_meta is not None else None
            if type(exp_ec) is not int or ec != exp_ec:
                return "WIRE_MEMBER"
            if isinstance(obj.get("data"), dict):
                data = obj["data"]
                if "reason" in data and obj.get("reason") is not None and data["reason"] != obj["reason"]:
                    return "WIRE_MEMBER"
                if "recovery_class" in data and "recovery_class" in obj and data["recovery_class"] != obj["recovery_class"]:
                    return "WIRE_MEMBER"
        return None

    if obj_type == "curator-gateway-profile/2":
        if not (obj["driver"] == "policy-proxy" and obj["upstream_base_url"] is None):
            u_err = _check_url_ssrf_w3(obj["upstream_base_url"])
            if u_err:
                return u_err
        rpm_p = obj.get("rpm_policy")
        if isinstance(rpm_p, dict) and rpm_p.get("windows"):
            wnames = [w["name"] for w in rpm_p["windows"]]
            if len(wnames) != len(set(wnames)):
                return "WIRE_MEMBER"
        auth = obj.get("auth") or {}
        if "issuer" in auth:
            i_err = _check_url_ssrf_w3(auth["issuer"])
            if i_err:
                return i_err
        hdr_err = _check_gateway_headers(
            auth.get("inject_header"),
            obj.get("extra_headers"),
            obj["local_transport"].get("capability_header"),
            (obj.get("connect_relay") or {}).get("zone_header"),
        )
        if hdr_err:
            return hdr_err
        proxy = obj.get("upstream_proxy")
        if proxy is not None:
            proxy_error = _check_url_ssrf_w3(proxy)
            if proxy_error:
                return proxy_error
        for owner in (obj, obj.get("connect_relay") or {}):
            if owner.get("ca_bundle_path") is not None and _is_shared_tmp_path(owner["ca_bundle_path"]):
                return "WIRE_MEMBER"
        hp_obj = obj.get("health_probe")
        if isinstance(hp_obj, dict) and _has_dot_path_segment(hp_obj["path"]):
            return "WIRE_MEMBER"
        if any(_has_dot_path_segment(p) for p in (obj.get("provider_prefixes") or {}).values()):
            return "WIRE_MEMBER"
        if any(_has_dot_path_segment(p) for p in obj.get("blocked_agent_path_prefixes") or []):
            return "WIRE_MEMBER"
        cr = obj.get("connect_relay")
        if isinstance(cr, dict):
            if "broker_url" in cr:
                b_err = _check_url_ssrf_w3(cr["broker_url"])
                if b_err:
                    return b_err
            for hk in ("login_allowed_hosts", "run_allowed_hosts", "blocked_hosts", "gui_connect_allowed_hosts"):
                for hrule in cr.get(hk) or []:
                    if not _is_valid_psl_host_rule(hrule):
                        return "WIRE_MEMBER"
            if any(
                _psl_host_rules_overlap(rh, bh)
                for phase in ("login_allowed_hosts", "run_allowed_hosts", "gui_connect_allowed_hosts")
                for rh in cr.get(phase, [])
                for bh in (cr.get("blocked_hosts") or [])
            ):
                return "WIRE_MEMBER"
        return None

    if obj_type == "curator-catalog/2":
        for tpl in (obj.get("gateway_templates") or {}).values():
            for uk in ("upstream_base_url", "issuer", "connect_broker_url"):
                if uk in tpl:
                    u_err = _check_url_ssrf_w3(tpl[uk])
                    if u_err:
                        return u_err
            hdr_err = _check_gateway_headers(tpl.get("auth_header"), tpl.get("extra_headers"), None)
            if hdr_err:
                return hdr_err
            if any(_has_dot_path_segment(p) for p in (tpl.get("provider_prefixes") or {}).values()):
                return "WIRE_MEMBER"
            for hk in ("connect_login_allowed_hosts", "connect_run_allowed_hosts"):
                for hrule in tpl.get(hk) or []:
                    if not _is_valid_psl_host_rule(hrule):
                        return "WIRE_MEMBER"
        for group in ("profiles", "overlays", "skills"):
            for entry in obj.get(group, {}).values():
                error = _validate_git_endpoint_and_ssrf(ctx, entry["source"])
                if error:
                    return error
        safe_launch = set(ctx.env_allowlist.get("safe_launch_env", []))
        for prof in (obj.get("profiles") or {}).values():
            rlp = prof.get("recommended_launch_params")
            if isinstance(rlp, dict) and "safe_launch_env" in rlp:
                if any(k not in safe_launch for k in rlp["safe_launch_env"]):
                    return "ENV_RESERVED_NAME"
        for mdl in (obj.get("models") or {}).values():
            for art in mdl["artifacts"].values():
                _, error = _compute_model_bundle_digest(ctx, art["files"])
                if error:
                    return error
                for source in art["sources"]:
                    error = _model_source_error(source)
                    if error:
                        return error
        return None

    if obj_type == "curator-local-model-profile/2":
        for key in ("executable", "weights_path", "uds_path"):
            if obj.get(key) is not None and _is_shared_tmp_path(obj[key]):
                return "WIRE_MEMBER"
        extra_args = obj.get("runtime_params", {}).get("operator_extra_args", [])
        if (obj["engine"] != "llama.cpp" and extra_args) or not _valid_tuning_args(extra_args):
            return "POLICY_WIDENING_FORBIDDEN"
        rp_obj = obj.get("readiness_probe")
        if isinstance(rp_obj, dict) and _has_dot_path_segment(rp_obj["path"]):
            return "WIRE_MEMBER"
        ep = obj.get("attached_endpoint")
        if isinstance(ep, str):
            ep_err = _validate_local_model_endpoint(ep, wire_mode=True)
            if ep_err:
                return ep_err
        ex_files = obj.get("extra_model_files")
        if ex_files:
            _, error = _compute_model_bundle_digest(ctx, ex_files)
            if error:
                return error
        return None

    if obj_type == "curator-launch-defaults/2":
        maps: list[dict[str, Any]] = []
        if "defaults" in obj:
            maps.append(obj["defaults"])
        for grp in ("profiles", "projects"):
            maps.extend((obj.get(grp) or {}).values())
        for amap in maps:
            for hcfg in amap.values():
                if any(_matches_denied_selector(arg, _DEFAULTS_DENIED_ARGS) for arg in hcfg.get("args", [])):
                    return "PASSTHROUGH_ARG_DENIED"
                for ek in hcfg.get("env") or {}:
                    env_err = _validate_passthrough_env_name(ctx, ek)
                    if env_err:
                        return env_err
        return None

    if obj_type == "curator-qualification-record/2":
        if any(not _is_valid_psl_host_rule(h) for h in obj.get("gui_bundle", {}).get("gui_connect_allowed_hosts", [])):
            return "WIRE_MEMBER"
        for key in ("allowlisted_native_tail", "qualified_provider_flags"):
            for item in obj.get(key, []):
                if isinstance(item, dict) and "value_pattern" in item:
                    pattern = item["value_pattern"]
                    if _W3_NON_RE2_RE.search(pattern):
                        return "WIRE_MEMBER"
                    try:
                        re.compile(pattern)
                    except (re.error, OverflowError):
                        return "WIRE_MEMBER"
        return None

    if obj_type == "curator-route-witness/2":
        if obj["issued_at_unix"] > obj["expires_at_unix"]:
            return "WIRE_MEMBER"
        for hrule in obj.get("gui_connect_allowed_hosts") or []:
            if not _is_valid_psl_host_rule(hrule):
                return "WIRE_MEMBER"
        wbody = {k: v for k, v in obj.items() if k not in ("signatures", "witness_digest")}
        exp_wd = "sha256:" + hashlib.sha256(
            b"curator-route-witness-digest/2\x00" + jcs_encode(wbody).encode("utf-8")
        ).hexdigest()
        if obj["witness_digest"] != exp_wd:
            return "CRYPTO_DIGEST_MISMATCH"
        return None

    return None


def _validate_passthrough_env_name(
    ctx: SpecContext,
    var: Any,
    *,
    allow_gui: bool = False,
    provider_reserved_vars: list[str] | set[str] | tuple[str, ...] | None = None,
) -> str | None:
    """Validate an env var name against SAFE_ENV_PASSTHROUGH_RE + all env-allowlist registries (EB-H6, EB-M1).

    Returns None if admitted, or "ENV_RESERVED_NAME" on syntax or denylist/reserved/synthesized/proxy/GUI/integration refusal.
    Shared by env_and_secret_check and compose_knobs(["env", "passthrough_allowlist"]).
    """
    if not isinstance(var, str) or not SAFE_ENV_PASSTHROUGH_RE.match(var):
        return "ENV_RESERVED_NAME"
    vu = _ascii_upper(var)
    reserved_upper = {
        _ascii_upper(str(v))
        for v in (
            set(ctx.env_allowlist["reserved_model_credential_vars"])
            | set(provider_reserved_vars or ())
            | set(ctx.env_allowlist.get("core_never_exports_to_child", []))
            | set(ctx.env_allowlist.get("core_synthesized_vars", []))
            | set(ctx.env_allowlist.get("network_route_managed_vars", []))
        )
    }
    gui_vars_upper = {_ascii_upper(str(v)) for v in ctx.env_allowlist.get("allowlist_gui_host", [])}
    if vu in gui_vars_upper and not allow_gui:
        return "ENV_RESERVED_NAME"
    suffixes_upper = tuple(_ascii_upper(str(s)) for s in ctx.env_allowlist["reserved_model_credential_suffixes"])
    if vu in reserved_upper or any(vu.endswith(s) for s in suffixes_upper):
        return "ENV_RESERVED_NAME"
    deny_patterns_upper = tuple(
        _ascii_upper(str(p))
        for p in (
            list(ctx.env_allowlist.get("explicit_denylist_patterns", []))
            + list(ctx.env_allowlist.get("integration_reserved_patterns", []))
        )
    )
    if any(_ascii_star_glob_match(vu, pat) for pat in deny_patterns_upper):
        return "ENV_RESERVED_NAME"
    return None


def _ascii_star_globs_overlap(p1: str, p2: str) -> bool:
    """Return True iff there exists any ASCII string matching both '*'-only glob patterns p1 and p2."""
    m, n = len(p1), len(p2)
    dp = [[False] * (n + 1) for _ in range(m + 1)]
    dp[0][0] = True
    for i in range(m + 1):
        for j in range(n + 1):
            if i == 0 and j == 0:
                continue
            ok = False
            if i > 0 and p1[i - 1] == "*":
                ok = ok or dp[i - 1][j] or (j > 0 and dp[i][j - 1])
            if j > 0 and p2[j - 1] == "*":
                ok = ok or dp[i][j - 1] or (i > 0 and dp[i - 1][j])
            if i > 0 and j > 0 and p1[i - 1] != "*" and p2[j - 1] != "*":
                ok = ok or (p1[i - 1] == p2[j - 1] and dp[i - 1][j - 1])
            dp[i][j] = ok
    return dp[m][n]


def _validate_integration_env_pattern(ctx: SpecContext, pat: Any) -> str | None:
    """Cross-check an env.integration_allowlist / integration_env_patterns entry against syntax + all denylist/reserved/synthesized/proxy/GUI/credential registries (EB-H6-F1, F-C2-04a, A-W01).

    Permits exact registered integration_reserved_patterns (e.g. A2A_*) while refusing any exact name
    or wildcard pattern whose language intersects any denylisted, reserved, synthesized, CA, proxy,
    GUI, or credential-suffix pattern via exact deterministic DP wildcard-vs-wildcard intersection.
    """
    if not isinstance(pat, str) or not SAFE_ENV_INTEGRATION_RE.match(pat):
        return "ENV_RESERVED_NAME"
    pu = _ascii_upper(pat)
    reserved_upper = {
        _ascii_upper(str(v))
        for v in (
            set(ctx.env_allowlist.get("reserved_model_credential_vars", []))
            | set(ctx.env_allowlist.get("core_never_exports_to_child", []))
            | set(ctx.env_allowlist.get("core_synthesized_vars", []))
            | set(ctx.env_allowlist.get("core_only_ca_vars", []))
            | set(ctx.env_allowlist.get("network_route_managed_vars", []))
            | set(ctx.env_allowlist.get("allowlist_gui_host", []))
        )
    }
    suffixes_upper = tuple(_ascii_upper(str(s)) for s in ctx.env_allowlist.get("reserved_model_credential_suffixes", []))
    integ_patterns_upper = {_ascii_upper(str(p)) for p in ctx.env_allowlist.get("integration_reserved_patterns", [])}
    non_integ_deny_upper = tuple(
        _ascii_upper(str(p))
        for p in ctx.env_allowlist.get("explicit_denylist_patterns", [])
        if _ascii_upper(str(p)) not in integ_patterns_upper
    )
    if pu in integ_patterns_upper:
        return None
    if "*" not in pu:
        if pu in reserved_upper or any(pu.endswith(s) for s in suffixes_upper):
            return "ENV_RESERVED_NAME"
        if any(_ascii_star_glob_match(pu, dpat) for dpat in non_integ_deny_upper):
            return "ENV_RESERVED_NAME"
        return None
    # Deterministic wildcard-vs-wildcard intersection (no blind rstrip("*")):
    # refuse iff L(pu) intersects ANY exact reserved var, ANY credential suffix '*<suffix>',
    # or ANY non-integration explicit denylist pattern (exact, prefix, or suffix glob).
    if any(_ascii_star_glob_match(rv, pu) for rv in reserved_upper):
        return "ENV_RESERVED_NAME"
    if any(_ascii_star_globs_overlap(pu, "*" + s) for s in suffixes_upper):
        return "ENV_RESERVED_NAME"
    if any(_ascii_star_globs_overlap(pu, dpat) for dpat in non_integ_deny_upper):
        return "ENV_RESERVED_NAME"
    return None


def run_provider_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function SPEC-05 provider custody, anti-shadowing, secret-carrier, argv, idempotency & line-channel gate."""
    op = inp.get("op")
    if not _check_strict_bools(inp, _PROVIDER_GATE_BOOL_KEYS.get(op, ()) if isinstance(op, str) else ()):
        return _refuse("WIRE_MEMBER")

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

    if op == "admin_token_bootstrap":
        # G9-3. The immutable fixture supplies custody observations and a
        # synthetic frame, never an actual daemon credential or file path.
        via_fd = "admin_token_fd" in inp
        via_file = "admin_token_file" in inp
        if via_fd == via_file or inp.get("role") not in (
            "session-host/1",
            "credential-broker/1",
            "sandbox-runtime/1",
            "custody-signer/1",
            "service-broker/1",
        ):
            return _refuse("WIRE_MEMBER")
        if via_fd:
            fd = inp["admin_token_fd"]
            if type(fd) is not int or fd < 3 or inp.get("fd_readonly") is not True or inp.get("fd_disjoint") is not True:
                return _refuse("PROVIDER_PROTOCOL_ERROR")
        else:
            info = inp["admin_token_file"]
            if (not isinstance(info, dict) or info.get("private_parent") is not True
                    or info.get("owner_only") is not True or info.get("no_follow") is not True
                    or info.get("regular") is not True or type(info.get("nlink")) is not int or info["nlink"] != 1):
                return _refuse("PROVIDER_PROTOCOL_ERROR")
        frame = _decode_hex_exact(inp.get("frame_hex"), 65)
        if frame is None or not re.fullmatch(rb"[0-9a-f]{64}\n", frame) or inp.get("eof") is not True:
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        return _ok({"admin_token_sha256": hashlib.sha256(frame[:-1]).hexdigest()})

    if op == "host_client_frame":
        # Client framing works with no host implementation. No WAL, credential
        # comparison, fencing or provider process is involved.
        name = inp.get("host_op", "deliver")
        if name not in ctx.provider_roles["session-host/1"]["operations"]:
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        cap = ctx.limits["max_provider_payload_bytes" if name == "spawn" else "max_session_host_payload_bytes"]
        n = inp.get("payload_bytes", 0)
        if type(n) is not int:
            return _refuse("WIRE_MEMBER")
        if n < 0 or n > cap:
            return _refuse("WIRE_SIZE")
        if inp.get("recorded_argv") != inp.get("executed_argv"):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        return _ok({"argv_exact": True, "idempotent_replay": False})

    if op == "host_client":
        if not _module_closure_satisfied(ctx, "session-host-v1", set(inp["enabled_modules"])):
            return _refuse("MODULE_UNSUPPORTED", outputs={"reason": "module_disabled", "effects": []})
        if inp["operation_id"] != inp["reply_operation_id"]:
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        state = inp["reconcile_state"]
        if state == "unknown":
            return _refuse("LEASE_RECONCILE_REQUIRED", outputs={"lease_retained": True})
        if state not in ("started", "not_started"):
            return _refuse("WIRE_MEMBER")
        return _ok({"lease_retained": state == "started", "may_retry": state == "not_started"})

    if op == "session_host_op":
        enabled = set(inp.get("enabled_modules", ["core", "session-host-v1"]))
        if not _module_closure_satisfied(ctx, "session-host-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})
        host_op = inp.get("host_op", "deliver")
        for b_key in ("read_only", "enforce_auth", "session_exists", "wal_in_flight", "operation_tombstoned_or_expired"):
            if b_key in inp and type(inp[b_key]) is not bool:
                return _refuse("WIRE_MEMBER")
        read_only = inp.get("read_only", False) is True
        is_write_attach = host_op == "attach" and not read_only
        read_ops = {"status", "read-tail", "events"} | ({"attach"} if read_only else set())
        control_ops = {"deliver", "send", "keys", "stop", "reconcile"} | ({"attach"} if not read_only else set())
        valid_ops = {"describe", "spawn"} | read_ops | control_ops
        if not isinstance(host_op, str) or host_op not in valid_ops:
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        # Enforce pairwise distinct host_admin_token, read_capability_token, control_capability_token (DEC-07, ST-H4)
        exp_hat = inp.get("expected_host_admin_token")
        exp_rt = inp.get("expected_read_capability_token")
        exp_ct = inp.get("expected_control_capability_token")
        exp_toks = [str(t) for t in (exp_hat, exp_rt, exp_ct) if t is not None]
        if len(exp_toks) != len(set(exp_toks)):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        if host_op == "spawn":
            sp_hat = inp.get("observed_host_admin_token", inp.get("host_admin_token"))
            sp_rt = inp.get("observed_read_capability_token", inp.get("read_capability_token"))
            sp_ct = inp.get("observed_control_capability_token", inp.get("control_capability_token"))
            sp_nonce = inp.get("env_secret_pipe_nonce")
            sp_toks = [str(t) for t in (sp_hat, sp_rt, sp_ct, sp_nonce) if t is not None]
            if len(sp_toks) != len(set(sp_toks)):
                return _refuse("PROVIDER_PROTOCOL_ERROR")
        elif host_op == "reconcile":
            # F-C3-04: Enforce hat != ct on reconcile BEFORE returning not_started
            rec_hat = inp.get("observed_host_admin_token", inp.get("host_admin_token"))
            rec_ct = inp.get(
                "observed_control_capability_token",
                inp.get("control_capability_token", inp.get("observed_capability_token")),
            )
            if rec_hat is not None and rec_ct is not None and str(rec_hat) == str(rec_ct):
                return _refuse("PROVIDER_PROTOCOL_ERROR")
        cap_bytes = ctx.limits["max_provider_payload_bytes"] if host_op == "spawn" else ctx.limits["max_session_host_payload_bytes"]
        payload_bytes = inp.get("payload_bytes", 0)
        # Align payload_bytes / payload_file_byte_size with RUNNERS.md:294: non-int/bool -> WIRE_MEMBER; negative/oversized exact int -> WIRE_SIZE
        if type(payload_bytes) is not int:
            return _refuse("WIRE_MEMBER")
        if payload_bytes < 0 or payload_bytes > cap_bytes:
            return _refuse("WIRE_SIZE")
        # F-C3-05: Closed env_secret_channel allowlist & strict types on non-spawn SCM_RIGHTS fields
        raw_esc = inp.get("env_secret_channel")
        if raw_esc is not None:
            if not isinstance(raw_esc, str) or raw_esc not in ("inherited_fd", "scm_rights", "ephemeral_named_pipe"):
                return _refuse("WIRE_MEMBER")
        if host_op != "spawn":
            if "scm_num_fds" in inp and type(inp["scm_num_fds"]) is not int:
                return _refuse("WIRE_MEMBER")
            if "msg_ctrunc" in inp and type(inp["msg_ctrunc"]) is not bool:
                return _refuse("WIRE_MEMBER")
        # Enforce 1 <= payload_file_byte_size <= 1048576 on ALL deliver ops (not only pty_bracketed!)
        if host_op == "deliver":
            pf_size = inp.get("payload_file_byte_size")
            if pf_size is not None:
                if type(pf_size) is not int:
                    return _refuse("WIRE_MEMBER")
                if pf_size < 1 or pf_size > 1048576:
                    return _refuse("WIRE_SIZE")
        # Authenticate daemon host_admin_token (UNCONDITIONALLY on BOTH spawn & reconcile when enforce_auth is True,
        # regardless of session_exists!) and split capability tokens FIRST before session_exists or fencing_token checks (ST-H4-F1!)
        exp_legacy = inp.get("expected_capability_token")
        enforce_auth = inp.get("enforce_auth", False) or any(
            x is not None for x in (exp_hat, exp_rt, exp_ct, exp_legacy)
        )

        def _obs_ct() -> Any:
            return inp.get(
                "observed_control_capability_token",
                inp.get("control_capability_token", inp.get("observed_capability_token")),
            )

        def _obs_rt() -> Any:
            return inp.get(
                "observed_read_capability_token",
                inp.get("read_capability_token", inp.get("observed_capability_token")),
            )

        host_admin_verified = False
        if host_op in ("spawn", "reconcile"):
            if exp_hat is not None:
                obs_hat = inp.get("observed_host_admin_token", inp.get("host_admin_token"))
                if not isinstance(obs_hat, str) or _decode_hex_exact(obs_hat, 32) is None or not hmac.compare_digest(obs_hat, str(exp_hat)):
                    return _refuse("SESSION_OPERATION_CONFLICT")
                host_admin_verified = True
            elif enforce_auth:
                return _refuse("SESSION_OPERATION_CONFLICT")

        if host_op in read_ops:
            if exp_rt is not None:
                obs_rt = _obs_rt()
                if not isinstance(obs_rt, str) or not hmac.compare_digest(obs_rt, str(exp_rt)):
                    return _refuse("SESSION_OPERATION_CONFLICT")
            elif exp_legacy is not None:
                obs_ct = inp.get("observed_capability_token")
                if not isinstance(obs_ct, str) or not hmac.compare_digest(obs_ct, str(exp_legacy)):
                    return _refuse("SESSION_OPERATION_CONFLICT")
            elif enforce_auth:
                return _refuse("SESSION_OPERATION_CONFLICT")
        elif host_op in control_ops:
            if host_op == "reconcile" and inp.get("session_exists") is False:
                if enforce_auth:
                    obs_ct = _obs_ct()
                    if _decode_hex_exact(obs_ct, 32) is None:
                        return _refuse("SESSION_OPERATION_CONFLICT")
                    if exp_ct is not None and (not isinstance(obs_ct, str) or not hmac.compare_digest(obs_ct, str(exp_ct))):
                        return _refuse("SESSION_OPERATION_CONFLICT")
            elif exp_ct is not None:
                obs_ct = _obs_ct()
                if not isinstance(obs_ct, str) or not hmac.compare_digest(obs_ct, str(exp_ct)):
                    return _refuse("SESSION_OPERATION_CONFLICT")
            elif exp_legacy is not None:
                obs_ct = inp.get("observed_capability_token")
                if not isinstance(obs_ct, str) or not hmac.compare_digest(obs_ct, str(exp_legacy)):
                    return _refuse("SESSION_OPERATION_CONFLICT")
            elif enforce_auth:
                return _refuse("SESSION_OPERATION_CONFLICT")
        elif host_op == "spawn":
            # ST-H4-F2: Enforce BOTH expected_read_capability_token AND expected_control_capability_token on spawn!
            if exp_rt is not None:
                obs_sp_rt = _obs_rt()
                if not isinstance(obs_sp_rt, str) or not hmac.compare_digest(obs_sp_rt, str(exp_rt)):
                    return _refuse("SESSION_OPERATION_CONFLICT")
            if exp_ct is not None:
                obs_sp_ct = _obs_ct()
                if not isinstance(obs_sp_ct, str) or not hmac.compare_digest(obs_sp_ct, str(exp_ct)):
                    return _refuse("SESSION_OPERATION_CONFLICT")
            if exp_rt is None and exp_ct is None:
                if exp_legacy is not None:
                    obs_ct = inp.get("observed_capability_token")
                    if not isinstance(obs_ct, str) or not hmac.compare_digest(obs_ct, str(exp_legacy)):
                        return _refuse("SESSION_OPERATION_CONFLICT")
                elif enforce_auth:
                    sp_rt = inp.get("read_capability_token")
                    sp_ct = inp.get("control_capability_token")
                    if _decode_hex_exact(sp_rt, 32) is None or _decode_hex_exact(sp_ct, 32) is None:
                        return _refuse("SESSION_OPERATION_CONFLICT")
        elif exp_legacy is not None:
            obs_ct = inp.get("observed_capability_token")
            if not isinstance(obs_ct, str) or not hmac.compare_digest(obs_ct, str(exp_legacy)):
                return _refuse("SESSION_OPERATION_CONFLICT")

        # F-C3-05: Forbid env_secret_channel and non-zero scm_num_fds / msg_ctrunc on all non-spawn ops (after auth, before not_started / replay)
        if host_op != "spawn":
            if (
                raw_esc is not None
                or ("scm_num_fds" in inp and inp["scm_num_fds"] != 0)
                or inp.get("msg_ctrunc") is True
            ):
                return _refuse("PROVIDER_PROTOCOL_ERROR")

        is_reconcile_in_flight = host_op == "reconcile" and (
            inp.get("wal_state") == "in_flight" or inp.get("wal_in_flight") is True
        )
        if not is_reconcile_in_flight and inp.get("session_exists") is False:
            if host_op == "reconcile" and host_admin_verified:
                # F-C3-04: Check tombstone and digest conflict BEFORE returning not_started
                if inp.get("operation_tombstoned_or_expired") is True:
                    return _refuse("SESSION_OPERATION_CONFLICT")
                if inp.get("previous_digest") is not None and inp["previous_digest"] != inp.get("request_digest"):
                    return _refuse("SESSION_OPERATION_CONFLICT")
                return _ok({"state": "not_started"})
            if host_op != "spawn":
                return _refuse("SESSION_UNAVAILABLE")
        if inp.get("expected_fencing_token") is not None:
            exp_ft = inp["expected_fencing_token"]
            obs_ft = inp.get("observed_fencing_token")
            if type(exp_ft) is not int or not (1 <= exp_ft <= MAX_UINT53):
                return _refuse("WIRE_MEMBER")
            if type(obs_ft) is not int or not (1 <= obs_ft <= MAX_UINT53) or obs_ft != exp_ft:
                return _refuse("LEASE_CONFLICT")
        # Exact PROFILE-session-host-v1 §5 & SPEC-05 §5 precedence:
        # 6. POLICY_WIDENING_FORBIDDEN -> 7. SESSION_CAPABILITY_MISSING -> 8. SESSION_OPERATION_CONFLICT -> 10. PROVIDER_PROTOCOL_ERROR / STATE_CONTENTION
        is_pty_bracketed = inp.get("turn_input_channel") == "pty_bracketed"
        if (host_op in ("keys", "send") or is_write_attach) and str(inp.get("owner", "")) != "operator":
            return _refuse("POLICY_WIDENING_FORBIDDEN")
        if is_pty_bracketed and inp.get("posture") == "hardened" and str(inp.get("owner", "")) != "operator":
            return _refuse("POLICY_WIDENING_FORBIDDEN")
        req_cap = inp.get("required_capability")
        frozen_caps = set(inp.get("frozen_capabilities", []))
        if req_cap and req_cap not in frozen_caps:
            return _refuse("SESSION_CAPABILITY_MISSING")
        if (host_op in ("keys", "send") or is_write_attach) and "keys/1" not in frozen_caps:
            return _refuse("SESSION_CAPABILITY_MISSING")
        if is_pty_bracketed and "turn-observation/1" not in frozen_caps:
            return _refuse("SESSION_CAPABILITY_MISSING")
        if inp.get("operation_tombstoned_or_expired") is True:
            return _refuse("SESSION_OPERATION_CONFLICT")
        if inp.get("previous_digest") is not None:
            if inp["previous_digest"] != inp.get("request_digest"):
                return _refuse("SESSION_OPERATION_CONFLICT")
            if not is_reconcile_in_flight:
                return _ok({"idempotent_replay": True})
        # ST-H4-F2: Validate fencing_token, tombstone, and request_digest BEFORE returning wal_state == "in_flight" -> "unknown"
        if is_reconcile_in_flight:
            return _ok({"state": "unknown"})
        # ST-H6-F1 / W-02: Fail-closed Windows ephemeral_named_pipe exact-65-byte handshake verification on spawn
        if host_op == "spawn" and inp.get("env_secret_channel") == "ephemeral_named_pipe":
            for pb_key in ("client_pid_matches", "client_creation_time_matches", "server_pid_matches", "frame_has_trailing_lf"):
                if pb_key in inp and type(inp[pb_key]) is not bool:
                    return _refuse("WIRE_MEMBER")
            exp_nonce = inp.get("expected_pipe_nonce", inp.get("env_secret_pipe_nonce"))
            hs_hex = inp.get("ephemeral_pipe_handshake_hex")
            hs_bytes = _decode_hex_exact(hs_hex, 65)
            if _decode_hex_exact(exp_nonce, 32) is None or hs_bytes is None:
                return _refuse("PROVIDER_PROTOCOL_ERROR")
            expected_hs = str(exp_nonce).encode("ascii") + b"\n"
            if not hmac.compare_digest(hs_bytes, expected_hs):
                return _refuse("PROVIDER_PROTOCOL_ERROR")
            peek_unread = inp.get("peek_unread_bytes")
            if "peek_unread_bytes" in inp and type(peek_unread) is not int:
                return _refuse("WIRE_MEMBER")
            if peek_unread != 0:
                return _refuse("PROVIDER_PROTOCOL_ERROR")
            if (
                inp.get("client_pid_matches") is not True
                or inp.get("client_creation_time_matches") is not True
                or inp.get("server_pid_matches") is not True
                or inp.get("frame_has_trailing_lf") is not False
            ):
                return _refuse("PROVIDER_PROTOCOL_ERROR")
        # ST-H5-F1: Fail-closed Unix SCM_RIGHTS verification (Linux SO_PEERCRED+MSG_CMSG_CLOEXEC; macOS LOCAL_PEERTOKEN+poll/kqueue+MSG_DONTWAIT+spawn_fd_lock)
        if host_op == "spawn" and inp.get("env_secret_channel") == "scm_rights":
            scm_plat = inp.get("platform", "linux")
            if scm_plat not in ("linux", "darwin"):
                return _refuse("WIRE_MEMBER")
            for sb_key in (
                "msg_ctrunc",
                "peer_cred_verified_accept",
                "peer_cred_verified_connect",
                "fd_is_readonly",
                "fd_is_fifo",
                "fd_cloexec_set",
                "nonblocking_read",
                "msg_cmsg_cloexec",
                "spawn_fd_lock_held",
                "readiness_poll_before_lock",
                "msg_dontwait",
                "posix_spawn_cloexec_default",
            ):
                if sb_key in inp and type(inp[sb_key]) is not bool:
                    return _refuse("WIRE_MEMBER")
            scm_nfds = inp.get("scm_num_fds")
            if "scm_num_fds" in inp and type(scm_nfds) is not int:
                return _refuse("WIRE_MEMBER")
            if scm_nfds != 1:
                return _refuse("PROVIDER_PROTOCOL_ERROR")
            if (
                inp.get("msg_ctrunc", False) is True
                or inp.get("peer_cred_verified_accept") is not True
                or inp.get("peer_cred_verified_connect") is not True
                or inp.get("fd_is_readonly") is not True
                or inp.get("fd_is_fifo") is not True
                or inp.get("fd_cloexec_set") is not True
                or inp.get("nonblocking_read") is not True
            ):
                return _refuse("PROVIDER_PROTOCOL_ERROR")
            if scm_plat == "darwin":
                if (
                    inp.get("peer_token_kind") != "LOCAL_PEERTOKEN"
                    or inp.get("spawn_fd_lock_held") is not True
                    or inp.get("readiness_poll_before_lock") is not True
                    or inp.get("msg_dontwait") is not True
                    or inp.get("posix_spawn_cloexec_default") is not True
                ):
                    return _refuse("PROVIDER_PROTOCOL_ERROR")
            else:
                if inp.get("msg_cmsg_cloexec") is not True:
                    return _refuse("PROVIDER_PROTOCOL_ERROR")
        if is_pty_bracketed:
            payload_texts = [str(inp.get("turn_payload", ""))]
            if inp.get("payload_file_text") is not None:
                payload_texts.append(str(inp["payload_file_text"]))
            for payload_str in payload_texts:
                if any(
                    (ord(ch) < 0x20 and ch not in ("\n", "\t")) or ord(ch) == 0x7F or (0x80 <= ord(ch) <= 0x9F)
                    for ch in payload_str
                ):
                    return _refuse("PROVIDER_PROTOCOL_ERROR")
            if inp.get("turn_observation_state") != "awaiting_user_input":
                return _refuse("STATE_CONTENTION")
        if host_op == "spawn":
            if inp.get("has_gateway_placeholder_bindings") is True and raw_esc is None:
                return _refuse("PROVIDER_PROTOCOL_ERROR")
            if "env_secret_frame" in inp:
                def _opt_str_set(key: str) -> set[str] | None:
                    raw_l = inp.get(key)
                    return set(raw_l) if raw_l is not None else None

                esf_err = _check_env_secret_frame_w3(
                    inp["env_secret_frame"],
                    expected_op_id=inp.get("operation_id"),
                    expected_env_vars=_opt_str_set("expected_env_secret_vars"),
                    expected_ph_env_vars=_opt_str_set("expected_placeholder_env_vars"),
                    expected_ph_files=_opt_str_set("expected_placeholder_file_relpaths"),
                )
                if esf_err is not None:
                    return _refuse(esf_err)
        if inp.get("recorded_argv") != inp.get("executed_argv"):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        return _ok({"idempotent_replay": False, "argv_exact": True})

    if op == "env_and_secret_check":
        reserved_upper = {
            _ascii_upper(str(v))
            for v in (
                set(ctx.env_allowlist["reserved_model_credential_vars"])
                | set(inp.get("provider_reserved_vars", []))
                | set(ctx.env_allowlist.get("core_never_exports_to_child", []))
                | set(ctx.env_allowlist.get("core_synthesized_vars", []))
                | set(ctx.env_allowlist.get("network_route_managed_vars", []))
            )
        }
        gui_vars_upper = {_ascii_upper(str(v)) for v in ctx.env_allowlist.get("allowlist_gui_host", [])}
        gui_host_enabled = inp.get("gui_host_enabled") is True
        suffixes_upper = tuple(_ascii_upper(str(s)) for s in ctx.env_allowlist["reserved_model_credential_suffixes"])
        deny_patterns_upper = tuple(_ascii_upper(str(p)) for p in ctx.env_allowlist.get("explicit_denylist_patterns", []))
        integ_patterns_upper = tuple(_ascii_upper(str(p)) for p in ctx.env_allowlist.get("integration_reserved_patterns", []))
        if inp.get("raw_secret_in_carrier"):
            return _refuse("SECRET_CARRIER_FORBIDDEN")
        for var in inp.get("proposed_env_vars", []):
            env_err = _validate_passthrough_env_name(
                ctx,
                var,
                allow_gui=gui_host_enabled,
                provider_reserved_vars=inp.get("provider_reserved_vars"),
            )
            if env_err is not None:
                return _refuse(env_err)
        explicit_integ = list(inp.get("explicit_integration_vars", []))
        if explicit_integ and inp.get("caller_role") not in (None, "core", "session-host/1"):
            return _refuse("ENV_RESERVED_NAME")
        raw_integ_allow = inp.get("integration_env_allowlist")
        # Fail closed: default integration_env_allowlist is empty () matching registry/knobs.json:14!
        integ_allow_upper = (
            tuple(_ascii_upper(str(p)) for p in raw_integ_allow)
            if raw_integ_allow is not None
            else ()
        )
        non_integ_deny_upper = tuple(p for p in deny_patterns_upper if p not in integ_patterns_upper)
        for var in explicit_integ:
            if not isinstance(var, str) or not SAFE_ENV_PASSTHROUGH_RE.match(var):
                return _refuse("ENV_RESERVED_NAME")
            vu = _ascii_upper(var)
            if vu in gui_vars_upper and not gui_host_enabled:
                return _refuse("ENV_RESERVED_NAME")
            if vu in reserved_upper or any(vu.endswith(s) for s in suffixes_upper):
                return _refuse("ENV_RESERVED_NAME")
            if any(_ascii_star_glob_match(vu, pat) for pat in non_integ_deny_upper):
                return _refuse("ENV_RESERVED_NAME")
            if not any(_ascii_star_glob_match(vu, pat) for pat in integ_allow_upper):
                return _refuse("ENV_RESERVED_NAME")
        return _ok({"env_admitted": True})

    if op == "line_secret_encode":
        # SEC-3 / CRIT-07: CR, LF, NUL forbidden; binary-safe hex encoding (`add -X <hex>`), NEVER broken single-quote shell escaping!
        val = inp["secret_value"]
        max_len = inp.get("max_encoded_line_bytes", ctx.limits["max_encoded_line_bytes"])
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
        # PROFILE-session-import-v1 §5 precedence:
        # MODULE_UNSUPPORTED -> WIRE_MEMBER -> CONTAINMENT_UNAVAILABLE -> PROVIDER_PROTOCOL_ERROR -> SESSION_CAPABILITY_MISSING -> IMPORT_FAILED
        enabled = set(inp.get("enabled_modules", ["core", "harness-qualification-v1", "session-import-v1"]))
        if not _module_closure_satisfied(ctx, "session-import-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        mode = inp.get("publication_mode", "create_only_seed")
        if mode not in ("create_only_seed", "official_harness_import"):
            return _refuse("WIRE_MEMBER")
        if inp.get("posture") == "hardened" and not inp.get("containment_available", False):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        if inp.get("converter_accessed_source_home") or inp.get("converter_wrote_target_home"):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        if mode == "official_harness_import" and not inp.get("official_import_supported"):
            return _refuse("SESSION_CAPABILITY_MISSING")
        if inp.get("source_session_running"):
            return _refuse("IMPORT_FAILED")
        if inp.get("target_native_session_id_exists"):
            return _refuse("IMPORT_FAILED")
        if inp.get("receipt_digest_mismatch") or inp.get("receipt_missing_core_fields"):
            return _refuse("IMPORT_FAILED")
        return _ok({"publication_mode": mode, "import_admitted": True})

    return _refuse("WIRE_MEMBER")


def _split_flag_key(arg: str) -> str:
    """Split an option token on the earliest `=` or `:` separator."""
    cut = len(arg)
    for sep in ("=", ":"):
        pos = arg.find(sep)
        if pos != -1 and pos < cut:
            cut = pos
    return arg[:cut]


def _matches_denied_selector(arg: str, denied: set[str]) -> bool:
    """Detect exact, `=`/`:` (including RHS starting with `-`), case-insensitive positional subcommands, single-dash long opts (`go_flag`, prefix >= 4), camelCase/underscore folding & prefix (>=2 exact / >=3 prefix), bundled short flags across non-alnum chars (`-+c`, `-vC/etc`, `-1c`, `-C/etc`, rejecting `/` or `\\` at index 0 like `-/c`), and lowercase >=3-char prefix abbreviations."""
    key = _split_flag_key(arg)
    if arg in denied or key in denied:
        return True
    # Scan RHS values of `=`/`:` starting with `-` recursively (catches `--opt=--dangerously-skip-permissions` in standard mode too!)
    if len(key) < len(arg):
        rhs = arg[len(key) + 1:]
        if rhs.startswith("-") and _matches_denied_selector(rhs, denied):
            return True
    short_denied = {d[1] for d in denied if len(d) == 2 and d.startswith("-") and not d.startswith("--")}
    # Normalize BOTH `--...` AND single-dash multi-char `go_flag` selectors (e.g. `-permission-mode` -> `--permission-mode`)
    long_denied = {
        ("--" + d.lstrip("-"))
        for d in denied
        if d.startswith("--") or (d.startswith("-") and len(d) > 2)
    }
    long_denied_lower = {d.lower() for d in long_denied}
    pos_denied_lower = {d.lower() for d in denied if not d.startswith("-")}
    # Case-insensitive positional subcommands (e.g., `RESUME`, `EXEC`)
    if not arg.startswith("-") and (arg.lower() in pos_denied_lower or key.lower() in pos_denied_lower):
        return True
    if key.startswith("-") and not key.startswith("--") and len(key) >= 2:
        if len(key) > 2:
            cand_long = ("-" + key).lower()
            if cand_long in long_denied_lower or (len(cand_long) >= 4 and any(d.startswith(cand_long) for d in long_denied_lower)):
                return True
        # Scan short flag cluster across non-alnum chars; reject `/` or `\\` at index 0 (`-/c`), stop at attached path sep after index 0
        for idx_ch, ch in enumerate(key[1:]):
            if ch in ("/", "\\"):
                if idx_ch == 0:
                    return True
                break
            if ch in short_denied:
                return True
    if key.startswith("--"):
        key_low = key.lower()
        if key_low in long_denied_lower:
            return True
        if len(key_low) >= 3:
            for d in long_denied_lower:
                if d.startswith(key_low):
                    return True
    # Case-insensitive & camelCase/hyphen/underscore folded exact (>=2 chars) OR prefix (>=3 chars) match
    if key.startswith("-"):
        folded = key.lstrip("-").lower().replace("-", "").replace("_", "")
        if len(folded) >= 2:
            for d in long_denied:
                d_folded = d.lstrip("-").lower().replace("-", "").replace("_", "")
                if d_folded == folded or (len(folded) >= 3 and d_folded.startswith(folded)):
                    return True
    return False


def run_home_launch_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function SPEC-06 home marker, credentials, Gateway Contract A, passthrough, lease & exec gate."""
    op = inp.get("op")
    if not _check_strict_bools(inp, _HOME_LAUNCH_BOOL_KEYS.get(op, ()) if isinstance(op, str) else ()):
        return _refuse("WIRE_MEMBER")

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
        if "root_profile" in inp and inp["root_profile"] != origin.get("profile_name"):
            return _refuse("HOME_REPAIR_REQUIRED")
        if "home_id" in inp:
            hid_inp: dict[str, Any] = {
                "kind": "home_id",
                "credential_domain": origin.get("credential_domain"),
                "profile": origin.get("profile_name"),
                "runtime_id": inp["runtime_id"],
            }
            if inp.get("project_id"):
                hid_inp["project_id"] = inp["project_id"]
            if "slot_tag" in inp:
                hid_inp["slot_tag"] = inp["slot_tag"]
            hid_res = run_digest_compute(ctx, hid_inp)
            if hid_res["verdict"] != "admit":
                return hid_res
            if inp["home_id"] != hid_res["outputs"]["digest"]:
                return _refuse("HOME_REPAIR_REQUIRED")
        if "slot_auth_mode" in inp:
            sm_err, sm_reason = _check_slot_auth_mode_compat(
                inp["slot_auth_mode"],
                inp.get("supported_slot_auth_modes", []),
                placeholder_oauth_qualified=inp.get("placeholder_oauth_qualified", False),
                uses_vendor_oauth=inp.get("uses_vendor_oauth", False),
            )
            if sm_err is not None:
                return _refuse(sm_err, outputs={"reason": sm_reason} if sm_reason else None)
        if inp.get("exclusive_home_lease_held") is True and inp.get("explicit_slot_selected") is not True:
            if inp.get("headless") is True or inp.get("allow_slot_cloning") is False:
                return _refuse("LEASE_CONFLICT", outputs={"reason": "home_busy"})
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
        # A-B12: Validate env_secret_vars syntax (SAFE_ENV_PASSTHROUGH_RE) FIRST before Gateway Contract A route checks
        raw_env_secret_vars = inp.get("env_secret_vars", [])
        if not isinstance(raw_env_secret_vars, list):
            return _refuse("WIRE_MEMBER")
        for raw_s in raw_env_secret_vars:
            if not isinstance(raw_s, str) or not SAFE_ENV_PASSTHROUGH_RE.match(raw_s):
                return _refuse("ENV_RESERVED_NAME")
        secret_vars_all = set(raw_env_secret_vars)
        if inp.get("permission_escalation_env_present"):
            return _refuse("POLICY_WIDENING_FORBIDDEN")
        synth_no_proxy: str | None = None
        suffixes = inp.get("internal_no_proxy_suffixes", [])
        if not isinstance(suffixes, list) or any(not _is_valid_psl_host_rule(s) for s in suffixes):
            return _refuse("WIRE_MEMBER")
        for key in ("blocked_hosts", "login_allowed_hosts", "run_allowed_hosts", "gui_connect_allowed_hosts"):
            phase = inp.get(key, [])
            if not isinstance(phase, list) or any(not _is_valid_psl_host_rule(b) for b in phase):
                return _refuse("WIRE_MEMBER")
            if any(_psl_host_rules_overlap(a, b) for a in suffixes for b in phase):
                return _refuse("NETWORK_ROUTE_CONFLICT")
        if inp.get("core_synthesized_no_proxy"):
            synth_no_proxy = ",".join(["127.0.0.1", "localhost", "::1"] + sorted(set(suffixes)))
        if "gateway_proxy_auth_vars" in inp:
            gpv = inp["gateway_proxy_auth_vars"]
            if not isinstance(gpv, list) or any(not isinstance(v, str) or v not in _GATEWAY_PROXY_AUTH_VARS for v in gpv):
                return _refuse("ENV_RESERVED_NAME")
        if route in ("proxy", "gateway"):
            if inp.get("network_route_unavailable"):
                return _refuse("NETWORK_ROUTE_UNAVAILABLE")
            if not inp.get("route_qualified") or not inp.get("witness_present"):
                return _refuse("QUALIFICATION_REQUIRED")
            # Case-insensitive (ASCII) comparison across ALL required_env_pairs[] and forbidden_env_vars[] (normalizing NAME=VALUE!)
            req_pairs = {str(k).split("=", 1)[0] for k in inp.get("required_env_pairs", [])}
            req_upper = {_ascii_upper(k) for k in req_pairs}
            overridden = {str(k).split("=", 1)[0] for k in inp.get("caller_override_env", [])}
            forbidden = {str(k).split("=", 1)[0] for k in inp.get("forbidden_env_vars", [])}
            forb_upper = {_ascii_upper(k) for k in forbidden}
            if any(_ascii_upper(o) in (req_upper | forb_upper) for o in overridden):
                return _refuse("NETWORK_ROUTE_CONFLICT")
            # Cross-check env_secret_bindings[].env_var against BOTH required_env_pairs[] AND forbidden_env_vars[]!
            if any(_ascii_upper(s) in (req_upper | forb_upper) for s in secret_vars_all):
                return _refuse("NETWORK_ROUTE_CONFLICT")
        # Unconditionally check env_secret_vars against ALL Core-reserved/denylisted/proxy sets AND fail-closed allowlist (SPEC-06:90, EB-M1)
        if secret_vars_all:
            secret_blocked_exact = {
                _ascii_upper(str(v))
                for v in (
                    set(ctx.env_allowlist.get("core_synthesized_vars", []))
                    | set(ctx.env_allowlist.get("core_never_exports_to_child", []))
                    | set(ctx.env_allowlist.get("network_route_managed_vars", []))
                    | set(ctx.env_allowlist.get("allowlist_gui_host", []))
                )
            }
            reserved_model_creds = {
                _ascii_upper(str(v))
                for v in ctx.env_allowlist.get("reserved_model_credential_vars", [])
            }
            deny_pats_upper = tuple(_ascii_upper(str(p)) for p in ctx.env_allowlist.get("explicit_denylist_patterns", []))
            for s in secret_vars_all:
                su = _ascii_upper(s)
                if su in secret_blocked_exact or (
                    su not in reserved_model_creds
                    and any(_ascii_star_glob_match(su, pat) for pat in deny_pats_upper)
                ):
                    return _refuse("ENV_RESERVED_NAME")
            allow_sec = inp.get("allowlisted_env_secret_vars")
            if not isinstance(allow_sec, list):
                return _refuse("QUALIFICATION_REQUIRED")
            allow_sec_upper = {_ascii_upper(str(a)) for a in allow_sec}
            if any(_ascii_upper(s) not in allow_sec_upper for s in secret_vars_all):
                return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("hook_setup_invalid"):
            return _refuse("HOOK_SETUP_FAILED")
        if inp.get("exclusive_root_context_requested") and not inp.get("root_context_canary_passed"):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("mcp_suppression_required") and not inp.get("mcp_suppression_qualified"):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("repo_hook_suppression_required") and not inp.get("repo_hook_suppression_qualified"):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("native_trust_projection_target_path") is not None and inp["native_trust_projection_target_path"] != inp.get("workspace_path"):
            return _refuse("TRUST_BIND_REQUIRED")
        denied_perm = set(inp.get("denied_permission_selectors", []))
        denied_pass = set(inp.get("denied_passthrough_selectors", [])) | set(inp.get("forbidden_args", []))

        # Verify provider_argv[] against binary_path, denied selectors, and closed qualified_provider_flags[] UNCONDITIONALLY (regardless of posture/network_route!)
        # B-10: Denied-selector scanning across ALL provider_argv[1:] and passthrough_args tokens runs BEFORE qualified_provider_flags!
        args_list = list(inp.get("passthrough_args", []))
        if inp.get("provider_argv") is not None:
            prov_args = list(inp["provider_argv"])
            if inp.get("binary_path") is not None:
                if not prov_args or prov_args[0] != inp["binary_path"]:
                    return _refuse("PROVIDER_PROTOCOL_ERROR")
            q_flags = inp.get("qualified_provider_flags")
            q_map: dict[str, tuple[int, str | None]] = {}
            for item in (q_flags or []):
                if isinstance(item, dict):
                    vp = item.get("value_pattern")
                    if vp is not None and (not isinstance(vp, str) or _W3_NON_RE2_RE.search(vp)):
                        return _refuse("WIRE_MEMBER")
                    flag_name = item.get("flag")
                    raw_arity = item.get("arity", 0)
                    if not isinstance(flag_name, str) or not flag_name or type(raw_arity) is not int or raw_arity not in (0, 1):
                        return _refuse("WIRE_MEMBER")
                    q_map[flag_name] = (raw_arity, vp)
                else:
                    q_map[str(item)] = (0, None)
            pstart = 1 if (prov_args and inp.get("binary_path") is not None) else 0
            # B-10: Pre-scan ALL provider_argv[pstart:] and passthrough_args against denied selectors BEFORE qualified_provider_flags
            for scan_tok in prov_args[pstart:] + args_list:
                if _matches_denied_selector(str(scan_tok), denied_perm) or _matches_denied_selector(str(scan_tok), denied_pass):
                    return _refuse("PASSTHROUGH_ARG_DENIED")
            pidx = pstart
            while pidx < len(prov_args):
                parg = prov_args[pidx]
                has_eq = "=" in parg
                pkey, peq_val = parg.split("=", 1) if has_eq else (parg, None)
                pspec = q_map.get(pkey)
                if pspec is None:
                    return _refuse("QUALIFICATION_REQUIRED")
                parity, pval_pat = pspec
                if parity == 0:
                    if has_eq:
                        return _refuse("QUALIFICATION_REQUIRED")
                    pidx += 1
                    continue
                if has_eq:
                    pval = peq_val
                    pidx += 1
                else:
                    if pidx + 1 >= len(prov_args):
                        return _refuse("QUALIFICATION_REQUIRED")
                    pval = prov_args[pidx + 1]
                    pidx += 2
                pval_str = str(pval)
                if _matches_denied_selector(pval_str, denied_perm) or _matches_denied_selector(pval_str, denied_pass):
                    return _refuse("PASSTHROUGH_ARG_DENIED")
                if pval_pat is not None:
                    if not re.fullmatch(pval_pat, pval_str):
                        return _refuse("QUALIFICATION_REQUIRED")
                elif pval_str.startswith("-"):
                    return _refuse("QUALIFICATION_REQUIRED")

        allowlisted = inp.get("allowlisted_native_tail")
        # Fail closed: in hardened or gateway mode, omitted/None allowlisted_native_tail is treated as []!
        require_allowlist = (posture == "hardened" or route == "gateway")
        allow_map: dict[str, tuple[int, str | None]] = {}
        for item in (allowlisted or []):
            if isinstance(item, dict):
                vp = item.get("value_pattern")
                if vp is not None and (not isinstance(vp, str) or _W3_NON_RE2_RE.search(vp)):
                    return _refuse("WIRE_MEMBER")
                flag_name = item.get("flag")
                raw_arity = item.get("arity", 0)
                if not isinstance(flag_name, str) or not flag_name or type(raw_arity) is not int or raw_arity not in (0, 1):
                    return _refuse("WIRE_MEMBER")
                allow_map[flag_name] = (raw_arity, vp)
            else:
                allow_map[str(item)] = (0, None)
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
                # arity == 1: scan BOTH eq_val and next-token val for denied selectors & reject leading `-` unless matched by value_pattern!
                if has_eq:
                    val = eq_val
                    idx += 1
                else:
                    if idx + 1 >= len(args_list):
                        return _refuse("PASSTHROUGH_ARG_DENIED")
                    val = args_list[idx + 1]
                    idx += 2
                val_str = str(val)
                if _matches_denied_selector(val_str, denied_perm) or _matches_denied_selector(val_str, denied_pass):
                    return _refuse("PASSTHROUGH_ARG_DENIED")
                if val_pat is not None:
                    if not re.fullmatch(val_pat, val_str):
                        return _refuse("PASSTHROUGH_ARG_DENIED")
                elif val_str.startswith("-"):
                    return _refuse("PASSTHROUGH_ARG_DENIED")
                continue
            idx += 1
        out_gp: dict[str, Any] = {"route_and_args_admitted": True}
        if synth_no_proxy is not None:
            out_gp["synthesized_no_proxy"] = synth_no_proxy
        return _ok(out_gp)

    if op == "lease_and_exec":
        phase = inp.get("existing_lease_phase")
        # S-3r: explicit host_admin_token-authenticated reconcile transition from start_requested -> released when state == "not_started"
        rec_state = inp.get("reconcile_state")
        if phase == "start_requested" and rec_state is not None:
            if rec_state == "not_started" and inp.get("host_admin_authenticated") is True:
                return _ok({"transition": "released", "from_state": "not_started"})
            if rec_state == "unknown":
                return _refuse("SESSION_LIVENESS_UNKNOWN", outputs={"lease_retained": True})
        # Lost-spawn retry exception (SPEC-05 §4.5, SPEC-06 §5, ST-H4, R2 NEW-L1):
        # requires host_admin_authenticated is True AND exact non-empty (existing_lease_launch_id == launch_id, request_digest)
        ex_lid = inp.get("existing_lease_launch_id")
        req_lid = inp.get("launch_id")
        spawn_retry_ok = (
            inp.get("spawn_retry_exact_match") is True
            and inp.get("host_admin_authenticated") is True
            and phase in ("prepared", "start_requested")
            and isinstance(inp.get("previous_request_digest"), str)
            and bool(inp["previous_request_digest"])
            and inp["previous_request_digest"] == inp.get("request_digest")
            and isinstance(ex_lid, str)
            and bool(ex_lid)
            and isinstance(req_lid, str)
            and ex_lid == req_lid
        )
        if phase == "start_requested" and not spawn_retry_ok:
            return _refuse("LEASE_RECONCILE_REQUIRED")
        if inp.get("existing_start_receipt") is True and not spawn_retry_ok:
            return _refuse("SESSION_OPERATION_CONFLICT")
        if inp.get("launch_id_already_used") is True and not spawn_retry_ok:
            return _refuse("SESSION_OPERATION_CONFLICT")
        # Strict exact int checks on all Unix timestamp fields (no float/bool/str coercion; ST-H4)
        ts_vals: dict[str, int] = {}
        for ts_key in ("issued_at_unix", "pruned_before_unix", "now_utc", "expires_at_unix"):
            if inp.get(ts_key) is not None:
                v_ts = inp[ts_key]
                if type(v_ts) is not int or v_ts < 0 or v_ts > MAX_UINT53:
                    return _refuse("WIRE_MEMBER")
                ts_vals[ts_key] = v_ts
        # ST-M1: NTP-safe watermark bound pruned_before_unix < now_utc (fail closed if NTP stepped backward!)
        if "pruned_before_unix" in ts_vals and "now_utc" in ts_vals:
            if ts_vals["pruned_before_unix"] >= ts_vals["now_utc"]:
                return _refuse("SESSION_OPERATION_CONFLICT")
        if "issued_at_unix" in ts_vals and "pruned_before_unix" in ts_vals:
            if ts_vals["issued_at_unix"] <= ts_vals["pruned_before_unix"]:
                return _refuse("SESSION_OPERATION_CONFLICT")
        if "now_utc" in ts_vals:
            now_i = ts_vals["now_utc"]
            # Unconditionally enforce clock_skew_seconds = 0 on local LaunchSpec TTL checks (D7-HIGH-04)
            if "issued_at_unix" in ts_vals and ts_vals["issued_at_unix"] > now_i:
                return _refuse("SESSION_OPERATION_CONFLICT")
            if "expires_at_unix" in ts_vals and now_i > ts_vals["expires_at_unix"]:
                return _refuse("SESSION_OPERATION_CONFLICT")
        if "issued_at_unix" in ts_vals and "expires_at_unix" in ts_vals:
            iss_i = ts_vals["issued_at_unix"]
            exp_i = ts_vals["expires_at_unix"]
            if exp_i < iss_i or exp_i > iss_i + 300:
                return _refuse("SESSION_OPERATION_CONFLICT")
        # DEC-25 / ST-M1-F1: Whole-second bucket eviction on ConsumedLaunches (fail closed RESOURCE_LIMIT_EXCEEDED if all slots >= now_utc)
        prune_out: dict[str, Any] = {}
        if "consumed_entries" in inp:
            raw_ce = inp["consumed_entries"]
            if not isinstance(raw_ce, list) or len(raw_ce) > 4096 or "now_utc" not in ts_vals:
                return _refuse("WIRE_MEMBER")
            cap_val = inp.get("consumed_capacity", 4096)
            if type(cap_val) is not int or not (1 <= cap_val <= 4096):
                return _refuse("WIRE_MEMBER")
            now_i = ts_vals["now_utc"]
            cur_pb = ts_vals.get("pruned_before_unix", 0)
            seen_ce_lids: set[str] = set()
            ce_sort_keys: list[tuple[int, str]] = []
            ce_parsed: list[tuple[int, str]] = []
            for ent in raw_ce:
                if not isinstance(ent, dict):
                    return _refuse("WIRE_MEMBER")
                elid = ent.get("launch_id")
                eiss = ent.get("issued_at_unix")
                if not isinstance(elid, str) or not elid or type(eiss) is not int or not (0 <= eiss <= MAX_UINT53):
                    return _refuse("WIRE_MEMBER")
                if elid in seen_ce_lids or eiss <= cur_pb:
                    return _refuse("WIRE_MEMBER")
                if "consumed_at_unix" in ent:
                    econs = ent["consumed_at_unix"]
                    if type(econs) is not int or econs < eiss or econs > eiss + 300:
                        return _refuse("WIRE_MEMBER")
                seen_ce_lids.add(elid)
                ce_sort_keys.append((eiss, elid))
                ce_parsed.append((eiss, elid))
            if ce_sort_keys != sorted(ce_sort_keys):
                return _refuse("WIRE_MEMBER")
            if isinstance(req_lid, str) and req_lid in seen_ce_lids and not spawn_retry_ok:
                return _refuse("SESSION_OPERATION_CONFLICT")
            force_prune = inp.get("force_prune") is True
            need_prune = len(ce_parsed) >= cap_val or force_prune
            if need_prune:
                remaining = list(ce_parsed)
                new_pb = cur_pb
                # Step 1: expired-first whole-second bucket eviction (evict ALL expired buckets issued_at_unix + 300 < now_utc at once)
                expired_ts = [eiss for eiss, _ in remaining if eiss + 300 < now_i]
                if expired_ts:
                    t_exp = max(expired_ts)
                    remaining = [(eiss, elid) for eiss, elid in remaining if eiss > t_exp]
                    new_pb = max(new_pb, t_exp)
                # Step 2: if still at/over capacity OR force_prune evicted 0 entries, evict oldest bucket(s) strictly < now_utc one-by-one
                while len(remaining) >= cap_val or (force_prune and len(remaining) == len(ce_parsed)):
                    evictable_ts = [eiss for eiss, _ in remaining if eiss < now_i]
                    if not evictable_ts:
                        return _refuse("RESOURCE_LIMIT_EXCEEDED")
                    t_bucket = min(evictable_ts)
                    remaining = [(eiss, elid) for eiss, elid in remaining if eiss > t_bucket]
                    new_pb = max(new_pb, t_bucket)
                if "issued_at_unix" in ts_vals and ts_vals["issued_at_unix"] <= new_pb:
                    return _refuse("SESSION_OPERATION_CONFLICT")
                prune_out = {
                    "pruned_before_unix": new_pb,
                    "evicted_count": len(ce_parsed) - len(remaining),
                    "remaining_count": len(remaining),
                }
        ft_val = inp.get("fencing_token", 1)
        if type(ft_val) is not int or not (1 <= ft_val <= MAX_UINT53):
            return _refuse("WIRE_MEMBER")
        reserved_fds: set[int] = {0, 1, 2}
        for rfd_key, default_rfd in (("plan_fd", 3), ("refusal_fd", 4), ("request_fd", None), ("env_secret_fd", None)):
            rfd_val = inp.get(rfd_key, default_rfd)
            if rfd_val is not None:
                if type(rfd_val) is not int or rfd_val < 3:
                    return _refuse("WIRE_MEMBER")
                if rfd_key == "env_secret_fd" and (rfd_val < 5 or rfd_val > 64):
                    return _refuse("WIRE_MEMBER")
                if rfd_val in reserved_fds:
                    return _refuse("WIRE_MEMBER")
                reserved_fds.add(rfd_val)
        if "inherited_fds" in inp:
            raw_fds = inp["inherited_fds"]
            if (
                not isinstance(raw_fds, list)
                or any(type(x) is not int or x < 5 or x > 64 for x in raw_fds)
                or len(raw_fds) != len(set(raw_fds))
                or any(x in reserved_fds for x in raw_fds)
            ):
                return _refuse("WIRE_MEMBER")
        # Closing verdict dominance (SPEC-01 §4, SPEC-06 §6): evaluate closing pinned_generation_revoked BEFORE non-closing lease conflicts!
        if inp.get("pinned_generation_revoked"):
            return _refuse("TRUST_REVOKED_PERMANENT", verdict="close")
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
        # Fail closed: shared home lease triggers strictly on explicit lease_mode == "shared" (NO implicit "shared" default!)
        if inp.get("lease_mode") == "shared" and not inp.get("concurrent_home_safe", False):
            return _refuse("LEASE_CONFLICT")
        if inp.get("exclusive_home_lease_held") or inp.get("exclusive_claim_conflict"):
            return _refuse("LEASE_CONFLICT")
        if inp.get("liveness") == "unknown":
            return _refuse("SESSION_LIVENESS_UNKNOWN", outputs={"lease_retained": True})
        posture = inp.get("posture", "standard")
        default_rp = "confirm_all" if posture == "hardened" else "rebind_reference"
        resume_policy = inp.get("resume_policy", default_rp)
        # SPEC-06 §5: pinned requires exclusive lease OR generation_addressed_projection (NO unregistered ghost flags!)
        if resume_policy == "pinned":
            can_pin = (
                inp.get("lease_mode") == "exclusive"
                or inp.get("generation_addressed_projection", False) is True
            )
            if not can_pin:
                return _refuse("SESSION_GENERATION_MISMATCH")
        if inp.get("pinned_generation_missing"):
            return _refuse("SESSION_GENERATION_MISMATCH")
        if (
            (inp.get("resume_system_lock_changed") or inp.get("resume_capability_changed"))
            and resume_policy != "rebind_always"
            and not inp.get("explicit_rebind_generation")
        ):
            return _refuse("SESSION_GENERATION_MISMATCH")
        if inp.get("gateway_chain_binding_mismatch"):
            return _refuse("LAUNCH_DIGEST_MISMATCH", outputs={"reason": "gateway_chain_binding_mismatch"})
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
        out_le: dict[str, Any] = {"transition": "start_requested", "fencing_token": ft_val}
        if prune_out:
            out_le.update(prune_out)
        return _ok(out_le)

    if op == "render_root_context":
        modules = inp.get("modules", [])
        for mod in modules:
            if mod.startswith("\ufeff") or "\r" in mod or not mod.endswith("\n") or mod.endswith("\n\n"):
                return _refuse("MANIFEST_INVALID")
        rendered = "# Curator Root Context v2\n\n" + "\n".join(modules)
        return _ok({"rendered_sha256": hashlib.sha256(rendered.encode("utf-8")).hexdigest()})

    return _refuse("WIRE_MEMBER")


CLOSED_CI_MARKERS = {"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL"}


def run_cli_contract_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function SPEC-07 headless predicate, confirmation, enumeration completeness, exit & child propagation gate."""
    op = inp.get("op")
    if not _check_strict_bools(inp, _CLI_GATE_BOOL_KEYS.get(op, ()) if isinstance(op, str) else ()):
        return _refuse("WIRE_MEMBER")

    if op == "plan_preview":
        raw = inp["launch_spec_utf8"]
        parsed, error = _parse_strict_json(raw.encode("utf-8"))
        if error:
            return _refuse(error)
        if not isinstance(parsed, dict) or parsed.get("type") != "curator-launch-spec/2":
            return _refuse("WIRE_TYPE")
        spec = run_wire_validate(ctx, {"raw_text": raw, "require_canonical": True})
        if spec["verdict"] != "admit":
            return spec
        preview = inp["preview"]
        if not isinstance(preview, dict) or preview.get("verb") != "plan" or preview.get("verdict") != "admit":
            return _refuse("WIRE_MEMBER")
        envelope = run_wire_validate(ctx, {"doc": preview})
        if envelope["verdict"] != "admit":
            return envelope
        data = preview["data"]
        digest = run_digest_compute(ctx, {"kind": "plan_digest", "launch_spec": parsed})["outputs"]["digest"]
        if (digest != parsed["plan_digest"]
                or any(parsed[k] != data[k] for k in ("plan_digest", "launch_id", "generation_digest", "lock_digest"))):
            return _refuse("LAUNCH_DIGEST_MISMATCH")
        return _ok({"plan_digest": digest})

    if op == "command_effects":
        # Compare event-time writes and locks as well as the final snapshot.
        command = ctx.commands.get(inp["verb"])
        if command is None or ("--dry-run" in inp["flags"] and "--dry-run" not in command["read_only_flags"]):
            return _refuse("CLI_USAGE_ERROR")
        mode = command["read_only_mode"]
        readonly = mode == "always" or (
            mode == "flag_controlled" and bool(set(command["read_only_flags"]).intersection(inp["flags"])))
        if not readonly:
            return _ok({"read_only": False})
        effects = inp["events"]
        clean = (all(event in ("read", "private_tmp_write") for event in effects)
                 and inp["before"] == inp["after"] and inp["scratch_removed"] is True)
        return _ok({"read_only": True, "conforms": clean})

    if op == "headless_and_confirm":
        env = inp.get("env", {})
        if not isinstance(env, dict):
            return _refuse("WIRE_MEMBER")
        is_headless = (
            inp.get("non_interactive_flag", False) is True
            or inp.get("tty_all_three", False) is not True
            or any(isinstance(env.get(k), str) and env.get(k) != "" for k in CLOSED_CI_MARKERS)
        )
        if inp.get("requires_confirm", False) is True:
            if is_headless:
                if inp.get("digest_bound_consent", False) is True:
                    if inp.get("confirm_digest_matches", False) is True:
                        return _ok({"headless": True, "confirmed": True})
                    return _refuse("INTERACTION_REQUIRED", outputs={"headless": True, "confirmed": False})
                if inp.get("yes_flag", False) is True or inp.get("confirm_digest_matches", False) is True:
                    return _ok({"headless": True, "confirmed": True})
                return _refuse("INTERACTION_REQUIRED", outputs={"headless": True, "confirmed": False})
            ans = (inp.get("tty_answer") or "").lower()
            if ans in ("y", "yes"):
                return _ok({"headless": False, "confirmed": True})
            return _refuse("INTERACTION_REQUIRED", outputs={"headless": False, "confirmed": False})
        return _ok({"headless": is_headless})

    if op == "enumeration_gate":
        complete = inp.get("complete", False)
        findings = inp.get("findings_count", 0)
        if type(complete) is not bool or type(findings) is not int or findings < 0:
            return _refuse("WIRE_MEMBER")
        if not complete:
            return _refuse("STATE_CONTENTION", outputs={"complete": False, "admitted": False})
        if findings > 0:
            return _refuse("ARTIFACT_POLICY_DENIED", outputs={"complete": True, "admitted": False})
        return _ok({"complete": True, "admitted": True})

    if op == "child_exit_classify":
        # H1/H2: child exit codes propagate verbatim; Curator/host refusal requires envelope or fd-4 record!
        has_envelope = inp.get("has_refusal_envelope", False) is True
        has_fd4 = inp.get("has_fd4_refusal_record", False) is True
        child_exit = inp.get("child_exit_code")
        signal_num = inp.get("child_signal")
        if has_envelope or has_fd4:
            code = inp.get("refusal_code", "POLICY_WIDENING_FORBIDDEN")
            ref_exit = inp.get("refusal_exit_code", 3)
            if type(ref_exit) is not int or not (1 <= ref_exit <= 6):
                return _refuse("WIRE_MEMBER")
            return _refuse(code, outputs={"classified_as": "curator_refusal", "exit_code": ref_exit})
        if signal_num is not None:
            if type(signal_num) is not int or not (1 <= signal_num <= 127):
                return _refuse("WIRE_MEMBER")
            exit_code = 128 + signal_num
        else:
            if type(child_exit) is not int or not (0 <= child_exit <= 4294967295):
                return _refuse("WIRE_MEMBER")
            exit_code = child_exit
        return _ok({"classified_as": "child_exit", "exit_code": exit_code})

    if op == "multi_target_exit":
        # Precedence: 6 > 3 > 5 > 4 > 1 > 0
        rank = {0: 0, 1: 1, 4: 2, 5: 3, 3: 4, 6: 5}
        codes = inp.get("target_exit_codes", [0])
        if not isinstance(codes, list) or not codes or any(type(c) is not int or c < 0 for c in codes):
            return _refuse("WIRE_MEMBER")
        worst = max(codes, key=lambda c: rank.get(c, 5))
        return _ok({"aggregate_exit_code": worst, "targets_evaluated": len(codes)})

    if op == "claims_check":
        _CLM_PLATFORMS = ("linux", "darwin", "windows")
        _CLM_KINDS = ("file_id", "parent_leaf", "opaque_claim")
        _CLM_MODES = ("shared", "exclusive")
        _CLM_U128_RE = re.compile(r"^(0|[1-9][0-9]{0,38})\Z")
        _CLM_LEAF_RE = re.compile(r"^[0-9a-f]{16,64}\Z")
        _CLM_OPAQUE_VAL_RE = re.compile(r"^[a-z0-9][a-z0-9:._-]{0,127}\Z")
        _CLM_FILE_KEY_RE = re.compile(r"^file_id:(linux|darwin|windows):(0|[1-9][0-9]{0,38}):(0|[1-9][0-9]{0,38})\Z")
        _CLM_PARENT_KEY_RE = re.compile(r"^parent_leaf:(linux|darwin|windows):(0|[1-9][0-9]{0,38}):(0|[1-9][0-9]{0,38}):([0-9a-f]{16,64})\Z")
        _CLM_OPAQUE_KEY_RE = re.compile(r"^opaque:([a-z0-9][a-z0-9:._-]{0,127})\Z")

        _CLM_OWNER_RE = re.compile(r"^(operator|[a-z][a-z0-9._-]{0,63}:[a-z0-9][a-z0-9._-]{0,63})\Z")

        def _is_pos_uint53(val: Any) -> bool:
            return type(val) is int and 1 <= val <= 9007199254740991

        def _is_u128_dec(val: Any) -> bool:
            return isinstance(val, str) and bool(_CLM_U128_RE.match(val)) and int(val) < (1 << 128)

        def _valid_kfid(fid: Any) -> dict[str, Any] | None:
            if not isinstance(fid, dict):
                return None
            if fid.get("platform") not in _CLM_PLATFORMS:
                return None
            # ST-H2-F1: boot_id is MANDATORY on every KernelFileID (matching curator-common.schema.json)
            bid = fid.get("boot_id")
            if not isinstance(bid, str) or not (1 <= len(bid) <= 128):
                return None
            if not _is_u128_dec(fid.get("volume_id")) or not _is_u128_dec(fid.get("file_id")):
                return None
            if "volume_uuid" in fid:
                vu = fid["volume_uuid"]
                if not isinstance(vu, str) or not (1 <= len(vu) <= 128):
                    return None
            return fid

        def _entry_boot_ids(entry: dict[str, Any]) -> list[str]:
            out_bids: list[str] = []
            for kfid_field in ("workspace_file_id", "parent_dir_file_id", "created_root_file_id"):
                fv = entry.get(kfid_field)
                if isinstance(fv, dict) and isinstance(fv.get("boot_id"), str):
                    out_bids.append(fv["boot_id"])
            return out_bids

        def _validate_claim_entry(
            entry: Any, *, require_mode: bool = True
        ) -> tuple[str | None, str | None, str | None, str | None]:
            if not isinstance(entry, dict):
                return None, None, None, "WIRE_MEMBER"
            kk = entry.get("key_kind")
            if kk not in _CLM_KINDS:
                return None, None, None, "WIRE_MEMBER"
            cmode: str | None = None
            if require_mode:
                cmode = entry.get("mode")
                if cmode not in _CLM_MODES:
                    return None, None, None, "WIRE_MEMBER"
                if kk in ("opaque_claim", "parent_leaf") and cmode != "exclusive":
                    return None, None, None, "WIRE_MEMBER"
            if "owner" in entry:
                own = entry["owner"]
                if not isinstance(own, str) or not _CLM_OWNER_RE.match(own):
                    return None, None, None, "WIRE_MEMBER"
                if require_mode and own != "operator" and cmode != "exclusive":
                    return None, None, None, "WIRE_MEMBER"
            if "lease_id" in entry:
                lid = entry["lease_id"]
                if not isinstance(lid, str) or not lid:
                    return None, None, None, "WIRE_MEMBER"
            raw_key = entry.get("key")
            if "key" in entry and not isinstance(raw_key, str):
                return None, None, None, "WIRE_MEMBER"
            if kk == "file_id":
                if "workspace_file_id" in entry:
                    wf = _valid_kfid(entry["workspace_file_id"])
                    if wf is None:
                        return None, None, None, "WIRE_MEMBER"
                    derived = f"file_id:{wf['platform']}:{wf['volume_id']}:{wf['file_id']}"
                    if raw_key is not None and raw_key != derived:
                        return None, None, None, "WIRE_MEMBER"
                    return kk, derived, cmode, None
                if not isinstance(raw_key, str):
                    return None, None, None, "WIRE_MEMBER"
                m = _CLM_FILE_KEY_RE.match(raw_key)
                if not m or int(m.group(2)) >= (1 << 128) or int(m.group(3)) >= (1 << 128):
                    return None, None, None, "WIRE_MEMBER"
                return kk, raw_key, cmode, None
            if kk == "parent_leaf":
                has_pf = "parent_dir_file_id" in entry
                has_leaf = "leaf_hex" in entry
                if has_pf and has_leaf:
                    pf = _valid_kfid(entry["parent_dir_file_id"])
                    leaf = entry["leaf_hex"]
                    if pf is None or not isinstance(leaf, str) or not _CLM_LEAF_RE.match(leaf):
                        return None, None, None, "WIRE_MEMBER"
                    derived = f"parent_leaf:{pf['platform']}:{pf['volume_id']}:{pf['file_id']}:{leaf}"
                    if raw_key is not None and raw_key != derived:
                        return None, None, None, "WIRE_MEMBER"
                    return kk, derived, cmode, None
                if not isinstance(raw_key, str):
                    return None, None, None, "WIRE_MEMBER"
                m = _CLM_PARENT_KEY_RE.match(raw_key)
                if not m or int(m.group(2)) >= (1 << 128) or int(m.group(3)) >= (1 << 128):
                    return None, None, None, "WIRE_MEMBER"
                if has_pf:
                    pf = _valid_kfid(entry["parent_dir_file_id"])
                    if pf is None or pf["platform"] != m.group(1) or pf["volume_id"] != m.group(2) or pf["file_id"] != m.group(3):
                        return None, None, None, "WIRE_MEMBER"
                if has_leaf:
                    leaf = entry["leaf_hex"]
                    if not isinstance(leaf, str) or not _CLM_LEAF_RE.match(leaf) or leaf != m.group(4):
                        return None, None, None, "WIRE_MEMBER"
                return kk, raw_key, cmode, None
            # opaque_claim
            if "opaque_claim" in entry:
                oc = entry["opaque_claim"]
                if not isinstance(oc, str) or not _CLM_OPAQUE_VAL_RE.match(oc):
                    return None, None, None, "WIRE_MEMBER"
                derived = f"opaque:{oc}"
                if raw_key is not None and raw_key != derived:
                    return None, None, None, "WIRE_MEMBER"
                return kk, derived, cmode, None
            if not isinstance(raw_key, str) or not _CLM_OPAQUE_KEY_RE.match(raw_key):
                return None, None, None, "WIRE_MEMBER"
            return kk, raw_key, cmode, None

        def _validate_created_root(entry: dict[str, Any], kk: str, key: str) -> tuple[str | None, str | None]:
            if kk != "parent_leaf":
                if entry.get("created_root_file_id") is not None or entry.get("created_root_key") is not None:
                    return None, "WIRE_MEMBER"
                return None, None
            kparts = key.split(":")
            parent_plat, parent_vol = kparts[1], kparts[2]
            pf = entry.get("parent_dir_file_id") if isinstance(entry.get("parent_dir_file_id"), dict) else None
            cf_raw = entry.get("created_root_file_id")
            ck_raw = entry.get("created_root_key")
            if cf_raw is not None:
                cf = _valid_kfid(cf_raw)
                if cf is None:
                    return None, "WIRE_MEMBER"
                if cf["platform"] != parent_plat or cf["volume_id"] != parent_vol:
                    return None, "WIRE_MEMBER"
                if pf is not None and pf["boot_id"] != cf["boot_id"]:
                    return None, "WIRE_MEMBER"
                derived_ck = f"file_id:{cf['platform']}:{cf['volume_id']}:{cf['file_id']}"
                if ck_raw is not None and ck_raw != derived_ck:
                    return None, "WIRE_MEMBER"
                return derived_ck, None
            if ck_raw is not None:
                if not isinstance(ck_raw, str):
                    return None, "WIRE_MEMBER"
                m = _CLM_FILE_KEY_RE.match(ck_raw)
                if not m or int(m.group(2)) >= (1 << 128) or int(m.group(3)) >= (1 << 128):
                    return None, "WIRE_MEMBER"
                if m.group(1) != parent_plat or m.group(2) != parent_vol:
                    return None, "WIRE_MEMBER"
                return ck_raw, None
            return None, None

        action = inp.get("action")
        if action == "derive_key":
            kk, dk, _, err = _validate_claim_entry(inp, require_mode=False)
            if err:
                return _refuse(err)
            return _ok({"key_kind": kk, "key": dk})

        if action == "check_conflict":
            existing_raw = inp.get("existing_claims", [])
            if not isinstance(existing_raw, list) or not isinstance(inp.get("incoming"), dict):
                return _refuse("WIRE_MEMBER")
            existing = list(existing_raw)
            inc = dict(inp["incoming"])
            inc_kk, inc_key, inc_mode, inc_err = _validate_claim_entry(inc, require_mode=True)
            if inc_err:
                return _refuse(inc_err)
            inc_created, inc_ck_err = _validate_created_root(inc, inc_kk, inc_key)
            if inc_ck_err:
                return _refuse(inc_ck_err)
            inc_lid = inc.get("lease_id")
            seen_tuples: set[tuple[str, str, str]] = set()
            if isinstance(inc_lid, str) and inc_lid:
                seen_tuples.add((inc_kk, inc_key, inc_lid))

            common_boot_id: str | None = None
            for bid in _entry_boot_ids(inc):
                if common_boot_id is None:
                    common_boot_id = bid
                elif bid != common_boot_id:
                    return _refuse("WIRE_MEMBER")

            parsed_all: list[tuple[str, str, str]] = []
            parsed_existing_info: list[tuple[str, str, str, str | None]] = []
            seen_ex_key_modes: dict[tuple[str, str], set[str]] = {}
            for ex in existing:
                ex_kk, ex_key, ex_mode, ex_err = _validate_claim_entry(ex, require_mode=True)
                if ex_err:
                    return _refuse(ex_err)
                ex_created, ex_ck_err = _validate_created_root(ex, ex_kk, ex_key)
                if ex_ck_err:
                    return _refuse(ex_ck_err)
                for bid in _entry_boot_ids(ex):
                    if common_boot_id is None:
                        common_boot_id = bid
                    elif bid != common_boot_id:
                        return _refuse("WIRE_MEMBER")
                ex_lid = ex.get("lease_id")
                if isinstance(ex_lid, str) and ex_lid:
                    tup = (ex_kk, ex_key, ex_lid)
                    if tup in seen_tuples:
                        return _refuse("WIRE_MEMBER")
                    seen_tuples.add(tup)
                ex_kpair = (ex_kk, ex_key)
                prev_m = seen_ex_key_modes.get(ex_kpair)
                if prev_m is not None:
                    if ex_mode == "exclusive" or "exclusive" in prev_m:
                        return _refuse("WIRE_MEMBER")
                    prev_m.add(ex_mode)
                else:
                    seen_ex_key_modes[ex_kpair] = {ex_mode}
                # ST-H2-F1: Pairwise cross-claim collision check WITHIN existing_claims[]
                for p_kk, p_key, p_mode, p_created in parsed_existing_info:
                    if ex_mode == "exclusive" or p_mode == "exclusive":
                        ex_p_cross_pf = (
                            (ex_kk == "parent_leaf" and p_kk == "file_id" and ex_created == p_key)
                            or (p_kk == "parent_leaf" and ex_kk == "file_id" and p_created == ex_key)
                        )
                        ex_p_cross_pp = (
                            ex_kk == "parent_leaf"
                            and p_kk == "parent_leaf"
                            and ex_created is not None
                            and p_created is not None
                            and ex_created == p_created
                        )
                        if ex_p_cross_pf or ex_p_cross_pp:
                            return _refuse("WIRE_MEMBER")
                parsed_existing_info.append((ex_kk, ex_key, ex_mode, ex_created))
                parsed_all.append((ex_kk, ex_key, str(ex_lid or "")))
            for ex_kk, ex_key, ex_mode, ex_created in parsed_existing_info:
                either_excl = ex_mode == "exclusive" or inc_mode == "exclusive"
                same_key = (ex_kk, ex_key) == (inc_kk, inc_key)
                cross_parent_file = (
                    (ex_kk == "parent_leaf" and inc_kk == "file_id" and ex_created == inc_key)
                    or (inc_kk == "parent_leaf" and ex_kk == "file_id" and inc_created == ex_key)
                )
                cross_parent_parent = (
                    ex_kk == "parent_leaf"
                    and inc_kk == "parent_leaf"
                    and ex_created is not None
                    and inc_created is not None
                    and ex_created == inc_created
                )
                if either_excl and (same_key or cross_parent_file or cross_parent_parent):
                    return _refuse("LEASE_CONFLICT")
            parsed_all.append((inc_kk, inc_key, str(inc_lid or "")))
            parsed_all.sort()
            out_cc: dict[str, Any] = {"conflict": False, "sorted_keys": [k for _, k, _ in parsed_all]}
            all_entries = existing + [inc]
            if all(isinstance(e.get("lease_id"), str) and e["lease_id"] for e in all_entries):
                out_cc["sorted_lease_ids"] = [lid for _, _, lid in parsed_all]
            return _ok(out_cc)

        if action == "rekey_parent_leaf":
            claims_lock_held = inp.get("claims_lock_held", True)
            already_start_requested = inp.get("already_start_requested", False)
            parent_no_follow = inp.get("parent_dir_no_follow_ok", True)
            parent_fid_match = inp.get("parent_dir_file_id_matches", True)
            two_way_git_valid = inp.get("two_way_git_link_valid", False)
            common_git_dir_match = inp.get("common_git_dir_file_id_matches", False)
            if (
                type(claims_lock_held) is not bool
                or type(already_start_requested) is not bool
                or type(parent_no_follow) is not bool
                or type(parent_fid_match) is not bool
                or type(two_way_git_valid) is not bool
                or type(common_git_dir_match) is not bool
            ):
                return _refuse("WIRE_MEMBER")
            if not claims_lock_held or already_start_requested:
                return _refuse("LEASE_CONFLICT")
            if not parent_no_follow:
                return _refuse("TREE_UNSAFE")
            if not parent_fid_match:
                return _refuse("IDENTITY_CHANGED")
            existing_raw = inp.get("existing_claims", [])
            if not isinstance(existing_raw, list):
                return _refuse("WIRE_MEMBER")
            existing = list(existing_raw)
            lease_id = inp.get("lease_id")
            if not isinstance(lease_id, str) or not lease_id:
                return _refuse("WIRE_MEMBER")
            old_key = inp.get("parent_leaf_key")
            if not isinstance(old_key, str):
                return _refuse("WIRE_MEMBER")
            m_old = _CLM_PARENT_KEY_RE.match(old_key)
            if not m_old or int(m_old.group(2)) >= (1 << 128) or int(m_old.group(3)) >= (1 << 128):
                return _refuse("WIRE_MEMBER")
            wfid = _valid_kfid(inp.get("workspace_file_id"))
            if wfid is None:
                return _refuse("WIRE_MEMBER")
            common_boot_id: str = wfid["boot_id"]
            # Same-platform & same-volume validation between parent_leaf_key and created workspace_file_id
            if wfid["platform"] != m_old.group(1) or wfid["volume_id"] != m_old.group(2):
                return _refuse("WIRE_MEMBER")
            if "parent_dir_file_id" in inp:
                req_pf = _valid_kfid(inp["parent_dir_file_id"])
                if (
                    req_pf is None
                    or req_pf["platform"] != m_old.group(1)
                    or req_pf["volume_id"] != m_old.group(2)
                    or req_pf["file_id"] != m_old.group(3)
                ):
                    return _refuse("WIRE_MEMBER")
                if req_pf["boot_id"] != common_boot_id:
                    return _refuse("WIRE_MEMBER")
            new_key = f"file_id:{wfid['platform']}:{wfid['volume_id']}:{wfid['file_id']}"
            req_ft = inp.get("fencing_token")
            # Validate ALL existing_claims FIRST: key_kind/key, mode == "exclusive" on parent_leaf/opaque_claim/non-operator,
            # tuple (key_kind, key, lease_id) uniqueness, single boot_id, pairwise collisions, canonical Uint128 / parity checks.
            seen_tuples: set[tuple[str, str, str]] = set()
            seen_ex_key_modes: dict[tuple[str, str], set[str]] = {}
            parsed_existing: list[tuple[dict[str, Any], str, str, str, str, str | None]] = []
            for ex in existing:
                ex_kk, ex_key, ex_mode, ex_err = _validate_claim_entry(ex, require_mode=True)
                if ex_err:
                    return _refuse(ex_err)
                ex_created, ex_ck_err = _validate_created_root(ex, ex_kk, ex_key)
                if ex_ck_err:
                    return _refuse(ex_ck_err)
                for bid in _entry_boot_ids(ex):
                    if bid != common_boot_id:
                        return _refuse("WIRE_MEMBER")
                ex_lid = ex.get("lease_id")
                ex_lid_s = ex_lid if isinstance(ex_lid, str) else ""
                if ex_lid_s:
                    tup = (ex_kk, ex_key, ex_lid_s)
                    if tup in seen_tuples:
                        return _refuse("WIRE_MEMBER")
                    seen_tuples.add(tup)
                ex_kpair = (ex_kk, ex_key)
                prev_m = seen_ex_key_modes.get(ex_kpair)
                if prev_m is not None:
                    if ex_mode == "exclusive" or "exclusive" in prev_m:
                        return _refuse("WIRE_MEMBER")
                    prev_m.add(ex_mode)
                else:
                    seen_ex_key_modes[ex_kpair] = {ex_mode}
                for _, p_kk, p_key, p_mode, _, p_created in parsed_existing:
                    if ex_mode == "exclusive" or p_mode == "exclusive":
                        ex_p_cross_pf = (
                            (ex_kk == "parent_leaf" and p_kk == "file_id" and ex_created == p_key)
                            or (p_kk == "parent_leaf" and ex_kk == "file_id" and p_created == ex_key)
                        )
                        ex_p_cross_pp = (
                            ex_kk == "parent_leaf"
                            and p_kk == "parent_leaf"
                            and ex_created is not None
                            and p_created is not None
                            and ex_created == p_created
                        )
                        if ex_p_cross_pf or ex_p_cross_pp:
                            return _refuse("WIRE_MEMBER")
                parsed_existing.append((ex, ex_kk, ex_key, ex_mode, ex_lid_s, ex_created))

            found = False
            updated: list[tuple[str, str, str]] = []
            for ex, ex_kk, ex_key, _ex_mode, ex_lid, ex_created in parsed_existing:
                if ex_lid == lease_id and ex_kk == "parent_leaf" and ex_key == old_key:
                    # D7-CRIT-03: BOTH req_ft and ex_ft MUST be present PositiveUint53 ints and strictly equal (never fail-open!)
                    ex_ft = ex.get("fencing_token")
                    if not _is_pos_uint53(req_ft) or not _is_pos_uint53(ex_ft) or req_ft != ex_ft:
                        return _refuse("LEASE_CONFLICT")
                    found = True
                    continue
                if ex_kk == "file_id" and ex_key == new_key:
                    return _refuse("LEASE_CONFLICT")
                if ex_kk == "parent_leaf" and ex_created == new_key:
                    return _refuse("LEASE_CONFLICT")
                updated.append((ex_kk, ex_key, ex_lid))
            if not found:
                return _refuse("LEASE_CONFLICT")
            # ST-H2-F2: Enforce two-way .git link & common_git_dir_file_id match (fail-closed) before rekeying
            if two_way_git_valid is not True or common_git_dir_match is not True:
                return _refuse("IDENTITY_CHANGED")
            updated.append(("file_id", new_key, lease_id))
            updated.sort()
            return _ok({"rekeyed_key": new_key, "sorted_keys": [k for _, k, _ in updated]})

        if action is not None:
            return _refuse("WIRE_MEMBER")

        claim = inp.get("claim")
        if claim not in ("isolated_from_other_homes", "turn_completed"):
            return _refuse("WIRE_MEMBER")
        if claim == "isolated_from_other_homes" and inp.get("same_user"):
            return _refuse("WIRE_MEMBER")
        if claim == "turn_completed" and "turn-observation/1" not in set(inp.get("frozen_capabilities", [])):
            return _refuse("SESSION_CAPABILITY_MISSING")
        return _ok({"claim_admitted": claim})

    if op == "project_and_resume_parse":
        reserved_runtimes = {
            "claude", "claude-code", "codex", "codex-cli", "pi", "muse",
            "opencode", "antigravity", "gemini", "cursor", "aider", "session-manager",
        }
        reserved_verbs = {
            "config", "profile", "project", "mcp", "trust", "env", "tool",
            "runtime", "provider", "plan", "exec", "run", "resume", "session",
            "skill", "gc", "recover", "audit", "doctor", "migrate", "completion",
            "__complete", "schema", "install", "update", "verify",
            "catalog", "gateway", "local-model",
        }
        uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        action = inp.get("action")
        if action == "register_alias":
            alias = inp["alias"]
            if alias in reserved_runtimes or alias in reserved_verbs or alias.startswith(("ses-", "proj-")) or uuid_re.match(alias.lower()):
                return _refuse("CLI_USAGE_ERROR")
            return _ok({"alias_admitted": alias})
        if action == "resolve_run_target":
            tok = inp["target"]
            is_path_syntax = (
                tok in (".", "..")
                or tok.startswith(("/", "./", "../", "~/"))
                or "/" in tok
                or "\\" in tok
                or (len(tok) >= 2 and tok[1] == ":")
            )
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


_WIN_83_SEGMENT_RE = re.compile(r"~[0-9]+(?:\.|\Z)")


def _is_structurally_unsafe_tmp_path(p: Any) -> bool:
    """Return True if p is non-string, non-absolute, UNC, NT (\\??\\, \\\\?\\UNC\\), 8.3 (~1), %VAR%, NUL/control, or trailing-dot/space spoofed (EB-H1)."""
    if not isinstance(p, str) or not p:
        return True
    if "\x00" in p or "%" in p:
        return True
    if any(
        ord(c) < 0x20
        or (0x7F <= ord(c) <= 0x9F)
        or _u151_is_forbidden_format(ord(c))
        or not _u151_is_assigned(ord(c))
        for c in p
    ):
        return True
    p_low = _ascii_lower(p)
    # Reject NT object namespace (\??\, /??/), device paths (\\?\, \\.\), and UNC paths (\\server\share, //server/share)
    if p_low.startswith(("\\??\\", "/??/", "\\\\?\\", "//?/", "\\\\.\\", "//./", "\\\\", "//")):
        return True
    # Reject 8.3 short-name segments anywhere (e.g. PROGRA~1, LOCALS~1, TEMP~1.DIR)
    for raw_seg in p.replace("\\", "/").split("/"):
        if raw_seg and _WIN_83_SEGMENT_RE.search(raw_seg.rstrip(". ")):
            return True
    if p.startswith("/"):
        if "\\" in p or p == "/":
            return True
        segs = p.split("/")[1:]
        if any(s in ("", ".", "..") for s in segs):
            return True
        return False
    # Absolute Windows drive path: X:\...
    if len(p) >= 4 and p[0].isascii() and p[0].isalpha() and p[1:3] == ":\\":
        if "/" in p:
            return True
        tail = p[3:]
        if any(ch in ':*?"<>|' for ch in tail):
            return True
        segs = tail.split("\\")
        if any(
            s in ("", ".", "..")
            or s.endswith((".", " "))
            or _ascii_lower(s.split(".", 1)[0].rstrip(" ")) in WINDOWS_RESERVED_DEVICES
            for s in segs
        ):
            return True
        return False
    # Relative or drive-relative (e.g. C:Windows\Temp, Windows\Temp) -> unsafe
    return True


def _is_shared_tmp_path(p: Any) -> bool:
    """Hardened shared/unsafe temp-path detector (D7-HIGH-01, EB-H1).

    Returns True for:
    - non-string, empty, non-absolute, UNC, NT (\\??\\, \\\\?\\UNC\\), 8.3 (~1), %VAR%, or NUL/control paths;
    - ASCII-lowercased POSIX shared temp prefixes (/tmp, /var/tmp, /private/tmp, /private/var/tmp, /dev/shm), closing APFS /TMP, /Private/Tmp, /VAR/TMP;
    - Windows shared temp paths (Windows/Temp and AppData/Local/Temp) across absolute, drive-relative (C:Windows\\Temp), and relative (Windows\\Temp) forms after stripping trailing '.' and ' ' per segment.
    """
    if _is_structurally_unsafe_tmp_path(p):
        return True
    assert isinstance(p, str)
    p_low = _ascii_lower(p)
    if p_low.startswith("/"):
        collapsed = re.sub(r"^/+", "/", p_low)
        sd_norm = posixpath.normpath(collapsed)
        if any(sd_norm == pref or sd_norm.startswith(pref + "/") for pref in SHARED_TMP_PREFIXES):
            return True
    win_body = p_low[2:].replace("\\", "/") if p_low[1:3] == ":\\" else p_low
    win_norm = posixpath.normpath(win_body)
    if win_norm == "/windows/temp" or win_norm.startswith("/windows/temp/"):
        return True
    if win_norm.endswith("/appdata/local/temp") or "/appdata/local/temp/" in win_norm:
        return True
    return False


def _is_blocked_scratch_dir(p: Any, *, mount_namespace_isolated: bool = False) -> bool:
    """Return True if scratch/temp path must be refused: structurally unsafe paths ALWAYS fail; clean absolute shared-tmp fails unless mount_namespace_isolated."""
    if _is_structurally_unsafe_tmp_path(p):
        return True
    if _is_shared_tmp_path(p) and not mount_namespace_isolated:
        return True
    return False


_DOTGIT_ASCII_VARIANTS = (".git", ".giT", ".gIt", ".gIT", ".Git", ".GiT", ".GIt", ".GIT")


def _go_path_match_segment(pattern: str, name: str) -> tuple[bool, bool]:
    """Pure-Python Go stdlib path.Match for a single non-'/' segment (EB-H9-F1).

    Returns (matched, bad_pattern). Unlike Python fnmatch, ONLY '^' immediately after '['
    negates a character class; '[!...]' matches literal '!' plus remaining class members.
    """
    tokens: list[tuple[Any, ...]] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            tokens.append(("star",))
            i += 1
        elif ch == "?":
            tokens.append(("any",))
            i += 1
        elif ch == "\\":
            if i + 1 >= n:
                return False, True
            tokens.append(("lit", pattern[i + 1]))
            i += 2
        elif ch == "[":
            i += 1
            if i >= n:
                return False, True
            negated = False
            if pattern[i] == "^":
                negated = True
                i += 1
            ranges: list[tuple[str, str]] = []
            nrange = 0
            closed = False
            while i < n:
                if nrange > 0 and pattern[i] == "]":
                    i += 1
                    closed = True
                    break
                if pattern[i] in ("-", "]"):
                    return False, True
                if pattern[i] == "\\":
                    i += 1
                    if i >= n:
                        return False, True
                lo = pattern[i]
                i += 1
                if i >= n:
                    return False, True
                hi = lo
                if pattern[i] == "-":
                    i += 1
                    if i >= n or pattern[i] in ("-", "]"):
                        return False, True
                    if pattern[i] == "\\":
                        i += 1
                        if i >= n:
                            return False, True
                    hi = pattern[i]
                    i += 1
                    if i >= n:
                        return False, True
                ranges.append((lo, hi))
                nrange += 1
            if not closed or nrange == 0:
                return False, True
            tokens.append(("class", negated, ranges))
        else:
            tokens.append(("lit", ch))
            i += 1

    m = len(name)
    dp = [False] * (m + 1)
    dp[0] = True
    for tok in tokens:
        kind = tok[0]
        if kind == "star":
            ndp = [False] * (m + 1)
            seen = False
            for j in range(m + 1):
                if dp[j]:
                    seen = True
                ndp[j] = seen
            dp = ndp
        elif kind == "any":
            dp = [False] + [dp[j] and name[j] != "/" for j in range(m)]
        elif kind == "lit":
            lit_ch = tok[1]
            dp = [False] + [dp[j] and name[j] == lit_ch for j in range(m)]
        else:
            negated, ranges = tok[1], tok[2]
            ndp = [False] * (m + 1)
            for j in range(m):
                if dp[j] and name[j] != "/":
                    c = name[j]
                    in_cls = any(lo <= c <= hi for lo, hi in ranges)
                    if in_cls != negated:
                        ndp[j + 1] = True
            dp = ndp
    return dp[m], False


def _go_embed_seg_matches_dotgit(seg: str, *, has_all_prefix: bool = False) -> bool:
    """Return True if a //go:embed segment is malformed or matches '.git'/'.GIT' under Go path.Match (EB-H9-F1, HIGH-5)."""
    cf = _u151_full_casefold(seg)
    up = _u151_simple_upper(seg)
    if cf == ".git" or up == ".GIT":
        return True
    for target in _DOTGIT_ASCII_VARIANTS:
        matched, bad = _go_path_match_segment(seg, target)
        if bad or matched:
            return True
    matched_cf, bad_cf = _go_path_match_segment(cf, ".git")
    if bad_cf or matched_cf:
        return True
    matched_up, bad_up = _go_path_match_segment(up, ".GIT")
    if bad_up or matched_up:
        return True
    return False


def _fixture_extensions(inputs: dict) -> dict:
    """Expand the compact RUNNERS byte-budget recipe before any size measurement."""
    groups = {str(i): ["x" * 4096] * n for i, n in enumerate(inputs["extension_chunks"])}
    groups["tail"] = "x" * inputs["extension_tail"]
    return {"non_critical": {"curator.example/padding": groups}}


def run_profile_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function Wave 3.5 Standard Profile verifier (tool, script, go/swift/rust builds, MCP, project-context, OSC, GUI, qual, attended-SSH)."""
    op = inp.get("op")
    if not _check_strict_bools(inp, _PROFILE_GATE_BOOL_KEYS.get(op, ()) if isinstance(op, str) else ()):
        return _refuse("WIRE_MEMBER")

    if op == "tool_provision":
        # PROFILE-tool-provisioning-v1 (mandatory expected_digest FIRST fail-closed; hardened forces builtin_catalog=False; PEP 427 .whl bans)
        enabled = set(inp.get("enabled_modules", ["core", "tool-provisioning-v1"]))
        if not _module_closure_satisfied(ctx, "tool-provisioning-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        exp_dig = inp.get("expected_digest")
        obs_dig = inp.get("observed_digest")
        if (
            not isinstance(exp_dig, str)
            or not _is_valid_tagged_digest(ctx, exp_dig)
            or not isinstance(obs_dig, str)
            or obs_dig != exp_dig
        ):
            return _refuse("CRYPTO_DIGEST_MISMATCH")
        posture = inp.get("posture", "standard")
        if posture == "hardened":
            builtin_catalog = False
        else:
            bc_raw = inp.get("builtin_catalog", True)
            builtin_catalog = bc_raw if isinstance(bc_raw, bool) else (bc_raw == "enabled")
        if inp.get("uses_builtin_catalog") and not builtin_catalog and not inp.get("explicit_system_catalog_pin"):
            return _refuse("ARTIFACT_POLICY_DENIED")
        if inp.get("archive_kind") == "sdist" or inp.get("is_sdist") is True:
            return _refuse("ARTIFACT_POLICY_DENIED")
        wheel_entries = inp.get("wheel_entries")
        if wheel_entries is not None:
            if not isinstance(wheel_entries, list):
                return _refuse("WIRE_MEMBER")
            path_items: list[tuple[str, str]] = []
            seen_exact: set[str] = set()
            for raw_ent in wheel_entries:
                if isinstance(raw_ent, str):
                    epath, ekind = raw_ent, "file"
                elif isinstance(raw_ent, dict) and isinstance(raw_ent.get("path"), str):
                    epath = raw_ent["path"]
                    ekind = raw_ent.get("kind", "file")
                else:
                    return _refuse("WIRE_MEMBER")
                if epath in seen_exact:
                    return _refuse("TREE_UNSAFE")
                seen_exact.add(epath)
                segs = epath.split("/")
                for idx_seg, seg in enumerate(segs):
                    low_seg = _ascii_lower(seg)
                    if low_seg.endswith(".pth"):
                        return _refuse("TREE_UNSAFE")
                    if (
                        low_seg.endswith(".data")
                        and idx_seg + 1 < len(segs)
                        and _ascii_lower(segs[idx_seg + 1]) in ("data", "scripts", "headers")
                    ):
                        return _refuse("TREE_UNSAFE")
                path_items.append((epath, ekind))
            terr = _validate_tree_paths_cr_lock_005(ctx, path_items)
            if terr:
                return _refuse(terr)
        return _ok({"tool_admitted": True, "builtin_catalog": builtin_catalog})

    if op == "launcher_render":
        # DEC-05 / DEC-09 / DEC-13 / DEC-27: host-independent generations/bin/ launchers, sealed PyPI entrypoint.py,
        # script-worker-v1 launcher, machine-local .agents/bin/ launchers, and .agents/{.gitattributes,.gitignore} verification.
        kind = inp.get("kind")
        if kind not in (
            "generation_binary",
            "generation_wheel",
            "wheel_entrypoint",
            "generation_script_worker",
            "project_bin",
            "project_bin_wheel",
            "project_bin_script_worker",
            "project_gitattributes",
            "project_gitignore",
        ):
            return _refuse("WIRE_MEMBER")

        if kind in ("generation_wheel", "wheel_entrypoint", "project_bin_wheel"):
            enabled_lr = set(inp.get("enabled_modules", ["core", "tool-provisioning-v1"]))
            if not _module_closure_satisfied(ctx, "tool-provisioning-v1", enabled_lr):
                return _refuse("MODULE_UNSUPPORTED")
        elif kind in ("generation_script_worker", "project_bin_script_worker"):
            enabled_lr = set(inp.get("enabled_modules", ["core", "script-worker-v1"]))
            if not _module_closure_satisfied(ctx, "script-worker-v1", enabled_lr):
                return _refuse("MODULE_UNSUPPORTED")

        _PKG_REL_FORBIDDEN = frozenset('!^"&|<>\r\n\x00%$`\\')
        _PY_MOD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*\Z")
        _PY_ATTR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
        _PY_FORBIDDEN_TOPLEVEL_MODULES = frozenset({
            "site", "os", "sys", "subprocess", "builtins", "importlib",
        })
        _SCRIPT_WORKER_FORBIDDEN_EXTS = (".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1")
        _PROJECT_ID_RE = re.compile(r"^proj-[0-9a-f]{32,64}\Z")
        _ROOT_HASH32_RE = re.compile(r"^[0-9a-f]{32}\Z")
        _PY_RESERVED_KEYWORDS = frozenset({
            "False", "None", "True", "and", "as", "assert", "async", "await",
            "break", "class", "continue", "def", "del", "elif", "else", "except",
            "finally", "for", "from", "global", "if", "import", "in", "is",
            "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try",
            "while", "with", "yield",
        })
        _SAFE_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,126}[a-z0-9_-])?\Z")
        def _validate_pkg_rel(rel_p: Any, *, platform: str = "linux") -> str | None:
            if not isinstance(rel_p, str) or not rel_p:
                return "WIRE_MEMBER"
            if any(ch in _PKG_REL_FORBIDDEN for ch in rel_p):
                return "TREE_UNSAFE"
            if _u151_nfc(rel_p) != rel_p:
                return "TREE_UNSAFE"
            rerr = _validate_rel_path_segments(rel_p)
            if rerr:
                return rerr
            if platform == "windows":
                werr = _validate_win_path_hygiene(rel_p, is_manager_home=False)
                if werr:
                    return werr
            return None

        def _render_entrypoint(mod_name: Any, attr_name: Any) -> tuple[str | None, str | None]:
            if not isinstance(mod_name, str) or not isinstance(attr_name, str):
                return None, "WIRE_MEMBER"
            if not _PY_MOD_RE.match(mod_name) or not _PY_ATTR_RE.match(attr_name):
                return None, "TREE_UNSAFE"
            mod_segs = mod_name.split(".")
            if mod_segs[0] in _PY_FORBIDDEN_TOPLEVEL_MODULES:
                return None, "TREE_UNSAFE"
            for seg in mod_segs + [attr_name]:
                if "__" in seg or seg in _PY_RESERVED_KEYWORDS:
                    return None, "TREE_UNSAFE"
            body = (
                "import os, sys, importlib\n"
                'sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "site-packages"))\n'
                f'_m = importlib.import_module("{mod_name}")\n'
                f'raise SystemExit(getattr(_m, "{attr_name}")())\n'
            )
            return body, None

        def _validate_posix_abs_path(p: Any) -> str | None:
            if (
                not p.startswith("/")
                or p == "/"
                or p.startswith("//")
                or p.endswith("/")
                or "\\" in p
                or _has_ctrl_or_bidi(p)
            ):
                return "TREE_UNSAFE"
            if any(s in ("", ".", "..") for s in p.split("/")[1:]):
                return "TREE_UNSAFE"
            if _is_shared_tmp_path(p):
                return "TREE_UNSAFE"
            return None

        if kind == "wheel_entrypoint":
            ep_body, ep_err = _render_entrypoint(inp.get("module_name"), inp.get("attr_name"))
            if ep_err or ep_body is None:
                return _refuse(ep_err or "WIRE_MEMBER")
            ep_bytes = ep_body.encode("utf-8")
            return _ok({
                "content_hex": ep_bytes.hex(),
                "sha256": hashlib.sha256(ep_bytes).hexdigest(),
                "byte_length": len(ep_bytes),
                "mode": "0444",
                "line_ending": "lf",
                "host_independent": True,
            })

        if kind == "project_gitattributes":
            canon_ga = "curator-lock.json -text\n"
            canon_ga_bytes = canon_ga.encode("utf-8")  # exact 24 bytes (DEC-05)
            if "observed_text" in inp or "observed_hex" in inp:
                if "observed_text" in inp:
                    obs_t = inp["observed_text"]
                    if not isinstance(obs_t, str):
                        return _refuse("WIRE_MEMBER")
                    obs_b = obs_t.encode("utf-8")
                else:
                    obs_h = inp["observed_hex"]
                    if not isinstance(obs_h, str):
                        return _refuse("WIRE_MEMBER")
                    try:
                        obs_b = bytes.fromhex(obs_h)
                    except ValueError:
                        return _refuse("WIRE_MEMBER")
                if obs_b != canon_ga_bytes:
                    return _refuse("OWNERSHIP_CONFLICT")
            return _ok({
                "content_hex": canon_ga_bytes.hex(),
                "sha256": hashlib.sha256(canon_ga_bytes).hexdigest(),
                "byte_length": len(canon_ga_bytes),
                "write_class": "whole_file",
            })

        if kind == "project_gitignore":
            canon_gi = "/bin/\n/skills/\n"
            canon_gi_bytes = canon_gi.encode("utf-8")  # exact 15 bytes (DEC-05)
            tracked_bin = inp.get("tracked_bin_files", [])
            if not isinstance(tracked_bin, list) or any(not isinstance(x, str) for x in tracked_bin):
                return _refuse("WIRE_MEMBER")
            if len(tracked_bin) > 0:
                return _refuse("OWNERSHIP_CONFLICT")
            if "observed_text" in inp or "observed_hex" in inp:
                if "observed_text" in inp:
                    obs_t = inp["observed_text"]
                    if not isinstance(obs_t, str):
                        return _refuse("WIRE_MEMBER")
                    obs_b = obs_t.encode("utf-8")
                else:
                    obs_h = inp["observed_hex"]
                    if not isinstance(obs_h, str):
                        return _refuse("WIRE_MEMBER")
                    try:
                        obs_b = bytes.fromhex(obs_h)
                    except ValueError:
                        return _refuse("WIRE_MEMBER")
                try:
                    obs_str = obs_b.decode("utf-8")
                except UnicodeDecodeError:
                    return _refuse("OWNERSHIP_CONFLICT")
                obs_norm = obs_str.replace("\r\n", "\n")
                # EB-H2 / EB-L1: ban NUL, bare CR, C0 (except LF/TAB), DEL/C1, and Unicode Cf/Bidi anywhere in .gitignore
                if any(
                    (ord(c) < 0x20 and c not in ("\n", "\t"))
                    or (0x7F <= ord(c) <= 0x9F)
                    or _u151_is_forbidden_format(ord(c))
                    or not _u151_is_assigned(ord(c))
                    for c in obs_norm
                ):
                    return _refuse("OWNERSHIP_CONFLICT")
                bin_ignored = False
                _SKILLS_NEG_RE = re.compile(r"^!/?skills(?:/[^*?\[\]\\\x00-\x1f\x7f-\x9f]*)?\Z")
                for raw_line in obs_norm.split("\n"):
                    # Git strips ONLY unescaped trailing ASCII space (0x20), NEVER '\t' (closing /bin/\t bypass!)
                    raw_r = raw_line.rstrip(" ")
                    ln = raw_line.strip(" \t")
                    if not ln or raw_line.startswith("#"):
                        continue
                    if raw_r in ("/bin/", "/bin", "bin/", "bin"):
                        bin_ignored = True
                    elif raw_line.startswith("!") or ln.startswith("!"):
                        # Fail closed on ANY negation line unless strictly scoped under skills/ with zero wildcards, '..', or controls/Bidi
                        if (
                            not raw_line.startswith("!")
                            or not _SKILLS_NEG_RE.match(raw_r)
                            or ".." in raw_r.split("/")
                            or _has_ctrl_or_bidi(raw_r)
                        ):
                            return _refuse("OWNERSHIP_CONFLICT")
                if not bin_ignored:
                    return _refuse("OWNERSHIP_CONFLICT")
                return _ok({
                    "content_hex": obs_b.hex(),
                    "sha256": hashlib.sha256(obs_b).hexdigest(),
                    "byte_length": len(obs_b),
                    "bin_ignored": True,
                    "canonical_exact": obs_b == canon_gi_bytes,
                })
            return _ok({
                "content_hex": canon_gi_bytes.hex(),
                "sha256": hashlib.sha256(canon_gi_bytes).hexdigest(),
                "byte_length": len(canon_gi_bytes),
                "bin_ignored": True,
                "canonical_exact": True,
            })

        plat = inp.get("platform", "linux")
        if plat not in ("linux", "darwin", "windows"):
            return _refuse("WIRE_MEMBER")
        posture_lr = inp.get("posture", "standard")
        if posture_lr not in ("standard", "hardened"):
            return _refuse("WIRE_MEMBER")
        _SHA256_TAGGED_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
        tramp_sha: str | None = None
        if plat == "windows":
            # DEC-27: Native Windows PE Trampoline Launcher (<name>.exe + <name>.curator-launch.json)
            # kills .cmd/.bat batch launchers unconditionally in ALL postures (BatBadBut CVE-2024-24576).
            lfmt = inp.get("launcher_format", "pe_trampoline")
            if not isinstance(lfmt, str):
                return _refuse("WIRE_MEMBER")
            if lfmt in ("cmd", "bat", "batch"):
                return _refuse("ARTIFACT_POLICY_DENIED")
            if lfmt != "pe_trampoline":
                return _refuse("WIRE_MEMBER")
            raw_tsha = inp.get("trampoline_sha256")
            obs_tsha = inp.get("observed_trampoline_sha256")
            if raw_tsha is not None and (not isinstance(raw_tsha, str) or not _SHA256_TAGGED_RE.match(raw_tsha)):
                return _refuse("WIRE_MEMBER")
            if obs_tsha is not None and (not isinstance(obs_tsha, str) or not _SHA256_TAGGED_RE.match(obs_tsha)):
                return _refuse("WIRE_MEMBER")
            if posture_lr == "hardened" and raw_tsha is None:
                return _refuse("ARTIFACT_POLICY_DENIED")
            if obs_tsha is not None and (raw_tsha is None or obs_tsha != raw_tsha):
                return _refuse("CRYPTO_DIGEST_MISMATCH")
            tramp_sha = raw_tsha
        else:
            lfmt = inp.get("launcher_format", "posix_sh")
            if lfmt != "posix_sh":
                return _refuse("WIRE_MEMBER")

        def _validate_opt_pycache_prefix() -> str | None:
            # D9-N3: optional PYTHONPYCACHEPREFIX validation matching CURATOR_STORE_ROOT / CURATOR_PYTHON3
            if "pythonpycacheprefix" not in inp:
                return None
            pcp = inp["pythonpycacheprefix"]
            if not isinstance(pcp, str) or not pcp:
                return "WIRE_MEMBER"
            if plat == "windows":
                return _validate_win_path_hygiene(pcp, is_manager_home=True)
            if any(ch in pcp for ch in (";", "'", '"', chr(96), "$")):
                return "TREE_UNSAFE"
            return _validate_posix_abs_path(pcp)

        def _win_trampoline_ok(desc_obj: dict[str, Any], *, host_independent: bool) -> dict[str, Any]:
            desc_obj["type"] = "curator-launch-descriptor/1"
            cbytes = jcs_encode(desc_obj).encode("utf-8")
            out_w: dict[str, Any] = {
                "content_hex": cbytes.hex(),
                "sha256": hashlib.sha256(cbytes).hexdigest(),
                "byte_length": len(cbytes),
                "mode": "0444",
                "line_ending": "none",
                "host_independent": host_independent,
                "launcher_format": "pe_trampoline",
                "trampoline_binary_ext": ".exe",
                "descriptor_ext": ".curator-launch.json",
                "exec_mode": "create_process_w",
            }
            if tramp_sha is not None:
                out_w["trampoline_sha256"] = tramp_sha
            return out_w

        if kind == "generation_wheel":
            tool_name = inp.get("tool")
            if not isinstance(tool_name, str) or not tool_name:
                return _refuse("WIRE_MEMBER")
            if any(ch in _PKG_REL_FORBIDDEN or ch in "/" for ch in tool_name):
                return _refuse("TREE_UNSAFE")
            if not _SAFE_NAME_RE.match(tool_name) or _validate_rel_path_segments(tool_name):
                return _refuse("TREE_UNSAFE")
            pcperr = _validate_opt_pycache_prefix()
            if pcperr:
                return _refuse(pcperr)
            if plat == "windows":
                out_gw = _win_trampoline_ok(
                    {
                        "descriptor_version": 1,
                        "exe_env_var": "CURATOR_PYTHON3",
                        "exec_mode": "create_process_w",
                        "fixed_argv": [
                            "-I", "-S", "-B", "-P", "-X", "utf8",
                            "-X", "pycache_prefix=${PYTHONPYCACHEPREFIX}",
                            "--", f"${{GEN_DIR}}\\tool-libs\\{tool_name}\\entrypoint.py",
                        ],
                        "kind": "generation_wheel",
                        "required_env": ["CURATOR_PYTHON3", "PYTHONPYCACHEPREFIX"],
                    },
                    host_independent=True,
                )
            else:
                content = (
                    "#!/bin/sh\n"
                    'GEN_DIR=$(CDPATH= cd -P -- "$(dirname -- "$0")/.." && pwd -P)\n'
                    'case "${CURATOR_PYTHON3:?}" in /*) ;; *) exit 1 ;; esac\n'
                    'case "${PYTHONPYCACHEPREFIX:?}" in /*) ;; *) exit 1 ;; esac\n'
                    f'exec "${{CURATOR_PYTHON3:?}}" -I -S -B -P -X utf8 -X "pycache_prefix=${{PYTHONPYCACHEPREFIX:?}}" -- "$GEN_DIR/tool-libs/{tool_name}/entrypoint.py" "$@"\n'
                )
                cbytes = content.encode("utf-8")
                out_gw = {
                    "content_hex": cbytes.hex(),
                    "sha256": hashlib.sha256(cbytes).hexdigest(),
                    "byte_length": len(cbytes),
                    "mode": "0755",
                    "line_ending": "lf",
                    "host_independent": True,
                }
            if "module_name" in inp or "attr_name" in inp:
                ep_body, ep_err = _render_entrypoint(inp.get("module_name"), inp.get("attr_name"))
                if ep_err or ep_body is None:
                    return _refuse(ep_err or "WIRE_MEMBER")
                ep_b = ep_body.encode("utf-8")
                out_gw["entrypoint_content_hex"] = ep_b.hex()
                out_gw["entrypoint_sha256"] = hashlib.sha256(ep_b).hexdigest()
            return _ok(out_gw)

        if kind == "project_bin_wheel":
            tool_name = inp.get("tool")
            if not isinstance(tool_name, str) or not tool_name:
                return _refuse("WIRE_MEMBER")
            if any(ch in _PKG_REL_FORBIDDEN or ch in "/" for ch in tool_name):
                return _refuse("TREE_UNSAFE")
            if not _SAFE_NAME_RE.match(tool_name) or _validate_rel_path_segments(tool_name):
                return _refuse("TREE_UNSAFE")
            proj_id_lr = inp.get("project_id")
            root_h32 = inp.get("root_hash32")
            if (
                not isinstance(proj_id_lr, str)
                or not _PROJECT_ID_RE.match(proj_id_lr)
                or not isinstance(root_h32, str)
                or not _ROOT_HASH32_RE.match(root_h32)
            ):
                return _refuse("WIRE_MEMBER")
            mgr_home = inp.get("manager_home")
            qual_py = inp.get("qualified_python3")
            if not isinstance(mgr_home, str) or not mgr_home or not isinstance(qual_py, str) or not qual_py:
                return _refuse("WIRE_MEMBER")
            pcperr = _validate_opt_pycache_prefix()
            if pcperr:
                return _refuse(pcperr)
            if plat == "windows":
                werr = _validate_win_path_hygiene(mgr_home, is_manager_home=True)
                if werr:
                    return _refuse(werr)
                perr = _validate_win_path_hygiene(qual_py, is_manager_home=True)
                if perr:
                    return _refuse(perr)
                abs_ep = f"{mgr_home}\\projects\\{proj_id_lr}\\roots\\{root_h32}\\tool-libs\\{tool_name}\\entrypoint.py"
                out_pbw = _win_trampoline_ok(
                    {
                        "descriptor_version": 1,
                        "exec_mode": "create_process_w",
                        "fixed_argv": [
                            "-I", "-S", "-B", "-P", "-X", "utf8",
                            "-X", "pycache_prefix=${PYTHONPYCACHEPREFIX}",
                            "--", abs_ep,
                        ],
                        "kind": "project_bin_wheel",
                        "required_env": ["PYTHONPYCACHEPREFIX"],
                        "target_path": qual_py,
                    },
                    host_independent=False,
                )
            else:
                merr = _validate_posix_abs_path(mgr_home)
                if merr:
                    return _refuse(merr)
                perr = _validate_posix_abs_path(qual_py)
                if perr:
                    return _refuse(perr)
                abs_ep = f"{mgr_home}/projects/{proj_id_lr}/roots/{root_h32}/tool-libs/{tool_name}/entrypoint.py"
                esc_py = qual_py.replace("'", "'\\''")
                esc_ep = abs_ep.replace("'", "'\\''")
                content = (
                    "#!/bin/sh\n"
                    'case "${PYTHONPYCACHEPREFIX:?}" in /*) ;; *) exit 1 ;; esac\n'
                    f"exec '{esc_py}' -I -S -B -P -X utf8 -X \"pycache_prefix=${{PYTHONPYCACHEPREFIX:?}}\" -- '{esc_ep}' \"$@\"\n"
                )
                cbytes = content.encode("utf-8")
                out_pbw = {
                    "content_hex": cbytes.hex(),
                    "sha256": hashlib.sha256(cbytes).hexdigest(),
                    "byte_length": len(cbytes),
                    "mode": "0755",
                    "line_ending": "lf",
                    "host_independent": False,
                }
            if "module_name" in inp or "attr_name" in inp:
                ep_body, ep_err = _render_entrypoint(inp.get("module_name"), inp.get("attr_name"))
                if ep_err or ep_body is None:
                    return _refuse(ep_err or "WIRE_MEMBER")
                ep_b = ep_body.encode("utf-8")
                out_pbw["entrypoint_content_hex"] = ep_b.hex()
                out_pbw["entrypoint_sha256"] = hashlib.sha256(ep_b).hexdigest()
            return _ok(out_pbw)

        alg = inp.get("alg")
        hex_val = inp.get("hex")
        if not isinstance(alg, str) or not isinstance(hex_val, str) or not _is_valid_tagged_digest(ctx, f"{alg}:{hex_val}"):
            return _refuse("WIRE_MEMBER")

        if kind == "generation_binary":
            rel_p = inp.get("rel_posix_path")
            rerr = _validate_pkg_rel(rel_p, platform=plat)
            if rerr:
                return _refuse(rerr)
            assert isinstance(rel_p, str)
            if plat == "windows":
                rel_win = rel_p.replace("/", "\\")
                return _ok(
                    _win_trampoline_ok(
                        {
                            "descriptor_version": 1,
                            "exec_mode": "create_process_w",
                            "fixed_argv": [],
                            "kind": "generation_binary",
                            "required_env": ["CURATOR_STORE_ROOT"],
                            "store_env_var": "CURATOR_STORE_ROOT",
                            "store_rel_path": f"{alg}\\{hex_val}\\{rel_win}",
                        },
                        host_independent=True,
                    )
                )
            content = (
                "#!/bin/sh\n"
                'case "${CURATOR_STORE_ROOT:?}" in /*) ;; *) exit 1 ;; esac\n'
                f'exec "${{CURATOR_STORE_ROOT:?}}/{alg}/{hex_val}/{rel_p}" "$@"\n'
            )
            cbytes = content.encode("utf-8")
            return _ok({
                "content_hex": cbytes.hex(),
                "sha256": hashlib.sha256(cbytes).hexdigest(),
                "byte_length": len(cbytes),
                "mode": "0755",
                "line_ending": "lf",
                "host_independent": True,
            })

        if kind == "generation_script_worker":
            rel_p = inp.get("entry_rel_posix")
            rerr = _validate_pkg_rel(rel_p, platform=plat)
            if rerr:
                return _refuse(rerr)
            assert isinstance(rel_p, str)
            if not rel_p.startswith("scripts/") or any(
                _ascii_lower(rel_p).endswith(ext) for ext in _SCRIPT_WORKER_FORBIDDEN_EXTS
            ):
                return _refuse("TREE_UNSAFE")
            pcperr = _validate_opt_pycache_prefix()
            if pcperr:
                return _refuse(pcperr)
            if plat == "windows":
                rel_win = rel_p.replace("/", "\\")
                return _ok(
                    _win_trampoline_ok(
                        {
                            "descriptor_version": 1,
                            "exe_env_var": "CURATOR_PYTHON3",
                            "exec_mode": "create_process_w",
                            "fixed_argv": [
                                "-E", "-s", "-S", "-B", "-P", "-X", "utf8",
                                "-X", "pycache_prefix=${PYTHONPYCACHEPREFIX}",
                                "--", f"${{CURATOR_STORE_ROOT}}\\{alg}\\{hex_val}\\{rel_win}",
                            ],
                            "kind": "generation_script_worker",
                            "required_env": ["CURATOR_PYTHON3", "CURATOR_STORE_ROOT", "PYTHONPYCACHEPREFIX"],
                        },
                        host_independent=True,
                    )
                )
            content = (
                "#!/bin/sh\n"
                'case "${CURATOR_STORE_ROOT:?}" in /*) ;; *) exit 1 ;; esac\n'
                'case "${CURATOR_PYTHON3:?}" in /*) ;; *) exit 1 ;; esac\n'
                'case "${PYTHONPYCACHEPREFIX:?}" in /*) ;; *) exit 1 ;; esac\n'
                f'exec "${{CURATOR_PYTHON3:?}}" -E -s -S -B -P -X utf8 -X "pycache_prefix=${{PYTHONPYCACHEPREFIX:?}}" -- "${{CURATOR_STORE_ROOT:?}}/{alg}/{hex_val}/{rel_p}" "$@"\n'
            )
            cbytes = content.encode("utf-8")
            return _ok({
                "content_hex": cbytes.hex(),
                "sha256": hashlib.sha256(cbytes).hexdigest(),
                "byte_length": len(cbytes),
                "mode": "0755",
                "line_ending": "lf",
                "host_independent": True,
            })

        if kind == "project_bin_script_worker":
            rel_p = inp.get("entry_rel_posix")
            rerr = _validate_pkg_rel(rel_p, platform=plat)
            if rerr:
                return _refuse(rerr)
            assert isinstance(rel_p, str)
            if not rel_p.startswith("scripts/") or any(
                _ascii_lower(rel_p).endswith(ext) for ext in _SCRIPT_WORKER_FORBIDDEN_EXTS
            ):
                return _refuse("TREE_UNSAFE")
            mgr_home = inp.get("manager_home")
            qual_py = inp.get("qualified_python3")
            if not isinstance(mgr_home, str) or not mgr_home or not isinstance(qual_py, str) or not qual_py:
                return _refuse("WIRE_MEMBER")
            pcperr = _validate_opt_pycache_prefix()
            if pcperr:
                return _refuse(pcperr)
            if plat == "windows":
                werr = _validate_win_path_hygiene(mgr_home, is_manager_home=True)
                if werr:
                    return _refuse(werr)
                perr = _validate_win_path_hygiene(qual_py, is_manager_home=True)
                if perr:
                    return _refuse(perr)
                rel_win = rel_p.replace("/", "\\")
                abs_script = f"{mgr_home}\\store\\{alg}\\{hex_val}\\{rel_win}"
                return _ok(
                    _win_trampoline_ok(
                        {
                            "descriptor_version": 1,
                            "exec_mode": "create_process_w",
                            "fixed_argv": [
                                "-E", "-s", "-S", "-B", "-P", "-X", "utf8",
                                "-X", "pycache_prefix=${PYTHONPYCACHEPREFIX}",
                                "--", abs_script,
                            ],
                            "kind": "project_bin_script_worker",
                            "required_env": ["PYTHONPYCACHEPREFIX"],
                            "target_path": qual_py,
                        },
                        host_independent=False,
                    )
                )
            merr = _validate_posix_abs_path(mgr_home)
            if merr:
                return _refuse(merr)
            perr = _validate_posix_abs_path(qual_py)
            if perr:
                return _refuse(perr)
            abs_script = f"{mgr_home}/store/{alg}/{hex_val}/{rel_p}"
            esc_py = qual_py.replace("'", "'\\''")
            esc_script = abs_script.replace("'", "'\\''")
            content = (
                "#!/bin/sh\n"
                'case "${PYTHONPYCACHEPREFIX:?}" in /*) ;; *) exit 1 ;; esac\n'
                f"exec '{esc_py}' -E -s -S -B -P -X utf8 -X \"pycache_prefix=${{PYTHONPYCACHEPREFIX:?}}\" -- '{esc_script}' \"$@\"\n"
            )
            cbytes = content.encode("utf-8")
            return _ok({
                "content_hex": cbytes.hex(),
                "sha256": hashlib.sha256(cbytes).hexdigest(),
                "byte_length": len(cbytes),
                "mode": "0755",
                "line_ending": "lf",
                "host_independent": False,
            })

        # kind == "project_bin": machine-local .agents/bin/<cmd> (DEC-05, DEC-09, DEC-27)
        rel_p = inp.get("rel_posix_path")
        rerr = _validate_pkg_rel(rel_p, platform=plat)
        if rerr:
            return _refuse(rerr)
        assert isinstance(rel_p, str)
        mgr_home = inp.get("manager_home")
        if not isinstance(mgr_home, str) or not mgr_home:
            return _refuse("WIRE_MEMBER")
        if plat == "windows":
            werr = _validate_win_path_hygiene(mgr_home, is_manager_home=True)
            if werr:
                return _refuse(werr)
            rel_win = rel_p.replace("/", "\\")
            abs_target = f"{mgr_home}\\store\\{alg}\\{hex_val}\\{rel_win}"
            return _ok(
                _win_trampoline_ok(
                    {
                        "descriptor_version": 1,
                        "exec_mode": "create_process_w",
                        "fixed_argv": [],
                        "kind": "project_bin",
                        "required_env": [],
                        "target_path": abs_target,
                    },
                    host_independent=False,
                )
            )
        merr = _validate_posix_abs_path(mgr_home)
        if merr:
            return _refuse(merr)
        abs_target = f"{mgr_home}/store/{alg}/{hex_val}/{rel_p}"
        escaped_target = abs_target.replace("'", "'\\''")
        content = f"#!/bin/sh\nexec '{escaped_target}' \"$@\"\n"
        cbytes = content.encode("utf-8")
        return _ok({
            "content_hex": cbytes.hex(),
            "sha256": hashlib.sha256(cbytes).hexdigest(),
            "byte_length": len(cbytes),
            "mode": "0755",
            "line_ending": "lf",
            "host_independent": False,
        })

    if op == "script_worker":
        # PROFILE-script-worker-v1 (PR-SCRP-002: closed-set token parser, mandatory -E -s -B -P -X utf8 -X pycache_prefix=<abs> --, fail-closed defaults)
        enabled = set(inp.get("enabled_modules", ["core", "script-worker-v1"]))
        if not _module_closure_satisfied(ctx, "script-worker-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")

        # EB-H1 covers both native path syntaxes, shared roots, device names,
        # forbidden scalars and noncanonical segments for script and cache alike.
        if inp.get("script_path") is not None and _is_shared_tmp_path(inp["script_path"]):
            return _refuse("TREE_UNSAFE")

        raw_flags = inp.get("python_flags", [])
        if not isinstance(raw_flags, list):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        flags = list(raw_flags)
        seen_single: set[str] = set()
        seen_utf8 = False
        seen_pycache = False
        seen_end_opts = False
        protocol_err = False

        i = 0
        while i < len(flags):
            f = flags[i]
            if not isinstance(f, str):
                protocol_err = True
                i += 1
                continue
            if seen_end_opts:
                return _refuse("PASSTHROUGH_ARG_DENIED")
            if f.startswith(("-c", "-m")):
                return _refuse("PASSTHROUGH_ARG_DENIED")
            if f == "--":
                seen_end_opts = True
                i += 1
                continue
            if f in ("-E", "-s", "-B", "-P", "-S"):
                if f in seen_single:
                    protocol_err = True
                seen_single.add(f)
                i += 1
                continue
            if f == "-X":
                if i + 1 >= len(flags) or not isinstance(flags[i + 1], str):
                    protocol_err = True
                    i += 1
                    continue
                nx = flags[i + 1]
                if nx == "utf8":
                    if seen_utf8:
                        protocol_err = True
                    seen_utf8 = True
                elif nx.startswith("pycache_prefix="):
                    if seen_pycache or _is_shared_tmp_path(nx[len("pycache_prefix="):]):
                        protocol_err = True
                    seen_pycache = True
                else:
                    protocol_err = True
                i += 2
                continue
            if f == "-Xutf8":
                if seen_utf8:
                    protocol_err = True
                seen_utf8 = True
                i += 1
                continue
            if f.startswith("-Xpycache_prefix="):
                if seen_pycache or _is_shared_tmp_path(f[len("-Xpycache_prefix="):]):
                    protocol_err = True
                seen_pycache = True
                i += 1
                continue
            if f.startswith("-") and not f.startswith("--") and any(ch in ("c", "m") for ch in f[1:]):
                return _refuse("PASSTHROUGH_ARG_DENIED")
            protocol_err = True
            i += 1
        if protocol_err or not ({"-E", "-s", "-B", "-P"}.issubset(seen_single) and seen_utf8 and seen_pycache and seen_end_opts):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        if inp.get("site_packages_user_writable", True) and "-S" not in seen_single:
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        if (inp.get("containment_required") or inp.get("posture") == "hardened") and not inp.get("containment_available", False):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        if not inp.get("script_in_sealed_store", False):
            return _refuse("STORE_INTEGRITY_FAILED")
        return _ok({"script_admitted": True, "isolated_flags": True})

    if op == "build_go":
        # PROFILE-build-go-v1 (CR-LOCK-005 pre-validation, non-recursive whole-package pin, fail-closed build_env, strict unsafe/linkname)
        enabled = set(inp.get("enabled_modules", ["core", "build-go-v1"]))
        if not _module_closure_satisfied(ctx, "build-go-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        pkg_target = inp.get("package_target")
        if pkg_target is not None:
            if (
                not isinstance(pkg_target, str)
                or not pkg_target
                or "..." in pkg_target
                or "\\" in pkg_target
                or not GO_PACKAGE_TARGET_RE.match(pkg_target)
                or any(_ascii_lower(seg) == "vendor" for seg in pkg_target.split("/"))
            ):
                return _refuse("MANIFEST_INVALID")
        raw_tools = inp.get("go_mod_tools", False)
        if not isinstance(raw_tools, (bool, list)) or (
            isinstance(raw_tools, list) and not all(isinstance(t, str) for t in raw_tools)
        ):
            return _refuse("WIRE_MEMBER")
        if raw_tools or inp.get("go_mod_godebug"):
            return _refuse("MANIFEST_INVALID")
        raw_replaces = inp.get("go_mod_replaces", [])
        if not isinstance(raw_replaces, list):
            return _refuse("WIRE_MEMBER")
        for rep in raw_replaces:
            if (
                not isinstance(rep, str)
                or not rep
                or _u151_nfc(rep) != rep
                or rep.startswith("/")
                or "\\" in rep
                or ":" in rep
                or ".." in rep.split("/")
                or any(ch in rep for ch in ('"', "'", "`"))
                or any(
                    c.isspace()
                    or ord(c) <= 0x20
                    or (0x7F <= ord(c) <= 0x9F)
                    or _u151_is_forbidden_format(ord(c))
                    or not _u151_is_assigned(ord(c))
                    for c in rep
                )
            ):
                return _refuse("SCOPE_SOURCE_INVALID")
        raw_embeds = inp.get("go_embeds", [])
        if not isinstance(raw_embeds, list):
            return _refuse("WIRE_MEMBER")
        for emb in raw_embeds:
            if (
                not isinstance(emb, str)
                or not emb
                or _u151_nfc(emb) != emb
                or any(ch in emb for ch in ('"', "'", "`"))
                or any(
                    c.isspace()
                    or ord(c) <= 0x20
                    or (0x7F <= ord(c) <= 0x9F)
                    or _u151_is_forbidden_format(ord(c))
                    or not _u151_is_assigned(ord(c))
                    for c in emb
                )
            ):
                return _refuse("SCOPE_SOURCE_INVALID")
            has_all_pfx = emb.startswith("all:")
            emb_clean = emb[4:] if has_all_pfx else emb
            if emb_clean.startswith("./"):
                emb_clean = emb_clean[2:]
            emb_segs = emb_clean.split("/")
            if (
                not emb_clean
                or emb_clean.startswith("/")
                or "\\" in emb_clean
                or ":" in emb_clean
                or any(seg in ("", ".", "..") for seg in emb_segs)
                or any(_go_embed_seg_matches_dotgit(seg, has_all_prefix=has_all_pfx) for seg in emb_segs)
            ):
                return _refuse("SCOPE_SOURCE_INVALID")
        raw_files = inp.get("scan_files", [])
        if not isinstance(raw_files, list):
            return _refuse("WIRE_MEMBER")
        # Tuple: (path, sha256_hex_or_None, size_or_none, module_path, module_version, mode)
        file_entries: list[tuple[str, str | None, int | None, str | None, str | None, str]] = []
        for f in raw_files:
            if isinstance(f, dict):
                fpath = f.get("path")
                fmode = f.get("mode", "0644")
                if not isinstance(fpath, str) or fmode not in ("0644", "0755"):
                    return _refuse("TREE_UNSAFE")
                if "content_hex" in f:
                    try:
                        raw_b = bytes.fromhex(f["content_hex"])
                    except Exception:
                        return _refuse("WIRE_MEMBER")
                    fsha: str | None = hashlib.sha256(raw_b).hexdigest()
                    fsize: int | None = len(raw_b)
                elif "content" in f:
                    if not isinstance(f["content"], str):
                        return _refuse("WIRE_MEMBER")
                    raw_b = f["content"].encode("utf-8")
                    fsha = hashlib.sha256(raw_b).hexdigest()
                    fsize = len(raw_b)
                else:
                    raw_sha = f.get("sha256")
                    if not isinstance(raw_sha, str) or _decode_hex_exact(raw_sha, 32) is None:
                        return _refuse("WIRE_MEMBER")
                    fsha = raw_sha
                    fsize = f.get("size")
                file_entries.append((fpath, fsha, fsize, f.get("module_path"), f.get("module_version"), fmode))
            elif isinstance(f, str):
                # Bare strings carry NO synthetic digest (cannot produce scan_surface_digest on admit)
                file_entries.append((f, None, None, None, None, "0644"))
            else:
                return _refuse("WIRE_MEMBER")

        # Full CR-LOCK-005 path validation BEFORE pin/extension checks (defeats ./vendor/..., UNIX, .., Cf, collisions)
        perr = _validate_tree_paths_cr_lock_005(ctx, [(p, "file") for p, _, _, _, _, _ in file_entries])
        if perr is not None:
            return _refuse(perr)

        paths = [p for p, _, _, _, _, _ in file_entries]
        if "go.mod" not in paths:
            return _refuse("MANIFEST_INVALID")
        if inp.get("uses_cgo"):
            return _refuse("MANIFEST_INVALID")

        compiler = inp.get("go_compiler", "gc")
        posture = inp.get("posture", "standard")
        raw_allow_audited = inp.get("allow_audited_vendor_asm", posture != "hardened")
        allow_audited = raw_allow_audited is True
        build_env = inp.get("build_env")

        non_c_banned_exts = tuple(ext for ext in GO_BANNED_EXTS if ext != ".c")
        for p, _, _, _, _, _ in file_entries:
            if p.lower().endswith(non_c_banned_exts):
                return _refuse("MANIFEST_INVALID")

        if compiler != "gc":
            return _refuse("ARTIFACT_POLICY_DENIED")

        raw_vpkgs = inp.get("vendored_packages", [])
        if not isinstance(raw_vpkgs, list):
            return _refuse("WIRE_MEMBER")
        pkg_trees: dict[str, tuple[str, str, str]] = {}
        restrictions: dict[str, set[str]] = {}
        for pt in raw_vpkgs:
            if not isinstance(pt, dict):
                return _refuse("WIRE_MEMBER")
            prd = pt.get("package_rel_dir")
            mp = pt.get("module_path")
            mv = pt.get("module_version")
            psha = pt.get("package_tree_sha256")
            if not all(isinstance(x, str) and bool(x) for x in (prd, mp, mv, psha)):
                return _refuse("WIRE_MEMBER")
            if prd in pkg_trees or any(type(pt.get(key, True)) is not bool for key in ("allows_unsafe", "allows_asm")):
                return _refuse("WIRE_MEMBER")
            pkg_trees[prd] = (mp, mv, psha)
            restrictions[prd] = {k for k in ("allows_unsafe", "allows_asm") if pt.get(k) is False}

        pkg_pin_cache: dict[str, dict[str, Any] | None] = {}

        def _verify_vendored_pkg(pkg_dir: str, fallback_mod_p: str | None, fallback_mod_v: str | None) -> dict[str, Any] | None:
            if pkg_dir in pkg_pin_cache:
                return pkg_pin_cache[pkg_dir]
            prefix = pkg_dir + "/"
            # Non-recursive direct children inside package_rel_dir ONLY
            pkg_files = [fe for fe in file_entries if fe[0].startswith(prefix) and "/" not in fe[0][len(prefix):]]
            if not pkg_dir or not pkg_files:
                pkg_pin_cache[pkg_dir] = None
                return None
            hashed_rows: list[tuple[str, str, int, bytes]] = []
            for p_item, sha_item, size_item, _, _, mode_item in pkg_files:
                rel = p_item[len(prefix):]
                if (
                    not rel
                    or mode_item not in ("0644", "0755")
                    or type(size_item) is not int
                    or size_item < 0
                    or sha_item is None
                ):
                    pkg_pin_cache[pkg_dir] = None
                    return None
                sha_b = _decode_hex_exact(sha_item, 32)
                if sha_b is None:
                    pkg_pin_cache[pkg_dir] = None
                    return None
                hashed_rows.append((rel, mode_item, size_item, sha_b))
            hashed_rows.sort(key=lambda r: r[0].encode("utf-8"))
            h = hashlib.sha256()
            h.update(b"curator-dir-tree-sha256/2\x00")
            for rel, mode_item, size_item, sha_b in hashed_rows:
                h.update(b"F\x00" + rel.encode("utf-8") + b"\x00" + mode_item.encode("ascii") + b"\x00")
                h.update(struct.pack(">Q", size_item) + sha_b)
            computed_sha = f"sha256:{h.hexdigest()}"
            pkg_info = pkg_trees.get(pkg_dir)
            if pkg_info is not None:
                mod_p_use, mod_v_use, decl_sha = pkg_info
                if decl_sha != computed_sha:
                    pkg_pin_cache[pkg_dir] = None
                    return None
            elif fallback_mod_p and fallback_mod_v:
                mod_p_use, mod_v_use = fallback_mod_p, fallback_mod_v
            else:
                pkg_pin_cache[pkg_dir] = None
                return None
            pin = ctx.audited_go_pkgs.get((mod_p_use, mod_v_use, pkg_dir, computed_sha))
            if pin is None or pin.get("file_count") != len(hashed_rows):
                pkg_pin_cache[pkg_dir] = None
                return None
            # A declaration can further restrict an audited pin, never grant
            # permission absent from the normative complete-package inventory.
            effective = {**pin, **dict.fromkeys(restrictions.get(pkg_dir, ()), False)}
            pkg_pin_cache[pkg_dir] = effective
            return effective

        # Build exact & case-folded lookup over scan_files; enforce unsafe_files, linkname_files, and .s strictly BEFORE .c!
        entry_by_exact: dict[str, tuple[str, str | None, str | None]] = {}
        entry_by_fold: dict[tuple[int, str], tuple[str, str | None, str | None]] = {}
        for p, _, _, mod_p, mod_v, _ in file_entries:
            rec = (p, mod_p, mod_v)
            entry_by_exact[p] = rec
            for fk in _path_fold_keys(p):
                entry_by_fold[fk] = rec

        raw_unsafe = inp.get("unsafe_files", [])
        raw_linkname = inp.get("linkname_files", [])
        if not isinstance(raw_unsafe, list) or not isinstance(raw_linkname, list):
            return _refuse("WIRE_MEMBER")
        if not all(isinstance(path, str) for path in raw_unsafe + raw_linkname):
            return _refuse("ARTIFACT_POLICY_DENIED")
        unsafe_set = set(raw_unsafe)
        linkname_set = set(raw_linkname)
        for listed_p in sorted(unsafe_set | linkname_set, key=str):
            if not listed_p:
                return _refuse("ARTIFACT_POLICY_DENIED")
            matched = entry_by_exact.get(listed_p)
            if matched is None:
                for fk in _path_fold_keys(_u151_nfc(listed_p)):
                    if fk in entry_by_fold:
                        matched = entry_by_fold[fk]
                        break
            if matched is None or not allow_audited:
                return _refuse("ARTIFACT_POLICY_DENIED")
            mp, mod_p, mod_v = matched
            pkg_dir = mp.rsplit("/", 1)[0] if "/" in mp else ""
            pkg_pin = _verify_vendored_pkg(pkg_dir, mod_p, mod_v)
            if (
                pkg_pin is None
                or (listed_p in unsafe_set and not pkg_pin.get("allows_unsafe", False))
                or (listed_p in linkname_set and not pkg_pin.get("allows_asm", False))
            ):
                return _refuse("ARTIFACT_POLICY_DENIED")

        for p, _, _, mod_p, mod_v, _ in file_entries:
            if p.lower().endswith(".s"):
                if not allow_audited:
                    return _refuse("ARTIFACT_POLICY_DENIED")
                pkg_dir = p.rsplit("/", 1)[0] if "/" in p else ""
                pkg_pin = _verify_vendored_pkg(pkg_dir, mod_p, mod_v)
                if pkg_pin is None or not pkg_pin.get("allows_asm", False):
                    return _refuse("ARTIFACT_POLICY_DENIED")

        cgo_zero = isinstance(build_env, dict) and build_env.get("CGO_ENABLED") == "0"
        for p, _, _, mod_p, mod_v, _ in file_entries:
            if p.lower().endswith(".c"):
                if allow_audited and cgo_zero:
                    pkg_dir = p.rsplit("/", 1)[0] if "/" in p else ""
                    pin = _verify_vendored_pkg(pkg_dir, mod_p, mod_v)
                    if pin is not None and pin.get("allows_gccgo_c", False):
                        continue
                return _refuse("MANIFEST_INVALID")

        # Fail closed when build_env is omitted, non-dict, non-string/control-char value, or non-hermetic!
        if not isinstance(build_env, dict):
            return _refuse("ARTIFACT_POLICY_DENIED")
        if any(
            not isinstance(k, str) or not isinstance(v, str) or _has_build_env_control_chars(v)
            for k, v in build_env.items()
        ):
            return _refuse("ARTIFACT_POLICY_DENIED")
        for req_k, req_v in GO_REQUIRED_BUILD_ENV.items():
            if build_env.get(req_k) != req_v:
                return _refuse("ARTIFACT_POLICY_DENIED")
        if any(k not in GO_HERMETIC_BUILD_ENV_ALLOWLIST for k in build_env):
            return _refuse("ARTIFACT_POLICY_DENIED")
        mount_ns_go = inp.get("mount_namespace_isolated") is True
        for env_tmp_k in ("HOME", "TMPDIR", "TEMP", "TMP", "GOCACHE", "GOMODCACHE"):
            if env_tmp_k in build_env:
                if _is_blocked_scratch_dir(build_env[env_tmp_k], mount_namespace_isolated=mount_ns_go):
                    return _refuse("CONTAINMENT_UNAVAILABLE")

        if (inp.get("containment_required") or posture == "hardened") and not inp.get("containment_available", False):
            return _refuse("CONTAINMENT_UNAVAILABLE")

        if any(h is None for _, h, _, _, _, _ in file_entries):
            return _refuse("WIRE_MEMBER")
        surf_entries = sorted(
            [{"kind": "F", "mode": md, "path": p, "sha256": h} for p, h, _, _, _, md in file_entries],
            key=lambda x: x["path"].encode("utf-8"),
        )
        scan_digest = hashlib.sha256(b"curator-go-scan-surface/2\x00" + jcs_encode(surf_entries).encode("utf-8")).hexdigest()
        return _ok({"build_admitted": True, "scan_surface_digest": f"sha256:{scan_digest}"})

    if op == "build_swiftpm":
        # PROFILE-build-swiftpm-v1 (CR-LOCK-005 source_files, Package.swift + Package.resolved required, ALL .swiftpm/* banned, hardened scratch_dir & build_env, fail-closed containment)
        enabled = set(inp.get("enabled_modules", ["core", "build-swiftpm-v1"]))
        if not _module_closure_satisfied(ctx, "build-swiftpm-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        if inp.get("platform", "darwin") != "darwin":
            return _refuse("PLATFORM_UNSUPPORTED")
        src_files = inp.get("source_files", [])
        if not isinstance(src_files, list) or any(not isinstance(sf, str) for sf in src_files):
            return _refuse("TREE_UNSAFE")
        perr = _validate_tree_paths_cr_lock_005(ctx, [(sf, "file") for sf in src_files])
        if perr is not None:
            return _refuse(perr)
        for sf in src_files:
            low = _ascii_lower(sf)
            if low == ".swiftpm" or low.startswith(".swiftpm/") or "/.swiftpm/" in low or low.endswith("/.swiftpm"):
                return _refuse("TREE_UNSAFE")
            leaf = low.rsplit("/", 1)[-1]
            if leaf.startswith("package@swift-") and leaf.endswith(".swift"):
                return _refuse("MANIFEST_INVALID")
        if "Package.swift" not in src_files or inp.get("has_package_resolved", False) is not True:
            return _refuse("MANIFEST_INVALID")
        if (
            inp.get("uses_swiftpm_plugin")
            or inp.get("allow_network_connections")
            or inp.get("uses_binary_target")
            or inp.get("uses_unsafe_flags")
            or inp.get("uses_swift_macro")
            or (inp.get("posture") == "hardened" and not inp.get("source_signed"))
        ):
            return _refuse("ARTIFACT_POLICY_DENIED")
        mount_ns_sw = inp.get("mount_namespace_isolated") is True
        if "build_env" in inp:
            sw_env = inp["build_env"]
            if not isinstance(sw_env, dict) or any(
                not isinstance(k, str) or not isinstance(v, str) or _has_build_env_control_chars(v)
                for k, v in sw_env.items()
            ):
                return _refuse("ARTIFACT_POLICY_DENIED")
            for ek, ev in sw_env.items():
                if ek not in SWIFTPM_HERMETIC_BUILD_ENV_ALLOWLIST:
                    return _refuse("ARTIFACT_POLICY_DENIED")
                if ek == "SOURCE_DATE_EPOCH" and not _SOURCE_DATE_EPOCH_RE.match(ev):
                    return _refuse("ARTIFACT_POLICY_DENIED")
                if ek in ("SWIFTPM_CACHE_DIR", "TMPDIR", "TEMP", "TMP"):
                    if _is_blocked_scratch_dir(ev, mount_namespace_isolated=mount_ns_sw):
                        return _refuse("CONTAINMENT_UNAVAILABLE")
        if "scratch_dir" in inp and inp["scratch_dir"] is not None:
            if _is_blocked_scratch_dir(inp["scratch_dir"], mount_namespace_isolated=mount_ns_sw):
                return _refuse("CONTAINMENT_UNAVAILABLE")
        if not inp.get("containment_available", False):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        return _ok({"build_admitted": True})

    if op == "build_rust":
        # PROFILE-build-rust-v1 (CR-LOCK-005 source_files, Cargo.toml + Cargo.lock required fail-closed, full Cargo path audit incl. exclude & list-type enforcement, hardened scratch_dir & build_env)
        enabled = set(inp.get("enabled_modules", ["core", "build-rust-v1"]))
        if not _module_closure_satisfied(ctx, "build-rust-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        src_files = inp.get("source_files", [])
        if not isinstance(src_files, list) or any(not isinstance(sf, str) for sf in src_files):
            return _refuse("TREE_UNSAFE")
        perr = _validate_tree_paths_cr_lock_005(ctx, [(sf, "file") for sf in src_files])
        if perr is not None:
            return _refuse(perr)
        banned_rust_files = (".cargo/config", ".cargo/config.toml", "rust-toolchain", "rust-toolchain.toml")
        for sf in src_files:
            low = _ascii_lower(sf)
            if low in banned_rust_files or any(low.endswith("/" + b) for b in banned_rust_files):
                return _refuse("TREE_UNSAFE")
        if inp.get("has_cargo_patch") or inp.get("has_cargo_replace"):
            return _refuse("TREE_UNSAFE")
        cargo_paths: list[Any] = []
        for list_field in (
            "cargo_path_deps",
            "cargo_workspace_members",
            "cargo_workspace_exclude",
            "cargo_target_paths",
            "cargo_workspace_deps",
            "cargo_target_deps",
        ):
            val = inp.get(list_field)
            if val is not None:
                if not isinstance(val, list):
                    return _refuse("WIRE_MEMBER")
                cargo_paths.extend(val)
        if inp.get("cargo_build_script") is not None:
            cargo_paths.append(inp["cargo_build_script"])
        if inp.get("cargo_package_workspace") is not None:
            cargo_paths.append(inp["cargo_package_workspace"])
        for rel_p in cargo_paths:
            if not isinstance(rel_p, str) or not rel_p or rel_p != rel_p.strip():
                return _refuse("TREE_UNSAFE")
            if (
                rel_p.startswith("/")
                or "\\" in rel_p
                or ":" in rel_p
                or ".." in rel_p.split("/")
                or any(ord(c) < 0x20 or (0x7F <= ord(c) <= 0x9F) or _u151_is_forbidden_format(ord(c)) for c in rel_p)
            ):
                return _refuse("TREE_UNSAFE")
        if "Cargo.toml" not in src_files or inp.get("has_cargo_lock", False) is not True:
            return _refuse("MANIFEST_INVALID")
        if inp.get("posture") == "hardened" and not inp.get("source_signed"):
            return _refuse("ARTIFACT_POLICY_DENIED")
        mount_ns_rs = inp.get("mount_namespace_isolated") is True
        if "build_env" in inp:
            rs_env = inp["build_env"]
            if not isinstance(rs_env, dict) or any(
                not isinstance(k, str) or not isinstance(v, str) or _has_build_env_control_chars(v)
                for k, v in rs_env.items()
            ):
                return _refuse("ARTIFACT_POLICY_DENIED")
            for ek, ev in rs_env.items():
                if ek not in RUST_HERMETIC_BUILD_ENV_ALLOWLIST:
                    return _refuse("ARTIFACT_POLICY_DENIED")
                if ek == "SOURCE_DATE_EPOCH" and not _SOURCE_DATE_EPOCH_RE.match(ev):
                    return _refuse("ARTIFACT_POLICY_DENIED")
                if ek in ("CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME", "TMPDIR", "TEMP", "TMP"):
                    if _is_blocked_scratch_dir(ev, mount_namespace_isolated=mount_ns_rs):
                        return _refuse("CONTAINMENT_UNAVAILABLE")
        if "scratch_dir" in inp and inp["scratch_dir"] is not None:
            if _is_blocked_scratch_dir(inp["scratch_dir"], mount_namespace_isolated=mount_ns_rs):
                return _refuse("CONTAINMENT_UNAVAILABLE")
        if not inp.get("containment_available", False):
            return _refuse("CONTAINMENT_UNAVAILABLE")
        return _ok({"build_admitted": True})

    if op == "mcp_gate":
        # PROFILE-mcp-v1 (closes G07-C05 & G07-C13; RFC 6890 SSRF, unique names, fail-closed digest check)
        enabled = set(inp.get("enabled_modules", ["core", "mcp-v1"]))
        if not _module_closure_satisfied(ctx, "mcp-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        action = inp.get("action")
        if action == "compute_project_id":
            seed = inp.get("id_seed")
            if not isinstance(seed, str) or not seed:
                return _refuse("WIRE_MEMBER")
            raw = b"curator-project-id/2\x00" + seed.encode("utf-8")
            return _ok({"project_id": "proj-" + hashlib.sha256(raw).hexdigest()[:32]})
        # Inspect all entry shapes before SSRF refusals and ownership conflicts.
        urls = [inp["endpoint_url"]] if inp.get("endpoint_url") is not None else []
        inline = inp.get("inline_project_server", False)
        if inp.get("mcp_entries") is not None:
            entries_m = inp["mcp_entries"]
            if not isinstance(entries_m, list):
                return _refuse("WIRE_MEMBER")
            seen_m_names: set[str] = set()
            for ent in entries_m:
                if not isinstance(ent, dict) or not _is_valid_safe_name(ent.get("name")):
                    return _refuse("WIRE_MEMBER")
                nm_fold = _ascii_lower(ent["name"])
                if nm_fold in seen_m_names:
                    return _refuse("WIRE_MEMBER")
                seen_m_names.add(nm_fold)
                if ent.get("endpoint_url") is not None:
                    urls.append(ent["endpoint_url"])
                if "command" in ent:
                    inline = True
                    if "server" not in ent:
                        continue
                srv = ent.get("server")
                if not isinstance(srv, dict):
                    return _refuse("WIRE_MEMBER")
                skind = srv.get("kind")
                if skind == "endpoint":
                    if set(srv) != {"kind", "endpoint"}:
                        return _refuse("WIRE_MEMBER")
                    urls.append(srv["endpoint"])
                elif skind == "package":
                    if set(srv) - {"kind", "package_ref", "runtime_pin"}:
                        return _refuse("WIRE_MEMBER")
                    if srv.get("runtime_pin") not in ("uv_wheel", "binary") or not _is_valid_mcp_package_ref(srv.get("package_ref")):
                        return _refuse("MANIFEST_INVALID")
                elif skind == "inline":
                    if set(srv) - {"kind", "command", "args"}:
                        return _refuse("WIRE_MEMBER")
                    if "command" in srv and (not isinstance(srv["command"], str) or not srv["command"]):
                        return _refuse("WIRE_MEMBER")
                    args = srv.get("args", [])
                    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                        return _refuse("WIRE_MEMBER")
                    inline = True
                else:
                    return _refuse("WIRE_MEMBER")
        errors = [_check_url_ssrf_w3(url) for url in urls]
        if "WIRE_MEMBER" in errors:
            return _refuse("WIRE_MEMBER")
        if "TRANSPORT_ENDPOINT_DENIED" in errors:
            return _refuse("TRANSPORT_ENDPOINT_DENIED")
        if inline:
            return _refuse("OWNERSHIP_CONFLICT")
        # D13-03 / D13-07: Deterministic refusal precedence for Mode C curator-mcp-exec & slot_auth_mode:
        # 1) SLOT_AUTH_MODE_UNSUPPORTED > 2) AUTH_SCOPED_ENV_REFUSED > 3) SANDBOX_REQUIRED_FOR_BYPASS (real_secret_in_sandbox)
        slot_mode_m = inp.get("slot_auth_mode")
        if slot_mode_m is not None:
            sup_m = [slot_mode_m] if inp.get("slot_auth_mode_supported", True) else []
            sm_err, sm_reason = _check_slot_auth_mode_compat(slot_mode_m, sup_m)
            if sm_err is not None:
                return _refuse(sm_err, outputs={"reason": sm_reason})
        sb_err, sb_reason = _check_sandbox_bypass_gate(
            inp,
            eff_perm=inp.get("permissions_level", "prompt"),
            tier=inp.get("containment_tier"),
            posture=inp.get("posture", "standard"),
            default_egress="deny",
            slot_mode=slot_mode_m,
            mode_c_active=bool(inp.get("mode_c_active")),
            mode_c_waived=bool(inp.get("mode_c_waived")),
        )
        if sb_err is not None:
            return _refuse(sb_err, outputs={"reason": sb_reason} if sb_reason else None)
        if action == "validate_endpoint":
            if inp.get("endpoint_url") is None:
                return _refuse("WIRE_MEMBER")
            return _ok({"endpoint_admitted": True})
        if action == "validate_entries":
            if inp.get("mcp_entries") is None:
                return _refuse("WIRE_MEMBER")
            return _ok({"entries_admitted": len(inp["mcp_entries"])})
        if action == "verify_owned_entry":
            obs_d = inp.get("observed_entry_digest")
            rec_d = inp.get("recorded_entry_digest")
            if not isinstance(obs_d, str) or not obs_d or not isinstance(rec_d, str) or not rec_d or obs_d != rec_d:
                return _refuse("OWNERSHIP_CONFLICT", outputs={"entry_state": "drifted"})
            return _ok({"entry_state": "active"})
        if action == "remove_owned_entry":
            obs_d = inp.get("observed_entry_digest")
            rec_d = inp.get("recorded_entry_digest")
            if not isinstance(obs_d, str) or not obs_d or not isinstance(rec_d, str) or not rec_d or obs_d != rec_d:
                return _refuse("OWNERSHIP_CONFLICT", outputs={"entry_state": "drifted"})
            return _ok({"entry_state": "removed"})
        if action == "restore_owned_entry":
            if not inp.get("explicit_force_confirmed"):
                return _refuse("INTERACTION_REQUIRED")
            return _ok({"entry_state": "active", "restored": True})
        return _refuse("WIRE_MEMBER")

    if op == "project_context_gate":
        # PROFILE-project-context-v1 (honest isolation_claim, fail-closed workspace_trusted=False, copy_digest verify, TOCTOU-safe approval)
        enabled = set(inp.get("enabled_modules", ["core", "project-context-v1"]))
        if not _module_closure_satisfied(ctx, "project-context-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        comp_mode = inp.get("composition_mode", "strict_additive")
        if comp_mode not in ("strict_additive", "native_unisolated"):
            return _refuse("WIRE_MEMBER")
        iso_claim = inp.get("isolation_claim")
        if iso_claim is not None:
            if iso_claim not in ("approved_copy_additive", "project_sources_not_isolated"):
                return _refuse("WIRE_MEMBER")
            if comp_mode == "native_unisolated" and iso_claim != "project_sources_not_isolated":
                return _refuse("WIRE_MEMBER")
        if inp.get("workspace_trusted", False) is not True:
            return _refuse("TRUST_BIND_REQUIRED")
        approved_copy_obj = inp.get("approved_copy")
        raw_modules = None
        expected_copy_digest = None
        if isinstance(approved_copy_obj, dict):
            raw_modules = approved_copy_obj.get("modules")
            expected_copy_digest = approved_copy_obj.get("copy_digest")
            if not isinstance(raw_modules, list) or not isinstance(expected_copy_digest, str):
                return _refuse("WIRE_MEMBER")
        elif "approved_modules" in inp:
            raw_modules = inp.get("approved_modules")
            expected_copy_digest = inp.get("copy_digest", inp.get("approved_digest"))
            if not isinstance(raw_modules, list) or not isinstance(expected_copy_digest, str):
                return _refuse("WIRE_MEMBER")
        if raw_modules is not None:
            norm_mods: list[dict[str, str]] = []
            seen_mod_paths: set[str] = set()
            for mod_item in raw_modules:
                if not isinstance(mod_item, dict) or set(mod_item.keys()) != {"rel_path", "content_digest"}:
                    return _refuse("WIRE_MEMBER")
                rp = mod_item["rel_path"]
                cd = mod_item["content_digest"]
                if (
                    not isinstance(rp, str)
                    or not rp
                    or _u151_nfc(rp) != rp
                    or _validate_rel_path_segments(rp) is not None
                    or rp in seen_mod_paths
                    or not isinstance(cd, str)
                    or not _is_valid_tagged_digest(ctx, cd)
                ):
                    return _refuse("WIRE_MEMBER")
                seen_mod_paths.add(rp)
                norm_mods.append({"content_digest": cd, "rel_path": rp})
            norm_mods.sort(key=lambda m: m["rel_path"].encode("utf-8"))
            computed_copy_digest = (
                "sha256:"
                + hashlib.sha256(
                    b"curator-project-context-copy/2\x00" + jcs_encode(norm_mods).encode("utf-8")
                ).hexdigest()
            )
            if expected_copy_digest != computed_copy_digest:
                return _refuse("CRYPTO_DIGEST_MISMATCH")
        cand = inp.get("candidate_digest")
        appr = inp.get("approved_digest", expected_copy_digest)
        if cand and cand != appr:
            if not inp.get("explicit_approve"):
                return _refuse("INTERACTION_REQUIRED")
            appr_cand = inp.get("approved_candidate_digest")
            if not isinstance(appr_cand, str) or not appr_cand or appr_cand != cand:
                return _refuse("INTERACTION_REQUIRED")
        return _ok({"composition_mode": comp_mode, "admitted": True})

    if op == "osc_frame":
        # PROFILE-session-host-v1 (CRIT-07 & ST-M2: exact raw OSC 7501/7577 wire grammar + VT500 abort rules + direction-bound length-prefixed HMAC + monotonic seq + Bidi/Cf/BOM/negative-int ban!)
        enabled = set(inp.get("enabled_modules", ["core", "session-host-v1"]))
        if not _module_closure_satisfied(ctx, "session-host-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        frame = inp["frame"]
        if not isinstance(frame, str):
            return _refuse("OSC_FRAME_INVALID")
        frame_bytes = frame.encode("utf-8")
        if len(frame_bytes) > 4096:
            return _refuse("OSC_FRAME_INVALID")
        # ST-M2: VT500 streaming abort bytes (CAN 0x18, SUB 0x1A, 8-bit C1 0x80..0x9F including 0x9C/0x9D)
        if not frame.isascii() or any(ord(ch) in (0x18, 0x1A) for ch in frame):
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

        ok_b64, decoded = _decode_canonical_padded_b64(b64_payload)
        if not ok_b64 or decoded.startswith(b"\xef\xbb\xbf"):
            return _refuse("OSC_FRAME_INVALID")
        try:
            text = decoded.decode("utf-8")
        except Exception:
            return _refuse("OSC_FRAME_INVALID")

        def _has_osc_forbidden_bidi_cf(s: str) -> bool:
            for ch in s:
                cp = ord(ch)
                if cp == 0xFEFF or _u151_is_forbidden_format(cp):
                    return True
            return False

        if not _check_string_hygiene(text, allow_lf=False, allow_tab=False) or _has_osc_forbidden_bidi_cf(text):
            return _refuse("OSC_FRAME_INVALID")
        if kind == "7501":
            # Enforce strict SPEC-01 JSON parsing: forbids LF/TAB (including JSON-escaped \n/\t), negative ints, floats, dupes, >20-digit ints, lone surrogates, depth > 64
            parsed_obj, p_err = _parse_strict_json(decoded, forbid_lf_tab=True, max_bytes=4096)
            if p_err is not None or parsed_obj is None:
                return _refuse("OSC_FRAME_INVALID")

            # Also reject JSON-escaped Bidi/Cf/BOM overrides (\u202e, \u2066, \ufeff, etc.) inside decoded strings!
            def _walk_osc_bidi(node: Any) -> bool:
                if isinstance(node, str):
                    return _has_osc_forbidden_bidi_cf(node)
                if isinstance(node, list):
                    return any(_walk_osc_bidi(x) for x in node)
                if isinstance(node, dict):
                    return any(_walk_osc_bidi(k) or _walk_osc_bidi(v) for k, v in node.items())
                return False

            if _walk_osc_bidi(parsed_obj):
                return _refuse("OSC_FRAME_INVALID")
        if kind == "7577":
            if seq_val is None or seq_val > MAX_UINT64:
                return _refuse("OSC_FRAME_INVALID")
            last_seq = inp.get("last_accepted_seq", 0)
            if type(last_seq) is not int or last_seq < 0 or seq_val <= last_seq:
                return _refuse("OSC_FRAME_INVALID")
            direction = inp.get("direction", "host_to_core")
            dir_bytes = {"host_to_core": b"\x01", "core_to_host": b"\x02"}
            if not isinstance(direction, str) or direction not in dir_bytes:
                return _refuse("OSC_FRAME_INVALID")
            dir_byte = dir_bytes[direction]
            key = _decode_hex_exact(inp.get("mac_key_hex"), 32)
            sid = inp.get("session_id")
            nonce = inp.get("incarnation_nonce")
            if key is None or not isinstance(sid, str) or not sid or not isinstance(nonce, str) or not nonce:
                return _refuse("OSC_FRAME_INVALID")
            sid_b = sid.encode("utf-8")
            nonce_b = nonce.encode("utf-8")
            assert seq_val is not None and mac_hex is not None
            mac_input = (
                b"curator-osc-7577/2\x00"
                + dir_byte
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
        # PROFILE-gui-host-v1 (fail-closed strict-bool defaults + transitive module closure + mandatory lease_mode == "exclusive")
        enabled = set(inp.get("enabled_modules", ["core", "session-host-v1", "harness-qualification-v1", "gui-host-v1"]))
        if not _module_closure_satisfied(ctx, "gui-host-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        if inp.get("codesign_valid", False) is not True or inp.get("asar_valid", False) is not True:
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("isolated_instance_ok", False) is not True:
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("check_project_ok", False) is not True:
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("lease_mode") != "exclusive":
            return _refuse("LEASE_CONFLICT")
        if inp.get("gateway_mode"):
            if inp.get("posture") == "hardened" and not inp.get("tier2_containment"):
                return _refuse("QUALIFICATION_REQUIRED")
            if not inp.get("peer_uid_lookup_supported"):
                return _refuse("QUALIFICATION_REQUIRED")
            gc_hosts = inp.get("gui_connect_allowed_hosts")
            if (
                not isinstance(gc_hosts, list)
                or not gc_hosts
                or any(not _is_valid_psl_host_rule(h) for h in gc_hosts)
                or not inp.get("broker_dlp_verified")
            ):
                return _refuse("QUALIFICATION_REQUIRED")
            if inp.get("login_shell_leak_detected") or inp.get("post_update_relaunch_unverified"):
                return _refuse("QUALIFICATION_REQUIRED")
        return _ok({"gui_admitted": True})

    if op == "network_gateway":
        enabled = set(inp.get("enabled_modules", ["core", "network-gateway-v1"]))
        if not _module_closure_satisfied(ctx, "network-gateway-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        posture = inp.get("posture", "standard")
        if posture not in ("standard", "hardened"):
            return _refuse("WIRE_MEMBER")
        action = inp.get("action")
        if action == "slot_resolve":
            if inp.get("has_executable_field"):
                return _refuse("CATALOG_EXECUTABLE_FORBIDDEN")
            sys_gw = inp.get("system_locked_gateway")
            slot = inp.get("gateway_slot")
            aliases = inp.get("system_gateway_aliases", [])
            allowed_orig = inp.get("allowed_gateway_origins", [] if posture == "hardened" else None)
            if not isinstance(aliases, list) or not all(_is_valid_safe_name(a) for a in aliases):
                return _refuse("WIRE_MEMBER")
            if allowed_orig is not None and (not isinstance(allowed_orig, list) or
                                             not all(_is_valid_https_origin(o) for o in allowed_orig)):
                return _refuse("WIRE_MEMBER")
            if sys_gw is not None and slot != sys_gw and slot not in aliases:
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            if (sys_gw is None and not inp.get("prior_slot_binding") and inp.get("template_digest")
                    and not inp.get("allow_gateway_templates", posture != "hardened")):
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            if allowed_orig == []:
                return _refuse("TRANSPORT_ENDPOINT_DENIED")
            for key in ("upstream_base_url", "connect_broker_url"):
                if key in inp:
                    url = inp[key]
                    if _check_url_ssrf_w3(url) or not _endpoint_in_allowlist(_origin(url), allowed_orig):
                        return _refuse("TRANSPORT_ENDPOINT_DENIED")
            if sys_gw is not None:
                return _ok({"resolved_gateway": sys_gw, "resolution": "system_locked"})
            if inp.get("prior_slot_binding"):
                return _ok({"resolved_gateway": inp["prior_slot_binding"], "resolution": "consumer_bound"})
            if inp.get("template_digest"):
                if not inp.get("confirm_digest_matches"):
                    return _refuse("INTERACTION_REQUIRED")
                return _ok({"resolved_gateway": slot, "resolution": "template_admitted"})
            if inp.get("gateway_mode") == "required":
                return _refuse("NETWORK_ROUTE_UNAVAILABLE")
            return _ok({"resolved_gateway": None, "resolution": "optional_unbound"})
        if action == "data_plane":
            if inp.get("content_encoding") not in (None, "", "identity") or inp.get("transfer_encoding") not in (None, "", "chunked"):
                return _refuse("NETWORK_ROUTE_CONFLICT")
            if inp.get("upstream_status") in (300, 301, 302, 303, 307, 308):
                return _refuse("NETWORK_ROUTE_UNAVAILABLE")
            if inp.get("upstream_content_encoding") not in (None, "", "identity"):
                return _refuse("NETWORK_ROUTE_UNAVAILABLE")
            echo = inp.get("echoed_zone")
            if inp.get("require_zone_echo") and (not isinstance(echo, str) or not echo or echo != inp.get("expected_zone")):
                return _refuse("NETWORK_ROUTE_UNAVAILABLE")
            if inp.get("bound_account_id") and inp.get("observed_account_id") != inp["bound_account_id"]:
                return _refuse("NETWORK_ROUTE_CONFLICT")
            if inp.get("browser_pid_check_supported") is False:
                return _refuse("NETWORK_ROUTE_CONFLICT")
            return _ok({"data_plane_admitted": True})
        if action == "local_model":
            if inp.get("has_executable_field"):
                return _refuse("CATALOG_EXECUTABLE_FORBIDDEN")
            sens = posture == "hardened" or inp.get("sensitive_egress", False)
            if not inp.get("allow_local_models", posture != "hardened") or (sens and not inp.get("system_enabled_local_models")):
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            if inp.get("lifecycle_mode") == "attached" and sens and not inp.get("system_allow_attached_local_model"):
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            args = inp.get("operator_extra_args", [])
            if not _valid_tuning_args(args) or (sens and args):
                return _refuse("POLICY_WIDENING_FORBIDDEN")
            for path_key in ("executable", "weights_path", "uds_path"):
                if path_key in inp and _is_shared_tmp_path(inp[path_key]):
                    return _refuse("TRANSPORT_ENDPOINT_DENIED")
            if "uds_path" in inp and len(inp["uds_path"].encode("utf-8")) > ctx.limits["uds_max_bytes"]:
                return _refuse("RESOURCE_LIMIT_EXCEEDED")
            if inp.get("lifecycle_mode") == "attached" or "attached_endpoint" in inp:
                ep_err = _validate_local_model_endpoint(inp.get("attached_endpoint"))
                if ep_err:
                    return _refuse(ep_err)
            harness = inp.get("harness")
            dialect = inp.get("dialect")
            if (harness == "codex_cli" and dialect != "openai_responses") or (harness == "claude_code" and dialect != "anthropic"):
                return _refuse("NETWORK_ROUTE_CONFLICT")
            holders = inp.get("active_holders", 0)
            if type(holders) is not int or holders < 0:
                return _refuse("WIRE_MEMBER")
            if holders > 0 and not inp.get("force"):
                return _refuse("LEASE_CONFLICT")
            return _ok({"local_model_admitted": True})
        if action == "harness_route":
            if inp.get("harness") == "muse":
                return _refuse("NETWORK_ROUTE_CONFLICT")
            if inp.get("harness_build_qualified") is False:
                return _refuse("QUALIFICATION_REQUIRED")
            req_pk = inp.get("requested_provider_key")
            if req_pk is not None and req_pk not in (inp.get("provider_prefixes") or {}):
                return _refuse("NETWORK_ROUTE_CONFLICT")
            return _ok({"harness_route_admitted": True})
        if action == "chain_resolve":
            cid = inp["chain_id"]
            sys_chains = inp.get("system_gateway_chains") or {}
            mach_chains = inp.get("machine_gateway_chains") or {}
            gw_pols = inp.get("gateway_policies") or {}
            gw_profs = inp.get("gateway_profiles") or {}
            alias_to_canon: dict[str, str] = {}
            for gname, gpol in gw_pols.items():
                for al in gpol.get("aliases") or []:
                    alias_to_canon[al] = gname
            in_declared_chain = cid in (sys_chains | mach_chains)
            if in_declared_chain and (cid in gw_pols or cid in gw_profs or cid in alias_to_canon):
                return _refuse("GATEWAY_CHAIN_INVALID", outputs={"reason": "chain_id_collision"})
            if cid in sys_chains and cid in mach_chains and mach_chains[cid] != sys_chains[cid]:
                return _refuse("POLICY_WIDENING_FORBIDDEN", outputs={"reason": "lower_layer_widens_policy"})
            if cid in sys_chains:
                raw_hops = sys_chains[cid].get("hops")
            elif cid in mach_chains:
                raw_hops = mach_chains[cid].get("hops")
            else:
                raw_hops = [cid] if cid in gw_profs else []
            if not isinstance(raw_hops, list) or not (1 <= len(raw_hops) <= 4):
                return _refuse("GATEWAY_CHAIN_INVALID", outputs={"reason": "chain_length_out_of_bounds"})
            seen_canon: dict[str, str] = {}
            canon_ids: list[str] = []
            for rhop in raw_hops:
                ch = alias_to_canon.get(rhop, rhop)
                if ch in seen_canon:
                    cyc_reason = "alias_cycle_detected" if (rhop != ch or seen_canon[ch] != ch) else "duplicate_canonical_hop"
                    return _refuse("GATEWAY_CHAIN_CYCLE", outputs={"reason": cyc_reason})
                seen_canon[ch] = rhop
                canon_ids.append(ch)
            built_hops: list[dict[str, Any]] = []
            connect_hop_index: int | None = None
            brokered_indices: list[int] = []
            for h_idx, gwid in enumerate(canon_ids):
                if gwid not in gw_profs:
                    return _refuse("GATEWAY_CHAIN_INVALID", outputs={"reason": "unknown_hop_gateway"})
                prof = gw_profs[gwid]
                drv = prof["driver"]
                if drv == "policy-proxy" and h_idx == len(canon_ids) - 1:
                    return _refuse("GATEWAY_CHAIN_INVALID", outputs={"reason": "standalone_policy_proxy"})
                cr = prof.get("connect_relay")
                cr_enabled = prof.get("connect_relay_enabled") is True or (isinstance(cr, dict) and cr.get("enabled") is True)
                if cr_enabled:
                    if connect_hop_index is not None:
                        return _refuse("GATEWAY_CHAIN_INVALID", outputs={"reason": "multiple_connect_hops"})
                    connect_hop_index = h_idx
                auth_obj = prof.get("auth") or {}
                amode = prof.get("auth_mode") or auth_obj.get("mode", "none")
                smode = prof.get("swap_mode") or auth_obj.get("swap_mode", "passthrough")
                if smode == "brokered_placeholder":
                    brokered_indices.append(h_idx)
                psha_in = prof.get("profile_sha256")
                prof_sha = psha_in if _decode_hex_exact(psha_in, 32) is not None else hashlib.sha256(jcs_encode(prof).encode("utf-8")).hexdigest()
                built_hops.append({
                    "auth_mode": amode,
                    "driver": drv,
                    "gateway_id": gwid,
                    "gateway_profile_sha256": prof_sha,
                    "hop_index": h_idx,
                })
            if len(brokered_indices) > 1:
                return _refuse("GATEWAY_CHAIN_INVALID", outputs={"reason": "multiple_brokered_hops"})
            if len(brokered_indices) == 1:
                b_idx = brokered_indices[0]
                if b_idx != len(canon_ids) - 1 or built_hops[b_idx]["driver"] in ("policy-proxy", "local-loopback-backend"):
                    return _refuse("GATEWAY_CHAIN_INVALID", outputs={"reason": "brokered_hop_not_terminal"})
            chain_dig = _compute_gateway_chain_digest(cid, connect_hop_index, built_hops)
            exp_bind = inp.get("expected_chain_binding")
            if isinstance(exp_bind, dict):
                ehops = exp_bind.get("hops")
                if not isinstance(ehops, list) or any(
                    not isinstance(eh, dict) or eh.get("hop_index") != i for i, eh in enumerate(ehops)
                ):
                    return _refuse("GATEWAY_CHAIN_INVALID", outputs={"reason": "hop_index_non_contiguous"})
                if exp_bind.get("chain_digest_sha256") != chain_dig:
                    return _refuse("LAUNCH_DIGEST_MISMATCH", outputs={"reason": "gateway_chain_binding_mismatch"})
            if inp.get("live_rederive_mismatch") is True:
                return _refuse("LAUNCH_DIGEST_MISMATCH", outputs={"reason": "gateway_chain_binding_mismatch"})
            return _ok({
                "chain_admitted": True,
                "chain_id": cid,
                "hop_count": len(built_hops),
                "acquire_order": list(reversed(canon_ids)),
                "release_order": canon_ids,
                "chain_digest_sha256": chain_dig,
            })
        if action == "chain_lifecycle":
            ev = inp.get("lifecycle_event")
            sec_bad = ev == "secret_frame_error"
            csc = inp.get("cap_secret_channel")
            if csc is not None:
                tr = inp.get("transport")
                href = csc.get("handle_or_ref", "")
                tr_ok = (
                    (tr == "stdio-json" and bool(re.fullmatch(r"fd:([5-9]|[1-5][0-9]|6[0-4])", href)))
                    or (tr == "uds-ndjson" and href == "scm_rights:1" and inp.get("scm_num_fds", 1) == 1)
                    or (tr == "named-pipe-ndjson" and bool(re.fullmatch(r"named_pipe:[^#\x00]+#[0-9a-f]{32,64}", href)))
                )
                if csc.get("purpose") != "gateway_hop_cap" or csc.get("channel") != "inherited_fd" or not tr_ok:
                    sec_bad = True
            if ev == "hop_acquire_failed":
                return _refuse("GATEWAY_CHAIN_BROKEN", outputs={"reason": "hop_acquire_failed"})
            if ev == "hop_process_exited":
                return _refuse("GATEWAY_CHAIN_BROKEN", outputs={"reason": "hop_process_exited"})
            if ev == "epoch_revoked":
                return _refuse("GATEWAY_CHAIN_BROKEN", outputs={"reason": "gateway_session_revoked"})
            if ev == "lost_ack_retry":
                prev_d = inp.get("previous_idempotency_digest")
                cur_d = inp.get("idempotency_request_digest")
                if not sec_bad and _decode_hex_exact(prev_d, 32) is not None and prev_d == cur_d:
                    return _ok({"lifecycle_admitted": True, "action_taken": "reconcile_retry"})
                sec_bad = True
            elif ev in ("stop_shared_pool", "shared_pool_stop"):
                if inp.get("active_holders", 0) > 0 and not inp.get("force"):
                    return _refuse("LEASE_CONFLICT", outputs={"reason": "gateway_pool_holders_active"})
                return _ok({"lifecycle_admitted": True, "action_taken": "stop_shared_pool"})
            else:
                if "secret_frame_bytes" in inp and not (1 <= inp["secret_frame_bytes"] <= 65536):
                    sec_bad = True
                if (
                    ("expected_operation_id" in inp and inp.get("frame_operation_id") != inp["expected_operation_id"])
                    or ("expected_lease_id" in inp and inp.get("frame_lease_id") != inp["expected_lease_id"])
                ):
                    sec_bad = True
            if sec_bad:
                return _refuse("GATEWAY_CHAIN_BROKEN", outputs={"reason": "secret_channel_failed"})
            return _ok({"lifecycle_admitted": True, "action_taken": "acquire_hop"})
        if action == "rpm_and_telemetry":
            trec = inp.get("telemetry_record")
            if trec is not None and (not isinstance(trec, dict) or set(trec.keys()) != _TELEMETRY_SINK_FIELDS):
                return _refuse("WIRE_MEMBER")
            rpm_res, rpm_err = _check_rpm_policy(
                inp["rpm_policy"],
                inp.get("model"),
                inp.get("local_hhmm", "12:00"),
                inp.get("current_rpm", 0),
                inp.get("estimated_queue_wait_ms", 0),
            )
            if rpm_err is not None:
                code_r, reason_r = rpm_err
                return _refuse(code_r, outputs={"reason": reason_r} if reason_r else None)
            assert rpm_res is not None
            return _ok({**rpm_res, "telemetry_admitted": True})
        if action == "placeholder_swap":
            ph_map: dict[tuple[str, str], str] = {}
            seen_triples: set[tuple[str, str, str]] = set()
            for item in inp["session_placeholders"]:
                pfx = item["provider_prefix"]
                hdr = item["expected_wire_header"]
                ph_hex = item.get("placeholder_token", item.get("placeholder_hex"))
                sid_p = item.get("session_id", "")
                if _decode_hex_exact(ph_hex, 32) is None:
                    return _refuse("NETWORK_ROUTE_CONFLICT")
                key_pair = (pfx, _ascii_lower(hdr))
                triple = (str(sid_p), pfx, _ascii_lower(hdr))
                if triple in seen_triples:
                    return _refuse("NETWORK_ROUTE_CONFLICT")
                seen_triples.add(triple)
                ph_map[key_pair] = str(ph_hex)
            if inp.get("request_cap_valid") is not True:
                return _refuse("NETWORK_ROUTE_CONFLICT")
            exp_ph = ph_map.get((inp["request_prefix"], _ascii_lower(inp["request_header_name"])))
            if exp_ph is None or not hmac.compare_digest(inp["request_header_value"], exp_ph):
                return _refuse("NETWORK_ROUTE_CONFLICT")
            stripped_low = {_ascii_lower(h) for h in inp["stripped_headers"]}
            if not _GATEWAY_NATIVE_AUTH_HEADERS.issubset(stripped_low):
                return _refuse("NETWORK_ROUTE_CONFLICT")
            redacted, cnt = _kmp_redact_multi_secret(inp.get("response_body", ""), inp.get("proxy_secrets", []))
            return _ok({"swap_admitted": True, "redacted_body": redacted, "redactions": cnt})
        return _refuse("WIRE_MEMBER")

    if op == "model_fetcher":
        enabled = set(inp.get("enabled_modules", ["core", "model-fetcher-v1"]))
        if not _module_closure_satisfied(ctx, "model-fetcher-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        # Structural errors precede binary custody, policy and network access.
        fetcher = inp.get("fetcher")
        allowed_fetchers = inp.get("allowed_model_fetchers", ["https", "huggingface", "local_file"])
        posture = inp.get("posture", "standard")
        allowed_hosts = inp.get("allowed_model_hosts", [] if posture == "hardened" else None)
        quota = inp.get("max_bytes_quota", MAX_UINT53)
        if (not isinstance(fetcher, str) or not _FETCHER_ID.fullmatch(fetcher)
                or posture not in ("standard", "hardened") or not isinstance(allowed_fetchers, list)
                or any(not isinstance(x, str) or not _FETCHER_ID.fullmatch(x) for x in allowed_fetchers)
                or type(quota) is not int or not 1 <= quota <= MAX_UINT53):
            return _refuse("WIRE_MEMBER")
        if allowed_hosts is not None and (not isinstance(allowed_hosts, list) or
                                          any(not _is_valid_psl_host_rule(h) for h in allowed_hosts)):
            return _refuse("WIRE_MEMBER")
        exp_files = inp.get("expected_files")
        bundle_dig = None
        if "expected_files" in inp:
            bundle_dig, berr = _compute_model_bundle_digest(ctx, exp_files)
            if berr:
                return _refuse(berr)
        if "staged_files" in inp and (not isinstance(inp["staged_files"], list) or not exp_files):
            return _refuse("WIRE_MEMBER")
        if inp.get("external_plugin"):
            if not inp.get("binary_trusted"):
                return _refuse("PROVIDER_BINARY_UNTRUSTED")
            if posture == "hardened" and not inp.get("containment_available"):
                return _refuse("CONTAINMENT_UNAVAILABLE")
        builtin = fetcher in ("bittorrent", "https", "huggingface", "local_file")
        if (fetcher not in allowed_fetchers or (not builtin and not inp.get("external_plugin"))
                or (fetcher == "bittorrent" and (posture == "hardened" or inp.get("sensitive_egress")))):
            return _refuse("POLICY_WIDENING_FORBIDDEN")
        roots = inp.get("local_file_allowed_roots", [])
        if not isinstance(roots, list) or any(_model_path(r) is None for r in roots):
            return _refuse("TRANSPORT_ENDPOINT_DENIED")
        if fetcher == "local_file":
            if not _under_model_root(inp.get("local_file_path"), roots):
                return _refuse("TRANSPORT_ENDPOINT_DENIED")
        else:
            if "resolved_ip" in inp and _is_ssrf_blocked_ip(inp["resolved_ip"]):
                return _refuse("TRANSPORT_ENDPOINT_DENIED")
            if fetcher == "bittorrent":
                trackers = inp.get("tracker_urls", [])
                if not isinstance(trackers, list) or not trackers:
                    return _refuse("TRANSPORT_ENDPOINT_DENIED")
                for tracker in trackers:
                    err = _model_url_error(tracker, allowed_hosts)
                    if err:
                        return _refuse(err)
            if fetcher in ("https", "huggingface") or "target_url" in inp:
                if not inp.get("target_url"):
                    return _refuse("TRANSPORT_ENDPOINT_DENIED")
                err = _model_url_error(inp["target_url"], allowed_hosts)
                if err:
                    return _refuse(err)
            elif allowed_hosts == []:
                return _refuse("TRANSPORT_ENDPOINT_DENIED")
        if exp_files and sum(f["bytes"] for f in exp_files) > quota:
            return _refuse("RESOURCE_LIMIT_EXCEEDED")
        if "staged_files" in inp:
            staged = inp["staged_files"]
            observed = []
            for sf in staged:
                if not isinstance(sf, dict) or set(sf) - {"rel_path", "bytes", "sha256", "kind", "nlink"}:
                    return _refuse("WIRE_MEMBER")
                nl = sf.get("nlink", 1)
                if sf.get("kind", "file") != "file" or type(nl) is not int or nl != 1:
                    return _refuse("TREE_UNSAFE")
                observed.append({k: sf.get(k) for k in ("bytes", "rel_path", "sha256")})
            paths = [item["rel_path"] for item in observed]
            if not all(isinstance(p, str) for p in paths):
                return _refuse("TREE_UNSAFE")
            if _validate_tree_paths_cr_lock_005(ctx, [(p, "file") for p in sorted(set(paths))]):
                return _refuse("TREE_UNSAFE")
            actual, error = _compute_model_bundle_digest(ctx, observed)
            if error or actual != bundle_dig:
                return _refuse("MODEL_DIGEST_MISMATCH")
        if inp.get("gc_roots_readable") is False:
            return _refuse("STATE_CONTENTION")
        out_mf: dict[str, Any] = {"fetcher_admitted": True}
        if bundle_dig is not None:
            out_mf["bundle_sha256"] = bundle_dig
        return _ok(out_mf)

    if op == "harness_qual":
        # PROFILE-harness-qualification-v1 + D-RESUME (unified QUALIFICATION_REQUIRED, fail-closed qualification_record_present=False)
        enabled = set(inp.get("enabled_modules", ["core", "harness-qualification-v1"]))
        if not _module_closure_satisfied(ctx, "harness-qualification-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        if not inp.get("qualification_record_present", False):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("live_probe_mismatch"):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("requested_bypass") and not inp.get("bypass_verified"):
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("bypass_mode") == "env_only":
            bev = inp.get("bypass_env_var")
            bargv = inp.get("bypass_argv", [])
            if not isinstance(bev, str) or not bev or bargv != []:
                return _refuse("QUALIFICATION_REQUIRED")
        if "slot_auth_mode" in inp:
            sm_err, sm_reason = _check_slot_auth_mode_compat(
                inp["slot_auth_mode"],
                inp.get("supported_slot_auth_modes", []),
                placeholder_oauth_qualified=inp.get("placeholder_oauth_qualified", False),
                uses_vendor_oauth=inp.get("uses_vendor_oauth", False),
            )
            if sm_err is not None:
                return _refuse(sm_err, outputs={"reason": sm_reason} if sm_reason else None)
        if inp.get("recorded_resume_format") and inp.get("current_resume_format"):
            fmt_same = inp["recorded_resume_format"] == inp["current_resume_format"]
            if not fmt_same and not inp.get("backward_compat_certified"):
                return _refuse("SESSION_GENERATION_MISMATCH")
        return _ok({"qualified": True})

    if op == "attended_ssh":
        # PROFILE-attended-ssh-v1 (transitive module closure, fail-closed tty/fido/openssh_version >= 10.6)
        enabled = set(inp.get("enabled_modules", ["core", "harness-qualification-v1", "attended-ssh-v1"]))
        if not _module_closure_satisfied(ctx, "attended-ssh-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        if not inp.get("policy_enabled", False):
            return _refuse("POLICY_WIDENING_FORBIDDEN")
        if inp.get("headless", False):
            return _refuse("INTERACTION_REQUIRED")
        if not inp.get("tty_available", False) or not inp.get("builtin_fido_provider", False):
            return _refuse("QUALIFICATION_REQUIRED")
        floor_str = str(ctx.toolchain_floors.get("openssh", {}).get("min_version", "10.6"))
        obs_ssh = inp.get("openssh_version")
        _u32_max = 4294967295
        _openssh_ver_re = re.compile(
            r"^(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})(?:\.(0|[1-9][0-9]{0,9})|p(0|[1-9][0-9]{0,9}))?\Z"
        )

        def _parse_openssh_ver(vs: Any) -> tuple[int, int, int, int] | None:
            if not isinstance(vs, str) or not vs or len(vs) > 32:
                return None
            m = _openssh_ver_re.match(vs)
            if not m:
                return None
            maj = int(m.group(1))
            min_v = int(m.group(2))
            patch = int(m.group(3)) if m.group(3) is not None else 0
            portable = int(m.group(4)) if m.group(4) is not None else 0
            if maj > _u32_max or min_v > _u32_max or patch > _u32_max or portable > _u32_max:
                return None
            return (maj, min_v, patch, portable)

        floor_t = _parse_openssh_ver(floor_str) or (10, 6, 0, 0)
        obs_t = _parse_openssh_ver(obs_ssh)
        if obs_t is None or obs_t < floor_t:
            return _refuse("QUALIFICATION_REQUIRED")
        if inp.get("posture") == "hardened" and not inp.get("variant_qualified", False):
            return _refuse("QUALIFICATION_REQUIRED")
        return _ok({"attended_ssh_admitted": True})

    if op == "skill_content_audit":
        # SPEC-02 §3.2 CR-MNFT-004A (DEC-23): CR-LOCK-005 collision checks, case-insensitive
        # SKILL.md / references/**/*.md / agents/**/*.md + optional description, full Unicode 15.1.0 + C0/C1/DEL + Hangul fillers
        raw_files = inp.get("files")
        posture = inp.get("posture", "standard")
        mode = inp.get("mode", "audit")
        desc = inp.get("description")
        if (
            not isinstance(raw_files, list)
            or posture not in ("standard", "hardened")
            or mode not in ("audit", "skill_check")
            or (desc is not None and not isinstance(desc, str))
        ):
            return _refuse("WIRE_MEMBER")
        validated_entries: list[tuple[str, str]] = []
        for entry in raw_files:
            if not isinstance(entry, dict):
                return _refuse("WIRE_MEMBER")
            fpath = entry.get("path")
            content = entry.get("content")
            if (
                not isinstance(fpath, str)
                or not fpath
                or not isinstance(content, str)
                or _u151_nfc(fpath) != fpath
                or _validate_rel_path_segments(fpath) is not None
            ):
                return _refuse("WIRE_MEMBER")
            validated_entries.append((fpath, content))
        # Direct full CR-LOCK-005 enforcement (B-T02): closes exact duplicates, References/a.md + references/b.md,
        # references/.DS_Store/a.md, and all CaseFolding / $UpCase / ancestor-prefix collisions.
        perr = _validate_tree_paths_cr_lock_005(ctx, [(fpath, "file") for fpath, _ in validated_entries])
        if perr is not None:
            return _refuse(perr)
        findings: list[dict[str, Any]] = []
        agent_dir_roots = tuple(
            _ascii_lower(r) + "/"
            for r in sorted(ctx.closed_skill_package_roots)
            if _ascii_lower(r) != "skill.md"
        )
        for fpath, content in validated_entries:
            low_p = _ascii_lower(fpath)
            is_target = (
                low_p == "skill.md"
                or (
                    any(low_p.startswith(root_pfx) for root_pfx in agent_dir_roots)
                    and low_p.endswith(_AGENT_VISIBLE_TEXT_EXTS)
                )
            )
            if not is_target:
                continue
            for idx, ch in enumerate(content):
                cp = ord(ch)
                cat = _classify_hidden_unicode(cp)
                if cat is not None:
                    findings.append({
                        "category": cat,
                        "code": "SKILL_HIDDEN_UNICODE",
                        "codepoint": f"U+{cp:04X}",
                        "offset": idx,
                        "path": fpath,
                    })
        if isinstance(desc, str):
            desc_path = "agent-skill.json#description"
            for idx, ch in enumerate(desc):
                cp = ord(ch)
                cat = _classify_hidden_unicode(cp)
                if cat is not None:
                    findings.append({
                        "category": cat,
                        "code": "SKILL_HIDDEN_UNICODE",
                        "codepoint": f"U+{cp:04X}",
                        "offset": idx,
                        "path": desc_path,
                    })
            for bm in _XML_BREAKOUT_RE.finditer(desc):
                idx = bm.start()
                cp = ord(desc[idx])
                findings.append({
                    "category": "xml_breakout",
                    "code": "SKILL_HIDDEN_UNICODE",
                    "codepoint": f"U+{cp:04X}",
                    "offset": idx,
                    "path": desc_path,
                })
        findings.sort(key=lambda f: (f["path"].encode("utf-8"), f["offset"], f["category"]))
        if findings:
            if posture == "hardened" and mode == "audit":
                return _refuse(
                    "ARTIFACT_POLICY_DENIED",
                    outputs={"reason": "skill_hidden_unicode", "findings": findings, "warnings": ["SKILL_HIDDEN_UNICODE"]},
                )
            return _ok({"clean": False, "findings": findings, "warnings": ["SKILL_HIDDEN_UNICODE"]})
        return _ok({"clean": True, "findings": [], "warnings": []})

    if op == "sandbox_runtime":
        enabled = set(inp.get("enabled_modules", ["core", "sandbox-runtime-v1"]))
        if not _module_closure_satisfied(ctx, "sandbox-runtime-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        phase = inp.get("phase", "plan")
        plat = inp.get("platform", "darwin")
        posture_s = inp.get("posture", "standard")
        # Precedence: SLOT_AUTH_MODE_UNSUPPORTED > AUTH_SCOPED_ENV_REFUSED > SANDBOX_PROFILE_INVALID > CONTAINMENT_UNAVAILABLE > SANDBOX_REQUIRED_FOR_BYPASS
        slot_m = inp.get("slot_auth_mode")
        if slot_m is not None:
            sup_m = [slot_m] if inp.get("slot_auth_mode_supported", True) else []
            sm_err, sm_reason = _check_slot_auth_mode_compat(slot_m, sup_m)
            if sm_err is not None:
                return _refuse(sm_err, outputs={"reason": sm_reason})
        cspec = inp["containment_spec"]
        sp = cspec.get("sandbox_policy")
        tier = sp.get("containment_tier", "tier0_uncontained") if isinstance(sp, dict) else "tier0_uncontained"
        net_pol = sp.get("network_policy") if isinstance(sp, dict) else {}
        mc_err, mc_reason = _check_sandbox_bypass_gate(
            inp,
            eff_perm=inp.get("permissions_level", "prompt"),
            tier=tier,
            posture=posture_s,
            default_egress=(net_pol or {}).get("default_egress"),
            slot_mode=slot_m,
            mode_c_active=bool(inp.get("mcp_mode_c_active")),
            mode_c_waived=bool(inp.get("mcp_mode_c_waived")),
            check_bypass_preconditions=False,
        )
        if mc_err is not None:
            return _refuse(mc_err, outputs={"reason": mc_reason})
        sp_err, sp_reason = _check_sandbox_policy_w3(
            cspec,
            resolved_roots=inp.get("resolved_roots") if phase == "exec" else None,
            resolved_endpoints=(inp.get("resolved_endpoints") or {}) if phase == "exec" else None,
        )
        if sp_err is not None:
            return _refuse(sp_err, outputs={"reason": sp_reason} if sp_reason else None)
        if phase == "exec":
            for rchk in inp.get("realpath_checks") or []:
                root_n = rchk["root"].rstrip("/")
                res_n = rchk["resolved"].rstrip("/")
                if res_n != root_n and not res_n.startswith(root_n + "/"):
                    return _refuse("SANDBOX_PROFILE_INVALID", outputs={"reason": "concrete_path_in_plan"})
        if inp.get("home_lease_inherited") is True:
            return _refuse("SANDBOX_PROFILE_INVALID", outputs={"reason": "containment_field_mismatch"})
        if plat == "windows" and tier in ("tier2_os_sandbox", "tier3_microvm"):
            return _refuse("CONTAINMENT_UNAVAILABLE", outputs={"reason": "sandbox_platform_unsupported"})
        if inp.get("post_start_verified") is False:
            return _refuse("CONTAINMENT_UNAVAILABLE", outputs={"reason": "post_start_containment_failed"})
        sb_err, sb_reason = _check_sandbox_bypass_gate(
            inp,
            eff_perm=inp.get("permissions_level", "prompt"),
            tier=tier,
            posture=posture_s,
            default_egress=(net_pol or {}).get("default_egress"),
            slot_mode=slot_m,
            mode_c_active=bool(inp.get("mcp_mode_c_active")),
            mode_c_waived=bool(inp.get("mcp_mode_c_waived")),
        )
        if sb_err is not None:
            return _refuse(sb_err, outputs={"reason": sb_reason} if sb_reason else None)
        return _ok({"sandbox_admitted": True, "realized_containment_tier": tier})

    if op == "custody_signer":
        enabled = set(inp.get("enabled_modules", ["core", "custody-signer-v1"]))
        if not _module_closure_satisfied(ctx, "custody-signer-v1", enabled):
            if inp.get("request_profile") == "seallink_v2":
                return _refuse("MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})
            return _refuse("MODULE_UNSUPPORTED")

        def _check_custody_caller() -> dict[str, Any] | None:
            if inp.get("caller_signature_valid") is False:
                return _refuse("CUSTODY_CALLER_UNAUTHORIZED", outputs={"reason": "caller_signature_invalid"})
            if inp.get("caller_debugged_or_unhardened") is True:
                return _refuse("CUSTODY_CALLER_UNAUTHORIZED", outputs={"reason": "caller_debugged_or_unhardened"})
            if inp.get("caller_peer_cred_matches") is False:
                return _refuse("CUSTODY_CALLER_UNAUTHORIZED", outputs={"reason": "caller_peer_cred_mismatch"})
            return None

        action = inp.get("action")
        if action == "check_custody":
            min_t = inp.get("min_custody_tier", "tier0_ephemeral_memory")
            real_t = inp["realized_custody_tier"]
            if _CUSTODY_TIER_ORDER[real_t] < _CUSTODY_TIER_ORDER[min_t]:
                if real_t == "tier1_5_vault_proxy_no_export" and _CUSTODY_TIER_ORDER[min_t] >= _CUSTODY_TIER_ORDER["tier2_app_bound_keychain"]:
                    return _refuse("CUSTODY_TIER_INSUFFICIENT", outputs={"reason": "tier1_5_refused_for_tier2_floor"})
                return _refuse("CUSTODY_TIER_INSUFFICIENT", outputs={"reason": "provider_below_min_custody_tier"})
            if _CUSTODY_TIER_ORDER[real_t] >= _CUSTODY_TIER_ORDER["tier2_app_bound_keychain"]:
                cerr = _check_custody_caller()
                if cerr is not None:
                    return cerr
            return _ok({"custody_admitted": True, "realized_custody_tier": real_t})
        if action == "sign":
            if inp.get("raw_hash_sign_attempted") is True:
                return _refuse("WIRE_MEMBER")
            req_prof = inp["request_profile"]
            req_role = inp["request_key_role"]
            req_otype = inp["request_object_type"]
            req_alg = inp["request_algorithm"]
            raw_pb, cs_err, cs_reason = _check_custody_sign_payload_w3(
                ctx,
                profile=req_prof,
                object_type=req_otype,
                algorithm=req_alg,
                jcs_payload_b64=inp.get("jcs_payload_b64"),
                key_role=req_role,
                domain_separator=inp.get("domain_separator"),
                preimage_mode=inp.get("preimage_mode"),
            )
            if cs_err is not None:
                return _refuse(cs_err, outputs={"reason": cs_reason} if cs_reason else None)
            assert raw_pb is not None
            allowed_ots = inp.get("allowed_object_types")
            tuple_bad = (
                req_prof != inp.get("key_profile")
                or req_role != inp.get("key_role")
                or req_alg != inp.get("key_algorithm")
                or (isinstance(allowed_ots, list) and req_otype not in allowed_ots)
            )
            if tuple_bad:
                return _refuse("CUSTODY_CALLER_UNAUTHORIZED", outputs={"reason": "signer_profile_role_mismatch"})
            cerr = _check_custody_caller()
            if cerr is not None:
                return cerr
            if inp.get("caller_policy_authorized") is not True:
                return _refuse("CUSTODY_CALLER_UNAUTHORIZED", outputs={"reason": "signer_policy_unauthorized"})
            if req_alg in ("fido2-es256", "fido2-eddsa") and inp.get("headless") is True:
                return _refuse("INTERACTION_REQUIRED", outputs={"reason": "attended_fido_touch_required"})
            if req_prof == "seallink_v1":
                pre_hex = h_tag(req_otype, raw_pb).hex()
                pre_len = 32
            else:
                pre_hex = h_tag512(req_otype, raw_pb).hex()
                pre_len = 64
            out_s: dict[str, Any] = {
                "sign_admitted": True,
                "profile": req_prof,
                "preimage_digest": pre_hex,
                "preimage_bytes": pre_len,
            }
            if req_prof == "seallink_v2":
                out_s.update(signing_digest_hex=pre_hex, ctx_hex=("seallink-v2:" + req_alg).encode("ascii").hex())
            if not (req_prof == "seallink_v1" and req_alg == "bip340"):
                out_s["alg"] = req_alg
            return _ok(out_s)
        if action == "vault_recover":
            svc = inp["vault_service"]
            acct = inp["vault_account_id"]
            cbytes = inp["vault_ciphertext_bytes"]
            mver = inp["manifest_version"]
            msha = inp["manifest_sha256"]
            bvers = inp["blob_versions_present"]
            bshas = inp["blob_sha256_by_version"]
            if cbytes > int(ctx.limits["max_vault_ciphertext_bytes"]):
                return _refuse("RESOURCE_LIMIT_EXCEEDED")
            aad_b = b"curator-vault-entry/2\x00" + jcs_encode({"account_id": acct, "service": svc, "version": mver}).encode("utf-8")
            aad_sha = hashlib.sha256(aad_b).hexdigest()
            if mver not in bvers or bshas.get(str(mver)) != msha or inp.get("aad_matches") is False:
                return _refuse("CRYPTO_DIGEST_MISMATCH")
            if inp.get("nonce_derived_from_version") is True:
                return _refuse("CRYPTO_SIGNATURE_INVALID")
            pnonce = inp.get("proposed_nonce_hex")
            if pnonce is not None and (_decode_hex_exact(pnonce, 12) is None or pnonce in (inp.get("previous_nonces_hex") or [])):
                return _refuse("CRYPTO_SIGNATURE_INVALID")
            orphans = sorted(v for v in set(bvers) if v != mver)
            return _ok({
                "vault_admitted": True,
                "active_version": mver,
                "aad_sha256": aad_sha,
                "orphan_versions_removed": orphans,
            })

    if op == "service_broker":
        enabled = set(inp.get("enabled_modules", ["core", "service-broker-v1"]))
        if not _module_closure_satisfied(ctx, "service-broker-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")
        action = inp.get("action")
        if action in ("authorize_broker", "adapter_check"):
            if action == "authorize_broker":
                if inp["broker_id"] not in inp.get("allowed_service_brokers", []):
                    return _refuse("SERVICE_BROKER_FORBIDDEN", outputs={"reason": "broker_not_in_allowlist"})
            else:
                aa_err, aa_reason = _check_auth_adapter_w3(inp["adapter"])
                if aa_err is not None:
                    return _refuse(aa_err, outputs={"reason": aa_reason} if aa_reason else None)
            if inp.get("auth_delta_confirmed") is False:
                return _refuse("INTERACTION_REQUIRED", outputs={"reason": "auth_delta_confirmation_required"})
            if inp.get("interactive_login_required") is True and inp.get("headless") is True:
                return _refuse("INTERACTION_REQUIRED", outputs={"reason": "auth_interactive_login_required"})
            return _ok({"broker_admitted": True, "action": action})
        if action == "peer_bind":
            plat = inp.get("platform", "linux")
            if inp.get("endpoint_bound") is not True:
                return _refuse("AUTH_PEER_ANCESTRY_MISMATCH", outputs={"reason": "peer_endpoint_unbound"})
            if plat == "linux" and inp.get("peer_pid_namespace_matches") is not True:
                return _refuse("AUTH_PEER_ANCESTRY_MISMATCH", outputs={"reason": "peer_pid_namespace_mismatch"})
            if inp.get("cap_hash_matches") is not True:
                return _refuse("AUTH_PEER_ANCESTRY_MISMATCH", outputs={"reason": "peer_endpoint_unbound"})
            return _ok({"broker_admitted": True, "action": "peer_bind"})
        if action == "request_scope":
            if inp.get("raw_secret_in_carrier") is True:
                return _refuse("SECRET_CARRIER_FORBIDDEN")
            if inp.get("auth_scheme") in ("sigv4", "aws_sigv4", "hmac", "custom_hmac", "cert_pin", "client_cert_pin"):
                return _refuse("TRANSPORT_ENDPOINT_DENIED")
            adp = inp["adapter"]
            meth = inp["http_method"]
            rpath = inp["request_path"]
            if meth not in (adp.get("allowed_methods") or []) or _has_dot_path_segment(rpath):
                return _refuse("TRANSPORT_ENDPOINT_DENIED")
            prefixes = adp.get("allowed_path_prefixes") or []
            if not any(rpath == pfx or rpath.startswith(pfx + "/") for pfx in prefixes):
                return _refuse("TRANSPORT_ENDPOINT_DENIED")
            return _ok({"broker_admitted": True, "action": "request_scope"})

    if op == "seallink_interop":
        if inp.get("action") in ("v2_name_resolve", "v2_continuity_eval", "v2_invoke_reconcile"):
            if "extension_chunks" in inp:
                inp = dict(inp, state=dict(inp["state"], extensions=_fixture_extensions(inp)))
            return sl.seallink_authority_v2(inp)
        enabled = set(inp.get("enabled_modules", ["core", "seallink-authority-v1"]))
        if not _module_closure_satisfied(ctx, "seallink-authority-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")

        def _check_grant_status() -> dict[str, Any] | None:
            if inp.get("grant_present", True) is False:
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_missing"})
            if inp.get("grant_revoked") is True:
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_revoked"})
            dnow_g = inp.get("decision_now")
            gna_g = inp.get("grant_not_after_unix")
            if dnow_g is not None and gna_g is not None and dnow_g >= gna_g:
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_expired"})
            return None

        action = inp.get("action")
        if action == "autonomous_invoke":
            amode = inp.get("agent_mode", "autonomous")
            rmode = inp.get("recipient_mode", "name")
            if amode == "ward" and rmode == "name" and inp.get("forbid_ward", True) is True:
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "ward_autonomous_forbidden"})
            gerr = _check_grant_status()
            if gerr is not None:
                return gerr
            if rmode == "name":
                if not (inp.get("has_recipient_auth_proof") is True and inp.get("has_recipient_manifest") is True):
                    return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_missing"})
                if inp.get("auth_proof_in_manifest", True) is not True:
                    return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_revoked"})
            if inp.get("comparison_peer_count", 1) < 1:
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_missing"})
            ekind = inp.get("executor_kind", "remote")
            if ekind in ("remote", "remote_https"):
                if not (inp.get("tls_spki_verified") is True or inp.get("transport_binding_verified") is True):
                    return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_missing"})
            elif inp.get("dialed_from_local_config") is not True:
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_missing"})
            if inp.get("receipt_verified") is False:
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_missing"})
            if "depth2_preprovisioned" in inp:
                if (
                    inp["depth2_preprovisioned"] is not True
                    or rmode != "name"
                    or inp.get("depth2_member_entry_proof") is not True
                    or inp.get("depth2_child_seal_key_separated") is not True
                    or (inp.get("notary_mode") == "none" and inp.get("has_stop_coin") is True)
                ):
                    return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_missing"})
            return _ok({"seallink_admitted": True, "action": "autonomous_invoke"})
        if action == "guardian_intake":
            if inp.get("is_bearer_session") is True:
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "seallink_session_invalid"})
            if (
                inp.get("delivery_mode", "strict_drop") != "strict_drop"
                or inp.get("fenced_journal_active") is not True
                or inp.get("cas_witness_active") is not True
                or inp.get("comparison_peer_count", 1) < 1
                or inp.get("event_class") != "effect_grant"
            ):
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_missing"})
            if inp.get("grant_revocation_mode") != "seal":
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "seallink_session_invalid"})
            if inp.get("settlement_state") in ("orphan", "duplicate", "post_recovery_replay"):
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "settlement_replay_or_orphan"})
            if not (
                inp.get("pinned_ward_origin_matches") is True
                and inp.get("live_revision_matches") is True
                and inp.get("guardian_keys_disjoint") is True
                and inp.get("raw_message_digest_matches") is True
                and inp.get("frame_sha256_matches") is True
            ):
                return _refuse("DELEGATION_VERIFICATION_FAILED", outputs={"reason": "delegation_revoked"})
            return _ok({"seallink_admitted": True, "action": "guardian_intake", "receipt_alg_omitted": True})
    return _refuse("WIRE_MEMBER")


def run_trust_proof_gate(ctx: SpecContext, inp: dict[str, Any]) -> dict[str, Any]:
    """Pure-function RFC 9162 Merkle inclusion/consistency, Fixed-Depth-256 SMT, Gatekeeper & SealLink Tier verifier."""
    op = inp.get("op")
    if not _check_strict_bools(inp, _TRUST_PROOF_BOOL_KEYS.get(op, ()) if isinstance(op, str) else ()):
        return _refuse("WIRE_MEMBER")

    if op == "seallink_envelope_v2":
        if "custody-signer-v1" not in inp.get("enabled_modules", ["custody-signer-v1"]):
            return _refuse("MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})
        envelope = inp["envelope"]
        if "diagnostic_bytes" in inp:
            pairs, odd = divmod(inp["diagnostic_bytes"], 2)
            envelope = dict(envelope, payload=dict(envelope["payload"], diagnostic="é" * pairs + "x" * odd))
        return sl.verify_seallink_v2_envelope(envelope)
    if op == "seallink_artifact_v2":
        if "extension_chunks" in inp:
            # Compact fixture notation expands to real typed extension bytes.
            # The consumer measures the entire serialized response itself.
            inp = dict(inp, envelope=dict(inp["envelope"], extensions=_fixture_extensions(inp)))
        return sl.consume_seallink_artifact_result(inp)

    if op in ("merkle_inclusion", "merkle_consistency", "smt256_verify", "witness_quorum"):
        enabled = set(inp.get("enabled_modules", ["core", "registry-service-v1"]))
        if not _module_closure_satisfied(ctx, "registry-service-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})

    if op == "merkle_inclusion":
        # RFC 9162 §2.1.3.2 with explicit tree_domain: "batch" | "checkpoints"
        tree_domain = inp.get("tree_domain", "checkpoints")
        if tree_domain == "batch":
            leaf_tag, node_tag = "seallink-merkle-leaf/1", "seallink-merkle-node/1"
        elif tree_domain == "checkpoints":
            leaf_tag, node_tag = "seallink-log-ckpt-leaf/1", "seallink-log-ckpt-node/1"
        else:
            return _refuse("TICKET_PROOF_INVALID")
        raw_leaf_hex = inp.get("leaf_payload_hex")
        if not isinstance(raw_leaf_hex, str):
            return _refuse("TICKET_PROOF_INVALID")
        if raw_leaf_hex == "":
            leaf_payload = b""
        else:
            leaf_payload = pqc.hex_decode_strict(raw_leaf_hex)
            if leaf_payload is None:
                return _refuse("TICKET_PROOF_INVALID")
        expected_root_b = _decode_hex_exact(inp.get("expected_root"), 32)
        if expected_root_b is None:
            return _refuse("TICKET_PROOF_INVALID")
        raw_idx = inp.get("leaf_index")
        raw_ts = inp.get("tree_size")
        if type(raw_idx) is not int or type(raw_ts) is not int:
            return _refuse("TICKET_PROOF_INVALID")
        idx = raw_idx
        tree_size = raw_ts
        if idx < 0 or tree_size <= 0 or idx >= tree_size:
            return _refuse("TICKET_PROOF_INVALID")
        leaf_hash = h_tag(leaf_tag, leaf_payload)
        cur = leaf_hash
        fn = idx
        sn = tree_size - 1
        for sib_hex in inp["audit_path"]:
            sib = _decode_hex_exact(sib_hex, 32)
            if sn == 0 or sib is None:
                return _refuse("TICKET_PROOF_INVALID")
            if (fn & 1) == 1 or fn == sn:
                cur = h_tag(node_tag, sib + cur)
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                cur = h_tag(node_tag, cur + sib)
            fn >>= 1
            sn >>= 1
        if fn != 0 or sn != 0 or cur != expected_root_b:
            return _refuse("TICKET_PROOF_INVALID")
        return _ok({"verified_root": cur.hex()})

    if op == "merkle_consistency":
        # RFC 9162 §2.1.4.2 over seallink-log-ckpt-{empty,node}/1.
        # CRITICAL MITM GUARD: unsigned corrupted consistency proof hashes ALWAYS refuse non-closing TICKET_PROOF_INVALID (ZERO durable_close!).
        raw_first = inp.get("first_size")
        raw_second = inp.get("second_size")
        if type(raw_first) is not int or type(raw_second) is not int:
            return _refuse("TICKET_PROOF_INVALID")
        first = raw_first
        second = raw_second
        first_root = _decode_hex_exact(inp.get("first_root"), 32)
        second_root = _decode_hex_exact(inp.get("second_root"), 32)
        raw_proof = inp.get("proof_hashes", inp.get("proof", []))
        proof = [_decode_hex_exact(h, 32) for h in raw_proof]
        if first < 0 or second < first or first_root is None or second_root is None or any(p is None for p in proof):
            return _refuse("TICKET_PROOF_INVALID")
        proof_bytes: list[bytes] = [p for p in proof if p is not None]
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
            return _refuse("TICKET_PROOF_INVALID")
        return _ok({"consistent": True})

    if op == "smt256_verify":
        # Fixed-Depth-256 SMT verification (N-B4, CRIT-01, D6-HIGH-03, W1.1, NEW-C1A-L1):
        if "clock_skew_seconds" in inp:
            raw_skew = inp["clock_skew_seconds"]
            if type(raw_skew) is not int or raw_skew < CLOCK_SKEW_MIN or raw_skew > CLOCK_SKEW_MAX:
                return _refuse("CONFIG_KNOB_UNKNOWN")
        if "checkpoint_max_age_seconds" in inp:
            raw_max_age = inp["checkpoint_max_age_seconds"]
            if type(raw_max_age) is not int or raw_max_age < CHECKPOINT_MAX_AGE_MIN or raw_max_age > CHECKPOINT_MAX_AGE_MAX:
                return _refuse("CONFIG_KNOB_UNKNOWN")
        # NEW-C1A-L1: validate local_tombstones[] wire format strictly (parity with verify_trust_ticket & RUNNERS.md)
        local_tombstones = inp.get("local_tombstones")
        if "local_tombstones" in inp and local_tombstones is not None:
            if not isinstance(local_tombstones, list):
                return _refuse("WIRE_MEMBER")
            for lt in local_tombstones:
                if not isinstance(lt, str) or not re.fullmatch(r"(log|target|rel|act|cred):[0-9a-f]{64}(\|\*)?\Z", lt):
                    return _refuse("WIRE_MEMBER")
        denial_key = inp.get("denial_key")
        bitmap_bytes = _decode_hex_exact(inp.get("bitmap_hex"), 32)
        siblings_hex = inp.get("siblings", [])
        if (
            not isinstance(denial_key, str)
            or not re.fullmatch(r"(act|rel|cred|target):[0-9a-f]{64}\|\*", denial_key)
            or bitmap_bytes is None
            or not isinstance(siblings_hex, list)
        ):
            return _refuse("TICKET_PROOF_INVALID")
        smt_key = hashlib.sha256(denial_key.encode("utf-8")).digest()
        state = inp.get("state")
        content_addr_hex = inp.get("state_record_content_addr")
        record_kind = inp.get("state_record_kind", "revocation")
        state_seq = inp.get("state_seq")
        prev_record_id = inp.get("prev_record_id")
        ckpt_rev_seq = inp.get("checkpoint_revocation_state_seq")
        if state == "absent":
            if content_addr_hex is not None or state_seq is not None or prev_record_id is not None:
                return _refuse("TICKET_PROOF_INVALID")
            cur = SMT_EMPTY[256]
        elif state == "included":
            # Check signer_roles STRICTLY BEFORE state_seq / prev_record_id validation (PROFILE-registry-service-v1 §4.2)
            # For reinstatement, signer_roles containing "revocation_authority" is UNCONDITIONALLY required!
            signer_roles = inp.get("signer_roles")
            if record_kind == "reinstatement":
                if (
                    not isinstance(signer_roles, list)
                    or not all(isinstance(r, str) for r in signer_roles)
                    or "revocation_authority" not in set(signer_roles)
                ):
                    return _refuse("CRYPTO_KEY_INVALID")
            elif signer_roles is not None:
                if (
                    not isinstance(signer_roles, list)
                    or not all(isinstance(r, str) for r in signer_roles)
                    or "revocation_authority" not in set(signer_roles)
                ):
                    return _refuse("CRYPTO_KEY_INVALID")
            if ckpt_rev_seq is not None and (type(ckpt_rev_seq) is not int or ckpt_rev_seq < 0):
                return _refuse("TICKET_PROOF_INVALID")
            content_addr = _decode_hex_exact(content_addr_hex, 32)
            min_seq = 2 if record_kind == "reinstatement" else 1
            if (
                content_addr is None
                or record_kind not in ("revocation", "reinstatement")
                or type(state_seq) is not int
                or state_seq < min_seq
                or (ckpt_rev_seq is not None and state_seq > ckpt_rev_seq)
            ):
                return _refuse("TICKET_PROOF_INVALID")
            # prev_record_id (Hex64) is unconditionally required for reinstatement and for revocation with state_seq >= 2
            if record_kind == "reinstatement" or state_seq >= 2:
                if _decode_hex_exact(prev_record_id, 32) is None:
                    return _refuse("TICKET_PROOF_INVALID")
            elif prev_record_id is not None:
                return _refuse("TICKET_PROOF_INVALID")
            cur = h_tag("seallink-smt-leaf/1", smt_key + content_addr)
        else:
            return _refuse("TICKET_PROOF_INVALID")

        expected_den_root = _decode_hex_exact(inp.get("expected_denials_root"), 32)
        if expected_den_root is None:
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
                    return _refuse("TICKET_PROOF_INVALID")
            else:
                sib = SMT_EMPTY[level + 1]
            k_bit = (smt_key[level >> 3] >> (7 - (level & 7))) & 1
            if k_bit == 0:
                cur = h_tag("seallink-smt-node/1", cur + sib)
            else:
                cur = h_tag("seallink-smt-node/1", sib + cur)
        if cur != expected_den_root:
            return _refuse("TICKET_PROOF_INVALID")

        req_keys = set(inp.get("ticket_required_keys", []))
        if isinstance(inp.get("release_cred_id"), str):
            req_keys.add(f"cred:{inp['release_cred_id']}|*")
        for ncid in inp.get("notary_cred_ids", []):
            if isinstance(ncid, str):
                req_keys.add(f"cred:{ncid}|*")
        if isinstance(inp.get("release_policy"), dict):
            try:
                rcid = hashlib.sha256(jcs_encode(inp["release_policy"]).encode("utf-8")).hexdigest()
                req_keys.add(f"cred:{rcid}|*")
            except ValueError:
                return _refuse("TICKET_PROOF_INVALID")
        for npol in inp.get("notary_policies", []):
            if isinstance(npol, dict):
                try:
                    ncid = hashlib.sha256(jcs_encode(npol).encode("utf-8")).hexdigest()
                    req_keys.add(f"cred:{ncid}|*")
                except ValueError:
                    return _refuse("TICKET_PROOF_INVALID")
        prov_keys = set(inp.get("ticket_provided_keys", []))
        if req_keys and not req_keys.issubset(prov_keys):
            return _refuse("TICKET_PROOF_INVALID")

        denial_scope = denial_key[:-2]
        is_notary_scoped = denial_key.startswith("act:") or (
            denial_key.startswith("cred:") and inp.get("cred_role") == "notary"
        )
        tombstone_hit = inp.get("local_tombstone_active", False) is True
        local_tombstones = inp.get("local_tombstones")
        if isinstance(local_tombstones, list):
            for lt in local_tombstones:
                if isinstance(lt, str) and lt in (denial_key, denial_scope):
                    tombstone_hit = True
                    break

        # Pre-existing local artifact/release-issuer tombstone closes unconditionally BEFORE staleness!
        if tombstone_hit and not is_notary_scoped:
            verdict = "pending_close" if inp.get("read_only") else "close"
            return _refuse("TRUST_REVOKED_PERMANENT", verdict=verdict)

        # MED-03: checkpoint future-dated & staleness checks run BEFORE notary local tombstones AND BEFORE new permanent tombstones!
        if inp.get("checkpoint_issued_at") is not None and inp.get("now_utc") is not None:
            c_iss = inp["checkpoint_issued_at"]
            n_utc = inp["now_utc"]
            skew = inp.get("clock_skew_seconds", 300)
            max_age = inp.get("checkpoint_max_age_seconds", 86400)
            if type(c_iss) is not int or type(n_utc) is not int:
                return _refuse("TICKET_PROOF_INVALID")
            if c_iss > n_utc + skew:
                return _refuse("TICKET_PROOF_INVALID")
            if n_utc - c_iss > max_age:
                return _refuse("TRUST_VERIFICATION_UNAVAILABLE")

        if tombstone_hit and is_notary_scoped:
            return _ok({
                "denials_root_verified": True,
                "state": state,
                "notary_disqualified": True,
                "notary_tombstone_scope": denial_scope,
            })

        if state == "included" and record_kind == "revocation":
            # MED-02: revoked notary act:/cred: disqualifies notary without bricking valid artifacts
            if is_notary_scoped:
                return _ok({
                    "denials_root_verified": True,
                    "state": state,
                    "notary_disqualified": True,
                    "notary_tombstone_scope": denial_scope,
                })
            verdict = "pending_close" if inp.get("read_only") else "close"
            return _refuse("TRUST_REVOKED_PERMANENT", verdict=verdict)
        return _ok({"denials_root_verified": True, "state": state})

    if op == "witness_quorum":
        # Distinct-lineage witness quorum check with supersedes_key_id chain collapse & anchor lifecycle (SPEC-04 §3.2, PR-REGS-003)
        anchors = inp.get("trust_anchors")
        if not isinstance(anchors, list) or not anchors:
            return _refuse("CRYPTO_KEY_INVALID")
        lineage_map, lin_err = _resolve_anchor_lineages(anchors)
        if lin_err:
            return _refuse(lin_err)
        assert lineage_map is not None
        raw_threshold = inp.get("witness_threshold", 1)
        if type(raw_threshold) is not int or raw_threshold < 1:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        threshold = raw_threshold
        sigs = inp.get("witness_signatures", [])
        if not isinstance(sigs, list):
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        obj_log_id = inp.get("object_log_id")
        has_now = "now_utc" in inp and inp["now_utc"] is not None
        now_utc = inp.get("now_utc")
        skew = inp.get("clock_skew_seconds", 300)
        if has_now and type(now_utc) is not int:
            return _refuse("CRYPTO_KEY_INVALID")
        if type(skew) is not int or skew < CLOCK_SKEW_MIN or skew > CLOCK_SKEW_MAX:
            return _refuse("CONFIG_KNOB_UNKNOWN")
        seen_lineages: set[str] = set()
        seen_materials: set[tuple[str, ...]] = set()
        verified = 0
        for s in sigs:
            if not isinstance(s, dict):
                return _refuse("CRYPTO_KEY_INVALID")
            if type(s.get("valid", True)) is not bool:
                return _refuse("WIRE_MEMBER")
            kid = s.get("key_id")
            if not isinstance(kid, str) or not kid:
                return _refuse("CRYPTO_KEY_INVALID")
            anc = lineage_map.get(kid, {}).get("anchor")
            error, _, extra_mats = _quorum_materials(ctx, s, anc)
            if error:
                return _refuse(error)
            if anc is None or not s.get("valid", True):
                continue
            if "registry_witness" not in anc.get("roles", []):
                continue
            if anc.get("log_id") is not None and obj_log_id != anc["log_id"]:
                continue
            nb = anc.get("not_before_unix")
            na = anc.get("not_after_unix")
            rev_at = anc.get("revoked_at_unix")
            if has_now:
                assert isinstance(now_utc, int)
                if nb is not None and now_utc + skew < nb:
                    continue
                if na is not None and now_utc - skew > na:
                    continue
                if rev_at is not None and now_utc >= rev_at:
                    continue
            elif rev_at is not None:
                continue
            lin_root = lineage_map[kid]["lineage_root_id"]
            mats = tuple(set(lineage_map[kid]["key_materials"]) | set(extra_mats))
            if lin_root not in seen_lineages and _nist_collision(seen_materials, mats):
                return _refuse("CRYPTO_KEY_INVALID")
            if lin_root not in seen_lineages and not any(m in seen_materials for m in mats):
                seen_lineages.add(lin_root)
                seen_materials.update(mats)
                verified += 1
        if verified < threshold:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        return _ok({"verified_witnesses": verified, "quorum_met": True})

    if op == "provider_verdict":
        # The client boundary starts after transport authentication. Validate
        # the exact reply before applying independent local policy and consent.
        modules = set(inp["enabled_modules"])
        if not _module_closure_satisfied(ctx, "registry-service-v1", modules):
            return _refuse("MODULE_UNSUPPORTED", outputs={"reason": "module_disabled"})
        reply = inp.get("response")
        if reply is None:
            return _refuse("TRUST_VERIFICATION_UNAVAILABLE")
        wire = run_wire_validate(ctx, {"doc": reply, "enabled_modules": sorted(modules)})
        if wire["verdict"] != "admit":
            return wire
        if (reply.get("role") != "trust-verifier/1" or reply.get("direction") != "response"
                or reply.get("operation") != "verify-artifact" or reply.get("provider_id") != inp["provider_id"]
                or reply.get("operation_id") != inp["operation_id"]
                or reply.get("binding", {}).get("request_digest") != inp["request_digest"]):
            return _refuse("PROVIDER_PROTOCOL_ERROR")
        if reply["verdict"] == "refuse":
            return _refuse(reply["refusal_code"])
        result = reply["payload"]
        if result["observation"] != "present":
            return _refuse("TRUST_VERIFICATION_UNAVAILABLE")
        if result["anchor_type"] != "https-witness" or result.get("log_id") != inp["log_id"]:
            return _refuse("TICKET_PROOF_INVALID")
        # This slice consumes the locally pinned, lineage-distinct witness set.
        # A positive result with unknown identities or a lower quorum has no authority.
        threshold = inp.get("witness_threshold", 1)
        if type(threshold) is not int or threshold < 1 or threshold > 16:
            return _refuse("CONFIG_KNOB_UNKNOWN")
        if not result["witness_verified"] or not set(result["witness_key_ids"]).issubset(inp["witness_key_ids"]):
            return _refuse("CRYPTO_KEY_INVALID")
        if len(result["witness_key_ids"]) < threshold:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        if not result["algorithms_used"] or any(
                ctx.crypto_algs[alg]["pq_category"] < inp["min_pq_category"] for alg in result["algorithms_used"]):
            return _refuse("CRYPTO_SUITE_POLICY_DENIED")

        # SPEC-04 §4.4. A verified fork closes this log even on first contact.
        # Defer incoming revocations until the rollback and age checks pass.
        closures = []
        revocations = []
        for obligation in result["obligations"]:
            if obligation["refusal_code"] == "TRUST_LOG_COMPROMISED":
                if obligation["closure_scope"] != "log:" + inp["log_id"]:
                    return _refuse("TICKET_PROOF_INVALID")
                closures.append(obligation)
            else:
                revocations.append(obligation)

        checkpoint_failure = None
        previous = inp.get("persisted_hwm")
        if previous is not None:
            check = {"op": "revocation_rollback", "read_only": inp["read_only"]}
            for field in ("checkpoint_seq", "tree_size", "checkpoints_root", "batch_root", "revocation_state_seq", "denials_root"):
                axis = "revocation_seq" if field == "revocation_state_seq" else field
                check["persisted_" + axis] = previous[field]
                check["observed_" + axis] = result[field]
            rollback = run_policy_eval(ctx, check)
            if rollback["verdict"] != "admit":
                if not closures:
                    return rollback
                # A local fork of the same log does not add a second closure.
                if rollback["verdict"] == "refuse":
                    checkpoint_failure = rollback
        if checkpoint_failure is None and (revocations or not closures):
            if result["checkpoint_age_seconds"] > inp["checkpoint_max_age_seconds"]:
                checkpoint_failure = _refuse("TRUST_VERIFICATION_UNAVAILABLE")
            else:
                closures.extend(revocations)
        if closures:
            checks = [{"observation": result["observation"], "verdict": reply["verdict"],
                       "scope": o["closure_scope"], "refusal_code": o["refusal_code"]}
                      for o in closures]
            # An expired checkpoint is still present. Preserve a separate outage.
            if checkpoint_failure:
                checks.append({"observation": result["observation"], **checkpoint_failure})
            if inp.get("other_source_unavailable"):
                checks.append({"observation": "unavailable", "verdict": "refuse",
                               "refusal_code": "TRUST_VERIFICATION_UNAVAILABLE"})
            return run_verdict_compose(ctx, {"checks": checks, "read_only": inp["read_only"]})
        if checkpoint_failure:
            return checkpoint_failure
        if inp.get("other_source_unavailable"):
            return _refuse("TRUST_VERIFICATION_UNAVAILABLE")
        if not set(inp["required_notaries"]).issubset(result["notary_key_ids"]):
            return _refuse("ARTIFACT_POLICY_DENIED")
        if inp["require_complete_veto"]:
            statuses = result.get("per_authority_status", [])
            present = {a["authority_id"] for a in statuses if a["status"] == "present"}
            if (result.get("veto_coverage") != "complete" or len(present) != len(statuses)
                    or not present.issuperset(inp["required_notaries"]) or result.get("break_status", "none") != "none"):
                return _refuse("ARTIFACT_POLICY_DENIED")
        consent = inp["consent"]
        if consent.get("requires_consent") and not consent.get("target_digest"):
            return _refuse("INTERACTION_REQUIRED")
        decision = run_policy_eval(ctx, {**consent, "op": "consent_check"})
        if decision["verdict"] != "admit":
            return decision
        return _ok({"gatekeeper_admitted": True, "persist_hwm": not inp["read_only"]})

    if op == "gatekeeper_eval":
        if inp.get("verifier_unreachable"):
            return _refuse("TRUST_VERIFICATION_UNAVAILABLE")
        raw_quorum = inp.get("quorum", inp.get("notary_quorum", 1))
        if type(raw_quorum) is not int or raw_quorum < 1:
            return _refuse("ARTIFACT_POLICY_DENIED")
        req_quorum = raw_quorum
        if inp.get("offline_bundle") and not inp.get("bundle_key_pinned"):
            return _refuse("TICKET_PROOF_INVALID")

        has_now = "now_utc" in inp and inp["now_utc"] is not None
        now_utc = inp.get("now_utc")
        skew_val = inp.get("clock_skew_seconds", 300)
        if type(skew_val) is not int or skew_val < CLOCK_SKEW_MIN or skew_val > CLOCK_SKEW_MAX:
            return _refuse("CONFIG_KNOB_UNKNOWN")
        max_age_val = inp.get("checkpoint_max_age_seconds", 86400)
        if type(max_age_val) is not int or max_age_val < CHECKPOINT_MAX_AGE_MIN or max_age_val > CHECKPOINT_MAX_AGE_MAX:
            return _refuse("CONFIG_KNOB_UNKNOWN")
        if has_now and type(now_utc) is not int:
            return _refuse("CRYPTO_KEY_INVALID")

        # Reject future-dated checkpoints beyond clock_skew_seconds AND stale checkpoints beyond checkpoint_max_age_seconds (MED-03)
        if inp.get("checkpoint_issued_at") is not None and has_now:
            c_iss = inp["checkpoint_issued_at"]
            if type(c_iss) is not int:
                return _refuse("TICKET_PROOF_INVALID")
            assert isinstance(now_utc, int)
            if c_iss > now_utc + skew_val:
                return _refuse("TICKET_PROOF_INVALID")
            if now_utc - c_iss > max_age_val:
                return _refuse("TRUST_VERIFICATION_UNAVAILABLE")
        if inp.get("min_verification_tier") == "tier2_spv" and inp.get("observed_verification_tier") != "tier2_spv":
            return _refuse("ARTIFACT_POLICY_DENIED")

        lineage_map: dict[str, dict[str, Any]] | None = None
        if "trust_anchors" in inp:
            lineage_map, lin_err = _resolve_anchor_lineages(inp["trust_anchors"])
            if lin_err:
                return _refuse(lin_err)

        obj_log_id = inp.get("object_log_id")

        verdicts = inp.get("notary_verdicts", [])
        if not isinstance(verdicts, list):
            return _refuse("WIRE_MEMBER")
        if "publisher_key_id" in inp and (not isinstance(inp["publisher_key_id"], str) or not inp["publisher_key_id"]):
            return _refuse("WIRE_MEMBER")
        # Build inline supersedes_key_id map when trust_anchors is not supplied
        inline_sup: dict[str, str] = {}
        if lineage_map is None:
            for v in verdicts:
                if isinstance(v, dict) and isinstance(v.get("key_id"), str) and isinstance(v.get("supersedes_key_id"), str):
                    inline_sup[v["key_id"]] = v["supersedes_key_id"]
            for kid in inline_sup:
                cur = kid
                vis: set[str] = set()
                while cur in inline_sup:
                    if cur in vis:
                        return _refuse("CRYPTO_KEY_INVALID")
                    vis.add(cur)
                    cur = inline_sup[cur]

        revoked_acts = set(inp.get("revoked_act_ids", []))
        revoked_creds = set(inp.get("revoked_cred_ids", []))
        revoked_keys = set(inp.get("revoked_key_ids", []))
        publisher_materials: set[tuple[str, ...]] = set()
        seen_lineages: set[str] = set()
        seen_notary_materials: set[tuple[str, ...]] = set()
        pub_kid = inp.get("publisher_key_id")
        if pub_kid is not None:
            if lineage_map is not None and pub_kid in lineage_map:
                seen_lineages.add(lineage_map[pub_kid]["lineage_root_id"])
                publisher_materials.update(lineage_map[pub_kid]["key_materials"])
            else:
                cur = pub_kid
                while cur in inline_sup:
                    cur = inline_sup[cur]
                seen_lineages.add(cur)
                seen_lineages.add(pub_kid)
        passes = 0
        disqualified = 0
        for idx_v, v in enumerate(verdicts):
            if isinstance(v, dict):
                # HIGH-9 (NEW-C1A-H1): strict type(revoked) is bool
                if "revoked" in v and type(v["revoked"]) is not bool:
                    return _refuse("WIRE_MEMBER")
                vv = v.get("verdict")
                if vv not in ("pass", "fail", "inconclusive"):
                    return _refuse("WIRE_MEMBER")
                kid = v.get("key_id", f"k{idx_v}")
                if not isinstance(kid, str) or not kid:
                    return _refuse("CRYPTO_KEY_INVALID")
                anc = lineage_map.get(kid, {}).get("anchor") if lineage_map is not None else None
                error, eff_alg, extra_mats = _quorum_materials(ctx, v, anc)
                if error:
                    return _refuse(error)
                # MED-02: revoked notary act:/cred: disqualifies that act from quorum AND fail-veto without bricking valid artifacts
                if (
                    v.get("revoked") is True
                    or (v.get("act_id") is not None and v.get("act_id") in revoked_acts)
                    or (v.get("cred_id") is not None and v.get("cred_id") in revoked_creds)
                    or (kid in revoked_keys)
                ):
                    disqualified += 1
                    continue
                if lineage_map is not None:
                    if anc is None:
                        return _refuse("CRYPTO_KEY_INVALID")
                    anc_inp: dict[str, Any] = {
                        "anchor_roles": anc.get("roles", []),
                        "required_role": "notary",
                        "anchor_log_id": anc.get("log_id"),
                        "object_log_id": obj_log_id,
                        "anchor_alg": anc.get("alg"),
                        "not_before_unix": anc.get("not_before_unix"),
                        "not_after_unix": anc.get("not_after_unix"),
                        "revoked_at_unix": anc.get("revoked_at_unix"),
                        "clock_skew_seconds": skew_val,
                    }
                    if has_now:
                        anc_inp["now_utc"] = now_utc
                    anc_err = _check_anchor_constraints(anc_inp, eff_alg)
                    if anc_err is not None:
                        return _refuse(anc_err)
                    lin_root = lineage_map[kid]["lineage_root_id"]
                    mats = tuple(set(lineage_map[kid]["key_materials"]) | set(extra_mats))
                else:
                    # NEVER honor untrusted v.get("lineage_root_id") override — always resolve supersedes_key_id chain!
                    cur = kid
                    while cur in inline_sup:
                        cur = inline_sup[cur]
                    lin_root = cur
                    mats = extra_mats
            else:
                vv = v
                if lineage_map is not None:
                    return _refuse("CRYPTO_KEY_INVALID")
                if vv not in ("pass", "fail", "inconclusive"):
                    return _refuse("WIRE_MEMBER")
                lin_root = f"pos{idx_v}"
                mats = ()
            if vv == "fail":
                return _refuse("ARTIFACT_POLICY_DENIED")
            # "inconclusive" neither triggers fail-veto nor counts toward notary_quorum
            if vv == "pass":
                if _nist_collision(publisher_materials, mats) or (
                    lin_root not in seen_lineages and _nist_collision(seen_notary_materials, mats)
                ):
                    return _refuse("CRYPTO_KEY_INVALID")
                if lin_root not in seen_lineages and not any(m in (publisher_materials | seen_notary_materials) for m in mats):
                    seen_lineages.add(lin_root)
                    seen_notary_materials.update(mats)
                    passes += 1
        if passes < req_quorum:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        out: dict[str, Any] = {"passes": passes, "gatekeeper_admitted": True}
        if disqualified > 0:
            out["disqualified_notaries"] = disqualified
        return _ok(out)

    if op == "verify_trust_ticket":
        # End-to-end curator-trust-ticket/2 verification (PROFILE-registry-service-v1 §4.2 & §5, SPEC-04 §4.3-4.4)
        raw_enabled = inp.get("enabled_modules", ["core", "registry-service-v1"])
        if not isinstance(raw_enabled, list) or not all(isinstance(x, str) for x in raw_enabled):
            return _refuse("WIRE_MEMBER")
        enabled = set(raw_enabled)
        enabled.add("core")
        if not _module_closure_satisfied(ctx, "registry-service-v1", enabled):
            return _refuse("MODULE_UNSUPPORTED")

        ticket = inp.get("ticket")
        if not isinstance(ticket, dict):
            return _refuse("WIRE_MEMBER")

        # Validate closed TrustTicket Draft 2020-12 schema + zero-null in all signed sub-objects
        ticket_schema = {
            "$schema": ctx.cfg["schema_draft"],
            "$ref": f"{ctx.cfg['spec_base_url'].rstrip('/')}/schemas/curator-trust-records.schema.json#/$defs/TrustTicket",
        }
        ticket_val = ctx.validator_for("curator-trust-records.schema.json#/$defs/TrustTicket", ticket_schema)
        if next(ticket_val.iter_errors(ticket), None) is not None:
            return _refuse("WIRE_MEMBER")

        signed_nodes: list[Any] = [ticket["checkpoint"], ticket["release"]]
        signed_nodes.extend(ticket["notarizations"])
        signed_nodes.extend(ticket.get("state_records", []))
        if "entry_checkpoint" in ticket["release_inclusion_proof"]:
            signed_nodes.append(ticket["release_inclusion_proof"]["entry_checkpoint"])
        for np in ticket["notarization_inclusion_proofs"]:
            if "entry_checkpoint" in np:
                signed_nodes.append(np["entry_checkpoint"])
        for signed in signed_nodes:
            error = _signed_null_error(signed)
            if error:
                return _refuse(error)

        release = ticket["release"]
        notarizations = ticket["notarizations"]
        not_proofs = ticket["notarization_inclusion_proofs"]
        state_records = ticket.get("state_records", [])
        art = release["payload"]["artifact"]
        if not _is_valid_artifact_identity(ctx, art):
            return _refuse("WIRE_MEMBER")

        now_utc = inp.get("now_utc")
        skew = inp.get("clock_skew_seconds", 300)
        max_age = inp.get("checkpoint_max_age_seconds", 86400)
        witness_threshold = inp.get("witness_threshold", 1)
        notary_quorum = inp.get("notary_quorum", inp.get("quorum", 1))
        read_only = inp.get("read_only", False) is True
        min_suite = inp.get("min_suite", "pqc-or-hybrid")
        min_pq_cat = inp.get("min_pq_category")
        raw_denied_algs = inp.get("denied_algorithms", [])
        if not isinstance(raw_denied_algs, list) or not all(isinstance(x, str) for x in raw_denied_algs):
            return _refuse("WIRE_MEMBER")
        denied_algs = list(raw_denied_algs)
        allowed_crypto_fams = inp.get("allowed_crypto_families")

        if type(now_utc) is not int or now_utc < 0:
            return _refuse("WIRE_MEMBER")
        if (
            type(skew) is not int
            or skew < CLOCK_SKEW_MIN
            or skew > CLOCK_SKEW_MAX
            or type(max_age) is not int
            or max_age < CHECKPOINT_MAX_AGE_MIN
            or max_age > CHECKPOINT_MAX_AGE_MAX
        ):
            return _refuse("CONFIG_KNOB_UNKNOWN")

        # Validate local_tombstones[] and persisted_hwm wire formats strictly in Step 2 (no uncaught KeyError)
        local_tombstone_scopes: set[str] = set()
        if "local_tombstones" in inp and inp["local_tombstones"] is not None:
            raw_lts = inp["local_tombstones"]
            if not isinstance(raw_lts, list):
                return _refuse("WIRE_MEMBER")
            for lt in raw_lts:
                if not isinstance(lt, str) or not re.fullmatch(r"(log|target|rel|act|cred):[0-9a-f]{64}(\|\*)?\Z", lt):
                    return _refuse("WIRE_MEMBER")
                local_tombstone_scopes.add(lt[:-2] if lt.endswith("|*") else lt)

        persisted_hwm = inp.get("persisted_hwm")
        if persisted_hwm is not None:
            hwm_req = {
                "log_id",
                "checkpoint_seq",
                "tree_size",
                "revocation_state_seq",
                "checkpoints_root",
                "batch_root",
                "denials_root",
            }
            if (
                not isinstance(persisted_hwm, dict)
                or set(persisted_hwm.keys()) != hwm_req
                or _decode_hex_exact(persisted_hwm.get("log_id"), 32) is None
                or _decode_hex_exact(persisted_hwm.get("checkpoints_root"), 32) is None
                or _decode_hex_exact(persisted_hwm.get("batch_root"), 32) is None
                or _decode_hex_exact(persisted_hwm.get("denials_root"), 32) is None
                or type(persisted_hwm.get("checkpoint_seq")) is not int
                or persisted_hwm["checkpoint_seq"] < 1
                or type(persisted_hwm.get("tree_size")) is not int
                or persisted_hwm["tree_size"] < 1
                or type(persisted_hwm.get("revocation_state_seq")) is not int
                or persisted_hwm["revocation_state_seq"] < 0
            ):
                return _refuse("WIRE_MEMBER")

        anchors = inp.get("trust_anchors")
        if not isinstance(anchors, list) or not anchors:
            return _refuse("CRYPTO_KEY_INVALID")
        lineage_map, lin_err = _resolve_anchor_lineages(anchors)
        if lin_err:
            return _refuse(lin_err)
        assert lineage_map is not None

        if type(witness_threshold) is not int or witness_threshold < 1:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        if type(notary_quorum) is not int or notary_quorum < 1:
            return _refuse("ARTIFACT_POLICY_DENIED")

        empty_batch_root_hex = h_tag("seallink-batch-empty/1", b"").hex()
        all_warnings: set[str] = set()

        def _ckpt_state_id_bytes(c: dict[str, Any]) -> bytes:
            payload = {
                "batch_root": c["batch_root"],
                "batch_size": c["batch_size"],
                "checkpoint_seq": c["checkpoint_seq"],
                "denials_root": c["denials_root"],
                "issued_at_unix": c["issued_at_unix"],
                "log_id": c["log_id"],
                "revocation_state_seq": c["revocation_state_seq"],
                "tree_size": c["tree_size"],
            }
            return h_tag("curator-checkpoint-state-id/2", jcs_encode(payload).encode("utf-8"))

        def _verify_checkpoint(c: dict[str, Any]) -> tuple[int | None, dict[str, Any] | None]:
            c_body = {k: v for k, v in c.items() if k != "witness_signatures"}
            try:
                c_canon = jcs_encode(c_body).encode("utf-8")
                c_digest_512 = h_tag512("curator-registry-checkpoint/2", c_canon).hex()
                c_digest_256 = h_tag("curator-registry-checkpoint/2", c_canon).hex()
            except ValueError:
                return None, _refuse("WIRE_MEMBER")
            c_inp: dict[str, Any] = {
                "multi_signatures": c["witness_signatures"],
                "threshold": witness_threshold,
                "trust_anchors": anchors,
                "required_role": "registry_witness",
                "object_log_id": c["log_id"],
                "digest_hex": c_digest_512,
                "classical_digest_hex": c_digest_256,
                "domain_prefix": "curator-v2",
                "now_utc": now_utc,
                "clock_skew_seconds": skew,
                "min_suite": min_suite,
                "denied_algorithms": denied_algs,
                "enabled_modules": sorted(enabled),
                "read_only": read_only,
            }
            if min_pq_cat is not None:
                c_inp["min_pq_category"] = min_pq_cat
            if allowed_crypto_fams is not None:
                c_inp["allowed_crypto_families"] = allowed_crypto_fams
            cres = run_crypto_policy(ctx, c_inp)
            if cres["verdict"] != "admit":
                return None, cres
            for w in cres.get("outputs", {}).get("warnings", []):
                all_warnings.add(w)
            return int(cres["outputs"]["verified_count"]), None

        def _verify_registry_envelope(
            env: dict[str, Any],
            required_role: str,
            expected_log_id: str,
            expected_key_id: str | None = None,
        ) -> tuple[tuple[str, str, tuple[tuple[str, ...], ...], str] | None, dict[str, Any] | None]:
            payload = env["payload"]
            sig_set = env["signatures"]
            pol = sig_set["policy"]
            is_notary = payload.get("type") == "curator-registry-notary/2"
            try:
                dig_hex = h_tag512(payload["type"], jcs_encode(payload, allow_lf=is_notary).encode("utf-8")).hex()
                cred_id = hashlib.sha256(jcs_encode(pol).encode("utf-8")).hexdigest()
            except ValueError as exc:
                return None, _refuse(str(exc) if str(exc) == "WIRE_STRING" else "WIRE_MEMBER")

            # Enforce algorithm/suite policy precedence strictly BEFORE anchor lookup
            pol_check_inp: dict[str, Any] = {
                "min_suite": min_suite,
                "min_pq_category": min_pq_cat,
                "denied_algorithms": denied_algs,
                "enabled_modules": sorted(enabled),
            }
            if allowed_crypto_fams is not None:
                pol_check_inp["allowed_crypto_families"] = allowed_crypto_fams
            pol_alg_err, _ = _check_sig_alg_policy(ctx, pol_check_inp, str(pol.get("alg", "")))
            if pol_alg_err:
                return None, _refuse(pol_alg_err)

            matched_entry: dict[str, Any] | None = None
            matched_kid: str | None = None
            if expected_key_id is not None:
                if expected_key_id not in lineage_map:
                    return None, _refuse("CRYPTO_KEY_INVALID")
                matched_entry = lineage_map[expected_key_id]
                matched_kid = expected_key_id
            else:
                for kid_cand, ent_cand in lineage_map.items():
                    anc_c = ent_cand["anchor"]
                    if required_role not in set(anc_c.get("roles", [])):
                        continue
                    if anc_c.get("policy_sha256") == cred_id:
                        matched_entry = ent_cand
                        matched_kid = kid_cand
                        break
                    if (
                        anc_c.get("pubkey") is not None
                        and pol.get("m") == 1
                        and pol.get("pks") == [anc_c["pubkey"]]
                        and pol.get("alg") == anc_c.get("alg")
                    ):
                        matched_entry = ent_cand
                        matched_kid = kid_cand
                        break
                if matched_entry is None or matched_kid is None:
                    return None, _refuse("CRYPTO_KEY_INVALID")

            anc = matched_entry["anchor"]
            v_inp: dict[str, Any] = {
                "signature_set": sig_set,
                "digest_hex": dig_hex,
                "domain_prefix": "curator-v2",
                "required_role": required_role,
                "anchor_roles": anc.get("roles", []),
                "object_log_id": expected_log_id,
                "now_utc": now_utc,
                "clock_skew_seconds": skew,
                "min_suite": min_suite,
                "denied_algorithms": denied_algs,
                "enabled_modules": sorted(enabled),
                "read_only": read_only,
            }
            if min_pq_cat is not None:
                v_inp["min_pq_category"] = min_pq_cat
            if allowed_crypto_fams is not None:
                v_inp["allowed_crypto_families"] = allowed_crypto_fams
            if anc.get("alg") is not None:
                v_inp["anchor_alg"] = anc["alg"]
            if anc.get("log_id") is not None:
                v_inp["anchor_log_id"] = anc["log_id"]
            if anc.get("policy_sha256") is not None:
                v_inp["pinned_policy_sha256"] = anc["policy_sha256"]
            elif anc.get("pubkey") is not None:
                v_inp["anchor_pubkey"] = anc["pubkey"]
            for tf in ("not_before_unix", "not_after_unix", "revoked_at_unix"):
                if anc.get(tf) is not None:
                    v_inp[tf] = anc[tf]
            vres = run_crypto_policy(ctx, v_inp)
            if vres["verdict"] != "admit":
                return None, vres
            for w in vres.get("outputs", {}).get("warnings", []):
                all_warnings.add(w)
            sig_mats = _extract_seallink_verified_materials(pol, sig_set["sigs"])
            combined_mats = tuple(set(matched_entry["key_materials"]) | set(sig_mats))
            return (matched_kid, matched_entry["lineage_root_id"], combined_mats, cred_id), None

        # Step 3: Verify ALL cryptographic signatures FIRST (head checkpoint, expected_target_sha256,
        # release, notarizations[], state_records[], and every entry_checkpoint) BEFORE rollback / binding / proofs!
        ckpt = ticket["checkpoint"]
        log_id = ckpt["log_id"]
        ckpt_verified_witnesses, ckpt_err = _verify_checkpoint(ckpt)
        if ckpt_err is not None or ckpt_verified_witnesses is None:
            return ckpt_err or _refuse("CRYPTO_SIGNATURE_INVALID")
        ckpt_state_id = _ckpt_state_id_bytes(ckpt)

        target_sha256 = ticket["target_sha256"]
        if "expected_target_sha256" in inp:
            exp_t = inp["expected_target_sha256"]
            if not isinstance(exp_t, str) or exp_t != target_sha256:
                return _refuse("CRYPTO_DIGEST_MISMATCH")

        rel_info, rel_err = _verify_registry_envelope(
            release,
            "release_issuer",
            release["payload"]["log_id"],
            expected_key_id=release["payload"]["publisher_key_id"],
        )
        if rel_err is not None or rel_info is None:
            return rel_err or _refuse("CRYPTO_SIGNATURE_INVALID")
        rel_kid, rel_lineage_root, rel_key_materials, release_cred_id = rel_info
        # W1.1 CT-H2: seed rel_key_materials with ALL pks[] inside release.signatures.policy.pks (not only verified pks[s.i])!
        rel_key_materials = tuple(
            set(rel_key_materials) | set(_extract_seallink_verified_materials(release["signatures"]["policy"]))
        )

        notary_infos: list[tuple[str, str, tuple[tuple[str, ...], ...], str]] = []
        for n_env in notarizations:
            n_info, n_err = _verify_registry_envelope(
                n_env,
                "notary",
                n_env["payload"]["log_id"],
                expected_key_id=n_env["payload"]["notary_key_id"],
            )
            if n_err is not None or n_info is None:
                return n_err or _refuse("CRYPTO_SIGNATURE_INVALID")
            notary_infos.append(n_info)

        state_records_by_addr: dict[str, dict[str, Any]] = {}
        for sr_env in state_records:
            _, sr_err = _verify_registry_envelope(
                sr_env,
                "revocation_authority",
                sr_env["payload"]["log_id"],
                expected_key_id=None,
            )
            if sr_err is not None:
                return sr_err
            sr_addr = hashlib.sha256(jcs_encode(sr_env).encode("utf-8")).hexdigest()
            state_records_by_addr[sr_addr] = sr_env

        # Verify every entry_checkpoint witness signature FIRST (deduplicated by canonical JCS bytes within this ticket)
        verified_ecs: list[tuple[dict[str, Any], bytes]] = []
        verified_ec_cache: dict[str, bytes] = {}
        all_bindings: list[dict[str, Any]] = [ticket["release_inclusion_proof"], *not_proofs]
        for bnd in all_bindings:
            ec = bnd.get("entry_checkpoint")
            if ec is not None:
                ec_key = jcs_encode(ec)
                if ec_key not in verified_ec_cache:
                    _, ec_err = _verify_checkpoint(ec)
                    if ec_err is not None:
                        return ec_err
                    ec_sid = _ckpt_state_id_bytes(ec)
                    verified_ec_cache[ec_key] = ec_sid
                    verified_ecs.append((ec, ec_sid))

        # Step 4 & Step 5 (W1.1 CT-C1): Pre-existing local log tombstone & ALL-PAIRS symmetric 6-axis + checkpoint_state_id
        # equivocation over [persisted_hwm?, head_ckpt, *verified_ecs] BEFORE rollback & Merkle checks!
        if f"log:{log_id}" in local_tombstone_scopes:
            return _refuse("TRUST_LOG_COMPROMISED", verdict="pending_close" if read_only else "close")

        def _pair_equivocates(
            a: dict[str, Any], b: dict[str, Any], sid_a: bytes | None, sid_b: bytes | None
        ) -> bool:
            a_ckpt, b_ckpt = a["checkpoint_seq"], b["checkpoint_seq"]
            a_rev, b_rev = a["revocation_state_seq"], b["revocation_state_seq"]
            a_ts, b_ts = a["tree_size"], b["tree_size"]
            a_cr, b_cr = a["checkpoints_root"], b["checkpoints_root"]
            a_br, b_br = a["batch_root"], b["batch_root"]
            a_den, b_den = a["denials_root"], b["denials_root"]
            # Axis 1 + checkpoint_state_id parity on matching checkpoint_seq
            if a_ckpt == b_ckpt:
                if a_cr != b_cr or a_den != b_den or a_rev != b_rev or a_ts != b_ts or a_br != b_br:
                    return True
                if sid_a is not None and sid_b is not None and sid_a != sid_b:
                    return True
            # Axis 2: same revocation_state_seq with differing denials_root
            if a_rev == b_rev and a_den != b_den:
                return True
            # Axis 3 (symmetric): strict checkpoint_seq order vs tree_size / revocation_state_seq
            if a_ckpt > b_ckpt and (a_ts <= b_ts or a_rev < b_rev):
                return True
            if a_ckpt < b_ckpt and (a_ts >= b_ts or a_rev > b_rev):
                return True
            # Axis 4: same tree_size with differing checkpoints_root
            if a_ts == b_ts and a_cr != b_cr:
                return True
            # Axis 5 (symmetric): differing tree_size with identical checkpoints_root
            if a_ts != b_ts and a_cr == b_cr:
                return True
            # Axis 6 (symmetric): differing revocation_state_seq with identical denials_root
            if a_rev != b_rev and a_den == b_den:
                return True
            return False

        ckpts_by_log_id: dict[str, list[tuple[dict[str, Any], bytes | None]]] = {}
        if persisted_hwm is not None:
            ckpts_by_log_id.setdefault(persisted_hwm["log_id"], []).append((persisted_hwm, None))
        ckpts_by_log_id.setdefault(log_id, []).append((ckpt, ckpt_state_id))
        for ec, ec_sid in verified_ecs:
            ckpts_by_log_id.setdefault(ec["log_id"], []).append((ec, ec_sid))

        for bucket_log_id in sorted(ckpts_by_log_id):
            bucket_ckpts = ckpts_by_log_id[bucket_log_id]
            for i_c in range(len(bucket_ckpts)):
                for j_c in range(i_c + 1, len(bucket_ckpts)):
                    if _pair_equivocates(
                        bucket_ckpts[i_c][0],
                        bucket_ckpts[j_c][0],
                        bucket_ckpts[i_c][1],
                        bucket_ckpts[j_c][1],
                    ):
                        return _refuse("TRUST_LOG_COMPROMISED", verdict="pending_close" if read_only else "close")

        # Step 5: Rollback check ONLY after ruling out all-pairs witness-signed equivocation!
        if persisted_hwm is not None and persisted_hwm["log_id"] == log_id:
            if ckpt["checkpoint_seq"] < persisted_hwm["checkpoint_seq"] or ckpt["revocation_state_seq"] < persisted_hwm["revocation_state_seq"]:
                return _refuse("REVOCATION_STATE_ROLLBACK")
        for ec, _ in verified_ecs:
            if ec["log_id"] == log_id:
                if ec["checkpoint_seq"] > ckpt["checkpoint_seq"] or ec["revocation_state_seq"] > ckpt["revocation_state_seq"]:
                    return _refuse("REVOCATION_STATE_ROLLBACK")

        # Step 6: Cross-object log_id & target_sha256 binding, timestamps, consistency, RecordInclusionBinding & SMT256
        if ckpt["batch_size"] == 0 and ckpt["batch_root"] != empty_batch_root_hex:
            return _refuse("TICKET_PROOF_INVALID")

        if persisted_hwm is not None:
            if persisted_hwm["log_id"] != log_id:
                return _refuse("TICKET_PROOF_INVALID")
            cp_proof = ticket.get("consistency_proof")
            if ckpt["tree_size"] > persisted_hwm["tree_size"] and not isinstance(cp_proof, dict):
                return _refuse("TICKET_PROOF_INVALID")
            if isinstance(cp_proof, dict):
                if cp_proof["first_size"] != persisted_hwm["tree_size"] or cp_proof["second_size"] != ckpt["tree_size"]:
                    return _refuse("TICKET_PROOF_INVALID")
                mc_res = run_trust_proof_gate(ctx, {
                    "op": "merkle_consistency",
                    "first_size": cp_proof["first_size"],
                    "second_size": cp_proof["second_size"],
                    "first_root": persisted_hwm["checkpoints_root"],
                    "second_root": ckpt["checkpoints_root"],
                    "proof_hashes": cp_proof["proof_hashes"],
                    "witness_signed": False,
                })
                if mc_res["verdict"] != "admit":
                    return _refuse("TICKET_PROOF_INVALID")

        if ckpt["issued_at_unix"] > now_utc + skew:
            return _refuse("TICKET_PROOF_INVALID")

        if len(not_proofs) != len(notarizations):
            return _refuse("TICKET_PROOF_INVALID")
        if release["payload"]["log_id"] != log_id:
            return _refuse("TICKET_PROOF_INVALID")
        computed_target = h_tag(
            "seallink-artifact-id/1",
            jcs_encode({"digest": art["digest"], "scheme": art["scheme"]}).encode("utf-8"),
        ).hex()
        if computed_target != target_sha256:
            return _refuse("TICKET_PROOF_INVALID")
        for n_env in notarizations:
            if n_env["payload"]["log_id"] != log_id or n_env["payload"]["target_sha256"] != target_sha256:
                return _refuse("TICKET_PROOF_INVALID")
        for sr_env in state_records:
            if sr_env["payload"]["log_id"] != log_id:
                return _refuse("TICKET_PROOF_INVALID")

        def _verify_record_inclusion(rec_env: dict[str, Any], binding: dict[str, Any]) -> dict[str, Any] | None:
            ec = binding.get("entry_checkpoint")
            if ec is not None:
                if ec["log_id"] != log_id:
                    return _refuse("TICKET_PROOF_INVALID")
                if ec["batch_size"] == 0 and ec["batch_root"] != empty_batch_root_hex:
                    return _refuse("TICKET_PROOF_INVALID")
                if ec["issued_at_unix"] > now_utc + skew:
                    return _refuse("TICKET_PROOF_INVALID")
                target_ckpt = ec
                target_state_id = verified_ec_cache[jcs_encode(ec)]
            else:
                target_ckpt = ckpt
                target_state_id = ckpt_state_id

            bp = binding["batch_proof"]
            if bp["tree_size"] != target_ckpt["batch_size"]:
                return _refuse("TICKET_PROOF_INVALID")
            is_notary = isinstance(rec_env.get("payload"), dict) and rec_env["payload"].get("type") == "curator-registry-notary/2"
            try:
                content_addr = hashlib.sha256(jcs_encode(rec_env, allow_lf=is_notary).encode("utf-8")).digest()
            except ValueError as exc:
                return _refuse(str(exc) if str(exc) == "WIRE_STRING" else "WIRE_MEMBER")
            d_i = h_tag("seallink-log-entry/1", b"\x01" + content_addr)
            b_res = run_trust_proof_gate(ctx, {
                "op": "merkle_inclusion",
                "tree_domain": "batch",
                "leaf_payload_hex": d_i.hex(),
                "leaf_index": bp["leaf_index"],
                "tree_size": bp["tree_size"],
                "audit_path": bp["audit_path"],
                "expected_root": target_ckpt["batch_root"],
            })
            if b_res["verdict"] != "admit":
                return _refuse("TICKET_PROOF_INVALID")

            cpr = binding["checkpoint_proof"]
            if cpr["tree_size"] != ckpt["tree_size"]:
                return _refuse("TICKET_PROOF_INVALID")
            # Enforce cpr.leaf_index == target_ckpt.tree_size - 1 EVEN when entry_checkpoint is present (D7-CRIT-07)
            if cpr["leaf_index"] != target_ckpt["tree_size"] - 1 or cpr["leaf_index"] >= ckpt["tree_size"]:
                return _refuse("TICKET_PROOF_INVALID")
            ckpt_leaf_payload = struct.pack(">Q", cpr["leaf_index"] + 1) + target_state_id
            c_res = run_trust_proof_gate(ctx, {
                "op": "merkle_inclusion",
                "tree_domain": "checkpoints",
                "leaf_payload_hex": ckpt_leaf_payload.hex(),
                "leaf_index": cpr["leaf_index"],
                "tree_size": cpr["tree_size"],
                "audit_path": cpr["audit_path"],
                "expected_root": ckpt["checkpoints_root"],
            })
            if c_res["verdict"] != "admit":
                return _refuse("TICKET_PROOF_INVALID")
            return None

        inc_err = _verify_record_inclusion(release, ticket["release_inclusion_proof"])
        if inc_err is not None:
            return inc_err
        for n_env, n_bind in zip(notarizations, not_proofs):
            inc_err = _verify_record_inclusion(n_env, n_bind)
            if inc_err is not None:
                return inc_err

        # Complete SMT256 denial_proofs[] verification
        target_dk = f"target:{target_sha256}|*"
        rel_dk = f"rel:{release['payload']['release_id']}|*"
        rel_cred_dk = f"cred:{release_cred_id}|*"
        required_dks: set[str] = {target_dk, rel_dk, rel_cred_dk}
        notary_dks: list[tuple[str, str]] = []
        for n_env, n_info in zip(notarizations, notary_infos):
            a_dk = f"act:{n_env['payload']['act_id']}|*"
            c_dk = f"cred:{n_info[3]}|*"
            required_dks.add(a_dk)
            required_dks.add(c_dk)
            notary_dks.append((a_dk, c_dk))

        proof_by_dk: dict[str, dict[str, Any]] = {}
        for dp in ticket["denial_proofs"]:
            dk = dp["denial_key"]
            if dk in proof_by_dk:
                return _refuse("TICKET_PROOF_INVALID")
            proof_by_dk[dk] = dp
        if not required_dks.issubset(proof_by_dk.keys()):
            return _refuse("TICKET_PROOF_INVALID")

        remote_revoked_dks: set[str] = set()
        for dp in ticket["denial_proofs"]:
            dk = dp["denial_key"]
            smt_inp: dict[str, Any] = {
                "op": "smt256_verify",
                "denial_key": dk,
                "state": dp["state"],
                "bitmap_hex": dp["bitmap_hex"],
                "siblings": dp["siblings"],
                "expected_denials_root": ckpt["denials_root"],
                "checkpoint_revocation_state_seq": ckpt["revocation_state_seq"],
            }
            if dp["state"] == "included":
                sr_addr = dp["state_record_content_addr"]
                sr_env = state_records_by_addr.get(sr_addr)
                if sr_env is None or sr_env["payload"]["denial_key"] != dk:
                    return _refuse("TICKET_PROOF_INVALID")
                sr_pl = sr_env["payload"]
                sr_kind = "revocation" if sr_pl["type"] == "curator-registry-log-revocation/2" else "reinstatement"
                smt_inp["state_record_content_addr"] = sr_addr
                smt_inp["state_record_kind"] = sr_kind
                smt_inp["state_seq"] = sr_pl["state_seq"]
                smt_inp["signer_roles"] = ["revocation_authority"]
                if "prev_record_id" in sr_pl:
                    smt_inp["prev_record_id"] = sr_pl["prev_record_id"]
                if sr_kind == "revocation":
                    remote_revoked_dks.add(dk)
                # Verify proof math (using notary cred_role placeholder if revocation so smt256_verify doesn't short-circuit before full proof set check)
                if sr_kind == "revocation" and not dk.startswith("act:"):
                    smt_inp_check = dict(smt_inp)
                    if dk.startswith("cred:"):
                        smt_inp_check["cred_role"] = "notary"
                    else:
                        sres = run_trust_proof_gate(ctx, smt_inp_check)
                        if sres["refusal_code"] != "TRUST_REVOKED_PERMANENT":
                            return sres
                        continue
                    sres = run_trust_proof_gate(ctx, smt_inp_check)
                    if sres["verdict"] != "admit":
                        return sres
                    continue
            sres = run_trust_proof_gate(ctx, smt_inp)
            if sres["verdict"] != "admit":
                return sres

        # Step 7-9: MED-03 split precedence — pre-existing local artifact/issuer tombstones BEFORE staleness,
        # staleness BEFORE new remote revocations and notary disqualifications!
        artifact_scopes = (target_dk[:-2], rel_dk[:-2], rel_cred_dk[:-2])
        if any(sc in local_tombstone_scopes for sc in artifact_scopes):
            return _refuse("TRUST_REVOKED_PERMANENT", verdict="pending_close" if read_only else "close")

        if now_utc - ckpt["issued_at_unix"] > max_age:
            return _refuse("TRUST_VERIFICATION_UNAVAILABLE")

        if any(dk in remote_revoked_dks for dk in (target_dk, rel_dk, rel_cred_dk)):
            return _refuse("TRUST_REVOKED_PERMANENT", verdict="pending_close" if read_only else "close")

        # Step 10: Gatekeeper notary evaluation
        # Seed publisher_materials & seen_lineages with release publisher's lineage + key materials (D7-CRIT-02: prevents self-notarization!)
        publisher_materials: set[tuple[str, ...]] = set(rel_key_materials)
        seen_lineages: set[str] = {rel_lineage_root}
        seen_notary_materials: set[tuple[str, ...]] = set()
        passes = 0
        disqualified = 0
        for n_env, n_info, (a_dk, c_dk) in zip(notarizations, notary_infos, notary_dks):
            if (
                a_dk in remote_revoked_dks
                or c_dk in remote_revoked_dks
                or a_dk[:-2] in local_tombstone_scopes
                or c_dk[:-2] in local_tombstone_scopes
            ):
                disqualified += 1
                continue
            claims = n_env["payload"]["claims"]
            if any(cl["verdict"] == "fail" for cl in claims):
                return _refuse("ARTIFACT_POLICY_DENIED")
            # "inconclusive" neither triggers fail-veto nor counts toward notary_quorum
            if all(cl["verdict"] == "pass" for cl in claims):
                lin_root = n_info[1]
                mats = n_info[2]
                if _nist_collision(publisher_materials, mats) or (
                    lin_root not in seen_lineages and _nist_collision(seen_notary_materials, mats)
                ):
                    return _refuse("CRYPTO_KEY_INVALID")
                if lin_root not in seen_lineages and not any(m in (publisher_materials | seen_notary_materials) for m in mats):
                    seen_lineages.add(lin_root)
                    seen_notary_materials.update(mats)
                    passes += 1

        if passes < notary_quorum:
            return _refuse("CRYPTO_SIGNATURE_INVALID")

        out_res: dict[str, Any] = {
            "checkpoint_seq": ckpt["checkpoint_seq"],
            "checkpoint_state_id": ckpt_state_id.hex(),
            "denial_proofs_verified": len(ticket["denial_proofs"]),
            "gatekeeper_admitted": True,
            "log_id": log_id,
            "passes": passes,
            "target_sha256": target_sha256,
            "tree_size": ckpt["tree_size"],
            "verified_witnesses": ckpt_verified_witnesses,
        }
        if disqualified > 0:
            out_res["disqualified_notaries"] = disqualified
        if all_warnings:
            out_res["warnings"] = sorted(all_warnings)
        return _ok(out_res)

    return _refuse("WIRE_MEMBER")


RUNNERS = {
    "wire_validate": run_wire_validate,
    "jcs_canonical": run_jcs_canonical,
    "jcs_pretty": run_jcs_pretty,
    "artifact_target_id": run_artifact_target_id,
    "repo_cache_key": run_repo_cache_key,
    "dir_tree_digest": run_dir_tree_digest,
    "digest_compute": run_digest_compute,
    "v1_translate": run_v1_translate,
    "crypto_policy": run_crypto_policy,
    "http_redirects": run_http_redirects,
    "no_proxy_match": run_no_proxy_match,
    "git_resolve_and_delta": run_git_resolve_and_delta,
    "dependency_resolve": run_dependency_resolve,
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

def _case_matches_class(case: dict[str, Any], target_class: str | None) -> bool:
    if target_class is None:
        return True
    explicit = case.get("conformance_class")
    if target_class == "core-store":
        return explicit == "core-store"
    if target_class == "core-launch":
        return explicit in ("core-store", "core-launch")
    return explicit == target_class


def execute_suites(
    ctx: SpecContext,
    vector_paths: list[Path],
    emit_ndjson: bool = False,
    conformance_class: str | None = None,
    module: str | None = None,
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
            if module is not None and case["module"] != module:
                continue
            if not _case_matches_class(case, conformance_class):
                continue
            cid = case["case_id"]
            fn = RUNNERS[case["runner"]]
            got = fn(ctx, case["inputs"])
            exp = case["expected"]
            got_out = got.get("outputs") or {}
            exp_out = exp.get("outputs") or {}
            ok = (
                got["verdict"] == exp["verdict"]
                and got["refusal_code"] == exp["refusal_code"]
                and got_out == exp_out
            )
            if not ok:
                failures += 1
                print(
                    f"FAIL {suite}/{cid}: expected={exp!r} got={got!r}",
                    file=sys.stderr,
                )
            actual_out = got.get("outputs")
            outputs_sha = (
                hashlib.sha256(
                    jcs_encode(actual_out, allow_signed_int=True, allow_lf=True, allow_tab=True).encode("utf-8")
                ).hexdigest()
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

    if module is not None and not rows:
        print(f"ERROR: no conformance cases for module {module!r}", file=sys.stderr)
        return 1
    rows.sort(key=lambda r: (r[0], r[1]))
    lines = [jcs_encode(r[2]) for r in rows]
    ndjson_bytes = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
    ndjson_sha = hashlib.sha256(ndjson_bytes).hexdigest()

    if emit_ndjson:
        sys.stdout.write(ndjson_bytes.decode("utf-8"))
    else:
        status = "OK" if failures == 0 else "FAILED"
        cls_tag = f", class={conformance_class}" if conformance_class else (f", module={module}" if module else "")
        print(
            f"curator_verifier {status}: suites={len(vector_paths)}, cases={len(rows)}{cls_tag}, "
            f"failures={failures}, canonical_ndjson_sha256={ndjson_sha}"
        )
    return 0 if failures == 0 else 1


def _serve_trust_verifier_stdio(ctx: SpecContext) -> int:
    """Signature helper. It has no live ledger connection for verify-artifact."""
    max_provider_bytes = int(ctx.limits.get("max_provider_payload_bytes", 4194304))
    raw_in = sys.stdin.buffer.read(max_provider_bytes + 1)
    if not raw_in or len(raw_in) > max_provider_bytes:
        return 1
    raw = raw_in[:-1] if raw_in.endswith(b"\n") else raw_in
    if not raw or b"\n" in raw or b"\r" in raw:
        return 1
    req, perr = _parse_strict_json(raw, forbid_null=False)
    if perr is not None or not isinstance(req, dict):
        return 1

    base_url = ctx.cfg["spec_base_url"].rstrip("/")
    env_schema = ctx.schemas["curator-provider-envelope.schema.json"]
    env_val = jsonschema.Draft202012Validator(env_schema, registry=ctx.schema_registry)
    req_op_schema = {
        "$schema": ctx.cfg["schema_draft"],
        "$ref": f"{base_url}/schemas/curator-provider-ops.schema.json#/$defs/TrustVerifierVerifySignatureRequest",
    }
    req_op_val = jsonschema.Draft202012Validator(req_op_schema, registry=ctx.schema_registry)

    op_id = req.get("operation_id")
    if not isinstance(op_id, str) or not re.fullmatch(r"[0-9a-f]{32,64}\Z", op_id):
        return 1

    binding = req.get("binding")
    # A missing or corrupt pin can never authorize the request. Bind even a
    # refusal to the actual request, never to arbitrary attacker-supplied text.
    try:
        preimage = jcs_encode({"operation": req.get("operation"), "payload": req.get("payload")}).encode("utf-8")
    except ValueError:
        preimage = raw
    echo_rd = "sha256:" + hashlib.sha256(preimage).hexdigest()

    def _emit_refuse(code: str, details: str, *, operation: str = "verify-signature", reason: str | None = None) -> int:
        resp_env: dict[str, Any] = {
            "type": "curator-provider-envelope/2",
            "direction": "response",
            "role": "trust-verifier/1",
            "provider_id": "reference-trust-verifier",
            "operation": operation,
            "operation_id": op_id,
            "verdict": "refuse",
            "refusal_code": code,
            "payload": {"details": details[:1024]},
        }
        if reason is not None:
            resp_env["reason"] = reason
            resp_env["payload"] = {}
        resp_env["binding"] = {"request_digest": echo_rd}
        sys.stdout.buffer.write(jcs_encode(resp_env).encode("utf-8") + b"\n")
        sys.stdout.buffer.flush()
        return 0

    try:
        if raw != jcs_encode(req).encode("utf-8"):
            return _emit_refuse("WIRE_NOT_CANONICAL", "request must be compact Restricted RFC 8785 JCS")
    except ValueError:
        return _emit_refuse("WIRE_NOT_CANONICAL", "request cannot be canonicalized")

    # A configured signature-only process cannot supply a ChainView.
    # Validate the request and echo the actual binding even on this path.
    if req.get("role") == "trust-verifier/1" and req.get("operation") == "verify-artifact":
        result = run_wire_validate(ctx, {"doc": req, "enabled_modules": ["core", "seallink-artifact-v1"]})
        if result["refusal_code"]:
            return _emit_refuse(result["refusal_code"], "invalid evidence request", operation="verify-artifact")
        return _emit_refuse("TRUST_VERIFICATION_UNAVAILABLE", "no attached ledger", operation="verify-artifact",
                            reason="verifier_unreachable")

    if (
        list(env_val.iter_errors(req))
        or req.get("direction") != "request"
        or req.get("role") != "trust-verifier/1"
        or req.get("operation") != "verify-signature"
    ):
        return _emit_refuse("WIRE_MEMBER", "invalid curator-provider-envelope/2 request")
    # HIGH-2 (F-C1B-03): enforce semantic schema nodes (e.g. extensions.critical) on BOTH req and payload
    req_sem_err = _validate_semantic_schema_nodes(
        ctx, req, env_schema, "curator-provider-envelope.schema.json", set()
    )
    if req_sem_err is not None:
        return _emit_refuse(req_sem_err, "invalid curator-provider-envelope/2 semantics")

    payload = req["payload"]
    if list(req_op_val.iter_errors(payload)):
        return _emit_refuse("WIRE_MEMBER", "invalid TrustVerifierVerifySignatureRequest payload")
    pay_sem_err = _validate_semantic_schema_nodes(
        ctx, payload, req_op_schema, "curator-provider-ops.schema.json", set()
    )
    if pay_sem_err is not None:
        return _emit_refuse(pay_sem_err, "invalid TrustVerifierVerifySignatureRequest semantics")

    # HIGH-2 (F-C1B-03): unconditionally mandate binding.request_digest and verify against JCS({operation, payload})
    if not isinstance(binding, dict) or not isinstance(binding.get("request_digest"), str):
        return _emit_refuse("WIRE_MEMBER", "missing binding.request_digest")
    if binding["request_digest"] != echo_rd:
        return _emit_refuse("WIRE_MEMBER", "binding.request_digest mismatch")

    anc = payload["anchor"]
    domain_prefix = payload["domain_prefix"]
    if payload["domain_tag"] in WRAPPED_REGISTRY_TYPES and domain_prefix != "curator-v2":
        return _emit_refuse("WIRE_MEMBER", "wrong registry signature context")
    cp = payload["crypto_policy"]
    cp_inp: dict[str, Any] = {
        "domain_prefix": domain_prefix,
        "min_suite": cp["min_suite"],
        "anchor_roles": anc["roles"],
        "enabled_modules": cp.get("enabled_modules", ["core"]),
    }
    alg = payload["signature_set"]["policy"]["alg"] if "signature_set" in payload else payload["signature"]["alg"]
    policy_error, meta = _check_sig_alg_policy(ctx, cp, alg)
    # Algorithm denylist/registry checks precede key-material decoding (SPEC-01 §5 / WG-6).
    if policy_error is None:
        ta_err = _validate_trust_anchors_wire(ctx, [anc])
        if ta_err is not None:
            return _emit_refuse(ta_err, "invalid TrustAnchor")
    # Only registered and permitted algorithms define a digest width.
    if policy_error is None and meta is not None:
        if domain_prefix == "git":
            sha512_b = _decode_hex_exact(payload.get("raw_payload_sha512_hex"), 64)
            if sha512_b is None:
                return _emit_refuse("CRYPTO_DIGEST_MISMATCH", "invalid 64-byte raw_payload_sha512_hex")
            cp_inp["raw_payload_sha512_hex"] = sha512_b.hex()
        else:
            exp_dig_len = 64 if "signature_set" in payload or meta["pq_category"] >= 1 else 32
            digest_b = pqc.b64url_decode_strict(payload["message_bytes_b64"], exp_dig_len)
            if digest_b is None:
                return _emit_refuse("CRYPTO_DIGEST_MISMATCH", f"invalid {exp_dig_len}-byte base64url digest")
            cp_inp["digest_hex"] = digest_b.hex()

    if "min_pq_category" in cp:
        cp_inp["min_pq_category"] = cp["min_pq_category"]
    if "denied_algorithms" in cp:
        cp_inp["denied_algorithms"] = cp["denied_algorithms"]
    if "allowed_crypto_families" in cp:
        cp_inp["allowed_crypto_families"] = cp["allowed_crypto_families"]
    if "clock_skew_seconds" in cp:
        cp_inp["clock_skew_seconds"] = cp["clock_skew_seconds"]
    if "required_role" in payload:
        cp_inp["required_role"] = payload["required_role"]
    if "object_log_id" in payload:
        cp_inp["object_log_id"] = payload["object_log_id"]
    if "now_utc" in payload:
        cp_inp["now_utc"] = payload["now_utc"]
    if "client_version" in payload:
        cp_inp["client_version"] = payload["client_version"]
    if "alg" in anc:
        cp_inp["anchor_alg"] = anc["alg"]
    if "log_id" in anc:
        cp_inp["anchor_log_id"] = anc["log_id"]
    for tf in ("not_before_unix", "not_after_unix", "revoked_at_unix"):
        if tf in anc:
            cp_inp[tf] = anc[tf]

    if policy_error:
        res = _refuse(policy_error)
    elif "signature_set" in payload:
        ss = payload["signature_set"]
        cp_inp["signature_set"] = ss
        if "policy_sha256" in anc:
            cp_inp["anchor_policy_sha256"] = anc["policy_sha256"]
        if "pubkey" in anc:
            cp_inp["anchor_pubkey"] = anc["pubkey"]
        if "pinned_policy_sha256" in payload:
            cp_inp["pinned_policy_sha256"] = payload["pinned_policy_sha256"]
        # Never recurse inside the provider server itself
        setattr(ctx, "trust_verifier_bin", None)
        res = run_crypto_policy(ctx, cp_inp)
    else:
        sig_ent = payload["signature"]
        alg = sig_ent["alg"]
        # W1.1: enforce signature.key_id == anchor.key_id strictly
        if sig_ent.get("key_id") != anc.get("key_id"):
            res = _refuse("CRYPTO_KEY_INVALID")
        else:
            cp_inp["alg"] = alg
            cp_inp["pubkey"] = anc["pubkey"]
            cp_inp["sig"] = sig_ent["sig"]
            # Never recurse inside the provider server itself (ZERO hardcoded client_version!)
            setattr(ctx, "trust_verifier_bin", None)
            res = run_crypto_policy(ctx, cp_inp)

    rpay: dict[str, Any] = {
        "valid": res["verdict"] == "admit",
        "alg": alg,
        "key_id": anc["key_id"],
    }
    alg_meta = ctx.crypto_algs.get(alg)
    if isinstance(alg_meta, dict) and "suite_tier" in alg_meta:
        rpay["suite_tier"] = alg_meta["suite_tier"]
        rpay["pq_category"] = int(alg_meta.get("pq_category", 0))
    if res["verdict"] == "admit":
        warns = res.get("outputs", {}).get("warnings", [])
        if warns:
            rpay["warning_code"] = warns[0]
    else:
        rpay["refusal_code"] = res.get("refusal_code") or "CRYPTO_SIGNATURE_INVALID"

    resp_env: dict[str, Any] = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "trust-verifier/1",
        "provider_id": "reference-trust-verifier",
        "operation": "verify-signature",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": rpay,
    }
    resp_env["binding"] = {"request_digest": echo_rd}
    sys.stdout.buffer.write(jcs_encode(resp_env).encode("utf-8") + b"\n")
    sys.stdout.buffer.flush()
    return 0


# Test providers run with a clean environment, including no import path.
# Reject duplicate members even in the deliberately faulty response shims.
SHIM_READ_REQUEST = (
    "req=json.loads(sys.stdin.read(), object_pairs_hook=lambda pairs: "
    "dict(pairs) if len(dict(pairs)) == len(pairs) else sys.exit(1));"
)


def _run_self_test_delegation(root: Path = ROOT) -> int:
    """Prove DEC-02/DEC-16/W1.3 --trust-verifier-bin + --trust-verifier-sha256 delegation achieves 100% NDJSON parity + hardened fail-closed security."""
    import os
    import stat
    import tempfile

    vector_paths = sorted((root / "vectors").glob("*.json"))
    crypto_cases: list[tuple[str, dict[str, Any]]] = []
    external_cases = []
    artifact_requests = []
    sample_kat_inp: dict[str, Any] | None = None
    for vp in vector_paths:
        doc = load_json(vp)
        suite = doc["suite"]
        for case in doc["cases"]:
            if case["case_id"] in ("d14b-f1-direct-request", "d14b-f2-transparency-request"):
                artifact_requests.append(case["inputs"]["doc"])
            if case.get("runner") == "crypto_policy" and _case_matches_class(case, "core-store"):
                crypto_cases.append((suite, case))
                if case.get("case_id") == "sec-d4-pqc-kat-real-ml-dsa-65-admit":
                    sample_kat_inp = case["inputs"]
            elif case["runner"] == "crypto_policy" and case["inputs"].get("domain_prefix") == "seallink-v2":
                external_cases.append((suite, case))

    if not crypto_cases or sample_kat_inp is None:
        print("delegation self-test FAILED: no core-store crypto_policy KATs found", file=sys.stderr)
        return 1

    def _eval_cases(ctx_obj: SpecContext) -> tuple[int, str]:
        rows: list[tuple[str, str, dict[str, Any]]] = []
        fails = 0
        for suite, case in crypto_cases + external_cases:
            cid = case["case_id"]
            got = run_crypto_policy(ctx_obj, case["inputs"])
            exp = case["expected"]
            if (
                got["verdict"] != exp["verdict"]
                or got["refusal_code"] != exp["refusal_code"]
                or (got.get("outputs") or {}) != (exp.get("outputs") or {})
            ):
                fails += 1
                print(f"delegation self-test FAIL {suite}/{cid}: expected={exp!r} got={got!r}", file=sys.stderr)
            actual_out = got.get("outputs")
            out_sha = (
                hashlib.sha256(
                    jcs_encode(actual_out, allow_signed_int=True, allow_lf=True, allow_tab=True).encode("utf-8")
                ).hexdigest()
                if actual_out
                else None
            )
            rows.append((
                suite,
                cid,
                {
                    "case_id": cid,
                    "module": case["module"],
                    "outputs_sha256": out_sha,
                    "refusal_code": got["refusal_code"],
                    "suite": suite,
                    "verdict": got["verdict"],
                },
            ))
        rows.sort(key=lambda r: (r[0], r[1]))
        ndjson_bytes = ("\n".join(jcs_encode(r[2]) for r in rows) + "\n").encode("utf-8")
        return fails, hashlib.sha256(ndjson_bytes).hexdigest()

    ctx_inproc = SpecContext(root)
    inproc_fails, inproc_sha = _eval_cases(ctx_inproc)
    if inproc_fails != 0:
        print(f"delegation self-test FAILED: in-process baseline had {inproc_fails} failures", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="curator-tv-test-") as td:
        shim = Path(td) / "mock-trust-verifier"
        verifier_py = (root / "tools" / "curator_verifier.py").resolve()
        shim.write_text(
            f"#!/bin/sh\nexec {json.dumps(sys.executable)} -B {json.dumps(str(verifier_py))} --serve-trust-verifier\n",
            encoding="utf-8",
        )
        os.chmod(shim, stat.S_IRWXU)
        shim_sha = hashlib.sha256(shim.read_bytes()).hexdigest()

        ctx_deleg = SpecContext(root)
        setattr(ctx_deleg, "trust_verifier_bin", str(shim))
        setattr(ctx_deleg, "trust_verifier_sha256", shim_sha)
        setattr(ctx_deleg, "delegated_calls", 0)
        deleg_fails, deleg_sha = _eval_cases(ctx_deleg)
        deleg_calls = getattr(ctx_deleg, "delegated_calls", 0)
        if deleg_fails != 0:
            print(f"delegation self-test FAILED: delegated run had {deleg_fails} failures", file=sys.stderr)
            return 1
        if deleg_calls < 10:
            print(f"delegation self-test FAILED: too few delegated calls ({deleg_calls})", file=sys.stderr)
            return 1
        if deleg_sha != inproc_sha:
            print(f"delegation self-test FAILED: NDJSON mismatch inproc={inproc_sha} deleg={deleg_sha}", file=sys.stderr)
            return 1

        # Verify DEC-16 Git SSHSIG delegation on commit & tag KATs
        from _pqc_kats import GIT_SSHSIG_KATS
        for gname in ("commit_mldsa44_ed25519", "tag_mldsa44_ed25519"):
            gkat = GIT_SSHSIG_KATS[gname]
            gres = run_crypto_policy(ctx_deleg, {
                "alg": gkat["alg"],
                "pubkey": gkat["pubkey"],
                "git_object_kind": gkat["git_object_kind"],
                "git_object_utf8": gkat["git_object_utf8"],
                "min_suite": "pqc-or-hybrid",
            })
            if gres["verdict"] != "admit":
                print(f"delegation self-test FAILED on Git SSHSIG {gname}: {gres!r}", file=sys.stderr)
                return 1

        # Verify env={} isolation (secret in parent env MUST NOT leak into delegated helper!)
        env_probe = Path(td) / "env-probe"
        env_probe.write_text(
            "#!/bin/sh\nexec "
            + json.dumps(sys.executable)
            + f" -B -c 'import json,os,sys; {SHIM_READ_REQUEST} "
            + "assert \"CURATOR_SECRET_PROBE\" not in os.environ, os.environ; "
            + "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            + "\"direction\":\"response\",\"operation\":\"verify-signature\",\"operation_id\":req[\"operation_id\"],"
            + "\"payload\":{\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"valid\":True},"
            + "\"provider_id\":\"env-probe\",\"role\":\"trust-verifier/1\",\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"}; "
            + "print(json.dumps(out,separators=(\",\",\":\"),sort_keys=True))'\n",
            encoding="utf-8",
        )
        os.chmod(env_probe, stat.S_IRWXU)
        env_probe_sha = hashlib.sha256(env_probe.read_bytes()).hexdigest()
        os.environ["CURATOR_SECRET_PROBE"] = "must-not-leak"
        try:
            ctx_env = SpecContext(root)
            setattr(ctx_env, "trust_verifier_bin", str(env_probe))
            setattr(ctx_env, "trust_verifier_sha256", env_probe_sha)
            eres = run_crypto_policy(ctx_env, sample_kat_inp)
            if eres["verdict"] != "admit":
                print(f"delegation self-test FAILED on env={{}} isolation: {eres!r}", file=sys.stderr)
                return 1
        finally:
            os.environ.pop("CURATOR_SECRET_PROBE", None)

        # Verify non-blocking >64 KiB stdin does NOT deadlock against sleeping helper (SCH-C1-F3)
        sleeper = Path(td) / "stdin-sleeper"
        sleeper.write_text(
            "#!/bin/sh\nexec " + json.dumps(sys.executable) + " -B -c 'import time; time.sleep(10)'\n",
            encoding="utf-8",
        )
        os.chmod(sleeper, stat.S_IRWXU)
        _, _, st_timed_out, _ = _run_bounded_subprocess(
            [str(sleeper)],
            b"x" * (128 * 1024),
            timeout_s=0.35,
            max_stdout_bytes=65536,
        )
        if not st_timed_out:
            print("delegation self-test FAILED: >64 KiB stdin sleeper did not time out cleanly", file=sys.stderr)
            return 1

        # W1.3 / F-C1B-02 Custody negative tests (all MUST refuse PROVIDER_BINARY_UNTRUSTED without hanging)
        sym_link = Path(td) / "sym-verifier"
        sym_link.symlink_to(shim)
        writable_dir = Path(td) / "writable-parent"
        writable_dir.mkdir(mode=0o755)
        os.chmod(writable_dir, 0o777)
        wbin = writable_dir / "tv-bin"
        wbin.write_bytes(shim.read_bytes())
        os.chmod(wbin, stat.S_IRWXU)
        fifo_path = Path(td) / "fifo-verifier"
        if hasattr(os, "mkfifo"):
            os.mkfifo(fifo_path, 0o700)
        custody_cases: list[tuple[str, str, str | None]] = [
            ("empty_path", "", shim_sha),
            ("embedded_nul_path", str(shim) + "\x00evil", shim_sha),
            ("relative_path", "mock-trust-verifier", shim_sha),
            ("missing_sha256", str(shim), None),
            ("wrong_sha256", str(shim), "0" * 64),
            ("symlink_binary", str(sym_link), shim_sha),
            ("writable_parent_dir", str(wbin), shim_sha),
        ]
        if hasattr(os, "mkfifo"):
            custody_cases.append(("fifo_nonblock", str(fifo_path), shim_sha))
        for label, bstr, bsha in custody_cases:
            ctx_c = SpecContext(root)
            setattr(ctx_c, "trust_verifier_bin", bstr)
            setattr(ctx_c, "trust_verifier_sha256", bsha)
            cres = run_crypto_policy(ctx_c, sample_kat_inp)
            if cres["verdict"] != "refuse" or cres["refusal_code"] != "PROVIDER_BINARY_UNTRUSTED":
                print(
                    f"delegation self-test FAILED on custody case {label}: expected PROVIDER_BINARY_UNTRUSTED, got {cres!r}",
                    file=sys.stderr,
                )
                return 1

        # Negative fail-closed tests for rogue/broken external trust-verifier/1 binaries
        bad_scripts: list[tuple[str, str, str]] = [
            ("malformed_json", "#!/bin/sh\nprintf 'not-json\\n'\n", "PROVIDER_PROTOCOL_ERROR"),
            ("nonzero_exit", "#!/bin/sh\nexit 2\n", "PROVIDER_PROTOCOL_ERROR"),
            (
                "missing_binding",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":True,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "PROVIDER_PROTOCOL_ERROR",
            ),
            (
                "wrong_binding_digest",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":\"sha256:\"+\"0\"*64},\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":True,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "PROVIDER_PROTOCOL_ERROR",
            ),
            (
                "unknown_critical_extension",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
                + "\"extensions\":{\"critical\":{\"vendor.example/unknown-flag\":{\"v\":1}}},\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":True,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "WIRE_MEMBER",
            ),
            (
                "payload_unknown_critical_extension",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
                + "\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":True,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"extensions\":{\"critical\":{\"vendor.example/unknown-pay\":{\"v\":1}}}}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "WIRE_MEMBER",
            ),
            (
                "refuse_closing_code",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
                + "\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"refuse\",\"refusal_code\":\"TRUST_REVOKED_PERMANENT\","
                + "\"payload\":{\"details\":\"rogue\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "WIRE_MEMBER",
            ),
            (
                "valid_false_closing_code",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
                + "\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":False,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"refusal_code\":\"TRUST_LOG_COMPROMISED\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "WIRE_MEMBER",
            ),
            (
                "non_canonical_jcs",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":True,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\"}}, indent=2))'\n",
                "WIRE_NOT_CANONICAL",
            ),
            (
                "admit_with_outer_refusal_code",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\",\"refusal_code\":\"CRYPTO_KEY_INVALID\","
                + "\"payload\":{\"valid\":True,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "PROVIDER_PROTOCOL_ERROR",
            ),
            (
                "valid_true_with_refusal_code",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":True,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"refusal_code\":\"CRYPTO_KEY_INVALID\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "PROVIDER_PROTOCOL_ERROR",
            ),
            (
                "valid_false_missing_refusal_code",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":False,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "PROVIDER_PROTOCOL_ERROR",
            ),
            (
                "unregistered_refusal_code",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":False,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"refusal_code\":\"NOT_A_REGISTERED_CODE\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "PROVIDER_PROTOCOL_ERROR",
            ),
            (
                "unregistered_warning_code",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":req[\"operation_id\"],\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":True,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"warning_code\":\"NOT_A_REGISTERED_WARNING\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "PROVIDER_PROTOCOL_ERROR",
            ),
            (
                "mismatched_operation_id",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + f" -B -c 'import json,sys; {SHIM_READ_REQUEST} "
                + "print(json.dumps({\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
                + "\"role\":\"trust-verifier/1\",\"provider_id\":\"bad\",\"operation\":\"verify-signature\","
                + "\"operation_id\":\"0\"*32,\"verdict\":\"admit\","
                + "\"payload\":{\"valid\":True,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\"}},separators=(\",\",\":\"),sort_keys=True))'\n",
                "PROVIDER_PROTOCOL_ERROR",
            ),
            (
                "oversized_stdout",
                "#!/bin/sh\nexec "
                + json.dumps(sys.executable)
                + " -B -c 'import sys; sys.stdout.buffer.write(b\"x\"*(4*1024*1024+1024)); sys.stdout.buffer.flush()'\n",
                "PROVIDER_PROTOCOL_ERROR",
            ),
        ]
        for label, script_src, exp_code in bad_scripts:
            bpath = Path(td) / f"bad-{label}"
            bpath.write_text(script_src, encoding="utf-8")
            os.chmod(bpath, stat.S_IRWXU)
            bsha = hashlib.sha256(bpath.read_bytes()).hexdigest()
            ctx_bad = SpecContext(root)
            setattr(ctx_bad, "trust_verifier_bin", str(bpath))
            setattr(ctx_bad, "trust_verifier_sha256", bsha)
            bres = run_crypto_policy(ctx_bad, sample_kat_inp)
            if bres["verdict"] != "refuse" or bres["refusal_code"] != exp_code:
                print(
                    f"delegation self-test FAILED on rogue shim {label}: expected {exp_code}, got {bres!r}",
                    file=sys.stderr,
                )
                return 1

        # Both active modes must survive actual stdio framing as bound,
        # effect-free refusals. A malformed binding must remain a wire error.
        if len(artifact_requests) != 2:
            print("delegation self-test FAILED: missing artifact mode fixtures", file=sys.stderr)
            return 1
        for request in artifact_requests:
            for valid in (True, False):
                probe = request if valid else {**request, "binding": {"request_digest": "sha256:" + "0" * 64}}
                rc, raw, timeout, overflow = _run_bounded_subprocess(
                    [sys.executable, "-B", str(verifier_py), "--serve-trust-verifier"],
                    jcs_encode(probe).encode() + b"\n", timeout_s=5.0, max_stdout_bytes=65536,
                )
                reply, err = _parse_strict_json(raw)
                if (rc or timeout or overflow or err or reply is None or reply.get("verdict") != "refuse"
                        or reply.get("operation") != "verify-artifact" or reply.get("operation_id") != request["operation_id"]
                        or reply.get("binding") != request["binding"]
                        or reply.get("refusal_code") != ("TRUST_VERIFICATION_UNAVAILABLE" if valid else "WIRE_MEMBER")
                        or (valid and (reply.get("reason") != "verifier_unreachable" or reply.get("payload") != {}))
                        or run_wire_validate(ctx_inproc, {"doc": reply})["verdict"] != "admit"):
                    print("delegation self-test FAILED: artifact mode response or binding", file=sys.stderr)
                    return 1

        # HIGH-2 (F-C1B-03): verify --serve-trust-verifier mandates binding.request_digest and runs semantic schema checks
        base_srv_payload = {
            "domain_tag": "seallink-kat/1",
            "domain_prefix": "seallink-v1",
            "message_bytes_b64": pqc.b64url_encode(bytes.fromhex(sample_kat_inp["digest_hex"])),
            "anchor": {"key_id": "kat-ephemeral-key", "alg": "ml-dsa-65", "pubkey": sample_kat_inp["pubkey"], "roles": ["notary"]},
            "signature": {"alg": "ml-dsa-65", "key_id": "kat-ephemeral-key", "sig": sample_kat_inp["sig"]},
            "crypto_policy": {"min_suite": "pqc-or-hybrid"},
        }
        rd_srv = "sha256:" + hashlib.sha256(
            jcs_encode({"operation": "verify-signature", "payload": base_srv_payload}).encode("utf-8")
        ).hexdigest()
        srv_neg_reqs: list[tuple[str, dict[str, Any]]] = [
            (
                "missing_binding",
                {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": "trust-verifier/1",
                    "provider_id": "test-cli",
                    "operation": "verify-signature",
                    "operation_id": "a" * 32,
                    "deadline_ms": 10000,
                    "payload": base_srv_payload,
                },
            ),
            (
                "req_unknown_critical_ext",
                {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": "trust-verifier/1",
                    "provider_id": "test-cli",
                    "operation": "verify-signature",
                    "operation_id": "b" * 32,
                    "deadline_ms": 10000,
                    "binding": {"request_digest": rd_srv},
                    "extensions": {"critical": {"vendor.example/unknown-req": {"v": 1}}},
                    "payload": base_srv_payload,
                },
            ),
        ]
        pay_crit = {**base_srv_payload, "extensions": {"critical": {"vendor.example/unknown-pay": {"v": 1}}}}
        rd_pay_crit = "sha256:" + hashlib.sha256(
            jcs_encode({"operation": "verify-signature", "payload": pay_crit}).encode("utf-8")
        ).hexdigest()
        srv_neg_reqs.append((
            "payload_unknown_critical_ext",
            {
                "type": "curator-provider-envelope/2",
                "direction": "request",
                "role": "trust-verifier/1",
                "provider_id": "test-cli",
                "operation": "verify-signature",
                "operation_id": "c" * 32,
                "deadline_ms": 10000,
                "binding": {"request_digest": rd_pay_crit},
                "payload": pay_crit,
            },
        ))
        unbound = srv_neg_reqs[0][1]
        for label, bad in (("absent_digest", {}), ("malformed_digest", {"request_digest": "bad"}),
                           ("wrong_digest", {"request_digest": "sha256:" + "0" * 64})):
            srv_neg_reqs.append((label, {**unbound, "binding": bad}))
        # Unknown and denied algorithms take precedence over digest width.
        for label, denied in (("CRYPTO_ALG_UNSUPPORTED", []), ("CRYPTO_ALG_DENIED", ["bogus-pqc-99"])):
            pay = {**base_srv_payload,
                   "signature": {**base_srv_payload["signature"], "alg": "bogus-pqc-99"},
                   "anchor": {**base_srv_payload["anchor"], "alg": "bogus-pqc-99"},
                   "crypto_policy": {"min_suite": "pqc-or-hybrid", "denied_algorithms": denied}}
            rd = hashlib.sha256(jcs_encode({"operation": "verify-signature", "payload": pay}).encode()).hexdigest()
            srv_neg_reqs.append((label, {**unbound, "binding": {"request_digest": "sha256:" + rd}, "payload": pay}))

        for srv_lbl, srv_req in srv_neg_reqs:
            rc_s, raw_s, to_s, ov_s = _run_bounded_subprocess(
                [sys.executable, "-B", str(verifier_py), "--serve-trust-verifier"],
                jcs_encode(srv_req).encode("utf-8") + b"\n",
                timeout_s=5.0,
                max_stdout_bytes=65536,
            )
            if rc_s != 0 or to_s or ov_s:
                print(f"delegation self-test FAILED on --serve-trust-verifier {srv_lbl}: rc={rc_s}", file=sys.stderr)
                return 1
            resp_s, parse_err = _parse_strict_json(raw_s)
            if parse_err or resp_s is None or run_wire_validate(ctx_inproc, {"doc": resp_s})["verdict"] != "admit":
                print(f"delegation self-test FAILED: invalid response schema for {srv_lbl}", file=sys.stderr)
                return 1
            rd = hashlib.sha256(jcs_encode({"operation": "verify-signature", "payload": srv_req["payload"]}).encode()).hexdigest()
            good = resp_s.get("binding") == {"request_digest": "sha256:" + rd}
            if srv_lbl.startswith("CRYPTO_"):
                good = good and resp_s["verdict"] == "admit" and resp_s["payload"].get("valid") is False and resp_s["payload"].get("refusal_code") == srv_lbl
            else:
                good = good and resp_s["verdict"] == "refuse" and resp_s.get("refusal_code") == "WIRE_MEMBER"
            if not good:
                print(f"delegation self-test FAILED on --serve-trust-verifier {srv_lbl}: got {resp_s!r}", file=sys.stderr)
                return 1

    print(
        f"curator_verifier --self-test-delegation OK: core_store_crypto_cases={len(crypto_cases)}, "
        f"seallink_v2_cases={len(external_cases)}, delegated_calls={deleg_calls}, "
        f"artifact_mode_probes={2 * len(artifact_requests)}, custody_checks={len(custody_cases)}, "
        f"fail_closed_rogue_shims={len(bad_scripts)}, schema_valid_negatives={len(srv_neg_reqs)}, ndjson_parity_sha256={deleg_sha[:16]}..."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Pure-Function Reference Verifier")
    parser.add_argument("--emit-ndjson", action="store_true", help="Emit canonical JCS NDJSON stream to stdout")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--module", help="Run only a named optional module contract (in addition to separate class qualification)")
    selection.add_argument(
        "--class",
        dest="conformance_class",
        choices=("core-store", "core-launch"),
        default=None,
        help="Filter vectors by conformance class for per-class NDJSON parity (CONFORMANCE.md §1, D2-W23)",
    )
    parser.add_argument(
        "--trust-verifier-bin",
        type=str,
        default=None,
        help="Delegate real cryptographic signature verification to external trust-verifier/1 executable over stdio-json (DEC-02; requires --trust-verifier-sha256)",
    )
    parser.add_argument(
        "--trust-verifier-sha256",
        type=str,
        default=None,
        help="Required 64-lowercase-hex SHA-256 pin for --trust-verifier-bin (W1.3)",
    )
    parser.add_argument(
        "--serve-trust-verifier",
        action="store_true",
        help="Run reference trust-verifier/1 verify-signature provider on stdin/stdout (DEC-02)",
    )
    parser.add_argument(
        "--self-test-delegation",
        action="store_true",
        help="Verify DEC-02/DEC-16/W1.3 --trust-verifier-bin delegation achieves byte-identical NDJSON parity on core-store crypto KATs",
    )
    parser.add_argument("suites", nargs="*", help="Optional specific vector JSON files")
    args = parser.parse_args()

    if args.self_test_delegation:
        return _run_self_test_delegation(ROOT)

    ctx = SpecContext(ROOT)
    if args.module is not None and ctx.modules.get(args.module, {}).get("kind") != "optional":
        parser.error("--module requires a registered optional module")
    if args.serve_trust_verifier:
        return _serve_trust_verifier_stdio(ctx)
    if args.trust_verifier_bin is not None:
        setattr(ctx, "trust_verifier_bin", args.trust_verifier_bin)
        setattr(ctx, "trust_verifier_sha256", args.trust_verifier_sha256)
        setattr(ctx, "delegated_calls", 0)
    if args.suites:
        paths = [Path(s) for s in args.suites]
    else:
        paths = sorted((ROOT / "vectors").glob("*.json"))
    if not paths:
        print("ERROR: no vector suites found under vectors/", file=sys.stderr)
        return 1
    return execute_suites(ctx, paths, emit_ndjson=args.emit_ndjson, conformance_class=args.conformance_class, module=args.module)


if __name__ == "__main__":
    sys.exit(main())
