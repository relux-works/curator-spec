#!/usr/bin/env python3
"""Curator Specification v2 Linter, Schema Auditor & Traceability Graph Builder.

Zero external hard dependencies (Python 3.12 stdlib); runs Draft 2020-12
meta-schema validation automatically whenever `jsonschema` is installed.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import socket
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent

RULE_DECL_RE = re.compile(
    r"`((?:CR|PR)-[A-Z0-9]{2,6}-[0-9]{3,4}[A-Z]?)`[^\n`]*?`(decided|open|deferred|TBD|tbd)`"
)
OPEN_Q_ROW_RE = re.compile(
    r"^\|\s*`?(OQ-[0-9]{3,4})`?\s*\|\s*`?((?:CR|PR)-[A-Z0-9]{2,6}-[0-9]{3,4}[A-Z]?)`?\s*\|\s*([^|]+)\|\s*`?(open|deferred|TBD|tbd)`?\s*\|",
    re.MULTILINE,
)
REASON_TOKEN_RE = re.compile(r"^[a-z0-9_]+\Z")
OBJ_TYPE_RE = re.compile(r"`((?:curator-[a-z0-9-]+/2|seallink-[a-z0-9-]+/1))(?:#[^`]+)?`")
HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
DRAFT_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-draft\.[0-9]+\Z")
RC_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.[1-9][0-9]*\Z")
FINAL_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
SEALLINK_PIN_VERSION_RE = re.compile(
    r"^([1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(?:(draft)\.([1-9][0-9]*)|(rc)\.([1-9][0-9]*)))?\Z"
)
SEMVER_STRICT_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
MIN_SEALLINK_VERSION = "1.0.0-draft.26"
MIN_SEALLINK_TUPLE = (1, 0, 0, 0, 26)
RESERVED_NON_DRAFT_TLDS = ("example", "test", "invalid", "localhost", "local", "internal", "localdomain", "arpa")
RESERVED_RFC2606_DOMAINS = (
    "example.com",
    "example.net",
    "example.org",
    "home.arpa",
    "localhost.localdomain",
)
ASCII_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
ASCII_ALPHA_TLD_RE = re.compile(r"^[a-z]{2,63}\Z")
BASE_URL_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._-]+)*\Z")
STALE_TOKENS = (
    "trust/trust.lock",
    ".agents/.curator.lock",
    "project-scope-<project_id>.lock",
    "equivocation_detected",
    "1.0.0-draft.23",
    "p384+ml-dsa-87",
    "bip340+ml-dsa-65",
    "projects/<project_id>/ownership.json",
)
MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
LOCAL_PATH_RE = re.compile(r"(/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+)")
NON_RE2_RE = re.compile(r"\(\?[=!<]|\\[1-9]")
FORBIDDEN_AMENDMENT_GLOBS = ("*-amendments.md", "*-proposal.md", "rc*-carriers.md")

EXPECTED_REGISTRIES = (
    "artifact-schemes.json",
    "capabilities.json",
    "credential-channels.json",
    "crypto-algorithms.json",
    "env-allowlist.json",
    "ignorable-os-files.json",
    "knobs.json",
    "limits.json",
    "modules.json",
    "object-types.json",
    "provider-roles.json",
    "refusal-codes.json",
    "resource-kinds.json",
    "scopes.json",
    "toolchain-floors.json",
    "trust-tiers.json",
)


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _h_tag_lint(tag: str, data: bytes) -> bytes:
    """Zero-dependency SealLink/Curator BIP-340-style tagged SHA-256 helper for Gate 4 (T-1)."""
    th = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(th + th + data).digest()


def _jcs_encode_lint(obj: Any, *, allow_lf: bool = False) -> str:
    """Zero-dependency Restricted RFC 8785 JCS serializer for Gate 4 (T-1)."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        if obj < 0 or obj > 9007199254740991:
            raise ValueError("WIRE_NUMBER")
        return str(obj)
    if isinstance(obj, float):
        raise ValueError("WIRE_NUMBER")
    if isinstance(obj, str):
        for ch in obj:
            cp = ord(ch)
            if (cp < 0x20 and not (allow_lf and cp == 0x0A)) or cp == 0x7F or (0x80 <= cp <= 0x9F) or (0xD800 <= cp <= 0xDFFF):
                raise ValueError("WIRE_STRING")
        return json.dumps(obj, ensure_ascii=False, allow_nan=False)
    if isinstance(obj, list):
        return "[" + ",".join(_jcs_encode_lint(x, allow_lf=allow_lf) for x in obj) + "]"
    if isinstance(obj, dict):
        items: list[str] = []
        for k in sorted(obj.keys()):
            if not isinstance(k, str) or not k.isascii():
                raise ValueError("WIRE_STRING")
            items.append(
                json.dumps(k, ensure_ascii=False, allow_nan=False)
                + ":"
                + _jcs_encode_lint(obj[k], allow_lf=allow_lf)
            )
        return "{" + ",".join(items) + "}"
    raise ValueError("WIRE_MEMBER")


def compute_normative_tree_sha256(cfg: dict[str, Any]) -> str:
    excluded = {p.rstrip("/") for p in cfg.get("excluded_non_normative", [])}
    files: list[Path] = []
    for entry in cfg.get("normative_trees", []):
        target = ROOT / entry
        if not target.exists():
            continue
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*")):
                if not child.is_file():
                    continue
                rel = child.relative_to(ROOT).as_posix()
                if any(rel == ex or rel.startswith(ex + "/") for ex in excluded):
                    continue
                files.append(child)
    h = hashlib.sha256()
    for f in sorted(set(files), key=lambda p: p.relative_to(ROOT).as_posix()):
        rel = f.relative_to(ROOT).as_posix()
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(sha256_bytes(f.read_bytes()).encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def set_base_url(new_url: str) -> int:
    clean = new_url.rstrip("/") if isinstance(new_url, str) else ""
    url_err = _is_forbidden_non_draft_base_url(clean)
    if url_err is not None:
        print(f"ERROR: invalid spec_base_url ({url_err})", file=sys.stderr)
        return 2
    cfg_path = ROOT / "spec-config.json"
    cfg = load_json(cfg_path)
    old_url = cfg["spec_base_url"].rstrip("/")
    cfg["spec_base_url"] = clean
    cfg["domain_status"] = "finalized"
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    updated = 0
    schemas_dir = ROOT / "schemas"
    if schemas_dir.is_dir():
        for sp in sorted(schemas_dir.glob("*.schema.json")):
            data = load_json(sp)
            expected_id = f"{clean}/schemas/{sp.name}"
            if data.get("$id") != expected_id:
                data["$id"] = expected_id
                sp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
                updated += 1
    print(f"Updated spec_base_url: {old_url} -> {clean} ({updated} schema files updated)")
    return 0


def check_wire_string_hygiene(node: Any, path_str: str, errors: list[str]) -> None:
    """Enforce SPEC-01 WIRE_STRING hygiene (no C0/C1/DEL/noncharacters) across registry & data JSON."""
    if isinstance(node, str):
        for ch in node:
            cp = ord(ch)
            if (cp < 0x20 and cp != 0x0A) or cp == 0x7F or (0x80 <= cp <= 0x9F) or (0xFDD0 <= cp <= 0xFDEF) or (cp & 0xFFFF) in (0xFFFE, 0xFFFF) or cp in (0x2028, 0x2029):
                errors.append(f"{path_str}: forbidden control/noncharacter U+{cp:04X} in registry/data string")
                break
    elif isinstance(node, dict):
        for k, v in node.items():
            if not k.isascii():
                errors.append(f"{path_str}.{k!r}: non-ASCII key")
            check_wire_string_hygiene(v, f"{path_str}.{k}", errors)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            check_wire_string_hygiene(item, f"{path_str}[{i}]", errors)


def check_schema_rules(node: Any, path_str: str, errors: list[str]) -> None:
    """Enforce closed objects, ASCII property keys, and RE2-safe regex patterns."""
    if isinstance(node, dict):
        if node.get("type") == "object":
            ap = node.get("additionalProperties", True)
            if ap is not False:
                if not (isinstance(ap, dict) and isinstance(node.get("maxProperties"), int)):
                    errors.append(
                        f"{path_str}: object schema MUST set additionalProperties: false "
                        "(or bounded typed map with maxProperties)"
                    )
            else:
                # Guard against Draft 2020-12 additionalProperties:false + oneOf/anyOf properties trap!
                parent_props = set(node.get("properties", {}).keys()) if isinstance(node.get("properties"), dict) else set()
                for comb in ("oneOf", "anyOf"):
                    if isinstance(node.get(comb), list):
                        for idx, branch in enumerate(node[comb]):
                            if isinstance(branch, dict):
                                bprops = set(branch.get("properties", {}).keys()) if isinstance(branch.get("properties"), dict) else set()
                                breqs = set(branch.get("required", [])) if isinstance(branch.get("required"), list) else set()
                                missing = (bprops | breqs) - parent_props
                                if missing:
                                    errors.append(
                                        f"{path_str}.{comb}[{idx}]: properties/required {sorted(missing)!r} missing from parent properties "
                                        "(Draft 2020-12 additionalProperties:false rejects keys declared only inside oneOf/anyOf)"
                                    )
        if "pattern" in node and isinstance(node["pattern"], str):
            pat = node["pattern"]
            if NON_RE2_RE.search(pat):
                errors.append(
                    f"{path_str}.pattern: non-RE2 regex construct (lookaround/backref) forbidden: {pat!r}"
                )
        if "patternProperties" in node and isinstance(node["patternProperties"], dict):
            for pat in node["patternProperties"]:
                if NON_RE2_RE.search(pat):
                    errors.append(
                        f"{path_str}.patternProperties: non-RE2 regex forbidden: {pat!r}"
                    )
        if "properties" in node and isinstance(node["properties"], dict):
            for prop in node["properties"]:
                if not prop.isascii():
                    errors.append(
                        f"{path_str}.properties.{prop!r}: member key MUST be pure ASCII for JCS portability"
                    )
        for k, v in node.items():
            check_schema_rules(v, f"{path_str}.{k}", errors)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            check_schema_rules(item, f"{path_str}[{i}]", errors)


def _parse_semver_strict(ver: Any) -> tuple[tuple[int, int, int], tuple[str, ...]] | None:
    """Parse strict SemVer 2.0.0 version into ((major, minor, patch), prerelease_identifiers)."""
    if not isinstance(ver, str):
        return None
    m = SEMVER_STRICT_RE.match(ver)
    if not m:
        return None
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre_raw = m.group(4)
    if pre_raw is None:
        return core, ()
    parts = tuple(pre_raw.split("."))
    for p in parts:
        if not p:
            return None
        if p.isdigit() and len(p) > 1 and p.startswith("0"):
            return None
    return core, parts


def _compare_semver_strict(a: Any, b: Any) -> int | None:
    """Compare two strict SemVer 2.0.0 §11 strings. Returns -1, 0, +1, or None if invalid."""
    pa = _parse_semver_strict(a)
    pb = _parse_semver_strict(b)
    if pa is None or pb is None:
        return None
    if pa[0] != pb[0]:
        return -1 if pa[0] < pb[0] else 1
    pre_a, pre_b = pa[1], pb[1]
    if not pre_a and not pre_b:
        return 0
    if not pre_a:
        return 1
    if not pre_b:
        return -1
    for ia, ib in zip(pre_a, pre_b):
        if ia == ib:
            continue
        a_num = ia.isdigit()
        b_num = ib.isdigit()
        if a_num and b_num:
            return -1 if int(ia) < int(ib) else 1
        if a_num != b_num:
            return -1 if a_num else 1
        return -1 if ia < ib else 1
    if len(pre_a) != len(pre_b):
        return -1 if len(pre_a) < len(pre_b) else 1
    return 0


def _parse_seallink_pin_version(ver: Any) -> tuple[int, int, int, int, int] | None:
    """Strictly parse seallink_pin.version into numeric (major, minor, patch, stage_rank, stage_num) (W1.5).

    Stage rank: draft=0, rc=1, final=2. Rejects suffixes/malformed variants like
    '1.0.0-draft.25a', '1.0.0-draft25', '1.0.0-draft.25-rc1', '1.0.0-draft.01a'.
    """
    if not isinstance(ver, str) or len(ver) > 64:
        return None
    m = SEALLINK_PIN_VERSION_RE.match(ver)
    if not m:
        return None
    maj, mn, pat = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if m.group(4) == "draft":
        return (maj, mn, pat, 0, int(m.group(5)))
    if m.group(6) == "rc":
        return (maj, mn, pat, 1, int(m.group(7)))
    return (maj, mn, pat, 2, 0)


def _is_forbidden_non_draft_base_url(base_url: Any) -> str | None:
    """Return error reason if spec_base_url is invalid for a non-draft (rc/final) release or --set-base-url (W1.5)."""
    if not isinstance(base_url, str) or not base_url:
        return "empty or non-string spec_base_url"
    if not base_url.isascii() or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in base_url):
        return f"spec_base_url must be pure printable ASCII ({base_url!r})"
    if "?" in base_url or "#" in base_url:
        return f"spec_base_url forbids query or fragment ({base_url!r})"
    parts = urlsplit(base_url)
    if parts.scheme != "https":
        return f"spec_base_url must use https:// (got scheme={parts.scheme!r})"
    if not parts.netloc or "@" in parts.netloc:
        return f"spec_base_url has missing host or forbidden userinfo ({base_url!r})"
    if ":" in parts.netloc or "[" in parts.netloc or "]" in parts.netloc:
        return f"spec_base_url forbids explicit port or IPv6 literal ({base_url!r})"
    raw_host = parts.netloc
    if raw_host.endswith("."):
        return f"spec_base_url forbids trailing dot in host ({raw_host!r})"
    host = raw_host.lower()
    if len(host) > 253:
        return f"spec_base_url host exceeds 253 chars ({host!r})"
    try:
        ipaddress.ip_address(host)
        return f"spec_base_url forbids IP literal host ({host!r})"
    except ValueError:
        pass
    try:
        socket.inet_aton(host)
        return f"spec_base_url forbids shorthand/octal/hex IPv4 literal host ({host!r})"
    except OSError:
        pass
    labels = host.split(".")
    if len(labels) < 2:
        return f"spec_base_url requires a fully-qualified public domain ({host!r})"
    if any(not ASCII_DNS_LABEL_RE.match(lbl) for lbl in labels):
        return f"spec_base_url contains invalid DNS label ({host!r})"
    if not ASCII_ALPHA_TLD_RE.match(labels[-1]):
        return f"spec_base_url requires a pure-alphabetic ASCII public TLD ({host!r})"
    if labels[-1] in RESERVED_NON_DRAFT_TLDS:
        return f"spec_base_url forbids reserved/private TLD ({host!r})"
    if host in RESERVED_RFC2606_DOMAINS or any(host.endswith("." + d) for d in RESERVED_RFC2606_DOMAINS):
        return f"spec_base_url forbids reserved domain ({host!r})"
    norm_path = parts.path.rstrip("/")
    if norm_path and (not BASE_URL_PATH_RE.match(norm_path) or "/.." in norm_path or "/." in norm_path):
        return f"spec_base_url contains unsafe path ({parts.path!r})"
    return None


def load_normative_rules(root: Path = ROOT) -> dict[str, dict[str, str]]:
    """Collect all CR-*/PR-* normative rules and their states across ALL spec/SPEC-*.md (incl. SPEC-10+), profiles/PROFILE-*.md, and OPEN-QUESTIONS.md (W1.5)."""
    rules: dict[str, dict[str, str]] = {}
    mds: list[Path] = []
    if (root / "spec").is_dir():
        mds.extend(sorted((root / "spec").glob("SPEC-*.md")))
    if (root / "profiles").is_dir():
        mds.extend(sorted((root / "profiles").glob("PROFILE-*.md")))
    for md in mds:
        rel = md.relative_to(root).as_posix()
        text = md.read_text(encoding="utf-8")
        for m in RULE_DECL_RE.finditer(text):
            rid, raw_state = m.group(1), m.group(2)
            state = raw_state.lower()
            if rid not in rules:
                rules[rid] = {"doc": rel, "state": state}
            elif state != "decided":
                # Escalate duplicate decided-then-open/deferred/TBD declarations (never hide behind first-wins!)
                rules[rid]["state"] = state
                rules[rid]["duplicate_conflict"] = "true"
                if rel.startswith("spec/SPEC-"):
                    rules[rid]["doc"] = rel
    oq_path = root / "OPEN-QUESTIONS.md"
    if oq_path.is_file():
        oq_text = oq_path.read_text(encoding="utf-8")
        for m in OPEN_Q_ROW_RE.finditer(oq_text):
            rid = m.group(2)
            scope = m.group(3)
            state = m.group(4).lower()
            is_core = rid.startswith("CR-") or ("core" in scope.lower())
            if is_core:
                if rid not in rules:
                    rules[rid] = {"doc": "OPEN-QUESTIONS.md", "state": state}
                elif state != "decided":
                    rules[rid]["state"] = state
    return rules


def validate_release_config(
    cfg: dict[str, Any],
    rules: dict[str, dict[str, str]] | None = None,
) -> list[str]:
    """Enforce DEC-01/DEC-12/W1.5 version<->status parity and non-draft RC.1/final release gates."""
    errs: list[str] = []
    version = cfg.get("version")
    spec_status = cfg.get("status")
    base_url = cfg.get("spec_base_url", "")
    domain_status = cfg.get("domain_status", "")
    seallink_pin = cfg.get("seallink_pin", {})
    if not isinstance(seallink_pin, dict) or not seallink_pin.get("version"):
        errs.append("spec-config.json: missing seallink_pin.version")
        seallink_pin = {}

    sl_ver = seallink_pin.get("version")
    sl_parsed = _parse_seallink_pin_version(sl_ver)
    if sl_ver is not None and (sl_parsed is None or sl_parsed < MIN_SEALLINK_TUPLE):
        errs.append(
            f"spec-config.json: seallink_pin.version={sl_ver!r} MUST match strict SealLink version >= {MIN_SEALLINK_VERSION!r} (DEC-12, W1.5)"
        )

    is_draft_ver = isinstance(version, str) and bool(DRAFT_VERSION_RE.match(version))
    is_rc_ver = isinstance(version, str) and bool(RC_VERSION_RE.match(version))
    is_final_ver = isinstance(version, str) and bool(FINAL_VERSION_RE.match(version))
    if is_draft_ver and spec_status != "draft":
        errs.append(
            f"spec-config.json: draft version {version!r} MUST have status='draft' (got {spec_status!r}) (DEC-01)"
        )
    if not is_draft_ver and spec_status == "draft":
        errs.append(
            f"spec-config.json: non-draft version {version!r} MUST NOT have status='draft' (DEC-01)"
        )

    sl_status = seallink_pin.get("status")
    sl_commit = seallink_pin.get("commit")
    is_valid_commit = (
        isinstance(sl_commit, str)
        and bool(HEX40_RE.match(sl_commit))
        and sl_commit != "0" * 40
    )

    if is_draft_ver and spec_status == "draft":
        if sl_status == "pending-upstream-draft26":
            if sl_commit is not None:
                errs.append(
                    "spec-config.json: seallink_pin.commit must be null when status is 'pending-upstream-draft26'"
                )
        elif sl_status == "pinned":
            if not is_valid_commit:
                errs.append(
                    "spec-config.json: seallink_pin.commit must be a non-zero 40-hex SHA when status is 'pinned' (DEC-01)"
                )
        else:
            errs.append(
                f"spec-config.json: seallink_pin.status must be 'pending-upstream-draft26' or 'pinned' during draft (got {sl_status!r})"
            )
    else:
        # Non-draft version or status (rc* / final): hard-fail all draft placeholders, bad URLs, old SealLink pins & open Core rules!
        if spec_status not in ("rc", "final"):
            errs.append(
                f"spec-config.json: non-draft release MUST have status in ('rc', 'final') (got {spec_status!r}) (DEC-01)"
            )
        elif spec_status == "rc" and not is_rc_ver:
            errs.append(
                f"spec-config.json: status='rc' requires version matching X.Y.Z-rc.N (N >= 1) (got {version!r}) (DEC-01)"
            )
        elif spec_status == "final" and not is_final_ver:
            errs.append(
                f"spec-config.json: status='final' requires bare X.Y.Z version (got {version!r}) (DEC-01)"
            )
        if sl_status != "pinned" or not is_valid_commit:
            errs.append(
                f"spec-config.json: non-draft release (version={version!r}, status={spec_status!r}) requires seallink_pin.status='pinned' with non-zero 40-hex commit (DEC-01)"
            )
        if domain_status != "finalized":
            errs.append(
                f"spec-config.json: non-draft release requires exact domain_status='finalized' (got {domain_status!r}) (DEC-01, W1.5)"
            )
        url_err = _is_forbidden_non_draft_base_url(base_url)
        if url_err is not None:
            errs.append(f"spec-config.json: non-draft release invalid spec_base_url: {url_err} (DEC-01)")
        eff_rules = load_normative_rules(ROOT) if rules is None else rules
        open_core = sorted(
            rid
            for rid, rmeta in eff_rules.items()
            if rmeta.get("state") != "decided"
            and (
                rmeta.get("doc", "").startswith("spec/SPEC-")
                or rmeta.get("doc") == "OPEN-QUESTIONS.md"
            )
        )
        if open_core:
            errs.append(
                f"spec-config.json: non-draft release forbids open/deferred/TBD Core rules (spec/SPEC-*.md, OPEN-QUESTIONS.md): {open_core!r} (DEC-01, W1.5)"
            )
    return errs


def lint(emit_graph: bool = False, check_graph: bool = False) -> int:
    errors: list[str] = []
    warnings: list[str] = []

    cfg_path = ROOT / "spec-config.json"
    if not cfg_path.is_file():
        print("ERROR: missing spec-config.json", file=sys.stderr)
        return 1
    cfg = load_json(cfg_path)
    version = cfg["version"]
    base_url = cfg["spec_base_url"].rstrip("/")
    schema_draft = cfg["schema_draft"]
    seallink_pin = cfg.get("seallink_pin", {})
    errors.extend(validate_release_config(cfg))

    # 1. Load & validate all 16 registries
    reg_dir = ROOT / "registry"
    registries: dict[str, Any] = {}
    actual_regs = sorted(p.name for p in reg_dir.glob("*.json")) if reg_dir.is_dir() else []
    for name in EXPECTED_REGISTRIES:
        if name not in actual_regs:
            errors.append(f"registry/{name}: missing required SSOT registry")
    for name in actual_regs:
        try:
            data = load_json(reg_dir / name)
        except Exception as exc:
            errors.append(f"registry/{name}: invalid JSON: {exc}")
            continue
        registries[name] = data
        check_wire_string_hygiene(data, f"registry/{name}", errors)
        raw_reg_text = (reg_dir / name).read_text(encoding="utf-8")
        for stale_tok in STALE_TOKENS:
            if stale_tok in raw_reg_text:
                errors.append(f"registry/{name}: contains stale/removed reference {stale_tok!r}")
        if name == "modules.json" and "bip340" in raw_reg_text:
            errors.append("registry/modules.json: contains stale 'bip340' reference")
        if data.get("protocol") != cfg["protocol"]:
            errors.append(f"registry/{name}: protocol mismatch ({data.get('protocol')!r})")
        if data.get("version") != version:
            errors.append(
                f"registry/{name}: version {data.get('version')!r} != spec-config {version!r}"
            )

    modules: dict[str, dict[str, Any]] = {}
    if "modules.json" in registries:
        for m in registries["modules.json"].get("modules", []):
            mid = m["id"]
            if mid in modules:
                errors.append(f"registry/modules.json: duplicate module {mid!r}")
            if not isinstance(m.get("requires"), list):
                errors.append(f"registry/modules.json: module {mid!r} MUST declare requires[]")
            modules[mid] = m
        # Verify requires[] targets exist and form an acyclic DAG (D2-E07)
        for mid, m in modules.items():
            for dep in m.get("requires", []):
                if dep not in modules or dep == mid:
                    errors.append(f"registry/modules.json: module {mid!r} invalid requires entry {dep!r}")
        visiting: set[str] = set()
        visited: set[str] = set()

        def _dfs_mod(u: str) -> None:
            if u in visited:
                return
            if u in visiting:
                errors.append(f"registry/modules.json: cyclic requires involving {u!r}")
                return
            visiting.add(u)
            for v in modules[u].get("requires", []):
                if v in modules:
                    _dfs_mod(v)
            visiting.remove(u)
            visited.add(u)

        for mid in modules:
            _dfs_mod(mid)

    refusal_codes: dict[str, dict[str, Any]] = {}
    if "refusal-codes.json" in registries:
        for c in registries["refusal-codes.json"].get("codes", []):
            code = c["code"]
            if code in refusal_codes:
                errors.append(f"registry/refusal-codes.json: duplicate code {code!r}")
            if c.get("module") not in modules:
                errors.append(
                    f"registry/refusal-codes.json: code {code!r} references unknown module {c.get('module')!r}"
                )
            if c.get("verdict") not in ("refuse", "close"):
                errors.append(
                    f"registry/refusal-codes.json: code {code!r} invalid verdict {c.get('verdict')!r}"
                )
            if c.get("recovery_class") not in ("none", "retry_safe", "reconcile_first"):
                errors.append(
                    f"registry/refusal-codes.json: code {code!r} missing/invalid recovery_class {c.get('recovery_class')!r}"
                )
            reasons = c.get("reasons")
            if not isinstance(reasons, list) or not reasons:
                errors.append(
                    f"registry/refusal-codes.json: code {code!r} MUST declare non-empty closed reasons[]"
                )
            else:
                seen_r: set[str] = set()
                for r in reasons:
                    if not isinstance(r, str) or not REASON_TOKEN_RE.match(r):
                        errors.append(
                            f"registry/refusal-codes.json: code {code!r} invalid reason token {r!r}"
                        )
                    elif r in seen_r:
                        errors.append(
                            f"registry/refusal-codes.json: code {code!r} duplicate reason {r!r}"
                        )
                    seen_r.add(r)
            refusal_codes[code] = c

    if "modules.json" in registries:
        drc = registries["modules.json"].get("disabled_refusal_code")
        if drc not in refusal_codes:
            errors.append(
                f"registry/modules.json: disabled_refusal_code {drc!r} not in refusal-codes.json"
            )

    crypto_algs: dict[str, dict[str, Any]] = {}
    pqc_sig_count = 0
    if "crypto-algorithms.json" in registries:
        valid_tiers = set(registries["crypto-algorithms.json"].get("suite_tier_order", []))
        for a in registries["crypto-algorithms.json"].get("algorithms", []):
            aid = a["id"]
            if aid in crypto_algs:
                errors.append(f"registry/crypto-algorithms.json: duplicate algorithm {aid!r}")
            if a.get("module") not in modules:
                errors.append(
                    f"registry/crypto-algorithms.json: alg {aid!r} unknown module {a.get('module')!r}"
                )
            if a.get("suite_tier") not in valid_tiers:
                errors.append(
                    f"registry/crypto-algorithms.json: alg {aid!r} invalid suite_tier {a.get('suite_tier')!r}"
                )
            if (
                a.get("family") == "signature"
                and a.get("status") == "mti_v2"
                and a.get("quantum_safe")
            ):
                pqc_sig_count += 1
            crypto_algs[aid] = a

    if "artifact-schemes.json" in registries:
        seen_schemes: set[str] = set()
        for s in registries["artifact-schemes.json"].get("schemes", []):
            sc = s["scheme"]
            if sc in seen_schemes:
                errors.append(f"registry/artifact-schemes.json: duplicate scheme {sc!r}")
            seen_schemes.add(sc)
            if s.get("hash_alg") not in crypto_algs:
                errors.append(
                    f"registry/artifact-schemes.json: scheme {sc!r} unknown hash_alg {s.get('hash_alg')!r}"
                )

    object_types: dict[str, dict[str, Any]] = {}
    internal_domains: set[str] = set()
    if "object-types.json" in registries:
        internal_domains = set(registries["object-types.json"].get("reserved_internal_domains", []))
        if "seallink-smt-key/1" in internal_domains:
            errors.append("registry/object-types.json: forbidden non-SealLink domain 'seallink-smt-key/1' (N-B4)")
        for t in registries["object-types.json"].get("types", []):
            tid = t["type"]
            if tid in object_types:
                errors.append(f"registry/object-types.json: duplicate type {tid!r}")
            if t.get("encoding") not in ("compact_jcs", "pretty_jcs", "authored"):
                errors.append(f"registry/object-types.json: type {tid!r} missing/invalid encoding {t.get('encoding')!r} (D2-B05)")
            t_mods = t.get("modules") if isinstance(t.get("modules"), list) else ([t.get("module")] if t.get("module") else [])
            if not t_mods:
                errors.append(f"registry/object-types.json: type {tid!r} missing module/modules")
            for tm in t_mods:
                if tm not in modules:
                    errors.append(
                        f"registry/object-types.json: type {tid!r} unknown module {tm!r}"
                    )
            object_types[tid] = t
        # W4.2 Gate 1 (S-11): types[] and reserved_internal_domains[] MUST be strictly disjoint
        overlap_domains = sorted(set(object_types.keys()) & internal_domains)
        if overlap_domains:
            errors.append(
                f"registry/object-types.json: S-11 overlap between types[] and reserved_internal_domains[]: {overlap_domains!r}"
            )

    provider_roles: dict[str, dict[str, Any]] = {}
    if "provider-roles.json" in registries:
        env_type = registries["provider-roles.json"].get("envelope_type")
        if env_type not in object_types:
            errors.append(
                f"registry/provider-roles.json: envelope_type {env_type!r} not in object-types.json"
            )
        ops_schema = registries["provider-roles.json"].get("ops_schema")
        if not ops_schema or not (ROOT / ops_schema).is_file():
            errors.append(f"registry/provider-roles.json: missing ops_schema file {ops_schema!r}")
        for r in registries["provider-roles.json"].get("roles", []):
            rid = r["id"]
            if rid in provider_roles:
                errors.append(f"registry/provider-roles.json: duplicate role {rid!r}")
            if r.get("module") not in modules:
                errors.append(
                    f"registry/provider-roles.json: role {rid!r} unknown module {r.get('module')!r}"
                )
            for tr in r.get("transports", []):
                if tr == "cli-json" or tr not in ("stdio-json", "uds-ndjson", "named-pipe-ndjson"):
                    errors.append(f"registry/provider-roles.json: role {rid!r} invalid transport {tr!r} (D2-S07)")
            provider_roles[rid] = r

    for reg_name, list_key, id_fn in (
        ("knobs.json", "knobs", lambda x: ".".join(x["address"])),
        ("capabilities.json", "capabilities", lambda x: x["id"]),
        ("trust-tiers.json", "tiers", lambda x: x["id"]),
        ("credential-channels.json", "channels", lambda x: x["id"]),
        ("ignorable-os-files.json", "files", lambda x: x["name"]),
        ("resource-kinds.json", "kinds", lambda x: x["id"]),
        ("toolchain-floors.json", "floors", lambda x: x["tool"]),
    ):
        if reg_name in registries:
            seen: set[str] = set()
            for item in registries[reg_name].get(list_key, []):
                key = id_fn(item)
                if key in seen:
                    errors.append(f"registry/{reg_name}: duplicate entry {key!r}")
                seen.add(key)
                if item.get("module") not in modules:
                    errors.append(
                        f"registry/{reg_name}: entry {key!r} unknown module {item.get('module')!r}"
                    )

    if "resource-kinds.json" in registries:
        valid_rc = set(registries["resource-kinds.json"].get("resume_classes", []))
        if valid_rc != {"reference", "capability", "system"}:
            errors.append(
                f"registry/resource-kinds.json: resume_classes must equal reference/capability/system (got {sorted(valid_rc)!r})"
            )
        for item in registries["resource-kinds.json"].get("kinds", []):
            rc = item.get("resume_class")
            if rc not in valid_rc:
                errors.append(
                    f"registry/resource-kinds.json: kind {item.get('id')!r} missing/invalid resume_class {rc!r}"
                )

    if "knobs.json" in registries:
        for k in registries["knobs.json"].get("knobs", []):
            if k["address"][0] == "timeouts":
                if not isinstance(k.get("min"), int) or k["min"] <= 0:
                    errors.append(
                        f"registry/knobs.json: duration knob {k['address']} MUST have min > 0 (zero never infinite)"
                    )
            if k.get("type") == "string_set":
                if k.get("empty_list_meaning") not in ("admits_nothing", "denies_nothing", "no_restriction"):
                    errors.append(
                        f"registry/knobs.json: list knob {k['address']} MUST declare empty_list_meaning (M20)"
                    )
            if k["address"] == ["crypto", "min_suite"] and "crypto-algorithms.json" in registries:
                ca_order = registries["crypto-algorithms.json"].get("suite_tier_order")
                if k.get("values") != ca_order:
                    errors.append(
                        f"registry/knobs.json crypto.min_suite values {k.get('values')!r} != crypto-algorithms.json suite_tier_order {ca_order!r}"
                    )

    if "limits.json" in registries:
        lim_vals = registries["limits.json"].get("limits", {})
        lim_meta = registries["limits.json"].get("metadata", {})
        for lk, lv in lim_vals.items():
            if not isinstance(lv, int) or lv <= 0:
                errors.append(f"registry/limits.json: limit {lk!r} must be positive integer")
            meta_entry = lim_meta.get(lk)
            if not isinstance(meta_entry, dict) or not meta_entry.get("unit") or not meta_entry.get("scope"):
                errors.append(f"registry/limits.json: limit {lk!r} missing metadata unit/scope (X12)")
            elif meta_entry.get("refusal_code") not in refusal_codes:
                errors.append(
                    f"registry/limits.json: limit {lk!r} unregistered refusal_code {meta_entry.get('refusal_code')!r}"
                )
        for mk in lim_meta:
            if mk not in lim_vals:
                errors.append(f"registry/limits.json: orphan metadata key {mk!r}")

    # 1b. Validate normative data/ baselines
    pc_path = ROOT / "data" / "protected-commands.json"
    if not pc_path.is_file():
        errors.append("data/protected-commands.json: missing normative protected-command baseline")
    else:
        try:
            pc_doc = load_json(pc_path)
            if pc_doc.get("protocol") != cfg["protocol"] or pc_doc.get("version") != version:
                errors.append("data/protected-commands.json: protocol/version mismatch with spec-config.json")
            cmds = pc_doc.get("commands", [])
            if not isinstance(cmds, list) or len(cmds) < 50:
                errors.append("data/protected-commands.json: commands[] must contain baseline protected commands")
            elif cmds != sorted(set(cmds)) or any(not isinstance(c, str) or not c.isascii() or not c for c in cmds):
                errors.append("data/protected-commands.json: commands[] must be sorted, unique, non-empty ASCII")
            win_sufs = pc_doc.get("windows_executable_suffixes", [])
            if not isinstance(win_sufs, list) or len(win_sufs) < 15 or not {".cpl", ".msi", ".scr"}.issubset(set(win_sufs)):
                errors.append("data/protected-commands.json: windows_executable_suffixes[] must declare all 15 canonical suffixes including .cpl/.msi/.scr")
        except Exception as exc:
            errors.append(f"data/protected-commands.json: invalid JSON: {exc}")

    u151_path = ROOT / "data" / "unicode-15.1-fold.json"
    if not u151_path.is_file():
        errors.append("data/unicode-15.1-fold.json: missing pinned Unicode 15.1.0 fold/assigned dataset")
    else:
        try:
            u151 = load_json(u151_path)
            if u151.get("unicode_version") != "15.1.0":
                errors.append("data/unicode-15.1-fold.json: unicode_version must be '15.1.0'")
            for req_k in (
                "assigned_ranges",
                "default_ignorable_ranges",
                "format_cf_ranges",
                "line_separator_ranges",
                "full_case_folding",
                "simple_uppercase",
                "ccc",
                "canonical_decomp",
                "canonical_comp",
                "idna_nfkc_changed_ranges",
                "combining_mark_ranges",
                "general_category_disallowed_ranges",
                "bidi_rtl_ranges",
                "bidi_ltr_ranges",
                "idna_valid_ranges",
                "idna_nv8_xv8_ranges",
                "idna_disallowed_ranges",
                "idna_mapped_ranges",
                "idna_ignored_ranges",
                "idna_deviation_ranges",
                "bidi_classes",
            ):
                if not u151.get(req_k):
                    errors.append(f"data/unicode-15.1-fold.json: missing/empty {req_k!r}")
            bc = u151.get("bidi_classes")
            if isinstance(bc, dict):
                req_bidi = ("R", "AL", "L", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM")
                missing_bidi = [cls for cls in req_bidi if not bc.get(cls)]
                if missing_bidi:
                    errors.append(
                        f"data/unicode-15.1-fold.json: bidi_classes missing/empty classes {missing_bidi!r}"
                    )
        except Exception as exc:
            errors.append(f"data/unicode-15.1-fold.json: invalid JSON: {exc}")

    asm_path = ROOT / "data" / "go-audited-vendor-asm.json"
    if not asm_path.is_file():
        errors.append("data/go-audited-vendor-asm.json: missing normative Go vendored assembly pin inventory")
    else:
        try:
            asm_doc = load_json(asm_path)
            check_wire_string_hygiene(asm_doc, "data/go-audited-vendor-asm.json", errors)
            if asm_doc.get("protocol") != cfg["protocol"] or asm_doc.get("version") != version:
                errors.append("data/go-audited-vendor-asm.json: protocol/version mismatch with spec-config.json")
            entries = asm_doc.get("entries", [])
            if not isinstance(entries, list) or not entries:
                errors.append("data/go-audited-vendor-asm.json: entries[] must be non-empty")
            dummy_hashes = {
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # sha256("")
                "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",  # sha256("foo")
                "fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9",  # sha256("bar")
                "0" * 64,
            }
            for idx, ent in enumerate(entries):
                h = ent.get("file_sha256", "")
                if not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h):
                    errors.append(f"data/go-audited-vendor-asm.json: entries[{idx}] invalid file_sha256 {h!r}")
                elif h in dummy_hashes:
                    errors.append(f"data/go-audited-vendor-asm.json: entries[{idx}] uses forbidden placeholder/dummy hash {h}")
                if not ent.get("module_path") or not ent.get("module_version") or not ent.get("rel_path"):
                    errors.append(f"data/go-audited-vendor-asm.json: entries[{idx}] missing module_path, module_version, or rel_path")
            packages = asm_doc.get("packages", [])
            if not isinstance(packages, list) or not packages:
                errors.append("data/go-audited-vendor-asm.json: packages[] whole-package tree pins must be non-empty")
            for idx, pkg in enumerate(packages):
                th = pkg.get("package_tree_sha256", "")
                if not isinstance(th, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", th):
                    errors.append(f"data/go-audited-vendor-asm.json: packages[{idx}] invalid package_tree_sha256 {th!r}")
                elif th.split(":", 1)[1] in dummy_hashes:
                    errors.append(f"data/go-audited-vendor-asm.json: packages[{idx}] uses forbidden dummy tree hash")
                if not pkg.get("module_path") or not pkg.get("module_version") or not pkg.get("package_rel_dir"):
                    errors.append(f"data/go-audited-vendor-asm.json: packages[{idx}] missing module_path/module_version/package_rel_dir")
        except Exception as exc:
            errors.append(f"data/go-audited-vendor-asm.json: invalid JSON: {exc}")

    # 2. Enforce conformance/floor.json
    floor_path = ROOT / "conformance" / "floor.json"
    if not floor_path.is_file():
        errors.append("conformance/floor.json: missing")
    else:
        floor_doc = load_json(floor_path)
        if floor_doc.get("version") != version:
            errors.append(
                f"conformance/floor.json: version {floor_doc.get('version')!r} != {version!r}"
            )
        fl = floor_doc.get("floors", {})
        core_codes = sum(1 for c in refusal_codes.values() if c.get("module") == "core")
        checks = [
            ("min_registries", len(registries)),
            ("min_crypto_pqc_algorithms", pqc_sig_count),
            ("min_provider_roles", len(provider_roles)),
            ("min_core_refusal_codes", core_codes),
        ]
        for fk, actual in checks:
            req = fl.get(fk, 0)
            if actual < req:
                errors.append(f"conformance/floor.json: {fk}={actual} below floor {req}")

    # 3. Forbid stacked amendment files in spec/ and profiles/
    for folder in (ROOT / "spec", ROOT / "profiles"):
        if folder.is_dir():
            for pat in FORBIDDEN_AMENDMENT_GLOBS:
                for bad in folder.glob(pat):
                    errors.append(
                        f"{bad.relative_to(ROOT).as_posix()}: forbidden amendment file (violates One Fact, One Home)"
                    )

    # 4. Validate closed Draft 2020-12 JSON Schemas (RE2-safe + ASCII keys)
    schemas_dir = ROOT / "schemas"
    schema_files = sorted(schemas_dir.glob("*.schema.json")) if schemas_dir.is_dir() else []
    try:
        import jsonschema  # type: ignore

        has_jsonschema = True
    except ImportError:
        has_jsonschema = False
        warnings.append("jsonschema not installed; skipping Draft202012Validator meta-check")

    schema_docs: dict[str, dict[str, Any]] = {}
    for sp in schema_files:
        rel = sp.relative_to(ROOT).as_posix()
        try:
            sdoc = load_json(sp)
        except Exception as exc:
            errors.append(f"{rel}: invalid JSON: {exc}")
            continue
        schema_docs[rel] = sdoc
        if sdoc.get("$schema") != schema_draft:
            errors.append(f"{rel}: $schema must equal {schema_draft!r}")
        expected_id = f"{base_url}/schemas/{sp.name}"
        if sdoc.get("$id") != expected_id:
            errors.append(f"{rel}: $id {sdoc.get('$id')!r} != {expected_id!r}")
        check_schema_rules(sdoc, rel, errors)
        if has_jsonschema:
            try:
                jsonschema.Draft202012Validator.check_schema(sdoc)
            except Exception as exc:
                errors.append(f"{rel}: Draft 2020-12 meta-schema error: {exc}")

    # Verify 100% of object-types.json schema files & fragment targets exist
    for tid, tmeta in object_types.items():
        sref = tmeta.get("schema", "")
        spath, frag = sref.split("#", 1) if "#" in sref else (sref, "")
        if spath not in schema_docs:
            errors.append(
                f"registry/object-types.json: type {tid!r} references missing schema file {spath!r}"
            )
        elif frag.startswith("/$defs/"):
            def_name = frag[len("/$defs/"):]
            if def_name not in schema_docs[spath].get("$defs", {}):
                errors.append(
                    f"registry/object-types.json: type {tid!r} references missing $defs/{def_name} in {spath}"
                )

    # 4b. Cross-layer SSOT parity checks (knobs <-> SystemKnobs, credential-channels <-> schemas, scopes <-> Scope)
    if "knobs.json" in registries and "schemas/curator-config-system.schema.json" in schema_docs:
        sys_knobs = schema_docs["schemas/curator-config-system.schema.json"].get("$defs", {}).get("SystemKnobs", {}).get("properties", {})
        reg_addrs: dict[tuple[str, str], dict[str, Any]] = {}
        for k in registries["knobs.json"].get("knobs", []):
            ns, key = k["address"][0], k["address"][1]
            reg_addrs[(ns, key)] = k
            ns_schema = sys_knobs.get(ns, {}).get("properties", {})
            if key not in ns_schema:
                errors.append(f"SSOT drift: knob {ns}.{key} in registry/knobs.json missing from SystemKnobs schema")
            elif k.get("type") == "enum":
                s_enum = ns_schema[key].get("enum")
                if s_enum != k.get("values"):
                    errors.append(f"SSOT drift: knob {ns}.{key} enum {s_enum!r} != knobs.json {k.get('values')!r}")
            elif k.get("type") == "integer":
                # W4.2 Gate 1 (S-10): exact integer min/max parity between knobs.json and SystemKnobs schema
                s_min = ns_schema[key].get("minimum")
                s_max = ns_schema[key].get("maximum")
                if "min" in k and s_min != k["min"]:
                    errors.append(f"SSOT drift (S-10): knob {ns}.{key} SystemKnobs minimum={s_min!r} != knobs.json min={k['min']!r}")
                if "max" in k and s_max != k["max"]:
                    errors.append(f"SSOT drift (S-10): knob {ns}.{key} SystemKnobs maximum={s_max!r} != knobs.json max={k['max']!r}")
        for ns, ns_obj in sys_knobs.items():
            for key in ns_obj.get("properties", {}):
                if (ns, key) not in reg_addrs:
                    errors.append(f"SSOT drift: SystemKnobs.{ns}.{key} missing from registry/knobs.json")
        # S-10: verify CryptoPolicyParam.clock_skew_seconds matches trust.clock_skew_seconds bounds
        if "schemas/curator-provider-ops.schema.json" in schema_docs and ("trust", "clock_skew_seconds") in reg_addrs:
            cs_knob = reg_addrs[("trust", "clock_skew_seconds")]
            cp_cs = (
                schema_docs["schemas/curator-provider-ops.schema.json"]
                .get("$defs", {})
                .get("CryptoPolicyParam", {})
                .get("properties", {})
                .get("clock_skew_seconds", {})
            )
            if cp_cs.get("minimum") != cs_knob.get("min") or cp_cs.get("maximum") != cs_knob.get("max"):
                errors.append(
                    f"SSOT drift (S-10): CryptoPolicyParam.clock_skew_seconds [{cp_cs.get('minimum')}, {cp_cs.get('maximum')}] != knobs.json [{cs_knob.get('min')}, {cs_knob.get('max')}]"
                )

    # W4.2 Gate 1: Shared $defs parity (GitBranchName, operation_id, passthrough_args) & SPEC-01 signed/authored type lists
    if "schemas/curator-common.schema.json" in schema_docs:
        common_defs = schema_docs["schemas/curator-common.schema.json"].get("$defs", {})
        if "GitBranchName" not in common_defs:
            errors.append("SSOT drift: schemas/curator-common.schema.json missing shared $defs/GitBranchName")
        expected_gbn_ref = "curator-common.schema.json#/$defs/GitBranchName"
        gbn_sites = (
            ("schemas/curator-journal.schema.json", ("$defs", "WorktreeJournalMeta", "properties", "branch_name")),
            ("schemas/curator-launch-spec.schema.json", ("properties", "worktree", "properties", "branch")),
            ("schemas/curator-session.schema.json", ("$defs", "SessionRecord", "properties", "worktree_branch")),
            ("schemas/curator-session.schema.json", ("$defs", "RunRequest", "properties", "worktree_branch")),
        )
        for sfile, path_keys in gbn_sites:
            node = schema_docs.get(sfile, {})
            for pk in path_keys:
                node = node.get(pk, {}) if isinstance(node, dict) else {}
            if node.get("$ref") != expected_gbn_ref:
                errors.append(f"SSOT drift: {sfile} {'.'.join(path_keys)} must $ref {expected_gbn_ref!r} (got {node.get('$ref')!r})")

    # Verify CLI operation_id (minLength 16..128) and wire hex operation_id (32..64 hex) parity across schemas
    cli_op_sites = (
        ("schemas/curator-session.schema.json", ("$defs", "RunRequest", "properties", "operation_id")),
        ("schemas/curator-session.schema.json", ("$defs", "RunOperationRecord", "properties", "operation_id")),
        ("schemas/curator-cli-envelope.schema.json", ("$defs", "CliDataExecOrRun", "properties", "operation_id")),
    )
    for sfile, path_keys in cli_op_sites:
        node = schema_docs.get(sfile, {})
        for pk in path_keys:
            node = node.get(pk, {}) if isinstance(node, dict) else {}
        if node.get("pattern") != "^[A-Za-z0-9._-]{16,128}$" or node.get("minLength") != 16:
            errors.append(f"SSOT drift: {sfile} {'.'.join(path_keys)} must enforce CLI operation_id minLength=16 pattern='^[A-Za-z0-9._-]{{16,128}}$'")

    hex_op_sites = (
        ("schemas/curator-provider-envelope.schema.json", ("properties", "operation_id")),
        ("schemas/curator-session-import.schema.json", ("$defs", "ImportReceipt", "properties", "operation_id")),
        ("schemas/curator-session.schema.json", ("$defs", "SessionOperation", "properties", "operation_id")),
        ("schemas/curator-cli-envelope.schema.json", ("$defs", "CliDataSessionStatus", "properties", "operation_id")),
        ("schemas/curator-cli-envelope.schema.json", ("$defs", "CliDataSessionDeliver", "properties", "operation_id")),
        ("schemas/curator-cli-envelope.schema.json", ("$defs", "CliDataSessionConvert", "properties", "operation_id")),
    )
    for sfile, path_keys in hex_op_sites:
        node = schema_docs.get(sfile, {})
        for pk in path_keys:
            node = node.get(pk, {}) if isinstance(node, dict) else {}
        if node.get("pattern") != "^[0-9a-f]{32,64}$":
            errors.append(f"SSOT drift: {sfile} {'.'.join(path_keys)} must enforce hex operation_id pattern='^[0-9a-f]{{32,64}}$'")

    # Verify passthrough_args / passthrough_argv maxItems=512 & items.maxLength=4096 parity (W-08)
    pa_sites = (
        ("schemas/curator-provider-ops.schema.json", ("$defs", "RuntimeProviderPlanLaunchRequest", "properties", "passthrough_args")),
        ("schemas/curator-session.schema.json", ("$defs", "RunRequest", "properties", "passthrough_argv")),
    )
    for sfile, path_keys in pa_sites:
        node = schema_docs.get(sfile, {})
        for pk in path_keys:
            node = node.get(pk, {}) if isinstance(node, dict) else {}
        if node.get("maxItems") != 512 or (node.get("items") or {}).get("maxLength") != 4096:
            errors.append(f"SSOT drift (W-08): {sfile} {'.'.join(path_keys)} must have maxItems=512 and items.maxLength=4096")

    # Verify SPEC-01 §3.2 signed & authored object-type lists match registry/object-types.json
    spec01_path = ROOT / "spec" / "SPEC-01-wire-and-crypto.md"
    if spec01_path.is_file() and object_types:
        s01_lines = spec01_path.read_text(encoding="utf-8").splitlines()
        signed_line = next((ln for ln in s01_lines if "Signed Zero-`null` Rule" in ln), "")
        authored_line = next((ln for ln in s01_lines if "**`authored`**" in ln), "")
        for tid, tmeta in sorted(object_types.items()):
            if tmeta.get("signed") is True and tid.startswith("curator-") and f"`{tid}`" not in signed_line:
                errors.append(f"SSOT drift: SPEC-01 §3.2 signed object list missing `{tid}`")
            if tmeta.get("encoding") == "authored" and f"`{tid}`" not in authored_line:
                errors.append(f"SSOT drift: SPEC-01 §3.2 authored object list missing `{tid}`")

    if "credential-channels.json" in registries:
        ch_rows = registries["credential-channels.json"].get("channels", [])
        home_channels = [c["id"] for c in ch_rows if c.get("scope", "home_domain") == "home_domain"]
        exec_env_channels = [c["id"] for c in ch_rows if c.get("scope") == "exec_env_binding"]
        if "schemas/curator-launch-spec.schema.json" in schema_docs:
            ls_props = schema_docs["schemas/curator-launch-spec.schema.json"].get("properties", {})
            ls_ch = ls_props.get("credential_ref", {}).get("properties", {}).get("channel", {}).get("enum")
            if set(ls_ch or []) != set(home_channels):
                errors.append(f"SSOT drift: LaunchSpec.credential_ref.channel {ls_ch!r} != credential-channels.json home_domain {home_channels!r}")
            ls_esb = ls_props.get("env_secret_bindings", {}).get("items", {}).get("properties", {}).get("channel", {}).get("enum")
            if set(ls_esb or []) != set(exec_env_channels):
                errors.append(f"SSOT drift: LaunchSpec.env_secret_bindings[].channel {ls_esb!r} != credential-channels.json exec_env_binding {exec_env_channels!r}")
        if "schemas/curator-home-marker.schema.json" in schema_docs:
            hm_props = schema_docs["schemas/curator-home-marker.schema.json"].get("properties", {})
            hm_dom = hm_props.get("credential_binding", {}).get("properties", {}).get("domain", {}).get("enum")
            if set(hm_dom or []) != set(home_channels):
                errors.append(f"SSOT drift: HomeMarker.credential_binding.domain {hm_dom!r} != credential-channels.json home_domain {home_channels!r}")
            hm_po = hm_props.get("provisioning_origin", {}).get("properties", {}).get("credential_domain", {}).get("enum")
            if set(hm_po or []) != set(home_channels):
                errors.append(f"SSOT drift: HomeMarker.provisioning_origin.credential_domain {hm_po!r} != credential-channels.json home_domain {home_channels!r}")

    if "scopes.json" in registries and "schemas/curator-common.schema.json" in schema_docs:
        reg_scopes = [s["id"] for s in registries["scopes.json"].get("scopes", [])]
        sc_enum = schema_docs["schemas/curator-common.schema.json"].get("$defs", {}).get("Scope", {}).get("enum")
        if sc_enum != reg_scopes:
            errors.append(f"SSOT drift: Scope schema enum {sc_enum!r} != scopes.json {reg_scopes!r}")
        # Verify per-root project ownership path consistency across scopes.json <-> differential_gate.py (W3.2)
        expected_proj_own = "<manager-home>/projects/<project_id>/roots/<root_hash32>/ownership.json"
        layout = registries["scopes.json"].get("canonical_layout", {})
        if layout.get("project_ownership") != expected_proj_own:
            errors.append(
                f"SSOT drift: scopes.json canonical_layout.project_ownership={layout.get('project_ownership')!r} != {expected_proj_own!r}"
            )
        proj_scope = next((s for s in registries["scopes.json"].get("scopes", []) if s.get("id") == "project"), None)
        if not proj_scope or proj_scope.get("ownership_file") != expected_proj_own:
            errors.append(
                f"SSOT drift: scopes.json project scope ownership_file={proj_scope.get('ownership_file') if proj_scope else None!r} != {expected_proj_own!r}"
            )
        # Verify conformance/differential-scenarios.json normative_state_surface & verb_data_schema_refs parity (W3.3 / W4.2)
        ds_path = ROOT / "conformance" / "differential-scenarios.json"
        if not ds_path.is_file():
            errors.append("conformance/differential-scenarios.json: missing normative differential scenarios & field mask")
        else:
            ds_doc = load_json(ds_path)
            if ds_doc.get("version") != version:
                errors.append(f"conformance/differential-scenarios.json: version {ds_doc.get('version')!r} != {version!r}")
            surface = set(ds_doc.get("normative_state_surface", []))
            for k in ("home_marker", "trust_state", "generation_manifest", "consumed_launches", "profile_lock", "project_lock", "project_ownership", "claims_index"):
                v = layout.get(k)
                if isinstance(v, str) and v.removeprefix("<manager-home>/").removeprefix("<project-root>/") not in surface:
                    errors.append(f"SSOT drift: scopes.json canonical_layout.{k}={v!r} missing from conformance/differential-scenarios.json#normative_state_surface")
            cli_defs = schema_docs.get("schemas/curator-cli-envelope.schema.json", {}).get("$defs", {})
            vrefs = ds_doc.get("verb_data_schema_refs", {})
            if not isinstance(vrefs, dict) or len(vrefs) < 10:
                errors.append("conformance/differential-scenarios.json: verb_data_schema_refs must map all 10 CLI verb data schemas")
            else:
                for vname, sref in vrefs.items():
                    if not isinstance(sref, str) or not sref.startswith("schemas/curator-cli-envelope.schema.json#/$defs/"):
                        errors.append(f"conformance/differential-scenarios.json: verb_data_schema_refs[{vname!r}] must point to schemas/curator-cli-envelope.schema.json#/$defs/*")
                    else:
                        dname = sref.split("#/$defs/", 1)[1]
                        if dname not in cli_defs:
                            errors.append(f"conformance/differential-scenarios.json: verb_data_schema_refs[{vname!r}] missing $defs/{dname} in curator-cli-envelope.schema.json")
            # W4.2 Gate 5: DEC-06 differential-scenario guard (valid impl_a_class/impl_b_class, core-store forbids generation_publish & home_lease, valid refusal codes)
            valid_diff_classes = {"core-store", "core-launch", "standard-manager"}
            forbidden_core_store_ops = ("generation_publish", "home_lease")
            for scen in ds_doc.get("scenarios", []):
                sid = scen.get("id", "<unknown>")
                cls_a = scen.get("impl_a_class")
                cls_b = scen.get("impl_b_class")
                if cls_a not in valid_diff_classes:
                    errors.append(f"conformance/differential-scenarios.json: {sid} invalid impl_a_class={cls_a!r} (DEC-06)")
                if cls_b not in valid_diff_classes:
                    errors.append(f"conformance/differential-scenarios.json: {sid} invalid impl_b_class={cls_b!r} (DEC-06)")
                fix = scen.get("fixture") if isinstance(scen.get("fixture"), dict) else {}
                kind_s = scen.get("kind")

                def _text_chunks(val: Any) -> str:
                    if isinstance(val, str):
                        return val
                    if isinstance(val, list):
                        return " ".join(_text_chunks(x) for x in val)
                    if isinstance(val, dict):
                        return " ".join(_text_chunks(v) for v in val.values())
                    return ""

                if cls_a == "core-store":
                    a_chunks = [fix.get("step_a"), fix.get("impl_a_actions")]
                    if kind_s == "differential":
                        a_chunks.extend([fix.get("commands"), fix.get("actions")])
                    a_txt = _text_chunks(a_chunks)
                    for forb in forbidden_core_store_ops:
                        if forb in a_txt:
                            errors.append(f"conformance/differential-scenarios.json: {sid} impl_a_class='core-store' forbids {forb!r} (DEC-06)")
                if cls_b == "core-store":
                    b_chunks = [fix.get("step_b"), fix.get("impl_b_actions")]
                    if kind_s == "differential":
                        b_chunks.extend([fix.get("commands"), fix.get("actions")])
                    b_txt = _text_chunks(b_chunks)
                    for forb in forbidden_core_store_ops:
                        if forb in b_txt:
                            errors.append(f"conformance/differential-scenarios.json: {sid} impl_b_class='core-store' forbids {forb!r} (DEC-06)")
                exp_s = scen.get("expect") if isinstance(scen.get("expect"), dict) else {}
                for ek, ev in exp_s.items():
                    if "refusal_code" in ek and ev is not None and ev not in refusal_codes:
                        errors.append(f"conformance/differential-scenarios.json: {sid} expect.{ek} references unregistered refusal_code {ev!r}")
                # W4.2 Gate 5 (T-8): validate CLI verbs, --operation-id grammar, and --test-crash-at tokens in scenario fixtures
                cli_verbs_set = set(
                    schema_docs.get("schemas/curator-cli-envelope.schema.json", {})
                    .get("properties", {})
                    .get("verb", {})
                    .get("enum", [])
                )
                cmd_strings: list[str] = []
                for fk in ("commands", "step_a", "step_b"):
                    fv = fix.get(fk)
                    if isinstance(fv, str):
                        cmd_strings.append(fv)
                    elif isinstance(fv, list):
                        cmd_strings.extend(x for x in fv if isinstance(x, str))
                for raw_cmd in cmd_strings:
                    for sub_cmd in raw_cmd.split("&&"):
                        toks = sub_cmd.strip().split()
                        if not toks:
                            continue
                        if cli_verbs_set:
                            two_tok = " ".join(toks[:2]) if len(toks) >= 2 else ""
                            if two_tok not in cli_verbs_set and toks[0] not in cli_verbs_set:
                                errors.append(
                                    f"conformance/differential-scenarios.json: {sid} CLI command {sub_cmd.strip()!r} does not start with a registered SPEC-07 verb"
                                )
                        for ti, tok in enumerate(toks):
                            if tok == "--operation-id" and ti + 1 < len(toks):
                                op_tok = toks[ti + 1]
                                if not re.fullmatch(r"[A-Za-z0-9._-]{16,128}", op_tok):
                                    errors.append(
                                        f"conformance/differential-scenarios.json: {sid} --operation-id {op_tok!r} violates [A-Za-z0-9._-]{{16,128}}"
                                    )
                            if tok == "--test-crash-at" and ti + 1 < len(toks):
                                cp_tok = toks[ti + 1]
                                if not re.fullmatch(r"(CP-(?:[1-9]|10)(?::[0-9]+)?|worktree_create:(?:pre_rekey|post_rekey))", cp_tok):
                                    errors.append(
                                        f"conformance/differential-scenarios.json: {sid} --test-crash-at {cp_tok!r} is not a valid SPEC-07 crash point"
                                    )
                for cp_item in fix.get("crash_points", []) if isinstance(fix.get("crash_points"), list) else []:
                    if not isinstance(cp_item, str) or not re.fullmatch(r"(CP-(?:[1-9]|10)(?::[0-9]+)?|worktree_create:(?:pre_rekey|post_rekey))", cp_item):
                        errors.append(
                            f"conformance/differential-scenarios.json: {sid} crash_points entry {cp_item!r} is not a valid SPEC-07 crash point"
                        )

    # W4.2 Gate 1: schemas/README.md exact count & complete object-type coverage
    schemas_readme_path = ROOT / "schemas" / "README.md"
    if not schemas_readme_path.is_file():
        errors.append("schemas/README.md: missing")
    else:
        srm_text = schemas_readme_path.read_text(encoding="utf-8")
        m_types = re.search(r"\((\d+)/(\d+)\s+types\)", srm_text)
        if not m_types:
            errors.append("schemas/README.md: missing '(N/N types)' object-type count declaration")
        else:
            n_cov, n_tot = int(m_types.group(1)), int(m_types.group(2))
            if n_cov != len(object_types) or n_tot != len(object_types):
                errors.append(
                    f"schemas/README.md: declared ({n_cov}/{n_tot} types) != registry/object-types.json count ({len(object_types)}/{len(object_types)})"
                )
        m_schemas = re.search(r"All\s+(\d+)\s+schemas\b", srm_text)
        if not m_schemas:
            errors.append("schemas/README.md: missing 'All N schemas' schema count declaration")
        elif int(m_schemas.group(1)) != len(schema_files):
            errors.append(
                f"schemas/README.md: declared All {m_schemas.group(1)} schemas != actual {len(schema_files)} schema files"
            )
        for tid in sorted(object_types.keys()):
            if f"`{tid}`" not in srm_text:
                errors.append(f"schemas/README.md: missing registered object type `{tid}`")

    # Verify 45/45 provider-roles.json operations <-> schemas/curator-provider-ops.schema.json & module IDs <-> modules.json parity
    if "provider-roles.json" in registries and "schemas/curator-provider-ops.schema.json" in schema_docs:
        ops_defs = schema_docs["schemas/curator-provider-ops.schema.json"].get("$defs", {})
        for r in registries["provider-roles.json"].get("roles", []):
            rid = r["id"]
            rmod = r.get("module")
            if rmod not in modules:
                errors.append(f"SSOT drift: provider-roles.json role {rid!r} references unregistered module {rmod!r}")
            op_map = r.get("operation_schemas")
            if not isinstance(op_map, dict):
                errors.append(f"SSOT drift: provider-roles.json role {rid!r} missing operation_schemas map")
                continue
            declared_ops = set(r.get("operations", []))
            mapped_ops = set(op_map.keys())
            if declared_ops != mapped_ops:
                errors.append(f"SSOT drift: provider-roles.json role {rid!r} operations {sorted(declared_ops)!r} != operation_schemas {sorted(mapped_ops)!r}")
            for op_name, binding in op_map.items():
                for side in ("request", "response"):
                    ref = binding.get(side, "") if isinstance(binding, dict) else ""
                    def_name = ref[len("#/$defs/"):] if isinstance(ref, str) and ref.startswith("#/$defs/") else ref
                    if not isinstance(def_name, str) or not def_name or def_name not in ops_defs:
                        errors.append(f"SSOT drift: provider-roles.json {rid}.{op_name}.{side} invalid $defs ref {ref!r}")

    if "schemas/curator-common.schema.json" in schema_docs:
        ta_roles = (
            schema_docs["schemas/curator-common.schema.json"]
            .get("$defs", {})
            .get("TrustAnchor", {})
            .get("properties", {})
            .get("roles", {})
            .get("items", {})
            .get("enum")
        )
        expected_roles = [
            "release_issuer",
            "notary",
            "registry_witness",
            "revocation_authority",
            "qualification_signer",
            "bundle_signer",
            "git_maintainer",
            "git_commit_signer",
        ]
        if ta_roles != expected_roles:
            errors.append(f"SSOT drift: TrustAnchor.roles enum {ta_roles!r} != canonical {expected_roles!r}")

    # Verify SECURITY.md lists all Core mti_pq signature algorithms
    sec_md = ROOT / "SECURITY.md"
    if sec_md.is_file() and crypto_algs:
        sec_text = sec_md.read_text(encoding="utf-8")
        for aid, ameta in crypto_algs.items():
            if ameta.get("family") == "signature" and ameta.get("status") == "mti_v2":
                if f"`{aid}`" not in sec_text:
                    errors.append(f"SECURITY.md: missing Core MTI signature algorithm `{aid}`")

    # 5. Scan normative Markdown docs for Rule IDs & unregistered object types
    open_q_text = (
        (ROOT / "OPEN-QUESTIONS.md").read_text(encoding="utf-8")
        if (ROOT / "OPEN-QUESTIONS.md").is_file()
        else ""
    )
    rules: dict[str, dict[str, str]] = {}

    normative_mds: list[Path] = []
    if (ROOT / "spec").is_dir():
        normative_mds.extend(sorted((ROOT / "spec").glob("SPEC-*.md")))
    if (ROOT / "profiles").is_dir():
        normative_mds.extend(sorted((ROOT / "profiles").glob("PROFILE-*.md")))

    refusal_reason_map: dict[str, set[str]] = {
        code: set(meta.get("reasons", [])) for code, meta in refusal_codes.items()
    }
    all_registered_reasons: set[str] = set().union(*refusal_reason_map.values()) if refusal_reason_map else set()
    code_alt = "|".join(sorted(refusal_reason_map.keys(), key=len, reverse=True))
    reason_eq_re = re.compile(r'reason\s*[:=]\s*"([a-z0-9_]+)"')
    code_direct_reason_re = (
        re.compile(rf'`?({code_alt})`?\*?\*?\s*\(\s*`?reason\s*[:=]\s*"([a-z0-9_]+)"`?')
        if code_alt
        else None
    )
    code_comma_reason_re = (
        re.compile(rf'`?({code_alt})`?\*?\*?\s*,\s*`?reason\s*[:=]\s*"([a-z0-9_]+)"`?')
        if code_alt
        else None
    )
    code_parens_toks_re = (
        re.compile(rf'`?({code_alt})`?\*?\*?\s*\((`[a-z][a-z0-9_]+`(?:\s*[/,]\s*`[a-z][a-z0-9_]+`)*)\)')
        if code_alt
        else None
    )

    for md in normative_mds:
        rel = md.relative_to(ROOT).as_posix()
        text = md.read_text(encoding="utf-8")
        for m in RULE_DECL_RE.finditer(text):
            rid, state = m.group(1), m.group(2)
            if rid in rules:
                errors.append(
                    f"{rel}: duplicate Rule ID {rid} (already defined in {rules[rid]['doc']})"
                )
            else:
                rules[rid] = {"doc": rel, "state": state}
            if state == "open" and rid not in open_q_text:
                errors.append(f"{rel}: open rule {rid} is missing from OPEN-QUESTIONS.md")
        for m in OBJ_TYPE_RE.finditer(text):
            ot = m.group(1)
            if ot not in object_types and ot not in internal_domains:
                errors.append(f"{rel}: references unregistered object type/domain {ot!r}")
        if "`core-manager`" in text:
            errors.append(f"{rel}: obsolete `core-manager` profile name (use `core-store` / `core-launch`)")
        for stale_tok in STALE_TOKENS:
            if stale_tok in text:
                errors.append(f"{rel}: contains stale/removed reference {stale_tok!r}")
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in reason_eq_re.finditer(line):
                rtok = m.group(1)
                if rtok not in all_registered_reasons:
                    errors.append(f"{rel}:{lineno}: cites unregistered refusal reason {rtok!r}")
            if code_direct_reason_re is not None:
                for m in code_direct_reason_re.finditer(line):
                    c, rtok = m.group(1), m.group(2)
                    if rtok not in refusal_reason_map[c]:
                        errors.append(f"{rel}:{lineno}: refusal code {c} does not register reason {rtok!r}")
            if code_comma_reason_re is not None:
                for m in code_comma_reason_re.finditer(line):
                    c, rtok = m.group(1), m.group(2)
                    if rtok not in refusal_reason_map[c]:
                        errors.append(f"{rel}:{lineno}: refusal code {c} does not register reason {rtok!r}")
            if code_parens_toks_re is not None:
                for m in code_parens_toks_re.finditer(line):
                    c, grp = m.group(1), m.group(2)
                    for rtok in re.findall(r"`([a-z][a-z0-9_]+)`", grp):
                        if rtok not in refusal_reason_map[c]:
                            errors.append(f"{rel}:{lineno}: refusal code {c} does not register reason {rtok!r}")

    # 5b. DEC-01 non-draft gate: zero open Core rules (SPEC-00..07)
    if not (isinstance(version, str) and DRAFT_VERSION_RE.match(version) and cfg.get("status") == "draft"):
        open_core_rules = sorted(
            rid
            for rid, rmeta in rules.items()
            if rmeta.get("state") == "open" and rmeta.get("doc", "").startswith("spec/SPEC-0")
        )
        if open_core_rules:
            errors.append(
                f"spec-config.json: non-draft release forbids open Core rules (SPEC-00..07): {open_core_rules!r} (DEC-01)"
            )

    registered_warnings: set[str] = set()
    if "refusal-codes.json" in registries:
        for wobj in registries["refusal-codes.json"].get("warning_codes", []):
            if isinstance(wobj, dict) and isinstance(wobj.get("code"), str):
                registered_warnings.add(wobj["code"])
    valid_conformance_classes = {
        "core-store",
        "core-launch",
        "optional-module",
    }

    # 6. Scan vectors/*.json suites (pairing positive controls, modules, refusal codes, conformance_class, warnings, floor)
    vec_dir = ROOT / "vectors"
    vector_files = sorted(vec_dir.glob("*.json")) if vec_dir.is_dir() else []
    all_vector_ids: dict[str, dict[str, Any]] = {}
    for vp in vector_files:
        vrel = vp.relative_to(ROOT).as_posix()
        try:
            vdoc = load_json(vp)
        except Exception as exc:
            errors.append(f"{vrel}: invalid JSON: {exc}")
            continue
        suite_cases = vdoc.get("cases", [])
        suite_ids: dict[str, str] = {}
        for case in suite_cases:
            cid = case.get("case_id", "<unknown>")
            if cid in all_vector_ids:
                errors.append(f"{vrel}: duplicate case_id {cid!r}")
            all_vector_ids[cid] = case
            suite_ids[cid] = case.get("expected", {}).get("verdict", "")
            if case.get("module") not in modules:
                errors.append(f"{vrel}: {cid} unknown module {case.get('module')!r}")
            ccls = case.get("conformance_class")
            if ccls not in valid_conformance_classes:
                errors.append(f"{vrel}: {cid} missing or invalid conformance_class {ccls!r}")
            elif case.get("module") == "core" and ccls == "optional-module":
                errors.append(f"{vrel}: {cid} has module='core' but conformance_class='optional-module'")
            elif case.get("module") != "core" and ccls != "optional-module":
                errors.append(f"{vrel}: {cid} has optional module={case.get('module')!r} but conformance_class={ccls!r}")
            rc = case.get("expected", {}).get("refusal_code")
            if rc is not None and rc not in refusal_codes:
                errors.append(f"{vrel}: {cid} unregistered refusal_code {rc!r}")
            for wcode in (
                list(case.get("expected", {}).get("warnings", []))
                + list(case.get("expected", {}).get("outputs", {}).get("warnings", []))
            ):
                if wcode not in registered_warnings:
                    errors.append(f"{vrel}: {cid} unregistered warning code {wcode!r}")
            rids = case.get("rule_ids")
            if not isinstance(rids, list) or not rids:
                errors.append(f"{vrel}: {cid} missing non-empty rule_ids[]")
            else:
                for rid in rids:
                    if rid not in rules:
                        errors.append(f"{vrel}: {cid} references unknown rule {rid!r}")
        for case in suite_cases:
            cid = case.get("case_id", "<unknown>")
            verdict = case.get("expected", {}).get("verdict")
            if verdict in ("refuse", "close", "pending_close"):
                pcid = case.get("positive_control_id")
                if not pcid:
                    errors.append(f"{vrel}: refusal case {cid!r} missing paired positive_control_id (H23)")
                elif pcid not in suite_ids or suite_ids[pcid] != "admit":
                    errors.append(
                        f"{vrel}: refusal case {cid!r} positive_control_id {pcid!r} must reference an admit case in same suite"
                    )

    rcm_covered_codes: set[str] = set()
    rcm_path = vec_dir / "refusal-coverage-matrix.json"
    if rcm_path.is_file():
        try:
            for c in load_json(rcm_path).get("cases", []):
                rc = c.get("expected", {}).get("refusal_code")
                if rc in refusal_codes:
                    rcm_covered_codes.add(rc)
        except Exception:
            pass
    refusal_coverage_pct = round(
        (100.0 * len(rcm_covered_codes) / len(refusal_codes)) if refusal_codes else 0.0,
        2,
    )

    if floor_path.is_file():
        fl_vec = load_json(floor_path).get("floors", {})
        min_vecs = fl_vec.get("min_vector_cases", 0)
        if len(all_vector_ids) < min_vecs:
            errors.append(f"conformance/floor.json: vector_cases={len(all_vector_ids)} below floor {min_vecs}")
        min_rcm = fl_vec.get("min_refusal_coverage_pct", 0.0)
        if refusal_coverage_pct < min_rcm:
            errors.append(
                f"conformance/floor.json: refusal_coverage_pct={refusal_coverage_pct} below floor {min_rcm}"
            )

    # 6b. W4.2 Anti-Drift Guards: RUNNERS.md domain tags, output keys, transitive enabled_modules closure, & vector ResourceID.kind coverage
    runners_md_path = ROOT / "vectors" / "RUNNERS.md"
    if not runners_md_path.is_file():
        errors.append("vectors/RUNNERS.md: missing")
    else:
        runners_md_text = runners_md_path.read_text(encoding="utf-8")
        # Guard A: Every curator-*/2 & seallink-*/1 domain tag cited in RUNNERS.md MUST exist in registry/object-types.json
        for m in OBJ_TYPE_RE.finditer(runners_md_text):
            ot = m.group(1)
            if ot not in object_types and ot not in internal_domains:
                errors.append(f"vectors/RUNNERS.md: cites unregistered object type/domain {ot!r}")
        # Guard B: Every output key in vectors/*.json#cases[].expected.outputs MUST be explicitly documented in RUNNERS.md
        all_output_keys: set[str] = set()
        for case in all_vector_ids.values():
            exp_out = case.get("expected", {}).get("outputs")
            if isinstance(exp_out, dict):
                all_output_keys.update(exp_out.keys())
        for ok in sorted(all_output_keys):
            if f"`{ok}`" not in runners_md_text:
                errors.append(f"vectors/RUNNERS.md: missing documentation for vector output key `{ok}`")
        # Guard C: Every enabled_modules default array in RUNNERS.md MUST satisfy transitive registry/modules.json#requires[] closure
        def _transitive_requires(mod_id: str) -> set[str]:
            req: set[str] = set()
            stack = [mod_id]
            while stack:
                cur = stack.pop()
                if cur in req:
                    continue
                req.add(cur)
                for dep in modules.get(cur, {}).get("requires", []):
                    if dep not in req:
                        stack.append(dep)
            return req

        for m in re.finditer(r'(?:enabled_modules\?=|\|\s*`)(\["core"(?:,\s*"[a-z0-9-]+")*\])', runners_md_text):
            arr_raw = m.group(1)
            try:
                mod_list = json.loads(arr_raw)
            except Exception:
                errors.append(f"vectors/RUNNERS.md: malformed enabled_modules list {arr_raw!r}")
                continue
            mod_set = set(mod_list)
            for mid in mod_list:
                if mid not in modules:
                    errors.append(f"vectors/RUNNERS.md: enabled_modules default references unknown module {mid!r}")
                else:
                    missing_deps = _transitive_requires(mid) - mod_set
                    if missing_deps:
                        errors.append(
                            f"vectors/RUNNERS.md: enabled_modules default {mod_list!r} missing transitive requires {sorted(missing_deps)!r} for {mid!r}"
                        )

    # Guard D (ResourceID.kind): registry/resource-kinds.json MUST cover every ResourceID.kind used in vectors/*.json
    if "resource-kinds.json" in registries:
        reg_kinds = {k["id"] for k in registries["resource-kinds.json"].get("kinds", []) if isinstance(k, dict) and "id" in k}
        used_rkinds: set[str] = set()

        def _collect_resource_kinds(node: Any) -> None:
            if isinstance(node, dict):
                rid = node.get("resource_id")
                if isinstance(rid, dict) and isinstance(rid.get("kind"), str):
                    used_rkinds.add(rid["kind"])
                for v in node.values():
                    _collect_resource_kinds(v)
            elif isinstance(node, list):
                for item in node:
                    _collect_resource_kinds(item)

        for case in all_vector_ids.values():
            _collect_resource_kinds(case.get("inputs"))
            _collect_resource_kinds(case.get("expected"))
        for uk in sorted(used_rkinds - reg_kinds):
            errors.append(f"registry/resource-kinds.json: missing ResourceID.kind {uk!r} used in vectors/*.json")

    # W4.2 Gate 2: Permanent stale literal ban across normative files AND vectors/*.json (S-05)
    stale_normative_files: list[Path] = []
    excluded_norm = {p.rstrip("/") for p in cfg.get("excluded_non_normative", [])}
    for norm_root in (
        "spec",
        "profiles",
        "registry",
        "schemas",
        "data",
        "conformance",
        "vectors",
        "spec-config.json",
        "README.md",
        "CONFORMANCE.md",
        "GOVERNANCE.md",
        "OPEN-QUESTIONS.md",
        "SECURITY.md",
    ):
        tpath = ROOT / norm_root
        if tpath.is_file():
            stale_normative_files.append(tpath)
        elif tpath.is_dir():
            for child in sorted(tpath.rglob("*")):
                if not child.is_file():
                    continue
                rel_c = child.relative_to(ROOT).as_posix()
                if any(rel_c == ex or rel_c.startswith(ex + "/") for ex in excluded_norm):
                    continue
                if emit_graph and rel_c == "conformance/spec-graph.json":
                    continue
                stale_normative_files.append(child)
    stale_literal_checks = (
        (re.compile(r"draft\.?25", re.I), "stale 'draft.25'/'draft25' reference"),
        (re.compile(r"CURATOR_PYCACHE_PREFIX"), "stale 'CURATOR_PYCACHE_PREFIX' reference"),
        (re.compile(r"\b2\.0\.0-rc1\b"), "stale '2.0.0-rc1' (use dotted '2.0.0-rc.1', DEC-19)"),
        (re.compile(r"\bexact\s+25\b", re.I), "stale 'exact 25' .gitattributes byte count (canonical is 24 bytes)"),
        (re.compile(r"SPEC-02\s+§3\.6"), "dead citation 'SPEC-02 §3.6' (use SPEC-02 §4.1)"),
    )
    for nfp in sorted(set(stale_normative_files)):
        nrel = nfp.relative_to(ROOT).as_posix()
        try:
            ntext = nfp.read_text(encoding="utf-8")
        except Exception:
            continue
        for s_re, s_desc in stale_literal_checks:
            if s_re.search(ntext):
                errors.append(f"{nrel}: forbidden stale literal ({s_desc})")

    # W4.2 Gate 3: Wire & CLI schema parity on wire_validate vectors (admits, ProviderRefusalPayload on refuse, & non-structural refusal non-vacuity W-02)
    if not has_jsonschema:
        warnings.append("jsonschema not installed; skipping Gate 3 Draft 2020-12 vector schema parity (run with python3.11 / make check)")
    if has_jsonschema:
        try:
            from referencing import Registry as _RefRegistry, Resource as _RefResource  # type: ignore

            _schema_reg = _RefRegistry()
            for _sdoc in schema_docs.values():
                if isinstance(_sdoc, dict) and isinstance(_sdoc.get("$id"), str):
                    _schema_reg = _schema_reg.with_resource(_sdoc["$id"], _RefResource.from_contents(_sdoc))
            _prov_role_by_proto = {
                r.get("protocol"): r for r in registries.get("provider-roles.json", {}).get("roles", []) if isinstance(r, dict)
            }
            _refusal_payload_sc = {
                "$schema": schema_draft,
                "$ref": f"{base_url}/schemas/curator-provider-ops.schema.json#/$defs/ProviderRefusalPayload",
            }
            _structural_wire_codes = {
                "WIRE_SIZE",
                "WIRE_JSON",
                "WIRE_DUPLICATE",
                "WIRE_STRING",
                "WIRE_NUMBER",
                "WIRE_TYPE",
                "WIRE_NOT_CANONICAL",
                "WIRE_MEMBER",
                "LEGACY_STATE_MIGRATION_REQUIRED",
                "MODULE_UNSUPPORTED",
                "PROVIDER_UNREGISTERED",
            }
            for cid, case in sorted(all_vector_ids.items()):
                if case.get("runner") != "wire_validate":
                    continue
                exp_v = case.get("expected", {}).get("verdict")
                exp_rc = case.get("expected", {}).get("refusal_code")
                cinp = case.get("inputs", {})
                if exp_v != "admit":
                    # W-02 guard: reject malformed dict env_secret_channel on SessionHostSpawnRequest refusal vectors
                    raw_d = cinp.get("doc")
                    if isinstance(raw_d, dict) and raw_d.get("type") == "curator-provider-envelope/2":
                        pay = raw_d.get("payload")
                        if (
                            raw_d.get("role") == "session-host/1"
                            and raw_d.get("operation") == "spawn"
                            and isinstance(pay, dict)
                            and "env_secret_channel" in pay
                            and isinstance(pay["env_secret_channel"], dict)
                        ):
                            errors.append(
                                f"wire_validate refusal {cid}: vacuous dict env_secret_channel (W-02; SessionHostSpawnRequest requires flat string channel)"
                            )
                    # Non-structural refusal vectors (e.g. CRYPTO_DIGEST_MISMATCH, TRANSPORT_ENDPOINT_DENIED, ENV_RESERVED_NAME) must pass Draft 2020-12 schema!
                    if exp_rc not in _structural_wire_codes and isinstance(raw_d, dict):
                        obj_t_r = raw_d.get("type")
                        if not isinstance(obj_t_r, str) and isinstance(raw_d.get("payload"), dict):
                            obj_t_r = raw_d["payload"].get("type")
                        if isinstance(obj_t_r, str) and obj_t_r in object_types:
                            sref_r = object_types[obj_t_r]["schema"]
                            spath_r, sfrag_r = sref_r.split("#", 1) if "#" in sref_r else (sref_r, "")
                            tsc_r = (
                                {"$schema": schema_draft, "$ref": f"{base_url}/schemas/{Path(spath_r).name}#{sfrag_r}"}
                                if sfrag_r
                                else schema_docs[spath_r]
                            )
                            r_errs = list(jsonschema.Draft202012Validator(tsc_r, registry=_schema_reg).iter_errors(raw_d))
                            if r_errs:
                                errors.append(
                                    f"wire_validate non-structural refusal {cid} ({exp_rc}): fails Draft 2020-12 schema ({r_errs[0].message})"
                                )
                    continue
                obj_val: Any = None
                if "doc" in cinp:
                    obj_val = cinp["doc"]
                elif "raw_text" in cinp and isinstance(cinp["raw_text"], str):
                    try:
                        obj_val = json.loads(cinp["raw_text"])
                    except Exception as exc:
                        errors.append(f"wire_validate admit {cid}: failed to parse raw_text JSON: {exc}")
                        continue
                elif "raw_hex" in cinp and isinstance(cinp["raw_hex"], str):
                    try:
                        obj_val = json.loads(bytes.fromhex(cinp["raw_hex"]).decode("utf-8"))
                    except Exception as exc:
                        errors.append(f"wire_validate admit {cid}: failed to parse raw_hex JSON: {exc}")
                        continue
                if not isinstance(obj_val, dict):
                    errors.append(f"wire_validate admit {cid}: parsed payload is not a JSON object")
                    continue
                obj_t = obj_val.get("type")
                if not isinstance(obj_t, str) and isinstance(obj_val.get("payload"), dict):
                    obj_t = obj_val["payload"].get("type")
                if not isinstance(obj_t, str) or obj_t not in object_types:
                    errors.append(f"wire_validate admit {cid}: unregistered type {obj_t!r}")
                    continue
                sref = object_types[obj_t]["schema"]
                spath_p, sfrag = sref.split("#", 1) if "#" in sref else (sref, "")
                if sfrag:
                    target_sc: dict[str, Any] = {
                        "$schema": schema_draft,
                        "$ref": f"{base_url}/schemas/{Path(spath_p).name}#{sfrag}",
                    }
                else:
                    target_sc = schema_docs[spath_p]
                val_errs = list(jsonschema.Draft202012Validator(target_sc, registry=_schema_reg).iter_errors(obj_val))
                if val_errs:
                    errors.append(
                        f"wire_validate admit {cid} ({obj_t}): Draft 2020-12 schema mismatch: {val_errs[0].message}"
                    )
                if obj_t == "curator-provider-envelope/2":
                    if obj_val.get("verdict") == "refuse":
                        ref_errs = list(
                            jsonschema.Draft202012Validator(_refusal_payload_sc, registry=_schema_reg).iter_errors(
                                obj_val.get("payload")
                            )
                        )
                        if ref_errs:
                            errors.append(
                                f"wire_validate admit {cid} (provider refusal payload): ProviderRefusalPayload mismatch: {ref_errs[0].message}"
                            )
                    else:
                        rmeta = _prov_role_by_proto.get(obj_val.get("role"))
                        op_bind = (rmeta or {}).get("operation_schemas", {}).get(obj_val.get("operation"))
                        direction = obj_val.get("direction")
                        if isinstance(op_bind, dict) and direction in ("request", "response"):
                            op_ref = op_bind.get(direction, "")
                            op_def = op_ref[len("#/$defs/"):] if op_ref.startswith("#/$defs/") else op_ref
                            op_sc = {
                                "$schema": schema_draft,
                                "$ref": f"{base_url}/schemas/curator-provider-ops.schema.json#/$defs/{op_def}",
                            }
                            op_errs = list(jsonschema.Draft202012Validator(op_sc, registry=_schema_reg).iter_errors(obj_val.get("payload")))
                            if op_errs:
                                errors.append(
                                    f"wire_validate admit {cid} (provider-op {obj_val.get('role')}:{obj_val.get('operation')}:{direction}): schema mismatch: {op_errs[0].message}"
                                )
        except Exception as exc:
            errors.append(f"W4.2 Gate 3 schema parity check failed unexpectedly: {exc}")

    # W4.2 Gate 4 (T-1 zero-dep & B-03): Un-resigned verify_trust_ticket refusal guard + smt256_verify expected_denials_root guard
    vtt_crypto_exempt = {
        "CRYPTO_SIGNATURE_INVALID",
        "CRYPTO_KEY_INVALID",
        "CRYPTO_SUITE_POLICY_DENIED",
        "CRYPTO_ALG_DENIED",
        "CRYPTO_ALG_UNSUPPORTED",
        "WIRE_MEMBER",
    }
    try:
        tools_dir_str = str(ROOT / "tools")
        if tools_dir_str not in sys.path:
            sys.path.insert(0, tools_dir_str)
        import curator_pqc as _pqc  # type: ignore

        def _verify_seallink_sig_lint(rec: dict[str, Any], allow_lf: bool = False) -> str | None:
            if not isinstance(rec, dict) or not isinstance(rec.get("payload"), dict) or not isinstance(rec.get("signatures"), dict):
                return "missing payload/signatures"
            pol = rec["signatures"].get("policy")
            sigs = rec["signatures"].get("sigs")
            if not isinstance(pol, dict) or not isinstance(sigs, list) or not sigs:
                return "missing signatures.policy/sigs"
            alg = pol.get("alg")
            pks = pol.get("pks", [])
            rtype = rec["payload"].get("type")
            if not isinstance(alg, str) or not isinstance(rtype, str) or not isinstance(pks, list):
                return "invalid alg/type/pks"
            try:
                canon = _jcs_encode_lint(rec["payload"], allow_lf=allow_lf).encode("utf-8")
            except Exception as exc:
                return f"jcs_encode failed: {exc}"
            dig = _h_tag_lint(rtype, canon)
            for se in sigs:
                if not isinstance(se, dict) or type(se.get("i")) is not int or not (0 <= se["i"] < len(pks)):
                    return "invalid sig index"
                ok, reason = _pqc.verify_encoded_signature(
                    alg, pks[se["i"]], se.get("sig", ""), dig, encoding="base64url", domain_prefix="seallink-v1"
                )
                if not ok:
                    return f"{rtype} sig[{se['i']}] failed ({reason})"
            return None

        def _verify_ckpt_sigs_lint(ckpt: dict[str, Any], anchors_by_id: dict[str, dict[str, Any]], label: str) -> str | None:
            if not isinstance(ckpt, dict) or not isinstance(ckpt.get("witness_signatures"), list) or not ckpt["witness_signatures"]:
                return f"{label}: missing witness_signatures"
            body = {k: v for k, v in ckpt.items() if k != "witness_signatures"}
            try:
                canon = _jcs_encode_lint(body).encode("utf-8")
            except Exception as exc:
                return f"{label}: jcs_encode failed: {exc}"
            dig = _h_tag_lint("curator-registry-checkpoint/2", canon)
            for ws in ckpt["witness_signatures"]:
                if not isinstance(ws, dict):
                    return f"{label}: non-object witness signature"
                kid = ws.get("key_id")
                alg = ws.get("alg")
                anc = anchors_by_id.get(kid) if isinstance(kid, str) else None
                if not isinstance(anc, dict) or not isinstance(alg, str):
                    return f"{label}: witness key_id={kid!r} not in trust_anchors"
                if "signature_set" in ws and isinstance(ws["signature_set"], dict):
                    pol = ws["signature_set"].get("policy", {})
                    pks = pol.get("pks", [])
                    for se in ws["signature_set"].get("sigs", []):
                        ok, reason = _pqc.verify_encoded_signature(alg, pks[se["i"]], se.get("sig", ""), dig, encoding="base64url", domain_prefix="curator-v2")
                        if not ok:
                            return f"{label}: witness threshold sig failed ({reason})"
                else:
                    pk_str = anc.get("pubkey", "")
                    ok, reason = _pqc.verify_encoded_signature(alg, pk_str, ws.get("sig", ""), dig, encoding="base64url", domain_prefix="curator-v2")
                    if not ok:
                        return f"{label}: witness sig for {kid!r} failed ({reason})"
            return None

        for cid, case in sorted(all_vector_ids.items()):
            if case.get("runner") != "trust_proof_gate":
                continue
            cinp = case.get("inputs", {})
            exp = case.get("expected", {})
            # W4.2 Gate 4 (B-03): smt256_verify refusal vectors must carry expected_denials_root (preventing vacuous denials_root typos)
            if cinp.get("op") == "smt256_verify" and exp.get("verdict") in ("refuse", "close", "pending_close"):
                if exp.get("refusal_code") != "WIRE_MEMBER" and "missing-root" not in cid and "bad-expected-denials-root" not in cid:
                    edr = cinp.get("expected_denials_root")
                    if not isinstance(edr, str) or not re.fullmatch(r"[0-9a-f]{64}", edr):
                        errors.append(
                            f"smt256_verify refusal {cid} ({exp.get('refusal_code')}): missing/invalid 64-hex expected_denials_root (B-03)"
                        )
                continue
            if cinp.get("op") != "verify_trust_ticket":
                continue
            if exp.get("verdict") not in ("refuse", "close", "pending_close"):
                continue
            if exp.get("refusal_code") in vtt_crypto_exempt:
                continue
            ticket = cinp.get("ticket")
            if not isinstance(ticket, dict):
                errors.append(f"verify_trust_ticket refusal {cid}: ticket must be a dict")
                continue
            anchors_list = cinp.get("trust_anchors", [])
            anchors_by_id = {
                a["key_id"]: a for a in anchors_list if isinstance(a, dict) and isinstance(a.get("key_id"), str)
            }
            rel_err = _verify_seallink_sig_lint(ticket.get("release"), allow_lf=False)
            if rel_err:
                errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned release ({rel_err})")
            for ni, nrec in enumerate(ticket.get("notarizations", [])):
                nerr = _verify_seallink_sig_lint(nrec, allow_lf=True)
                if nerr:
                    errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned notarizations[{ni}] ({nerr})")
            for si, srec in enumerate(ticket.get("state_records", [])):
                serr = _verify_seallink_sig_lint(srec, allow_lf=False)
                if serr:
                    errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned state_records[{si}] ({serr})")
            ck_err = _verify_ckpt_sigs_lint(ticket.get("checkpoint"), anchors_by_id, "checkpoint")
            if ck_err:
                errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned {ck_err}")
            rip = ticket.get("release_inclusion_proof")
            if isinstance(rip, dict) and "entry_checkpoint" in rip:
                ec_err = _verify_ckpt_sigs_lint(rip["entry_checkpoint"], anchors_by_id, "release.entry_checkpoint")
                if ec_err:
                    errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned {ec_err}")
            for ni, np in enumerate(ticket.get("notarization_inclusion_proofs", [])):
                if isinstance(np, dict) and "entry_checkpoint" in np:
                    ec_err = _verify_ckpt_sigs_lint(np["entry_checkpoint"], anchors_by_id, f"notarization_inclusion_proofs[{ni}].entry_checkpoint")
                    if ec_err:
                        errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned {ec_err}")
    except Exception as exc:
        errors.append(f"W4.2 Gate 4 verify_trust_ticket signature guard failed: {exc}")

    # W4.2 Gate 6: RUNNERS.md <-> tools/curator_verifier.py default-parity guard
    verifier_path = ROOT / "tools" / "curator_verifier.py"
    if runners_md_path.is_file() and verifier_path.is_file():
        rmd_txt = runners_md_path.read_text(encoding="utf-8")
        ver_txt = verifier_path.read_text(encoding="utf-8")
        default_parity_checks = (
            (
                'mode?="full"' in rmd_txt,
                'r.get("mode", "full")' in ver_txt and 'r.get("mode", "runtime")' not in ver_txt,
                'dependency_resolve mode?="full"',
            ),
            (
                "has_package_resolved?=false" in rmd_txt,
                'inp.get("has_package_resolved", False)' in ver_txt and 'inp.get("has_package_resolved", True)' not in ver_txt,
                "build_swiftpm has_package_resolved?=false",
            ),
            (
                "has_cargo_lock?=false" in rmd_txt,
                'inp.get("has_cargo_lock", False)' in ver_txt and 'inp.get("has_cargo_lock", True)' not in ver_txt,
                "build_rust has_cargo_lock?=false",
            ),
            (
                "sealed_before_verify?=false" in rmd_txt and "sealed_before_verify=true" not in rmd_txt,
                'inp.get("sealed_before_verify", False)' in ver_txt and 'inp.get("sealed_before_verify", True)' not in ver_txt,
                "crash_recover sealed_before_verify?=false (CP-8 & CP-10)",
            ),
            (
                'phase?="preimage_verified"' in rmd_txt,
                'inp.get("phase", "preimage_verified")' in ver_txt,
                'crash_recover phase?="preimage_verified"',
            ),
            (
                'lease_mode?="shared"' not in rmd_txt and "NO implicit" in rmd_txt,
                'inp.get("lease_mode", "shared")' not in ver_txt and 'inp.get("lease_mode") == "shared"' in ver_txt,
                'lease_and_exec lease_mode has NO "shared" default',
            ),
        )
        for doc_ok, code_ok, desc in default_parity_checks:
            if not doc_ok:
                errors.append(f"W4.2 Gate 6 default parity: vectors/RUNNERS.md drifted from {desc}")
            if not code_ok:
                errors.append(f"W4.2 Gate 6 default parity: tools/curator_verifier.py drifted from {desc}")

    # 7. Validate legacy-p1-tracker.json (19 P1 obligations & version parity)
    p1_path = ROOT / "conformance" / "legacy-p1-tracker.json"
    p1_summary: dict[str, int] = {"planned": 0, "rule-authored": 0, "vectored": 0}
    if not p1_path.is_file():
        errors.append("conformance/legacy-p1-tracker.json: missing")
    else:
        p1_doc = load_json(p1_path)
        if p1_doc.get("version") != version:
            errors.append(
                f"conformance/legacy-p1-tracker.json: version {p1_doc.get('version')!r} != {version!r}"
            )
        obls = p1_doc.get("obligations", [])
        if len(obls) != 19:
            errors.append(
                f"conformance/legacy-p1-tracker.json: expected 19 P1 obligations, found {len(obls)}"
            )
        seen_clusters: set[str] = set()
        for ob in obls:
            cid = ob["cluster"]
            if cid in seen_clusters:
                errors.append(f"conformance/legacy-p1-tracker.json: duplicate cluster {cid!r}")
            seen_clusters.add(cid)
            st = ob.get("status")
            if st not in p1_summary:
                errors.append(f"conformance/legacy-p1-tracker.json: invalid status {st!r} on {cid}")
            else:
                p1_summary[st] += 1
            if st in ("rule-authored", "vectored"):
                if not ob.get("rule_ids"):
                    errors.append(f"conformance/legacy-p1-tracker.json: {cid} status={st} requires rule_ids")
                for rid in ob.get("rule_ids", []):
                    if rid not in rules:
                        errors.append(
                            f"conformance/legacy-p1-tracker.json: {cid} references unknown rule {rid!r}"
                        )
            if st == "vectored":
                if not ob.get("vector_ids"):
                    errors.append(f"conformance/legacy-p1-tracker.json: {cid} status=vectored requires vector_ids")
                for vid in ob.get("vector_ids", []):
                    if vid not in all_vector_ids:
                        errors.append(
                            f"conformance/legacy-p1-tracker.json: {cid} references unknown vector {vid!r}"
                        )

    # 8. Check relative Markdown links & forbid local absolute paths across tracked files
    all_text_files = [
        p
        for p in sorted(ROOT.rglob("*"))
        if p.is_file()
        and p.suffix in {".md", ".json", ".yml", ".yaml"}
        and not any(part in {".git", ".venv", ".temp", "dist", "site"} for part in p.parts)
    ]
    for fp in all_text_files:
        rel = fp.relative_to(ROOT).as_posix()
        text = fp.read_text(encoding="utf-8")
        if LOCAL_PATH_RE.search(text):
            errors.append(f"{rel}: contains forbidden local absolute path")
        if fp.suffix == ".md":
            stripped = re.sub(r"```.*?```", "", text, flags=re.S)
            for m in MD_LINK_RE.finditer(stripped):
                target = m.group(1).strip()
                if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = target.split("#", 1)[0]
                if not target_path:
                    continue
                resolved = (fp.parent / target_path).resolve()
                if not resolved.exists():
                    errors.append(f"{rel}: broken relative link -> {target!r}")

    # 9. Build deterministic conformance/spec-graph.json
    graph = {
        "protocol": cfg["protocol"],
        "version": version,
        "maturity": cfg["maturity"],
        "spec_base_url": base_url,
        "seallink_pin": seallink_pin.get("version"),
        "normative_tree_sha256": compute_normative_tree_sha256(cfg),
        "counts": {
            "registries": len(registries),
            "modules": len(modules),
            "crypto_algorithms": len(crypto_algs),
            "mti_pqc_signatures": pqc_sig_count,
            "object_types": len(object_types),
            "refusal_codes": len(refusal_codes),
            "provider_roles": len(provider_roles),
            "schemas": len(schema_files),
            "rules": len(rules),
            "vector_suites": len(vector_files),
            "vector_cases": len(all_vector_ids),
            "refusal_coverage_pct": refusal_coverage_pct,
        },
        "legacy_p1_obligations": p1_summary,
        "modules": sorted(modules.keys()),
        "rules": {k: rules[k] for k in sorted(rules.keys())},
    }
    graph_bytes = (json.dumps(graph, indent=2, sort_keys=True) + "\n").encode("utf-8")
    graph_path = ROOT / "conformance" / "spec-graph.json"

    if emit_graph:
        graph_path.parent.mkdir(parents=True, exist_ok=True)
        graph_path.write_bytes(graph_bytes)
    elif check_graph:
        if not graph_path.is_file() or graph_path.read_bytes() != graph_bytes:
            errors.append(
                "conformance/spec-graph.json is out of date; run `make graph` to regenerate"
            )
    # W4.2 Gate 7 (S-06): Forward rule check, reverse rule coverage check (incl. PR-TOOL-004), & rule-module vs case-module parity
    if graph_path.is_file():
        try:
            graph_on_disk = graph if emit_graph else load_json(graph_path)
            graph_rules = graph_on_disk.get("rules", {})
            if isinstance(graph_rules, dict):
                rule_hit_counts: dict[str, int] = {r: 0 for r in graph_rules}
                mod_by_profile_doc = {
                    m["owning_doc"]: m["id"]
                    for m in modules.values()
                    if isinstance(m.get("owning_doc"), str) and m["owning_doc"].startswith("profiles/")
                }
                for cid, case in sorted(all_vector_ids.items()):
                    c_rids = case.get("rule_ids", [])
                    c_rmods: set[str] = set()
                    for rid in c_rids:
                        if rid not in graph_rules:
                            errors.append(
                                f"W4.2 Gate 7 rule coverage: vector {cid!r} rule_id {rid!r} missing from conformance/spec-graph.json"
                            )
                        else:
                            rule_hit_counts[rid] += 1
                            rdoc = graph_rules[rid].get("doc", "")
                            c_rmods.add(mod_by_profile_doc.get(rdoc, "core"))
                    # S-06 rule-module vs case-module parity: when ALL rule_ids belong to one optional module M, case.module must be M
                    if len(c_rmods) == 1:
                        only_mod = next(iter(c_rmods))
                        if only_mod != "core" and case.get("module") != only_mod:
                            errors.append(
                                f"W4.2 Gate 7 (S-06): vector {cid!r} cites only {only_mod!r} rule(s) {c_rids!r} but declares module={case.get('module')!r}"
                            )
                # S-06 reverse rule coverage: every vectored rule (all non-prose-only normative rules, explicitly including PR-TOOL-004 & CR-MNFT-004A) must have >= 1 vector
                prose_only_rules = {
                    "CR-ARCH-003", "CR-ARCH-004", "CR-ARCH-005", "CR-ARCH-008",
                    "CR-ARCH-009", "CR-ARCH-012", "CR-ARCH-013",
                    "CR-CLI-004", "CR-CLI-007",
                    "CR-HOME-010", "CR-HOME-011",
                    "CR-LOCK-009", "CR-LOCK-014",
                    "CR-MNFT-001", "CR-MNFT-004", "CR-MNFT-011",
                    "PR-ASSH-005", "PR-SESS-006",
                }
                for rid, cnt in sorted(rule_hit_counts.items()):
                    if cnt == 0 and rid not in prose_only_rules:
                        errors.append(
                            f"W4.2 Gate 7 (S-06): normative rule {rid!r} ({graph_rules[rid].get('doc')}) has 0 vectors (reverse coverage gap)"
                        )
        except Exception as exc:
            errors.append(f"conformance/spec-graph.json: invalid JSON during Gate 7 check: {exc}")

    for w in warnings:
        print(f"WARN: {w}", file=sys.stderr)
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"speclint FAILED ({len(errors)} error(s))", file=sys.stderr)
        return 1

    print(
        f"speclint OK: version={version}, registries={len(registries)}, "
        f"modules={len(modules)}, mti_pqc_sigs={pqc_sig_count}, "
        f"refusal_codes={len(refusal_codes)}, object_types={len(object_types)}, "
        f"schemas={len(schema_files)}, rules={len(rules)}, "
        f"legacy_p1={p1_summary}, normative_tree_sha256={graph['normative_tree_sha256'][:16]}..."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator Specification v2 Linter")
    parser.add_argument("--emit-graph", action="store_true", help="Write conformance/spec-graph.json")
    parser.add_argument(
        "--check-graph", action="store_true", help="Verify conformance/spec-graph.json is up to date"
    )
    parser.add_argument(
        "--set-base-url",
        metavar="URL",
        help="Atomically update spec_base_url and all schema $id URIs",
    )
    args = parser.parse_args()

    if args.set_base_url:
        return set_base_url(args.set_base_url)
    return lint(emit_graph=args.emit_graph, check_graph=args.check_graph)


if __name__ == "__main__":
    sys.exit(main())
