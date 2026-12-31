#!/usr/bin/env python3
"""Offline Curator boundary for SealLink v2 signing, observations and reconciliation.

The adapter consumes authenticated provider observations. It does not obtain a
ChainView, execute a workload or choose a trust policy on the caller's behalf.
The public entry points and their caller-owned inputs are specified in RUNNERS.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import curator_pqc as pqc


ROOT = Path(__file__).resolve().parent.parent
MAX_PROVIDER_BYTES = 4194304
MAX_STATE_BYTES = 524288
MAX_UINT = (1 << 53) - 1
CLOCK_SKEW_SECONDS = 300
STATE_TYPE = "curator-seallink-invocation-state/2"
DIRECT = "seallink_direct_release"
TRANSPARENT = "seallink_transparency"
MODES = (DIRECT, TRANSPARENT)
PROFILE = "seallink_v2"
POLICY_LIMITS = {"ml-dsa-65": 16, "slh-dsa-sha2-192s": 4, "p256+ml-dsa-65": 16, "ssh-mldsa44-ed25519": 16}
# Algorithm identifiers for SubjectPublicKeyInfo, including the raw key length.
SIGNING_KEYS = {"ml-dsa-65": (0x12, 1952), "slh-dsa-sha2-192s": (0x16, 48)}
SIGNING_ROLES = {
    "seallink-controller-record/2": "controller",
    "seallink-credential-break/2": "credential_break",
    "seallink-invocation/2": "invocation",
    "seallink-receipt/2": "receipt",
    "seallink-grant/2": "grant",
    "seallink-session-open/2": "session_open",
    "seallink-guardian-approval/2": "guardian_approval",
    "seallink-release/2": "release",
    "seallink-notary/2": "notary",
    "seallink-log-revocation/2": "log_revocation",
    "seallink-log-reinstatement/2": "log_reinstatement",
}
BAD_STRING = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u2028\u2029\ufdd0-\ufdef"
                        + "".join(chr(i * 65536 + j) for i in range(17) for j in (65534, 65535)) + "]")
DELEGATION = "DELEGATION_VERIFICATION_FAILED"
UNAVAILABLE = "TRUST_VERIFICATION_UNAVAILABLE"
PERMANENT = "TRUST_REVOKED_PERMANENT"
COMPROMISED = "TRUST_LOG_COMPROMISED"


class ContractError(ValueError):
    """A closed refusal, without external data in the diagnostic."""

    def __init__(self, code: str, reason: str | None = None):
        super().__init__(code)
        self.code = code
        self.reason = reason


def _bound_to(data, expected):
    """Compare even nested pins without treating a boolean as an integer."""
    return all(k in data and _jcs(data[k]) == _jcs(v) for k, v in expected.items())


def _refuse(code: str, reason: str | None = None, **outputs) -> dict:
    if reason:
        outputs["reason"] = reason
    result = {"verdict": "refuse", "refusal_code": code}
    if outputs:
        result["outputs"] = outputs
    return result


def _ok(**outputs) -> dict:
    return {"verdict": "admit", "refusal_code": None, "outputs": outputs}


def _pairs(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ContractError("WIRE_DUPLICATE")
    return obj


def _invalid_number(_text):
    raise ContractError("WIRE_NUMBER")


def _integer(text):
    if text.startswith("-") or len(text) > 20:
        raise ContractError("WIRE_NUMBER")
    return int(text)


def _strict(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_int=_integer,
                      parse_float=_invalid_number, parse_constant=_invalid_number)


def _jcs(value: Any) -> bytes:
    # The restricted key alphabet is ASCII. Its ordering agrees with UTF-16.
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True).encode()


def _validate_value(v, depth=0):
    if isinstance(v, (dict, list)):
        if depth >= 64:
            raise ContractError("WIRE_SIZE")
        if isinstance(v, dict):
            for name in v:
                if not re.fullmatch(r"[ -~]*", name):
                    raise ContractError("WIRE_STRING")
        for x in v.values() if isinstance(v, dict) else v:
            _validate_value(x, depth + 1)
    elif isinstance(v, str):
        if BAD_STRING.search(v):
            raise ContractError("WIRE_STRING")
    elif type(v) is int:
        if not 0 <= v <= MAX_UINT:
            raise ContractError("WIRE_NUMBER")
    elif type(v) is not bool:
        raise ContractError("WIRE_MEMBER")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _tagged(hash_fn, tag: str, raw: bytes) -> bytes:
    prefix = hash_fn(tag.encode("ascii")).digest()
    return hash_fn(prefix + prefix + raw).digest()


# Only the fixed, local schema fragments used at this boundary are evaluated.
# The independent Draft 2020-12 implementation in speclint checks the same data.
OPS = "curator-provider-ops.schema.json"
STATE = "curator-state-internal.schema.json"
FRAME = "curator-provider-envelope.schema.json"
_SCHEMAS = {name: json.loads((ROOT / "schemas" / name).read_bytes(), object_pairs_hook=_pairs)
            for name in (OPS, STATE, FRAME, "curator-common.schema.json")}
_REFUSALS = frozenset(
    row["code"] for row in json.loads((ROOT / "registry/refusal-codes.json").read_bytes(),
                                     object_pairs_hook=_pairs)["codes"]
    if row["verdict"] == "refuse"
)
_SCHEMES = {entry["scheme"]: entry for entry in json.loads(
    (ROOT / "registry/artifact-schemes.json").read_bytes(), object_pairs_hook=_pairs)["schemes"]}
_PAYLOAD_SCHEMA = next(
    clause["then"]["properties"]["jcs_payload_b64"]["contentSchema"]
    for clause in _SCHEMAS[OPS]["$defs"]["CustodySignerSignRequest"]["allOf"]
    if clause["if"]["properties"].get("profile") == {"const": PROFILE}
)
_TYPES = {"object": dict, "string": str, "integer": int, "array": list, "boolean": bool, "null": type(None)}


def _matches(v, rule, doc=OPS):
    """Check the schema vocabulary used by the pinned operation and state definitions."""
    if isinstance(rule, bool):
        return rule
    if "$ref" in rule:
        file, name = rule["$ref"].split("#/$defs/")
        file = file or doc
        if not _matches(v, _SCHEMAS[file]["$defs"][name], file):
            return False
    if "type" in rule and type(v) is not _TYPES[rule["type"]]:
        return False
    if "const" in rule and (type(v) is not type(rule["const"]) or v != rule["const"]):
        return False
    if "enum" in rule and v not in rule["enum"]:
        return False
    if isinstance(v, dict):
        if set(rule.get("required", ())) - v.keys():
            return False
        if "maxProperties" in rule and len(v) > rule["maxProperties"]:
            return False
        for key, dependencies in rule.get("dependentRequired", {}).items():
            if key in v and set(dependencies).difference(v):
                return False
        props = rule.get("properties", {})
        for key, item in v.items():
            if "propertyNames" in rule and not _matches(key, rule["propertyNames"], doc):
                return False
            if not _matches(item, props.get(key, rule.get("additionalProperties", True)), doc):
                return False
    if isinstance(v, str):
        if "pattern" in rule and not re.search(rule["pattern"], v):
            return False
        if "minLength" in rule and len(v) < rule["minLength"]:
            return False
        if "maxLength" in rule and len(v) > rule["maxLength"]:
            return False
    if type(v) is int:
        if "minimum" in rule and v < rule["minimum"]:
            return False
        if "maximum" in rule and v > rule["maximum"]:
            return False
    if isinstance(v, list):
        if "minItems" in rule and len(v) < rule["minItems"]:
            return False
        if "maxItems" in rule and len(v) > rule["maxItems"]:
            return False
        if rule.get("uniqueItems") and len({_jcs(x) for x in v}) != len(v):
            return False
        if "items" in rule and not all(_matches(x, rule["items"], doc) for x in v):
            return False
        if "contains" in rule:
            count = sum(_matches(x, rule["contains"], doc) for x in v)
            if count < rule.get("minContains", 1) or count > rule.get("maxContains", len(v)):
                return False
    if "not" in rule and _matches(v, rule["not"], doc):
        return False
    if "if" in rule:
        branch = "then" if _matches(v, rule["if"], doc) else "else"
        if not _matches(v, rule.get(branch, True), doc):
            return False
    if "anyOf" in rule and not any(_matches(v, x, doc) for x in rule["anyOf"]):
        return False
    if "oneOf" in rule and sum(_matches(v, x, doc) for x in rule["oneOf"]) != 1:
        return False
    return all(_matches(v, x, doc) for x in rule.get("allOf", ()))


def valid(name: str, value: Any, doc=OPS) -> bool:
    return _matches(value, _SCHEMAS[doc]["$defs"][name], doc)


def signing_digest(payload: dict) -> bytes:
    _validate_value(payload)
    tag = payload.get("type")
    if tag not in SIGNING_ROLES:
        raise ContractError("WIRE_TYPE")
    raw = _jcs(payload)
    if len(raw) > 262144:
        raise ContractError("WIRE_SIZE")
    if not _matches(payload, _PAYLOAD_SCHEMA):
        raise ContractError("WIRE_MEMBER")
    return _tagged(hashlib.sha512, tag, raw)


def _policy_keys(policy: dict) -> tuple[list[bytes], int]:
    alg = policy["alg"]
    if alg not in POLICY_LIMITS:
        raise ContractError("CRYPTO_ALG_UNSUPPORTED")
    if set(policy) == {"alg", "pk"}:
        encoded, threshold = [policy["pk"]], 1
    elif set(policy) == {"alg", "m", "pks"}:
        encoded, threshold = policy["pks"], policy["m"]
    else:
        raise ContractError("WIRE_MEMBER")
    if not isinstance(encoded, list) or type(threshold) is not int:
        raise ContractError("WIRE_MEMBER")
    if not 1 <= threshold <= len(encoded) <= POLICY_LIMITS[alg]:
        raise ContractError("CRYPTO_KEY_INVALID")
    keys = []
    for text in encoded:
        raw = pqc.b64url_decode_strict(text)
        if raw is None or len(raw) != pqc._SIG_ALG_SPEC[alg][1] or raw in keys:
            raise ContractError("CRYPTO_KEY_INVALID")
        keys.append(raw)
    return keys, threshold


def _policy_digest(payload: dict, policy: dict) -> str:
    """Bind the exact policy representation under the external family's commitment."""
    digest = _sha(_jcs(policy))
    # A successor commits the new controller policy but is signed by the old
    # authority. Its continuity proof belongs to the authenticated resolver.
    if payload["type"] == "seallink-controller-record/2":
        if "prev_ctrl_id" in payload:
            return digest
        if payload["controller_epoch"] != 1:
            raise ContractError("WIRE_NUMBER")
        commitment = payload["controller_policy_sha256"]
    else:
        fields = ("authorizing_policy_sha256", "caller_policy_sha256", "executor_policy_sha256",
                  "role_policy_sha256")
        commitment = next((payload[field] for field in fields if field in payload), digest)
    if commitment != digest:
        raise ContractError("CRYPTO_SIGNATURE_INVALID")
    return digest


def verify_seallink_v2_envelope(envelope: dict) -> dict:
    """Verify each indexed signature. Policy authorization remains a local operation."""
    try:
        if set(envelope) != {"payload", "policy", "sigs"}:
            return _refuse("WIRE_MEMBER")
        payload, policy, sigs = envelope["payload"], envelope["policy"], envelope["sigs"]
        digest = signing_digest(payload)
        keys, threshold = _policy_keys(policy)
        if not isinstance(sigs, list):
            return _refuse("WIRE_MEMBER")
        if len(sigs) < threshold:
            return _refuse("CRYPTO_SIGNATURE_INVALID")
        policy_digest = _policy_digest(payload, policy)
        previous = -1
        for sig in sigs:
            if set(sig) != {"i", "sig"}:
                return _refuse("WIRE_MEMBER")
            i = sig["i"]
            if type(i) is not int or i <= previous or i >= len(keys):
                return _refuse("WIRE_MEMBER")
            previous = i
            raw = pqc.b64url_decode_strict(sig["sig"])
            ok, err = pqc.verify_signature_bytes(policy["alg"], keys[i], raw, digest, domain_prefix="seallink-v2")
            if not ok:
                return _refuse(err)
        ctx = (b"COMPSIG-MLDSA44-Ed25519-SHA512" if policy["alg"] == "ssh-mldsa44-ed25519"
               else ("seallink-v2:" + policy["alg"]).encode())
        return _ok(object_id=_sha(_jcs(payload)), content_addr=_sha(_jcs(envelope)),
                   role_policy_sha256=policy_digest, signing_digest_hex=digest.hex(),
                   ctx_hex=ctx.hex(), profile=PROFILE)
    except ContractError as exc:
        return _refuse(exc.code)
    except (TypeError, KeyError, AttributeError, ValueError):
        return _refuse("WIRE_MEMBER")


def _openssl(*args, data=None):
    try:
        return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ContractError("CRYPTO_KEY_INVALID") from exc


def _public_key(key: Path, alg: str) -> bytes:
    # Compare the complete DER header, including the algorithm OID and the
    # BIT STRING length. Never slice a public key of a different algorithm.
    oid, size = SIGNING_KEYS[alg]
    der = _openssl("pkey", "-in", str(key), "-passin", "pass:", "-pubout", "-outform", "DER")
    prefix = bytes.fromhex("300b06096086480165030403") + bytes([oid])
    header = (bytes.fromhex("308207b2") + prefix + bytes.fromhex("038207a100")
              if size == 1952 else bytes.fromhex("3040") + prefix + bytes.fromhex("033100"))
    if der[:-size] != header:
        raise ContractError("CRYPTO_KEY_INVALID")
    return der[len(header):]


def sign_seallink_v2_envelope(payload: dict, algorithm: str, key_pem_or_der, policy_spec=None) -> dict:
    """Sign the exact payload using one or more local OpenSSL keys, then self-verify."""
    if algorithm not in SIGNING_KEYS:
        raise ContractError("CUSTODY_CALLER_UNAUTHORIZED", "signer_profile_role_mismatch")
    digest = signing_digest(payload)
    sources = key_pem_or_der if isinstance(key_pem_or_der, (list, tuple)) else [key_pem_or_der]
    with tempfile.TemporaryDirectory(prefix="curator-sign-") as td:
        paths = []
        for index, source in enumerate(sources):
            if isinstance(source, bytes):
                key = Path(td) / str(index)
                with key.open("xb") as fp:
                    os.fchmod(fp.fileno(), 0o600)
                    fp.write(source)
            else:
                key = Path(source)
            paths.append(key)
        pubs = [_public_key(key, algorithm) for key in paths]
        if policy_spec is None:
            encoded = [pqc.b64url_encode(pk) for pk in pubs]
            policy_spec = {"alg": algorithm, "m": len(pubs), "pks": encoded}
        if policy_spec.get("alg") != algorithm:
            raise ContractError("CUSTODY_CALLER_UNAUTHORIZED", "signer_profile_role_mismatch")
        keys, _ = _policy_keys(policy_spec)
        if not set(pubs).issubset(keys):
            raise ContractError("CRYPTO_KEY_INVALID")
        _policy_digest(payload, policy_spec)
        message = Path(td) / "digest"
        message.write_bytes(digest)
        sigs = []
        for key, public in zip(paths, pubs):
            sig = _openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-passin", "pass:",
                           "-pkeyopt", "context-string:seallink-v2:" + algorithm, "-in", str(message))
            sigs.append({"i": keys.index(public), "sig": pqc.b64url_encode(sig)})
        envelope = {"payload": payload, "policy": policy_spec, "sigs": sorted(sigs, key=lambda s: s["i"])}
        checked = verify_seallink_v2_envelope(envelope)
        if checked["verdict"] != "admit":
            raise ContractError(checked["refusal_code"])
        return envelope


def ordered_state(state: dict) -> bool:
    """Both arrays have strict keys. JSON Schema uniqueItems alone is insufficient."""
    for field, key in (("operations", "operation_id"), ("closed_grants", "grant_id")):
        ids = [row[key] for row in state[field]]
        if ids != sorted(set(ids)):
            return False
    return True


def _fits_state(state: dict) -> bool:
    return len(_jcs(state)) <= MAX_STATE_BYTES


def _state_ok(state: dict) -> bool:
    # Validate the entire tree, including opaque extension values, before
    # comparing keys or deciding whether an existing record can be replayed.
    try:
        _validate_value(state)
    except ContractError:
        return False
    if not valid("SealLinkInvocationState", state, STATE) or not ordered_state(state):
        return False
    if not _fits_state(state):
        return False
    if state.get("extensions", {}).get("critical"):
        return False
    # The schema owns the state/counter matrix. uniqueItems only compares
    # complete rows, so separately enforce the invocation identity index.
    rows = state["operations"]
    return len({row["invocation_id"] for row in rows}) == len(rows)


def valid_invocation_state(state: dict) -> bool:
    """Apply the same F7 acceptance contract at wire ingress and recovery."""
    return _state_ok(state)


def _deny(reason: str) -> dict:
    return _refuse(DELEGATION, reason, writes=0)


def _resolve_name(value) -> dict:
    # The byte budget applies before parsing, including any owner-defined fields.
    raw = value.encode("utf-8") if isinstance(value, str) else _jcs(value)
    if len(raw) > 520:
        return _refuse("WIRE_SIZE", writes=0)
    name = _strict(raw)
    if not isinstance(name, dict):
        return _refuse("WIRE_MEMBER", writes=0)
    # Full folds that can produce the three reserved ASCII member names.
    for key in name:
        folded = key.translate(_NAME_FOLDS)
        if folded in ("link", "m", "nostr") and folded != key:
            return _refuse("WIRE_DUPLICATE", writes=0)
    link, manifest = name.get("link"), name.get("m")
    if not _matches(link, _LINK) or not _matches(manifest, _MANIFEST):
        return _refuse("WIRE_MEMBER", writes=0)
    # Non-authoritative owner data still belongs to the restricted document.
    _validate_value(name)
    if isinstance(value, str) and raw != _jcs(name):
        return _refuse("WIRE_NOT_CANONICAL", writes=0)
    return _ok(controller_id=link["ctrl"], manifest_sha256=manifest["h"], sequence=manifest["s"], writes=0)


_NAME_FOLDS = str.maketrans({**{chr(x): chr(x + 32) for x in range(65, 91)},
                             "\u212a": "k", "\u017f": "s", "\ufb05": "st", "\ufb06": "st"})
_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$", "maxLength": 64}
_LINK = {"type": "object", "additionalProperties": False, "required": ["v", "c", "ctrl"],
         "properties": {"v": {"const": 2}, "c": {"const": "r"}, "ctrl": _HEX}}
_MANIFEST = {"type": "object", "additionalProperties": False, "required": ["h", "s"],
             "properties": {"h": _HEX, "s": {"$ref": "curator-common.schema.json#/$defs/PositiveUint53"}}}


def _affiliated(ref: dict, caller: dict, member: dict, reciprocal: dict) -> bool:
    # Renewal of either authenticated statement cannot substitute a new ID.
    for fact, id_field in ((member, "member_entry_id"), (reciprocal, "reciprocal_statement_id")):
        binding = {id_field: ref[id_field], "actor_id": caller["actor_id"],
                   "controller_epoch": caller["controller_epoch"], "org_actor_id": ref["org_actor_id"],
                   "org_controller_epoch": ref["org_controller_epoch"], "active": True}
        if not _bound_to(fact, binding):
            return False
        roles = fact.get("roles")
        if not isinstance(roles, list) or not set(ref["required_roles"]).issubset(roles):
            return False
    return True


def _continuity(inp: dict, closures: list) -> dict:
    if "current_ref" not in inp and inp.get("proof_verified") is not True:
        return _refuse(DELEGATION, "controller_proof_unavailable", observation="unavailable", writes=0)
    caller, current = inp["caller_actor"], inp["current_ref"]
    if not valid("CuratorActorBinding", caller) or not valid("SealLinkActorRefV2", current):
        return _refuse("WIRE_MEMBER", writes=0)
    role = inp["role"]
    for closure in closures:
        if closure["actor_id"] != caller["actor_id"]:
            continue
        if closure["closure_kind"] == "role_broken":
            if closure.get("role") == role and closure.get("broken_policy_sha256") == current["role_policy_sha256"]:
                return _deny("scoped_role_broken")
        else:
            return _deny("epoch_changed_reauth_required")
    if inp.get("proof_verified") is not True:
        return _refuse(DELEGATION, "controller_proof_unavailable", observation="unavailable", writes=0)
    if any(caller[k] != current[k] for k in caller):
        return _deny("epoch_changed_reauth_required")
    if "affiliation_ref" in inp:
        ref = inp["affiliation_ref"]
        if not valid("SealLinkAffiliationRefV2", ref):
            return _refuse("WIRE_MEMBER", writes=0)
        if not _affiliated(ref, caller, inp.get("member", {}), inp.get("reciprocal", {})):
            return _deny("affiliation_revoked_or_invalid")
    return _ok(caller_actor=caller, writes=0)


def _bucket(line: dict) -> bytes:
    # Commit the account, meter and any row or session discriminators.
    return _jcs({k: v for k, v in line.items() if k not in ("reserved", "settled", "released")})


def _held_buckets(debits):
    """Index authenticated Phase 1 debits, preserving the original bucket IDs."""
    if not isinstance(debits, list) or len(debits) > 64:
        return None
    holds = {}
    for debit in debits:
        if {"reserved", "settled", "released"}.intersection(debit):
            return None
        line = dict(debit)
        bucket_id = line.pop("bucket_id")
        amount = line.pop("amount")
        line.update(reserved=amount, settled="0", released="0")
        if not valid("SealLinkSettlementLineV2", line):
            return None
        kind = line["window"].split(":")[0]
        pattern = {"term": "term", "blocks": r"blk:(0|[1-9][0-9]{0,15})",
                   "seconds": r"sec:(0|[1-9][0-9]{0,15})"}[kind]
        key = _bucket(line)
        if key in holds or not re.fullmatch(pattern, bucket_id):
            return None
        holds[key] = (amount, bucket_id)
    return holds


def _settle(row: dict, receipt: dict, holds: dict, state: dict) -> dict:
    signed = verify_seallink_v2_envelope(receipt)
    if signed["verdict"] != "admit":
        return _refuse(signed["refusal_code"], writes=0)
    payload, info = receipt["payload"], signed["outputs"]
    ref = row["executor_ref"]
    expected = {"type": "seallink-receipt/2", "actor_id": ref["actor_id"],
                "controller_epoch": ref["controller_epoch"], "executor_policy_sha256": ref["role_policy_sha256"],
                "network": state["network"], "genesis": state["genesis"], "invocation_id": row["invocation_id"]}
    if not _bound_to(payload, expected) or info["role_policy_sha256"] != ref["role_policy_sha256"]:
        return _deny("receipt_executor_mismatch")
    if "grant_id" not in payload:
        return _deny("f7_recovery_incomplete")
    if payload["grant_id"] != row["grant_id"]:
        return _deny("settlement_replay_or_orphan")
    verdict = payload["verdict"]
    addr = info["content_addr"]
    lines = payload.get("settlements", [])
    # Match a bijection of signed lines and original reservations. Window
    # rollover and receipt order must not redirect or duplicate a refund.
    keys = [_bucket(line) for line in lines]
    if len(keys) != len(holds) or set(keys) != holds.keys():
        return _deny("f7_recovery_incomplete")
    if any(line["reserved"] != holds[key][0] for line, key in zip(lines, keys)):
        return _deny("f7_recovery_incomplete")
    if row.get("receipt_content_addr") == addr:
        if row["receipt_verdict"] != verdict or row.get("receipt_refusal_code") != payload.get("refusal_code"):
            return _deny("f7_recovery_incomplete")
        return _ok(state=state, writes=0, released="0")
    if row["settlement_count"] or (row["state"] == "uncertain_held" and verdict == "UNCERTAIN"):
        return _deny("settlement_replay_or_orphan")
    if verdict == "REFUSE" and "refusal_code" not in payload:
        return _deny("f7_recovery_incomplete")
    released = 0
    for line in lines:
        if int(line["reserved"]) != int(line["settled"]) + int(line["released"]):
            return _deny("f7_recovery_incomplete")
        released += int(line["released"])
    if verdict == "UNCERTAIN" and released:
        return _deny("f7_recovery_incomplete")
    status = {"ADMIT": "settled_admit", "REFUSE": "settled_refuse", "UNCERTAIN": "uncertain_held"}[verdict]
    updated = dict(row, state=status, receipt_content_addr=addr, receipt_verdict=verdict,
                   settlement_count=int(verdict != "UNCERTAIN"))
    updated.pop("receipt_refusal_code", None)
    if "refusal_code" in payload:
        updated["receipt_refusal_code"] = payload["refusal_code"]
    applied = [dict(line, bucket_id=holds[key][1]) for line, key in zip(lines, keys)]
    return _record(state, updated, released=str(released), settlements=applied)


def _record(state: dict, row: dict, **extra) -> dict:
    operations = {r["operation_id"]: r for r in state["operations"]}
    operations[row["operation_id"]] = row
    next_state = dict(state, operations=[operations[k] for k in sorted(operations)])
    budget = next_state
    if row["state"] == "pending_dispatch" or extra.get("dispatch"):
        # Never consume the space needed to acknowledge an outstanding
        # invocation. A refusal with the longest code is the largest outcome.
        projected = []
        for op in next_state["operations"]:
            if op["state"] in ("pending_dispatch", "reserved_or_unknown", "uncertain_held"):
                op = dict(op, state="settled_refuse", dispatch_count=1, settlement_count=1,
                          receipt_content_addr="0" * 64, receipt_verdict="REFUSE", receipt_refusal_code="X" * 64)
            projected.append(op)
        budget = dict(next_state, operations=projected)
    if not _fits_state(budget):
        return _refuse("RESOURCE_LIMIT_EXCEEDED", writes=0)
    if not _state_ok(next_state):
        return _deny("f7_recovery_incomplete")
    return _ok(state=next_state, writes=1, **extra)


def _reconcile(inp: dict) -> dict:
    """One durable transition. The caller commits the returned state before dispatch."""
    state, phase = inp["state"], inp["phase"]
    if not _state_ok(state) or inp["journal_id"] != state["journal_id"]:
        return _deny("f7_recovery_incomplete")
    if phase == "session_close":
        if inp.get("session_authenticated") is not True:
            return _deny("seallink_session_invalid")
        return _ok(state=state, writes=0, close_authorized=True)
    invocation = inp["invocation"]
    checked = verify_seallink_v2_envelope(invocation)
    if checked["verdict"] != "admit":
        return _deny("f7_recovery_incomplete")
    body, info = invocation["payload"], checked["outputs"]
    if (body["type"] != "seallink-invocation/2" or body["genesis"] != state["genesis"]
            or body["network"] != state["network"] or body["caller_policy_sha256"] != info["role_policy_sha256"]):
        return _deny("f7_recovery_incomplete")
    binding = {"operation_id": inp["operation_id"], "invocation_id": info["object_id"],
               "invocation_content_addr": info["content_addr"], "grant_id": body["grant_id"],
               "caller_actor": {k: body[k] for k in ("actor_id", "controller_epoch")}, "executor_ref": inp["executor_ref"]}
    if "affiliation_ref" in inp:
        binding["affiliation_ref"] = inp["affiliation_ref"]
    if body.get("executor_actor_id", inp["executor_ref"]["actor_id"]) != inp["executor_ref"]["actor_id"]:
        return _deny("receipt_executor_mismatch")
    row = next((x for x in state["operations"] if x["operation_id"] == binding["operation_id"]), None)
    if phase in ("prepare", "admit_and_reserve_v2"):
        if "receipt" in inp or inp.get("locally_authorized") is not True or inp["role"] != "invocation":
            return _deny("delegation_missing")
        if any(x["grant_id"] == binding["grant_id"] for x in state["closed_grants"]):
            return _deny("delegation_revoked")
        now = inp["now_utc"]
        if type(now) is not int:
            return _deny("f7_recovery_incomplete")
        if not body["issued_at"] <= now < body.get("expires_at", 0):
            return _deny("delegation_expired")
        approval = _continuity(inp, state["controller_closures"])
        if approval["verdict"] != "admit":
            return approval
        if (inp["caller_actor"] != binding["caller_actor"] or inp["grant_id"] != body["grant_id"]
                or inp["current_ref"]["role_policy_sha256"] != body["caller_policy_sha256"]):
            return _deny("delegation_missing")
    if phase == "prepare":
        if row is not None:
            return _deny("settlement_replay_or_orphan")
        return _record(state, dict(binding, state="pending_dispatch", dispatch_count=0, effect_count=0,
                                   settlement_count=0, recorded_at_unix=inp["now_utc"]))
    if (row is None or not _bound_to(row, binding)
            or row.get("affiliation_ref") != inp.get("affiliation_ref") or row["state"] == "closed_blocked"):
        return _deny("f7_recovery_incomplete")
    if phase == "admit_and_reserve_v2":
        if row["state"] != "pending_dispatch":
            return _deny("settlement_replay_or_orphan")
        return _record(state, dict(row, state="reserved_or_unknown", dispatch_count=1), dispatch=True)
    # A response timeout supplies no evidence about the effect. Only the
    # independently recovered, authenticated reservation may supply that fact.
    recovered = inp["reservation"]
    if (recovered.get("authenticated") is not True or recovered["journal_id"] != state["journal_id"]
            or row["dispatch_count"] != 1 or not _bound_to(recovered, binding)
            or recovered.get("affiliation_ref") != row.get("affiliation_ref")):
        return _deny("f7_recovery_incomplete")
    holds = _held_buckets(recovered["buckets"])
    if holds is None:
        return _deny("f7_recovery_incomplete")
    effects = recovered["effect_count"]
    if type(effects) is not int or effects not in (0, 1) or effects < row["effect_count"]:
        return _deny("f7_recovery_incomplete")
    if phase in ("record_effect", "recover"):
        if "receipt" in inp:
            return _deny("f7_recovery_incomplete")
        if phase == "record_effect" and effects != 1:
            return _deny("f7_recovery_incomplete")
        if row["effect_count"] == effects:
            return _ok(state=state, writes=0, dispatch=False)
        if row["state"] != "reserved_or_unknown":
            return _deny("settlement_replay_or_orphan")
        return _record(state, dict(row, effect_count=effects), dispatch=False)
    if phase != "settle_invocation_v2" or row["effect_count"] != effects:
        return _deny("f7_recovery_incomplete")
    return _settle(row, inp["receipt"], holds, state)


def seallink_authority_v2(inp: dict) -> dict:
    """Evaluate one authenticated authority observation, keeping closures on refusal."""
    action = inp.get("action")
    try:
        required = {"seallink-authority-v1"}
        if action == "v2_invoke_reconcile":
            required.update(("custody-signer-v1", "service-broker-v1"))
        if not required.issubset(inp.get("enabled_modules", required)):
            return _refuse("MODULE_UNSUPPORTED", "module_disabled", writes=0)
        if action == "v2_name_resolve":
            return _resolve_name(inp["name_value"])
        if action == "v2_continuity_eval":
            return _continuity(inp, inp.get("controller_closures", []))
        if action == "v2_invoke_reconcile":
            return _reconcile(inp)
    except ContractError as exc:
        return _refuse(exc.code, writes=0)
    except (TypeError, ValueError, KeyError, AttributeError):
        if action == "v2_invoke_reconcile":
            return _deny("f7_recovery_incomplete")
    return _refuse("WIRE_MEMBER", writes=0)


# Authenticated SealLink observations enter here. Journal entries are never
# treated as permission to write the local store. Derive the delta from facts.
_PROVIDER_CODES = {
    "WIRE_SIZE": "WIRE_SIZE", "WIRE_MEMBER": "WIRE_MEMBER", "WIRE_JSON": "WIRE_JSON",
    "WIRE_INTEGER": "WIRE_NUMBER", "WIRE_SIGNATURE": "CRYPTO_SIGNATURE_INVALID",
    "CHAIN_FRAME_INVALID": "TICKET_PROOF_INVALID", "WIRE_CONSTRAINT": "TICKET_PROOF_INVALID",
    "SEAL_UNAVAILABLE": UNAVAILABLE, "CONTROLLER_PROOF_UNAVAILABLE": UNAVAILABLE,
    "CHAIN_DEPTH_INSUFFICIENT": UNAVAILABLE, "CRED_ANCHOR_MISSING": UNAVAILABLE,
    "LOG_COMPROMISED": COMPROMISED, "CRED_REVOKED_FOR_CAUSE": PERMANENT,
    "CRED_ISSUER_CLOSED": PERMANENT, "SEAL_SPENT": PERMANENT,
}
_ROOTS = ("log_id", "batch_root", "denials_root", "checkpoints_root")
_LOG_AXES = (*_ROOTS, "checkpoint_state_id", "cumulative_entries_count")


def _head_fields(head: dict) -> dict:
    return {**{k: head[k] for k in _ROOTS}, "checkpoint_seq": head["seq"], "tree_size": head["seq"] - 1,
            "checkpoint_digest": "sha256:" + head["content_addr"]}


def _age(head: dict, context: dict) -> dict:
    header = context.get("authenticated_header")
    if header is None:
        return {}
    if header["block_hash"] != head["block_hash"] or header["block_height"] != head["block_height"]:
        raise ContractError("TICKET_PROOF_INVALID")
    if not valid("Uint53", header["timestamp"], "curator-common.schema.json"):
        raise ContractError("WIRE_MEMBER")
    if header["timestamp"] > context["now_utc"] + CLOCK_SKEW_SECONDS:
        raise ContractError("TICKET_PROOF_INVALID")
    return {"checkpoint_age_seconds": max(0, context["now_utc"] - header["timestamp"])}


def _check_point(evidence, context):
    """Never turn an explicitly historical request into a live observation."""
    point = evidence["observation_point"]
    pins = {k: context[k] for k in ("network", "genesis", "eval_height") if k in context}
    if "horizon_height" in context:
        pins["block_height"] = context["horizon_height"]
    if not _bound_to(point, pins):
        raise ContractError("TICKET_PROOF_INVALID")
    if point["eval_height"] > point["block_height"]:
        raise ContractError("TICKET_PROOF_INVALID")
    if point["eval_height"] == point["block_height"] and point["eval_block_hash"] != point["block_hash"]:
        raise ContractError("TICKET_PROOF_INVALID")
    if "now_utc" in context:
        if not valid("Uint53", context["now_utc"], "curator-common.schema.json"):
            raise ContractError("WIRE_MEMBER")
        if point["timestamp"] > context["now_utc"] + CLOCK_SKEW_SECONDS:
            raise ContractError("TICKET_PROOF_INVALID")


def _check_log_head(head, height):
    """A status checkpoint must be visible at E and terminate its own lineage."""
    if head["block_height"] > height or head["lineage"]["checkpoint_ids"][-1] != head["checkpoint_id"]:
        raise ContractError("TICKET_PROOF_INVALID")


def _check_presentations(evidence):
    """Bind the signed act, its issuance and the status selected for that act."""
    rows = evidence.get("per_authority_status", [])
    index = {(r["authority_actor_id"], r["role"], r["log_id"]): r for r in rows}
    if len(index) != len(rows) or list(index) != sorted(index):
        raise ContractError("TICKET_PROOF_INVALID")
    height = evidence["observation_point"]["eval_height"]
    for act in evidence["presented_acts"]:
        if act["anchor"]["block_height"] > height:
            raise ContractError("TICKET_PROOF_INVALID")
        proof = act["status_proof"]
        if proof["kind"] != "log":
            continue
        head, subject = proof["head"], proof["subject"]
        _check_log_head(head, height)
        if (subject["key"] != "act:" + act["act_id"] + "|*"
                or head["log_id"] != act["anchor"]["log_id"]
                or head["log_id"] != subject["issuance"]["log_id"]
                or subject["issuance"]["checkpoint_id"] != act["anchor"]["checkpoint_id"]
                or subject["status_checkpoint_id"] != head["checkpoint_id"]):
            raise ContractError("TICKET_PROOF_INVALID")
        if evidence["evidence_mode"] == TRANSPARENT:
            row = index.get((act["notary_actor_id"], "notary", head["log_id"]))
            if not row or row["head"] != head or subject not in row["subjects"]:
                raise ContractError("TICKET_PROOF_INVALID")


def _provider_code(reason):
    code = _PROVIDER_CODES.get(reason, "ARTIFACT_POLICY_DENIED")
    # Closing codes belong to the local obligation layer only. A provider
    # refusal has a non-closing outer verdict and retains its original reason.
    if code in (PERMANENT, COMPROMISED):
        return "ARTIFACT_POLICY_DENIED"
    return code


def project_seallink_result(result: dict, algorithms: list, context: dict) -> dict:
    """Translate a complete authenticated producer result without lossy field defaults."""
    frame = dict(type="curator-provider-envelope/2", direction="response", role="trust-verifier/1",
                 provider_id=context["provider_id"], operation="verify-artifact",
                 operation_id=context["operation_id"], binding={"request_digest": context["request_digest"]})
    common = {"operation", "verdict", "journal_writes"}
    if result["operation"] != "build_curator_artifact_evidence_v2" or not isinstance(result["journal_writes"], list):
        raise ContractError("WIRE_MEMBER")
    if result["verdict"] == "REFUSE":
        if set(result) - common - {"refusal_code", "diagnostics"}:
            raise ContractError("WIRE_MEMBER")
        reason = result["refusal_code"]
        if not valid("SealLinkRefusalCodeStr", reason):
            raise ContractError("WIRE_MEMBER")
        failure = {}
        if "diagnostics" in result:
            failure["diagnostics"] = result["diagnostics"]
            if not valid("ProviderRefusalPayload", failure) or failure["diagnostics"]["reason"] != reason:
                raise ContractError("WIRE_MEMBER")
        return dict(frame, verdict="refuse", refusal_code=_provider_code(reason), payload=failure)
    if result["verdict"] != "ADMIT" or set(result) != common | {"evidence"}:
        raise ContractError("WIRE_MEMBER")
    evidence = result["evidence"]
    mode = evidence["evidence_mode"]
    if mode not in MODES or set(evidence) - _EVIDENCE_FIELDS:
        raise ContractError("WIRE_MEMBER")
    anchor = evidence["release_anchor" if mode == DIRECT else "release_checkpoint"]
    payload = dict(evidence, observation="present", admission="admit", obligations=[], anchor_type="seallink-ledger",
                   algorithms_used=algorithms, witness_verified=False, witness_key_ids=[], notary_key_ids=[],
                   verification_tier="tier1_chainview", anchor_height=anchor["block_height"])
    if mode == TRANSPARENT:
        head = payload["publisher_head"]
        payload.update(_head_fields(head), **_age(head, context))
    return dict(frame, verdict="admit", payload=payload)


_EVIDENCE_FIELDS = frozenset({
    "evidence_mode", "issuer", "release_id", "content_addr", "target_sha256", "observation_point",
    "presented_acts", "break_status", "product", "version", "sequence", "artifact_identity",
    "subject_mapping_version", "veto_coverage", "release_anchor", "per_authority_status",
    "release_checkpoint", "publisher_head", "break_details",
})


def _target(identity: dict) -> str:
    if not valid("SealLinkArtifactIdentityV2", identity):
        raise ContractError("WIRE_MEMBER")
    return _tagged(hashlib.sha256, "seallink-artifact-id/1", _jcs(identity)).hex()


def interchange_target(identity: dict) -> str:
    """Validate the local identity first. Only its scheme and digest cross the boundary."""
    if not valid("ArtifactIdentity", identity, "curator-common.schema.json"):
        raise ContractError("WIRE_MEMBER")
    scheme = _SCHEMES.get(identity["scheme"], {})
    params = identity.get("params", {})
    if "fixed_params" in scheme:
        if _jcs(params) != _jcs(scheme["fixed_params"]):
            raise ContractError("WIRE_MEMBER")
    elif set(params).difference(scheme.get("optional_params", [])):
        raise ContractError("WIRE_MEMBER")
    return _target({key: identity[key] for key in ("scheme", "digest")})


def _check_artifact_frame(frame: dict, ctx: dict, target: str) -> dict:
    if len(_jcs(frame)) > MAX_PROVIDER_BYTES:
        raise ContractError("WIRE_SIZE")
    _validate_value(frame)
    if not _matches(frame, _SCHEMAS[FRAME], FRAME):
        raise ContractError("WIRE_MEMBER")
    expected = {"role": "trust-verifier/1", "operation": "verify-artifact", "direction": "response",
                "operation_id": ctx["operation_id"], "provider_id": ctx["provider_id"]}
    if (not _bound_to(frame, expected) or frame["binding"]["request_digest"] != ctx["request_digest"]
            or frame.get("extensions", {}).get("critical")):
        raise ContractError("PROVIDER_PROTOCOL_ERROR")
    p = frame["payload"]
    if frame["verdict"] == "refuse":
        if frame["refusal_code"] not in _REFUSALS or not valid("ProviderRefusalPayload", p):
            raise ContractError("WIRE_MEMBER")
        diag = p.get("diagnostics", {})
        if diag and frame["refusal_code"] != _provider_code(diag["reason"]):
            raise ContractError("PROVIDER_PROTOCOL_ERROR")
        if diag.get("release", {}).get("target_sha256", target) != target:
            raise ContractError("TICKET_PROOF_INVALID")
        if diag:
            _check_point(diag, ctx)
        return diag
    if frame["verdict"] != "admit" or not valid("TrustVerifierVerifyArtifactResponse", p):
        raise ContractError("WIRE_MEMBER")
    if p.get("evidence_mode") not in MODES:
        raise ContractError("WIRE_MEMBER")
    if _target(p["artifact_identity"]) != target or p["target_sha256"] != target:
        raise ContractError("TICKET_PROOF_INVALID")
    _check_point(p, ctx)
    _check_presentations(p)
    if not set(p["algorithms_used"]).issubset(POLICY_LIMITS):
        raise ContractError("CRYPTO_SUITE_POLICY_DENIED")
    if p["verification_tier"] == "tier2_spv" and ctx.get("spv_verified") is not True:
        raise ContractError("TICKET_PROOF_INVALID")
    if p["witness_verified"] and not set(p["witness_key_ids"]).issubset(ctx.get("verified_witnesses", [])):
        raise ContractError("TICKET_PROOF_INVALID")
    if p["evidence_mode"] == TRANSPARENT:
        head = p["publisher_head"]
        expected_head = _head_fields(head)
        if not _bound_to(p, expected_head) or _age(head, ctx).get("checkpoint_age_seconds") != p.get("checkpoint_age_seconds"):
            raise ContractError("TICKET_PROOF_INVALID")
        release = next(r for r in p["per_authority_status"] if r["role"] == "release")
        if (release["head"] != head or release["authority_actor_id"] != p["issuer"]["actor_id"]
                or release["subjects"][0]["issuance"] != p["release_checkpoint"]
                or release["subjects"][0]["key"] != "rel:" + p["release_id"] + "|*"):
            raise ContractError("TICKET_PROOF_INVALID")
        anchor = p["release_checkpoint"]
    else:
        anchor = p["release_anchor"]
    if p["anchor_height"] != anchor["block_height"] or p["anchor_height"] > p["observation_point"]["eval_height"]:
        raise ContractError("TICKET_PROOF_INVALID")
    return p


def _checkpoint(head: dict, timestamp: int) -> dict:
    return {**{k: head[k] for k in _LOG_AXES}, "checkpoint_seq": head["seq"], "tree_size": head["seq"] - 1,
            "evidence_mode": TRANSPARENT, "updated_at_unix": timestamp}


def _compare_heads(old, new, batch_count):
    # MMR leaves count earlier checkpoints. A heartbeat can append no entries.
    if new["checkpoint_seq"] < old["checkpoint_seq"]:
        if (new["checkpoints_root"] == old["checkpoints_root"]
                or new["cumulative_entries_count"] > old["cumulative_entries_count"]):
            return COMPROMISED
        return "REVOCATION_STATE_ROLLBACK"
    if old["checkpoint_seq"] == new["checkpoint_seq"]:
        if any(old[k] != new[k] for k in _LOG_AXES):
            return COMPROMISED
        return None
    if old["checkpoints_root"] == new["checkpoints_root"]:
        return COMPROMISED
    minimum = old["cumulative_entries_count"] + batch_count
    if new["cumulative_entries_count"] < minimum:
        return COMPROMISED
    if new["checkpoint_seq"] == old["checkpoint_seq"] + 1 and new["cumulative_entries_count"] != minimum:
        return COMPROMISED
    return None


def _observed_logs(evidence):
    """Yield actor, role, selected head and eligibility for a new local mark."""
    for row in evidence.get("per_authority_status", []):
        yield row["authority_actor_id"], row["role"], row["head"], row["fresh"]
    # Transparency already binds each proof to an authority row. Direct
    # reviews carry their own heads but no independent freshness assertion.
    if evidence.get("evidence_mode") == DIRECT:
        for act in evidence["presented_acts"]:
            proof = act["status_proof"]
            if proof["kind"] == "log":
                yield act["notary_actor_id"], "notary", proof["head"], False


def _head_delta(evidence, heads, historical):
    writes, compromised = [], []
    rollback = False
    for row in evidence.get("per_authority_status", []):
        log = row["log_id"]
        head = row["head"]
        if log != head["log_id"] or row["lineage"] != head["lineage"]:
            raise ContractError("TICKET_PROOF_INVALID")
        _check_log_head(head, evidence["observation_point"]["eval_height"])
        subjects = [s["key"] for s in row["subjects"]]
        prefixes = {s["key"].split(":")[0] for s in row["subjects"] if "status_checkpoint_id" in s}
        if subjects != sorted(set(subjects)) or sorted(prefixes) != row["coverage"]:
            raise ContractError("TICKET_PROOF_INVALID")
        if any(s.get("status_checkpoint_id", head["checkpoint_id"]) != head["checkpoint_id"] for s in row["subjects"]):
            raise ContractError("TICKET_PROOF_INVALID")
    for _, _, head, may_advance in _observed_logs(evidence):
        log = head["log_id"]
        mark = _checkpoint(head, evidence["observation_point"]["timestamp"])
        prior = heads.get(log)
        if prior:
            if prior["tree_size"] != prior["checkpoint_seq"] - 1:
                raise ContractError("TICKET_PROOF_INVALID")
            error = _compare_heads(prior, mark, head["batch_count"])
            if error == COMPROMISED:
                compromised.append({"kind": "log-compromised", "log_id": log, "reason": "head_equivocation",
                                    "observed_height": evidence["observation_point"]["block_height"],
                                    "evidence_sha256": _sha(_jcs(head))})
            if error == "REVOCATION_STATE_ROLLBACK" and not historical:
                rollback = True
            if prior["checkpoint_seq"] >= head["seq"] or error:
                continue
        if may_advance:
            writes.append({"kind": "log-head", "head": mark})
    return writes, compromised, rollback


def _adverse(evidence):
    """Extract verified facts only. Never install a provisional head on refusal."""
    facts = []
    for f in evidence.get("log_failures", []):
        if f["status"] == "frozen":
            facts.append({"kind": "log-freeze", **{k: f[k] for k in (
                "log_id", "actor_id", "break_id", "confirmation_height", "cutoff_height", "affected_role", "txid")}})
        else:
            facts.append({"kind": "log-compromised", **{k: f[k] for k in (
                "log_id", "reason", "observed_height", "evidence_sha256")}})
    for b in evidence.get("break_details", []):
        if b["assessment"] == "compromised_at_cutoff":
            facts.append({"kind": "controller-closure", **{k: b[k] for k in (
                "actor_id", "role", "role_policy_sha256", "break_id", "confirmation_height", "cutoff_height")}})
    for act in evidence.get("presented_acts", []):
        proof = act["status_proof"]
        if act["withdrawal_status"] in ("seal_spent", "revoked_for_cause"):
            # The PresentedActV2 withdrawal branches require a seal, an
            # effective height and a spend transaction before this step.
            if act["cause_verified"] and proof.get("withdrawal_content_addr") != proof.get("cause_commitment"):
                raise ContractError("TICKET_PROOF_INVALID")
            facts.append(dict(kind="item-withdrawal", act_id=act["act_id"], cause_verified=act["cause_verified"],
                              **{k: proof[k] for k in ("spend_txid", "effective_height", "cause_commitment",
                                                      "withdrawal_content_addr") if k in proof}))
    return facts


def _fact_id(f):
    return (f["kind"], f.get("log_id", f.get("act_id")), f.get("break_id"))


def _merge_facts(known, facts):
    changes = {}
    for fact in facts:
        key = _fact_id(fact)
        old = known.get(key)
        if old:
            if fact["kind"] == "item-withdrawal":
                if (fact["spend_txid"] != old["spend_txid"] or
                        old.get("cause_commitment") and old["cause_commitment"] != fact.get("cause_commitment")):
                    raise ContractError("TICKET_PROOF_INVALID")
                if old["cause_verified"] or not fact["cause_verified"]:
                    continue
            elif "break_id" in fact:
                immutable = ("actor_id", "cutoff_height", "affected_role", "role", "role_policy_sha256")
                if any(old.get(k) != fact.get(k) for k in immutable):
                    raise ContractError("TICKET_PROOF_INVALID")
                before = (old["confirmation_height"], old.get("txid", ""))
                after = (fact["confirmation_height"], fact.get("txid", ""))
                if before <= after:
                    continue
            else:
                continue
        changes[key] = known[key] = fact
    return list(changes.values())


def _scope(f):
    if f["kind"] == "item-withdrawal":
        return "act:" + f["act_id"]
    if f["kind"] == "controller-closure":
        return "cred:" + f["role_policy_sha256"]
    return "log:" + f["log_id"]


def _effective(f, evidence):
    # H authenticates the break. Its own cutoff applies at issuance for a
    # role, at the selected checkpoint for a freeze, and at E for a spend.
    point = evidence["observation_point"]
    if f.get("confirmation_height", 0) > point["block_height"]:
        return False
    if f["kind"] == "controller-closure":
        issuer = evidence.get("issuer", {})
        return (f["role"] == "release" and issuer.get("actor_id") == f["actor_id"]
                and f["cutoff_height"] <= evidence["anchor_height"])
    if f["kind"] == "log-freeze":
        return any(head["log_id"] == f["log_id"] and actor == f["actor_id"]
                   and role == f["affected_role"] and head["block_height"] >= f["cutoff_height"]
                   for actor, role, head, _ in _observed_logs(evidence))
    return f.get("effective_height", 0) <= point["eval_height"]


def _local_policy(e, policy, excluded):
    if policy.get("min_verification_tier", "tier1_chainview") == "tier2_spv" and e["verification_tier"] != "tier2_spv":
        return "ARTIFACT_POLICY_DENIED"
    if policy.get("require_complete_veto") and e["veto_coverage"] != "complete":
        return "ARTIFACT_POLICY_DENIED" if e["evidence_mode"] == DIRECT else UNAVAILABLE
    if e["break_status"] != "none" or e.get("log_failures"):
        return UNAVAILABLE
    if "max_age_seconds" in policy:
        if "checkpoint_age_seconds" not in e or e["checkpoint_age_seconds"] > policy["max_age_seconds"]:
            return UNAVAILABLE
    live, authorities = set(), set()
    for row in e.get("per_authority_status", []):
        if row["role"] == "release" and (not row["fresh"] or row["subjects"][0]["status"] != "clear"):
            return UNAVAILABLE
        if row["role"] == "notary":
            targets = [s for s in row["subjects"] if s["key"] == "target:" + e["target_sha256"] + "|*"]
            if any(s["status"] == "vetoed" for s in targets):
                return "ARTIFACT_POLICY_DENIED"
            if row["fresh"] and any(s["status"] == "clear" for s in targets):
                authorities.add(row["authority_actor_id"])
                if "name" in row:
                    authorities.add(row["name"])
    if policy.get("require_complete_veto") and not authorities:
        return UNAVAILABLE
    if not authorities.issuperset(policy.get("veto_authorities", [])):
        return UNAVAILABLE
    identities = {e["issuer"]["actor_id"]}
    policies = {e["issuer"]["role_policy_sha256"]}
    for act in e["presented_acts"]:
        actor, digest = act["notary_actor_id"], act["role_policy_sha256"]
        scopes = {"act:" + act["act_id"], "cred:" + digest}
        proof = act["status_proof"]
        if proof["kind"] == "log":
            scopes.add("log:" + proof["head"]["log_id"])
        if (act["act_kind"] != "artifact-review" or act["withdrawal_status"] != "none"
                or not scopes.isdisjoint(excluded)):
            continue
        if actor in identities or digest in policies or not set(policy.get("claims", [])).issubset(act["claims"]):
            continue
        identities.add(actor)
        policies.add(digest)
        live.add(actor)
        if "notary_name" in act:
            live.add(act["notary_name"])
    threshold = max(policy.get("notary_quorum", 0), int(bool(policy.get("claims"))))
    if len(identities) - 1 < threshold or not live.issuperset(policy.get("required_notaries", [])):
        return "ARTIFACT_POLICY_DENIED"
    if policy.get("requires_consent"):
        if (policy.get("granted_digest") != "sha256:" + e["target_sha256"]
                or policy.get("granted_subject_id") != e["release_id"]):
            return "INTERACTION_REQUIRED"
    return None


_POLICY = {
    "type": "object", "additionalProperties": False,
    "properties": {
        "min_verification_tier": {"enum": ["tier1_chainview", "tier2_spv"]},
        "max_age_seconds": {"$ref": "curator-common.schema.json#/$defs/Uint53"},
        "notary_quorum": {"type": "integer", "minimum": 0, "maximum": 96},
        "require_complete_veto": {"type": "boolean"}, "requires_consent": {"type": "boolean"},
        "granted_digest": {"type": "string"}, "granted_subject_id": {"type": "string"},
        **{k: {"type": "array", "maxItems": 96, "uniqueItems": True, "items": {"type": "string", "minLength": 1}}
           for k in ("required_notaries", "veto_authorities", "claims")},
    },
}


def _artifact_decision(inp: dict, frame: dict, e: dict, target: str) -> dict:
    admitted = frame["verdict"] == "admit"
    point = e.get("observation_point", {})
    historical = (point.get("eval_height") != point.get("block_height")
                  or "horizon_height" in inp["context"] or "eval_height" in inp["context"])
    readonly = inp.get("read_only", False) or historical
    if any(act["target_sha256"] != target for act in e.get("presented_acts", [])):
        raise ContractError("TICKET_PROOF_INVALID")
    # Store records come from the local trust store. The producer's journal
    # stays independent even when its operation returns a negative result.
    state = inp.get("trust_state", {})
    prior = state.get("log_high_water_marks", [])
    heads = {x["log_id"]: x for x in prior if x.get("evidence_mode") == TRANSPARENT}
    known = {_fact_id(x): x for x in inp.get("facts", [])}
    facts = _adverse(e)
    marks, forks, rollback = _head_delta(e, heads, historical) if admitted else ([], [], False)
    changes = _merge_facts(known, facts + forks)
    active = [f for f in known.values() if admitted and _effective(f, e)]
    excluded = {_scope(f) for f in active}
    for f in known.values():
        if f["kind"] == "controller-closure" and f["role"] == "notary" and admitted:
            for act in e["presented_acts"]:
                if (act["notary_actor_id"] == f["actor_id"] and act["role_policy_sha256"] == f["role_policy_sha256"]
                        and f["confirmation_height"] <= point["block_height"]
                        and f["cutoff_height"] <= act["anchor"]["block_height"]):
                    excluded.add("act:" + act["act_id"])
    local = {c["closure_scope"]: c["refusal_code"] for c in state.get("durable_closures", [])}
    excluded.update(local)
    release = e if admitted else e.get("release", {})
    relevant = {"target:" + target}
    if release:
        relevant.update(("rel:" + release["release_id"], "cred:" + release["issuer"]["role_policy_sha256"]))
    relevant.update("log:" + head["log_id"] for _, _, head, _ in _observed_logs(e))
    blocking = [f for f in active if _scope(f) in relevant]
    if not admitted:
        blocking = facts
    elif rollback:
        marks = []
    if admitted:
        code = _local_policy(e, inp.get("policy", {}), excluded)
    else:
        code = frame["refusal_code"]
    if rollback:
        code = "REVOCATION_STATE_ROLLBACK"
    # A scoped act withdrawal removes one review. It cannot close package bytes.
    obligations = {}
    for f in blocking:
        scope = _scope(f)
        obligations[scope, f.get("break_id")] = COMPROMISED if f["kind"] == "log-compromised" else PERMANENT
    for scope in relevant.intersection(local):
        obligations[scope, None] = local[scope]
    verdict = "refuse" if code else "admit"
    if obligations:
        code = COMPROMISED if COMPROMISED in obligations.values() else PERMANENT
        verdict = "pending_close" if readonly else "close"
    pending = []
    for (scope, identity), refusal in sorted(obligations.items(), key=lambda p: (p[0][0], p[0][1] or "")):
        ob = {"kind": "durable_close", "closure_scope": scope, "refusal_code": refusal,
              "status": "pending_readonly" if readonly else "committed"}
        if identity:
            ob["break_id"] = identity
        pending.append(ob)
    delta = [] if readonly else changes + (marks if verdict == "admit" else [])
    outputs = {"producer_verdict": frame["verdict"].upper(), "obligations": pending, "writes": len(delta), "delta": delta}
    if admitted:
        outputs["evidence_mode"] = e["evidence_mode"]
        outputs["target_sha256"] = target
    else:
        outputs["producer_refusal_code"] = e.get("reason", inp.get("result", {}).get("refusal_code", code))
    return {"verdict": verdict, "refusal_code": code, "outputs": outputs}


def consume_seallink_artifact_result(inp: dict) -> dict:
    """Consume a trusted projection or a bound provider frame and authorize a local delta."""
    try:
        if "seallink-artifact-v1" not in inp.get("enabled_modules", ["seallink-artifact-v1"]):
            return _refuse("MODULE_UNSUPPORTED", "module_disabled", writes=0)
        ctx = inp["context"]
        if ctx.get("authenticated") is not True:
            return _refuse(UNAVAILABLE, writes=0)
        if not _matches(inp.get("policy", {}), _POLICY):
            return _refuse("WIRE_MEMBER", writes=0)
        if type(inp.get("read_only", False)) is not bool or ("envelope" in inp) == ("result" in inp):
            return _refuse("WIRE_MEMBER", writes=0)
        if "envelope" in inp:
            frame = inp["envelope"]
        else:
            frame = project_seallink_result(inp["result"], inp.get("algorithms", []), ctx)
        target = interchange_target(inp["artifact_identity"])
        evidence = _check_artifact_frame(frame, ctx, target)
        return _artifact_decision(inp, frame, evidence, target)
    except ContractError as exc:
        return _refuse(exc.code, writes=0)
    except (TypeError, KeyError, AttributeError, ValueError, StopIteration):
        return _refuse("WIRE_MEMBER", writes=0)


def _read_bytes(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fp:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ContractError("WIRE_SIZE")
        return fp.read(limit + 1)


def _persist_transition(path: Path, inp: dict) -> dict:
    """Serialize cooperating writers across atomic replacement of an existing journal."""
    import fcntl

    if inp.get("action") != "v2_invoke_reconcile" or "state" in inp:
        return _deny("f7_recovery_incomplete")
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX)
        try:
            raw = _read_bytes(path, MAX_STATE_BYTES)
            state = _strict(raw)
            if _jcs(state) != raw:
                return _deny("f7_recovery_incomplete")
        except (OSError, ValueError, RecursionError):
            return _deny("f7_recovery_incomplete")
        result = seallink_authority_v2(dict(inp, state=state))
        if not result["outputs"]["writes"]:
            return result
        staging = None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
                staging = Path(out.name)
                out.write(_jcs(result["outputs"]["state"]))
                out.flush()
                if hasattr(fcntl, "F_FULLFSYNC"):
                    fcntl.fcntl(out.fileno(), fcntl.F_FULLFSYNC)
                else:
                    os.fsync(out.fileno())
            os.replace(staging, path)
            os.fsync(parent)
        except OSError:
            return _refuse("OUTCOME_UNKNOWN")
        finally:
            if staging:
                staging.unlink(missing_ok=True)
        return result
    finally:
        os.close(parent)


def _command(args, request):
    if args.command == "sign-v2":
        if set(request) - {"payload", "algorithm", "policy"}:
            return _refuse("WIRE_MEMBER")
        return sign_seallink_v2_envelope(request["payload"], request["algorithm"], args.key_pem,
                                         request.get("policy"))
    if args.command == "verify-v2":
        return verify_seallink_v2_envelope(request)
    if args.command == "eval-authority-v2":
        if args.state_file:
            return _persist_transition(args.state_file, request)
        return seallink_authority_v2(request)
    result = consume_seallink_artifact_result(request)
    if args.emit_envelope and "producer_verdict" in result.get("outputs", {}):
        return project_seallink_result(request["result"], request.get("algorithms", []), request["context"])
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("sign-v2", "verify-v2", "consume-artifact-v2", "eval-authority-v2"):
        aliases = ["verify-artifact-v2"] if name == "consume-artifact-v2" else []
        sub = commands.add_parser(name, aliases=aliases)
        sub.add_argument("--input", required=True, help="JSON file or - for stdin")
        if name == "sign-v2":
            sub.add_argument("--key-pem", type=Path, action="append", required=True, help="local PEM/DER path")
        if name == "eval-authority-v2":
            sub.add_argument("--state-file", type=Path, help="existing compact F7 file, locked and atomically replaced")
        if name == "consume-artifact-v2":
            sub.add_argument("--emit-envelope", action="store_true", help="emit the mapped provider response")
    args = parser.parse_args()
    try:
        limit = 16777216
        raw = sys.stdin.buffer.read(limit + 1) if args.input == "-" else _read_bytes(Path(args.input), limit)
        if len(raw) > limit:
            raise ContractError("WIRE_SIZE")
        request = _strict(raw)
        if not isinstance(request, dict):
            raise ContractError("WIRE_MEMBER")
        result = _command(args, request)
    except ContractError as exc:
        result = _refuse(exc.code, exc.reason)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        result = _refuse("WIRE_JSON")
    except (KeyError, ValueError, TypeError, AttributeError, OSError):
        result = _refuse("WIRE_MEMBER")
    sys.stdout.buffer.write(_jcs(result))
    return int(result.get("verdict", "admit") != "admit")


if __name__ == "__main__":
    sys.exit(main())
