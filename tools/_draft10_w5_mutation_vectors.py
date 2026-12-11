#!/usr/bin/env python3
"""Curator v2 Draft.10 Wave 5A honest mutation-audit & XC-03 TOML depth conformance vectors.

Promotes all 19 pure-spec helper negative test suites (formerly hidden inside
`mutation_audit.py`'s `__delegation__` harness) into genuine public conformance
vectors, adds XC-03 cumulative TOML dotted-key / inline-table / header / array-of-tables
depth regression vectors, and closes real security-guard mutation survivors
(HIGH-3, B-T01, D9-N1, XC-03).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import struct
from typing import Any, Callable

import curator_pqc as pqc
import curator_verifier as cv
from _draft9_vectors import (
    _TRUST_KATS,
    _assemble_ticket,
    _build_custom_git_commit_sshsig,
    _with_binding_req_digest,
)
from _go_vendor_fixtures import XSYS_CPU_V0430_FILES
from _pqc_kats import PQC_KATS


def _osc7501(payload: bytes) -> str:
    return "\x1b]7501;" + base64.b64encode(payload).decode("ascii") + "\x1b\\"


def _with_lock_digest(doc: dict[str, Any]) -> dict[str, Any]:
    body = {k: v for k, v in doc.items() if k != "lock_digest"}
    ld = "sha256:" + hashlib.sha256(b"curator-lock-digest/2\x00" + cv.jcs_encode(body).encode("utf-8")).hexdigest()
    return {**body, "lock_digest": ld}


def build_draft10_w5_mutation_cases(
    ctx: cv.SpecContext,
    case_fn: Callable[..., dict[str, Any]],
    *,
    d_a: str,
    d_b: str,
    h_a: str,
    h_b: str,
) -> list[dict[str, Any]]:
    del d_b

    _DEFAULT_POS_CONTROL: dict[tuple[str, str | None, str], str] = {
        ("artifact_target_id", None, "core"): "sec-d7-artifact-target-id-fsverity-fixed-params-admit",
        ("cli_contract_gate", None, "core"): "cli-resume-explicit-session-id-admits",
        ("crypto_policy", None, "core"): "sec-crypto-valid-window-and-exact-lengths-admit",
        ("dependency_resolve", None, "core"): "sec-d6-dep-resolve-greedy-and-self-monorepo-admit",
        ("digest_compute", None, "core"): "sec-d3p2-digest-source-id-git",
        ("dir_tree_digest", None, "core"): "tree-admit-exact-file-and-byte-limits",
        ("git_resolve_and_delta", None, "core"): "sec-med06-semver-prerelease-numeric-ordering",
        ("home_launch_gate", "gateway_and_passthrough", "core"): "sec-d3-passthrough-arity1-eq-admit",
        ("home_launch_gate", None, "core"): "sec-h01-pinned-admit-with-generation-addressed-projection",
        ("http_redirects", None, "core"): "http-redirect-admit-exact-9-hops-boundary",
        ("jcs_canonical", None, "core"): "sec-go-py-jcs-html-chars-unescaped",
        ("no_proxy_match", None, "core"): "sec-d6-no-proxy-exact-apex-match-admit",
        ("ownership_and_commands", "marker_check", "core"): "sec-d9-pos-marker-check-admit",
        ("ownership_and_commands", None, "core"): "sec-cmd-posix-exe-not-stripped-admit",
        ("profile_gate", "launcher_render", "script-worker-v1"): "sec-d7-launcher-generation-script-worker-posix-golden",
        ("profile_gate", "launcher_render", "tool-provisioning-v1"): "sec-d7-launcher-generation-wheel-and-entrypoint-golden",
        ("profile_gate", "mcp_gate", "mcp-v1"): "mcp-owned-entry-clean-removal-admits-g07-c05",
        ("profile_gate", "tool_provision", "tool-provisioning-v1"): "sec-d7-tool-provision-clean-wheel-admit",
        ("profile_gate", None, "build-go-v1"): "build-go-admit-audited-vendor-xsys-asm-g12-c01",
        ("profile_gate", None, "script-worker-v1"): "script-worker-admit-isolated-flags",
        ("profile_gate", None, "session-host-v1"): "osc-7577-admit-valid-mac",
        ("profile_gate", None, "tool-provisioning-v1"): "tool-builtin-catalog-admitted-in-standard-g12-c35",
        ("repo_cache_key", None, "core"): "sec-ep-exact-2048-admit",
        ("trust_proof_gate", "gatekeeper_eval", "registry-service-v1"): "registry-gatekeeper-quorum-admits",
        ("trust_proof_gate", "verify_trust_ticket", "registry-service-v1"): "sec-d6-verify-trust-ticket-fresh-mldsa65-admit",
        ("trust_proof_gate", "witness_quorum", "registry-service-v1"): "sec-d5-witness-quorum-distinct-lineages-admit",
        ("trust_proof_gate", None, "registry-service-v1"): "registry-merkle-inclusion-admit",
        ("v1_translate", None, "v1-compat-v1"): "sec-d3p2-v1-translate-skill-schema10-golden",
        ("wire_validate", None, "core"): "wire-admit-min-spec-version-exact-200",
        ("wire_validate", None, "registry-service-v1"): "registry-checkpoint-valid-schema",
        ("wire_validate", None, "session-host-v1"): "sec-d5-wire-session-host-spawn-scm-rights-admit",
    }
    _SUBOP_POS_CONTROL: dict[tuple[str, str | None, str], str] = {
        ("digest_compute", None, "entry_value"): "sec-d4-digest-entry-value-toml-golden",
        ("profile_gate", "osc_frame", "7501"): "osc-7501-admit-exact-4096-byte-boundary",
        ("profile_gate", "osc_frame", "7577"): "osc-7577-admit-valid-mac",
        ("profile_gate", "launcher_render", "project_bin"): "sec-d7-launcher-project-bin-windows-percent-escape-golden",
        ("profile_gate", "launcher_render", "project_bin_wheel"): "sec-d9-w3-launcher-project-bin-wheel-posix-dash-golden",
        ("profile_gate", "launcher_render", "project_bin_script_worker"): "sec-d9-w3-launcher-project-bin-script-worker-windows-golden",
        ("profile_gate", "mcp_gate", "validate_entries"): "sec-d7-mcp-gate-validate-entries-admit",
        ("profile_gate", "mcp_gate", "validate_endpoint"): "sec-d7-mcp-gate-validate-endpoint-admit",
        ("cli_contract_gate", "claims_check", "derive_key"): "sec-d5-claims-derive-parent-leaf-and-opaque-admit",
        ("cli_contract_gate", "claims_check", "check_conflict"): "sec-d5-claims-derive-and-shared-shared-admit",
        ("cli_contract_gate", "claims_check", "rekey_parent_leaf"): "sec-d5-claims-rekey-parent-leaf-atomic-admit",
        ("v1_translate", None, "agent-skill"): "sec-d3p2-v1-translate-skill-schema10-golden",
        ("v1_translate", None, "skillfile"): "sec-d3p2-v1-translate-skillfile-golden",
        ("v1_translate", None, "agent-context"): "sec-d4-v1-translate-agent-context-bom-and-self-golden",
    }

    def _mk(
        cid: str,
        desc: str,
        runner: str,
        inputs: dict[str, Any],
        verdict: str,
        refusal_code: str | None = None,
        *,
        module: str = "core",
        rule_ids: list[str] | None = None,
        positive_control_id: str | None = None,
    ) -> dict[str, Any]:
        got = cv.RUNNERS[runner](ctx, inputs)
        if got.get("verdict") != verdict or got.get("refusal_code") != refusal_code:
            raise AssertionError(
                f"W5 vector {cid!r} ({runner}) expected ({verdict!r}, {refusal_code!r}), "
                f"got ({got.get('verdict')!r}, {got.get('refusal_code')!r})"
            )
        exp: dict[str, Any] = {"verdict": verdict, "refusal_code": refusal_code}
        if got.get("outputs"):
            exp["outputs"] = got["outputs"]
        kw: dict[str, Any] = {"module": module}
        if rule_ids is not None:
            kw["rule_ids"] = rule_ids
        eff_pos = positive_control_id
        if eff_pos is None and verdict != "admit":
            op_val = inputs.get("op") if isinstance(inputs.get("op"), str) else None
            sub_val: str | None = None
            if runner == "digest_compute" and isinstance(inputs.get("kind"), str):
                sub_val = inputs["kind"]
            elif runner == "v1_translate" and isinstance(inputs.get("legacy_kind"), str):
                sub_val = inputs["legacy_kind"]
            elif runner == "profile_gate" and op_val == "osc_frame":
                sub_val = inputs.get("osc_kind") if isinstance(inputs.get("osc_kind"), str) else "7501"
            elif runner == "profile_gate" and op_val == "launcher_render" and isinstance(inputs.get("kind"), str):
                sub_val = inputs["kind"]
            elif runner == "profile_gate" and op_val == "mcp_gate" and isinstance(inputs.get("action"), str):
                sub_val = inputs["action"]
            elif runner == "cli_contract_gate" and op_val == "claims_check" and isinstance(inputs.get("action"), str):
                sub_val = inputs["action"]
            eff_pos = (
                (_SUBOP_POS_CONTROL.get((runner, op_val, sub_val)) if sub_val is not None else None)
                or _DEFAULT_POS_CONTROL.get((runner, op_val, module))
                or _DEFAULT_POS_CONTROL.get((runner, op_val, "core"))
                or _DEFAULT_POS_CONTROL.get((runner, None, module))
                or _DEFAULT_POS_CONTROL.get((runner, None, "core"))
            )
        if eff_pos is not None:
            kw["positive_control_id"] = eff_pos
        return case_fn(cid, runner, desc, inputs, exp, **kw)

    # Valid base curator-project-context/2 & curator-journal/2 for strict-wire / W3 semantic tests
    proj_id = "proj-" + ("a" * 32)
    base_journal: dict[str, Any] = {
        "type": "curator-journal/2",
        "tx_id": "1" * 32,
        "operation": "config_write",
        "phase": "prepared",
        "created_at_unix": 1765000000,
        "lock_keys": ["claims.lock"],
        "holder": {"boot_id": "b1", "pid": 4242, "start_time": "1765000000", "uid": "501"},
        "steps": [
            {
                "op": "create",
                "parent_dir_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "100"},
                "target_path": "state/claims.json",
                "staging_path": "state/.curator-stage-11111111111111111111111111111111-0",
                "expected_preimage_digest": None,
                "staging_digest": d_a,
                "staging_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "101"},
            }
        ],
    }

    def _mcp_validate_ep(url: str) -> dict[str, Any]:
        return {
            "op": "mcp_gate",
            "enabled_modules": ["core", "mcp-v1"],
            "action": "validate_endpoint",
            "endpoint_url": url,
        }

    def _v1_skillfile(src_def: dict[str, Any], *, tag: str | None = None) -> dict[str, Any]:
        sk: dict[str, Any] = {"name": "a-skill", "source": "s1"}
        if tag is not None:
            sk["tag"] = tag
        return {
            "enabled_modules": ["core", "v1-compat-v1"],
            "legacy_kind": "skillfile",
            "raw_doc": {
                "schema_version": 2,
                "sources": {"s1": src_def},
                "skills": [sk],
            },
        }

    cases: list[dict[str, Any]] = [
        # =====================================================================
        # 1. XC-03: Cumulative TOML dotted-key + inline-table / header / AoT depth
        # =====================================================================
        _mk(
            "sec-d10-w5-toml-depth64-inline-dotted-admit",
            "Draft.10 W5A (XC-03): TOML 31x(a.b={) + c.d=1 exact cumulative depth 64 admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a.b = {" * 31 + "c.d = 1" + "}" * 31},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-depth65-inline-dotted-leaf-refused",
            "Draft.10 W5A (XC-03): TOML 31x(a.b={) + c.d.e=1 cumulative depth 65 refuses WIRE_SIZE",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a.b = {" * 31 + "c.d.e = 1" + "}" * 31},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-depth64-inline-dotted-admit",
        ),
        _mk(
            "sec-d10-w5-toml-depth65-32x-inline-dotted-refused",
            "Draft.10 W5A (XC-03): TOML 32x(a.b={) + c=1 cumulative depth 65 refuses WIRE_SIZE",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a.b = {" * 32 + "c = 1" + "}" * 32},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-depth64-inline-dotted-admit",
        ),
        _mk(
            "sec-d10-w5-toml-depth64-header-plus-braces-admit",
            "Draft.10 W5A (XC-03): TOML [a.b] header + 61 nested inline tables exact depth 64 admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "[a.b]\n" + "k = {" * 61 + "z = 1" + "}" * 61},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-depth65-header-plus-braces-refused",
            "Draft.10 W5A (XC-03): TOML [a.b] header + 62 nested inline tables depth 65 refuses WIRE_SIZE",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "[a.b]\n" + "k = {" * 62 + "z = 1" + "}" * 62},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-depth64-header-plus-braces-admit",
        ),
        _mk(
            "sec-d10-w5-toml-depth64-aot-plus-braces-admit",
            "Draft.10 W5A (XC-03): TOML [[a]] AoT header + 61 nested inline tables exact depth 64 admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "[[a]]\n" + "k = {" * 61 + "z = 1" + "}" * 61},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-depth65-aot-plus-braces-refused",
            "Draft.10 W5A (XC-03): TOML [[a]] AoT header + 62 nested inline tables depth 65 refuses WIRE_SIZE",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "[[a]]\n" + "k = {" * 62 + "z = 1" + "}" * 62},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-depth64-aot-plus-braces-admit",
        ),
        _mk(
            "sec-d10-w5-toml-depth64-header-63-keys-admit",
            "Draft.10 W5A (XC-03): TOML 63-segment table header exact depth 64 admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "[" + ".".join(f"k{i}" for i in range(63)) + "]\nx = 1"},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-depth65-header-64-keys-refused",
            "Draft.10 W5A (XC-03): TOML 64-segment table header depth 65 refuses WIRE_SIZE",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "[" + ".".join(f"k{i}" for i in range(64)) + "]\nx = 1"},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-depth64-header-63-keys-admit",
        ),
        _mk(
            "sec-d10-w5-toml-depth64-aot-62-keys-admit",
            "Draft.10 W5A (XC-03): TOML 62-segment AoT header exact depth 64 admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "[[" + ".".join(f"k{i}" for i in range(62)) + "]]\nx = 1"},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-depth65-aot-63-keys-refused",
            "Draft.10 W5A (XC-03): TOML 63-segment AoT header depth 65 refuses WIRE_SIZE",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "[[" + ".".join(f"k{i}" for i in range(63)) + "]]\nx = 1"},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-depth64-aot-62-keys-admit",
        ),
        _mk(
            "sec-d10-w5-toml-depth64-dotted-array-admit",
            "Draft.10 W5A (XC-03): TOML dotted key a.b + 62 nested arrays exact depth 64 admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a.b = " + "[" * 62 + "1" + "]" * 62},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-depth65-dotted-array-refused",
            "Draft.10 W5A (XC-03): TOML dotted key a.b + 63 nested arrays depth 65 refuses WIRE_SIZE",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a.b = " + "[" * 63 + "1" + "]" * 63},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-depth64-dotted-array-admit",
        ),
        # =====================================================================
        # 2. Promoted _prescan_toml_1_0 / _iter_toml_bare_value_tokens / _parse_raw_toml_to_ast / _validate_toml_ast
        # =====================================================================
        _mk(
            "sec-d10-w5-toml-valid-escapes-multiline-inline-admit",
            "Draft.10 W5A: valid TOML 1.0 escapes, multiline strings, comments, inline tables, and arrays admit",
            "digest_compute",
            {
                "kind": "entry_value",
                "syntax": "toml",
                "toml_text": (
                    'a = "\\uD7FF\\uE000\\U0010FFFF"\n'
                    'b = """x\\ \ny"""\n'
                    'c = """hi"""""\n'
                    "d = '''hi'''''\n"
                    "e = [ 1 # c\n]\n"
                    "f = [ { b = 1, c = [2, 3] }, {} ]\n"
                    "g = { b = 1 } # ok\n"
                    "h = {} # ok\n"
                    "i = { b = [1\n, 2] }\n"
                ),
            },
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-depth64-braces-admit",
            "Draft.10 W5A: TOML 63 nested inline tables exact depth 64 admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = " + "{k=" * 63 + "1" + "}" * 63},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-depth65-braces-refused",
            "Draft.10 W5A: TOML 64 nested inline tables depth 65 refuses WIRE_SIZE",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = " + "{k=" * 64 + "1" + "}" * 64},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-depth64-braces-admit",
        ),
        _mk(
            "sec-d10-w5-toml-depth64-brackets-admit",
            "Draft.10 W5A: TOML 63 nested arrays exact depth 64 admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = " + "[" * 63 + "1" + "]" * 63},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-depth65-brackets-refused",
            "Draft.10 W5A: TOML 64 nested arrays depth 65 refuses WIRE_SIZE",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = " + "[" * 64 + "1" + "]" * 64},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-depth64-brackets-admit",
        ),
        *[
            _mk(
                f"sec-d10-w5-toml-prescan-{slug}-refused",
                f"Draft.10 W5A: TOML 1.0 pre-scan rejects {slug} with {exp_code}",
                "digest_compute",
                {"kind": "entry_value", "syntax": "toml", "toml_text": raw_toml},
                "refuse",
                exp_code,
                rule_ids=["CR-WIRE-001"],
                positive_control_id="sec-d10-w5-toml-valid-escapes-multiline-inline-admit",
            )
            for slug, raw_toml, exp_code in (
                ("dangling-backslash", 'a = "\\', "WIRE_MEMBER"),
                ("esc-e-toml11", 'a = "\\e"', "WIRE_MEMBER"),
                ("esc-x-toml11", 'a = "\\x41"', "WIRE_MEMBER"),
                ("esc-unknown-q", 'a = "\\q"', "WIRE_MEMBER"),
                ("esc-short-u", 'a = "\\u123"', "WIRE_MEMBER"),
                ("esc-nonhex-u", 'a = "\\u123g"', "WIRE_MEMBER"),
                ("esc-surrogate-d800", 'a = "\\uD800"', "WIRE_STRING"),
                ("esc-surrogate-dfff", 'a = "\\uDFFF"', "WIRE_STRING"),
                ("esc-cp-gt-10ffff", 'a = "\\U00110000"', "WIRE_MEMBER"),
                ("ml-basic-trailing-bs-eof", 'a = """x\\ ', "WIRE_MEMBER"),
                ("ml-basic-bs-space-char", 'a = """x\\ y"""', "WIRE_MEMBER"),
                ("ml-basic-unterminated", 'a = """hi', "WIRE_MEMBER"),
                ("basic-newline", 'a = "hi\n"', "WIRE_MEMBER"),
                ("basic-unterminated", 'a = "hi', "WIRE_MEMBER"),
                ("ml-lit-unterminated", "a = '''hi", "WIRE_MEMBER"),
                ("lit-newline", "a = 'hi\n'", "WIRE_MEMBER"),
                ("lit-unterminated", "a = 'hi", "WIRE_MEMBER"),
                ("inline-comment", "a = { b = 1 # c\n}", "WIRE_MEMBER"),
                ("inline-multiline", "a = { b = 1\n}", "WIRE_MEMBER"),
                ("inline-trailing-comma", "a = { b = 1, }", "WIRE_MEMBER"),
                ("inline-leading-comma", "a = { , }", "WIRE_MEMBER"),
                ("inline-unterminated-comma", "a = { b = 1,", "WIRE_MEMBER"),
                ("inline-unterminated", "a = {", "WIRE_MEMBER"),
                ("array-inline-multiline", "a = [ { b = 1 }, { c = 2\n} ]", "WIRE_MEMBER"),
                ("array-inline-trailing-comma", "a = [ [ 1 ], { c = 2, } ]", "WIRE_MEMBER"),
                ("inline-after-array-comment", "a = { b = [1] # c\n}", "WIRE_MEMBER"),
                ("non-str-input", 123, "WIRE_MEMBER"),
                ("secondless-time", "t = 12:30", "WIRE_MEMBER"),
                ("leap-second-60", "t = 12:30:60", "WIRE_MEMBER"),
                ("frac-7-digits", "t = 12:30:00.1234567", "WIRE_MEMBER"),
                ("int-overflow", "n = 123456789012345678901", "WIRE_NUMBER"),
                ("float-inf-1e400", "f = 1e400", "WIRE_NUMBER"),
                ("unclosed-array", "a = [", "WIRE_MEMBER"),
            )
        ],
        _mk(
            "sec-d10-w5-toml-ast-valid-string-admit",
            "Draft.10 W5A: TOML AST string at BMP surrogate boundary admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_ast": {"toml_type": "string", "value": "a\ud7ff\ue000"}},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        *[
            _mk(
                f"sec-d10-w5-toml-ast-float-{slug}-refused",
                f"Draft.10 W5A: TOML AST invalid canonical float {slug} refuses WIRE_NUMBER",
                "digest_compute",
                {"kind": "entry_value", "syntax": "toml", "toml_ast": {"toml_type": "float", "value": raw_f}},
                "refuse",
                "WIRE_NUMBER",
                rule_ids=["CR-WIRE-001"],
                positive_control_id="sec-d10-w5-toml-ast-valid-string-admit",
            )
            for slug, raw_f in (("plus-one", "+1"), ("neg-zero", "-0"), ("leading-space", " 1"))
        ],
        # =====================================================================
        # 3. Promoted _es6_format_float / _jcs_encode_rfc8785 (via digest_compute entry_value json)
        # =====================================================================
        _mk(
            "sec-d10-w5-json-entry-es6-floats-admit",
            "Draft.10 W5A: RFC 8785 ES6 float normalization (-0.0, 0.0, -1.5, 1.23e20, 1.23e21, 1e-6, 1e-7) admits",
            "digest_compute",
            {
                "kind": "entry_value",
                "syntax": "json",
                "value": {
                    "neg_zero": -0.0,
                    "pos_zero": 0.0,
                    "neg_frac": -1.5,
                    "e20": 1.23e20,
                    "e21": 1.23e21,
                    "em6": 1e-6,
                    "em7": 1e-7,
                    "bmp_edge": "a\ud7ff\ue000",
                },
            },
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        # =====================================================================
        # 4. Promoted _parse_strict_json (via profile_gate osc_frame 7501)
        # =====================================================================
        _mk(
            "sec-d10-w5-osc7501-strict-json-admit",
            "Draft.10 W5A: OSC 7501 valid strict JSON payload (with null allowed) admits",
            "profile_gate",
            {"op": "osc_frame", "osc_kind": "7501", "frame": _osc7501(b'{"a":1,"b":true,"c":null}')},
            "admit",
            module="session-host-v1",
            rule_ids=["CR-WIRE-001"],
        ),
        *[
            _mk(
                f"sec-d10-w5-osc7501-strict-json-{slug}-refused",
                f"Draft.10 W5A: OSC 7501 strict JSON rejects {slug} with OSC_FRAME_INVALID",
                "profile_gate",
                {"op": "osc_frame", "osc_kind": "7501", "frame": _osc7501(raw_b)},
                "refuse",
                "OSC_FRAME_INVALID",
                module="session-host-v1",
                rule_ids=["CR-WIRE-001"],
                positive_control_id="sec-d10-w5-osc7501-strict-json-admit",
            )
            for slug, raw_b in (
                ("bad-utf8", b'\xff{"a":1}'),
                ("bad-syntax", b"{bad}"),
                ("top-array", b"[1,2]"),
                ("lone-surrogate", b'{"a":"\\uD800"}'),
                ("dup-key", b'{"a":1,"a":2}'),
                ("float", b'{"a":1.5}'),
                ("int-overflow", b'{"a":123456789012345678901}'),
                ("escaped-lf-forbidden", b'{"a":"x\\ny"}'),
                ("nan-constant", b'{"a":NaN}'),
            )
        ],
        # =====================================================================
        # 5. Promoted _has_lone_surrogate_escape & _check_depth_and_values (via wire_validate)
        # =====================================================================
        _mk(
            "sec-d10-w5-wire-valid-surrogate-pairs-admit",
            "Draft.10 W5A: valid JSON UTF-16 surrogate pairs U+D800+U+DC00 and U+D83D+U+DE00 admit in curator-skill/2",
            "wire_validate",
            {
                "raw_text": (
                    '{"type":"curator-skill/2","name":"demo-skill","version":"1.0.0",'
                    '"description":"pair \\uD800\\uDC00 \\uD83D\\uDE00"}'
                )
            },
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-wire-valid-surr-pair-dup-refused",
            "Draft.10 W5A: valid UTF-16 surrogate pair with duplicate key reaches Step 3b WIRE_DUPLICATE",
            "wire_validate",
            {"raw_text": '{"a":"\\uD800\\uDC00","a":1}'},
            "refuse",
            "WIRE_DUPLICATE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-wire-valid-surrogate-pairs-admit",
        ),
        _mk(
            "sec-d10-w5-wire-valid-surr-pair-max-dup-refused",
            "Draft.10 W5A: valid high/low boundary UTF-16 surrogate pair U+DBFF+U+DFFF with duplicate key reaches WIRE_DUPLICATE",
            "wire_validate",
            {"raw_text": '{"a":"\\uDBFF\\uDFFF","a":1}'},
            "refuse",
            "WIRE_DUPLICATE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-wire-valid-surrogate-pairs-admit",
        ),
        *[
            _mk(
                f"sec-d10-w5-wire-lone-surr-{slug}-refused",
                f"Draft.10 W5A: unpaired JSON UTF-16 surrogate escape ({slug}) refuses WIRE_STRING before duplicate-key check",
                "wire_validate",
                {"raw_text": raw_json},
                "refuse",
                "WIRE_STRING",
                rule_ids=["CR-WIRE-001"],
                positive_control_id="sec-d10-w5-wire-valid-surrogate-pairs-admit",
            )
            for slug, raw_json in (
                ("d800", '{"a":"\\uD800","a":1}'),
                ("dbff", '{"a":"\\uDBFF","a":1}'),
                ("dc00", '{"a":"\\uDC00","a":1}'),
                ("dfff", '{"a":"\\uDFFF","a":1}'),
                ("d800-followed-by-ascii", '{"a":"\\uD800\\u0041","a":1}'),
                ("after-esc-quote", '{"a":"x\\"\\uD800","a":1}'),
                ("after-esc-backslash", '{"a":"a\\\\","b":"\\uD800","a":1}'),
            )
        ],
        _mk(
            "sec-d10-w5-wire-depth65-nested-arrays-refused",
            "Draft.10 W5A: JSON nested array depth 65 refuses WIRE_SIZE",
            "wire_validate",
            {"raw_text": '{"a":' + ("[" * 64) + "1" + ("]" * 64) + "}"},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-wire-valid-surrogate-pairs-admit",
        ),
        _mk(
            "sec-d10-w5-wire-depth65-nested-objects-refused",
            "Draft.10 W5A: JSON nested object depth 65 refuses WIRE_SIZE",
            "wire_validate",
            {"raw_text": '{"a":' * 65 + "1" + "}" * 65},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-wire-valid-surrogate-pairs-admit",
        ),
        _mk(
            "sec-d10-w5-wire-int-gt-uint53-refused",
            "Draft.10 W5A: JSON integer MAX_UINT53 + 1 refuses WIRE_NUMBER",
            "wire_validate",
            {"raw_text": f'{{"a":{cv.MAX_UINT53 + 1}}}'},
            "refuse",
            "WIRE_NUMBER",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-wire-valid-surrogate-pairs-admit",
        ),
        # =====================================================================
        # 6. Promoted _u151_nfc, _validate_tree_paths_cr_lock_005, _validate_rel_path_segments (via dir_tree_digest)
        # =====================================================================
        _mk(
            "sec-d10-w5-tree-nfc-hangul-non-compose-admit",
            "Draft.10 W5A: valid tree paths with space, U+00A1, non-composing Hangul, and nested dir+files admit",
            "dir_tree_digest",
            {
                "entries": [
                    {"kind": "file", "path": "a b", "content": "x"},
                    {"kind": "file", "path": "a\u00a1b", "content": "y"},
                    {"kind": "file", "path": "\ud7a3\u11a8", "content": "z"},
                    {"kind": "dir", "path": "sub"},
                    {"kind": "file", "path": "sub/b.txt", "content": "1"},
                    {"kind": "file", "path": "sub/c.txt", "content": "2"},
                ]
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        *[
            _mk(
                f"sec-d10-w5-tree-nfc-collision-{slug}-refused",
                f"Draft.10 W5A: Unicode 15.1 NFC composition collision ({slug}) refuses TREE_UNSAFE",
                "dir_tree_digest",
                {
                    "entries": [
                        {"kind": "file", "path": p1, "content": "1"},
                        {"kind": "file", "path": p2, "content": "2"},
                    ]
                },
                "refuse",
                "TREE_UNSAFE",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-tree-nfc-hangul-non-compose-admit",
            )
            for slug, p1, p2 in (
                ("a-acute-grave", "a\u0301\u0300", "\u00e1\u0300"),
                ("a-grave-grave", "a\u0300\u0300", "\u00e0\u0300"),
                ("a-circ-acute", "a\u0302\u0301", "\u1ea5"),
                ("a-acute-acute", "a\u0301\u0301", "\u00e1\u0301"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-tree-crlock005-{slug}-refused",
                f"Draft.10 W5A: CR-LOCK-005 tree path conflict ({slug}) refuses TREE_UNSAFE",
                "dir_tree_digest",
                {"entries": entries},
                "refuse",
                "TREE_UNSAFE",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-tree-nfc-hangul-non-compose-admit",
            )
            for slug, entries in (
                ("dir-then-file-same", [{"kind": "dir", "path": "a"}, {"kind": "file", "path": "a", "content": "1"}]),
                ("file-under-file-prefix", [{"kind": "file", "path": "a/b.txt", "content": "1"}, {"kind": "file", "path": "a", "content": "2"}]),
                ("file-then-dir-same", [{"kind": "file", "path": "a", "content": "1"}, {"kind": "dir", "path": "a"}]),
                ("casefold-dir-prefix", [{"kind": "file", "path": "A/b.txt", "content": "1"}, {"kind": "dir", "path": "a"}]),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-rel-path-{slug}-refused",
                f"Draft.10 W5A: invalid relative path segment ({slug}) refuses TREE_UNSAFE",
                "dir_tree_digest",
                {"entries": [{"kind": "file", "path": bad_p, "content": "1"}]},
                "refuse",
                "TREE_UNSAFE",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-tree-nfc-hangul-non-compose-admit",
            )
            for slug, bad_p in (
                ("empty", ""),
                ("leading-slash", "/a"),
                ("trailing-slash", "a/"),
                ("del-7f", "a\x7fb"),
                ("c1-9f", "a\u009fb"),
            )
        ],
        # =====================================================================
        # 7. Promoted _v1_parse_source_def & _is_valid_git_tag_name (via v1_translate)
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-v1-src-{slug}-refused",
                f"Draft.10 W5A: v1 source definition invalid ({slug}) refuses SCOPE_SOURCE_INVALID",
                "v1_translate",
                _v1_skillfile(bad_sdef),
                "refuse",
                "SCOPE_SOURCE_INVALID",
                module="v1-compat-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d3p2-v1-translate-skillfile-golden",
            )
            for slug, bad_sdef in (
                ("empty", {}),
                ("local-with-url", {"kind": "local", "url": "https://example.com/a.git"}),
                ("empty-url", {"url": ""}),
                ("non-str-url", {"url": 123}),
                ("git-with-path", {"kind": "git", "path": "sub"}),
                ("dotdot-path", {"path": "../x"}),
                ("git-missing-url", {"kind": "git"}),
            )
        ],
        _mk(
            "sec-d10-w5-v1-git-tag-128-admit",
            "Draft.10 W5A: 128-char Git tag name boundary admits in v1 Skillfile",
            "v1_translate",
            _v1_skillfile({"url": "https://git.example/org/repo.git"}, tag="v" * 128),
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-git-tag-1char-admit",
            "Draft.10 W5A: 1-char Git tag name boundary admits in v1 Skillfile",
            "v1_translate",
            _v1_skillfile({"url": "https://git.example/org/repo.git"}, tag="v"),
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-v1-git-tag-{slug}-refused",
                f"Draft.10 W5A: invalid Git tag name ({slug}) refuses {exp_code}",
                "v1_translate",
                _v1_skillfile({"url": "https://git.example/org/repo.git"}, tag=bad_tag),
                "refuse",
                exp_code,
                module="v1-compat-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-v1-git-tag-1char-admit",
            )
            for slug, bad_tag, exp_code in (
                ("empty", "", "MANIFEST_INVALID"),
                ("len129", "v" * 129, "MANIFEST_INVALID"),
                ("dotdot", "a..b", "MANIFEST_INVALID"),
                ("at-brace", "a@{b", "MANIFEST_INVALID"),
                ("double-slash", "a//b", "MANIFEST_INVALID"),
                ("slash-dot", "a/.b", "MANIFEST_INVALID"),
                ("dot-slash", "a./b", "MANIFEST_INVALID"),
                ("c1-80", "v\u0080", "WIRE_STRING"),
                ("c1-9f", "v\u009f", "WIRE_STRING"),
            )
        ],
        # =====================================================================
        # 8. Promoted _validate_ascii_a_label_host (via repo_cache_key)
        # =====================================================================
        _mk(
            "sec-d10-w5-alabel-valid-example-admit",
            "Draft.10 W5A: valid ASCII A-label host example.com admits",
            "repo_cache_key",
            {"endpoint": "https://example.com/org/repo.git"},
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-alabel-{slug}-refused",
                f"Draft.10 W5A: invalid ASCII A-label host ({slug}) refuses SCOPE_SOURCE_INVALID",
                "repo_cache_key",
                {"endpoint": ep},
                "refuse",
                "SCOPE_SOURCE_INVALID",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-alabel-valid-example-admit",
            )
            for slug, ep in (
                ("empty-host", "https:///org/repo.git"),
                ("raw-ulabel-cafe", "https://caf\u00e9.com/org/repo.git"),
                ("bad-punycode-hyphen", "https://xn--abc-.com/org/repo.git"),
                ("bad-punycode-idna", "https://xn--11b5f.com/org/repo.git"),
            )
        ],
        # =====================================================================
        # 9. Promoted _check_url_ssrf_w3 & _validate_w3_wire_semantics (via wire_validate)
        # =====================================================================
        _mk(
            "sec-d10-w5-w3-url-bang-admit",
            "Draft.10 W5A: valid HTTPS MCP endpoint URL with '!' admits in mcp_gate",
            "profile_gate",
            _mcp_validate_ep("https://example.com/a!"),
            "admit",
            module="mcp-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-w3-url-{slug}-refused",
                f"Draft.10 W5A: malformed MCP endpoint URL ({slug}) refuses WIRE_MEMBER in mcp_gate",
                "profile_gate",
                _mcp_validate_ep(bad_url),
                "refuse",
                "WIRE_MEMBER",
                module="mcp-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-w3-url-bang-admit",
            )
            for slug, bad_url in (
                ("space", "https://example.com/a b"),
                ("c1-80", "https://example.com/a\u0080"),
                ("c1-9f", "https://example.com/a\u009f"),
                ("empty-host", "https:///a"),
                ("userinfo", "https://u@example.com/a"),
                ("underscore-host", "https://a_b.example.com/a"),
            )
        ],
        _mk(
            "sec-d10-w5-w3-skillfile-valid-mcp-admit",
            "Draft.10 W5A: valid Skillfile with HTTPS MCP endpoint admits",
            "wire_validate",
            {
                "enabled_modules": ["core", "mcp-v1"],
                "doc": {
                    "type": "curator-skillfile/2",
                    "sources": {},
                    "skills": [],
                    "mcp": [
                        {
                            "name": "m1",
                            "exposure_class": "read_only",
                            "auth": {"mode": "none"},
                            "server": {"kind": "endpoint", "endpoint": "https://example.com/v1"},
                        }
                    ],
                },
            },
            "admit",
            module="mcp-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-w3-skillfile-proto-source-refused",
            "Draft.10 W5A: Skillfile __proto__ source key refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-skillfile/2",
                    "sources": {"__proto__": {"kind": "git", "url": "https://github.com/org/repo.git"}},
                    "skills": [],
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-wire-valid-surrogate-pairs-admit",
        ),
        _mk(
            "sec-d10-w5-w3-skillfile-mcp-dotdot-pkg-refused",
            "Draft.10 W5A: Skillfile MCP package_ref with '..' refuses WIRE_MEMBER",
            "wire_validate",
            {
                "enabled_modules": ["core", "mcp-v1"],
                "doc": {
                    "type": "curator-skillfile/2",
                    "sources": {},
                    "skills": [],
                    "mcp": [
                        {
                            "name": "m1",
                            "exposure_class": "read_only",
                            "auth": {"mode": "none"},
                            "server": {"kind": "package", "package_ref": "bad/../pkg", "runtime_pin": "binary"},
                        }
                    ],
                },
            },
            "refuse",
            "WIRE_MEMBER",
            module="mcp-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-w3-skillfile-valid-mcp-admit",
        ),
        _mk(
            "sec-d10-w5-w3-journal-valid-admit",
            "Draft.10 W5A: minimal valid curator-journal/2 admits",
            "wire_validate",
            {"doc": base_journal},
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-w3-journal-lockkeys-{slug}-refused",
                f"Draft.10 W5A: journal invalid/duplicate lock_keys ({slug}) refuses WIRE_MEMBER",
                "wire_validate",
                {"doc": {**base_journal, "lock_keys": bad_lks}},
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-w3-journal-valid-admit",
            )
            for slug, bad_lks in (
                ("con-lock", ["con.lock"]),
                ("profile-con-lock", ["scope-profile-con.lock"]),
                ("dup-claims-lock", ["claims.lock", "claims.lock"]),
            )
        ],
        # =====================================================================
        # 10. Promoted _matches_denied_selector (via home_launch_gate gateway_and_passthrough)
        # =====================================================================
        _mk(
            "sec-d10-w5-denied-sel-short-a-vs-long-a-admit",
            "Draft.10 W5A: short flag -a does not match denied long selector --a and --ok admits",
            "home_launch_gate",
            {
                "op": "gateway_and_passthrough",
                "posture": "hardened",
                "denied_passthrough_selectors": ["--a", "--danger"],
                "allowlisted_native_tail": ["-a", "--ok"],
                "passthrough_args": ["-a", "--ok"],
            },
            "admit",
            rule_ids=["CR-HOME-001"],
        ),
        *[
            _mk(
                f"sec-d10-w5-denied-sel-{slug}-refused",
                f"Draft.10 W5A: denied passthrough selector variant ({slug}) refuses PASSTHROUGH_ARG_DENIED",
                "home_launch_gate",
                {
                    "op": "gateway_and_passthrough",
                    "posture": "hardened",
                    "denied_passthrough_selectors": denied,
                    "allowlisted_native_tail": [arg.split("=")[0]],
                    "passthrough_args": [arg],
                },
                "refuse",
                "PASSTHROUGH_ARG_DENIED",
                rule_ids=["CR-HOME-001"],
                positive_control_id="sec-d10-w5-denied-sel-short-a-vs-long-a-admit",
            )
            for slug, arg, denied in (
                ("eq-value", "--danger=1", ["--danger"]),
                ("short-slash-nonalpha", "-/", ["-z"]),
                ("short-bundle-prefix", "-ab", ["--abcd"]),
                ("long-underscore-prefix", "--a_b_c", ["--abcdef"]),
            )
        ],
        # =====================================================================
        # 11. Narrowed _DISP_NAMES / multi-line BoolOp security guard:
        #     run_provider_gate `if host_op == "reconcile" and host_admin_verified:`
        # =====================================================================
        _mk(
            "sec-d10-w5-host-spawn-verified-admin-new-session-admit",
            "Draft.10 W5A: session_host_op spawn with verified host_admin_token for new session admits",
            "provider_gate",
            {
                "op": "session_host_op",
                "host_op": "spawn",
                "session_exists": False,
                "enforce_auth": True,
                "expected_host_admin_token": "9" * 64,
                "observed_host_admin_token": "9" * 64,
                "read_capability_token": "3" * 64,
                "control_capability_token": "2" * 64,
            },
            "admit",
            rule_ids=["CR-PROV-001"],
        ),
        _mk(
            "sec-d10-w5-host-reconcile-unverified-no-session-refused",
            "Draft.10 W5A: session_host_op reconcile without verified host_admin_token refuses SESSION_UNAVAILABLE",
            "provider_gate",
            {
                "op": "session_host_op",
                "host_op": "reconcile",
                "enforce_auth": False,
                "session_exists": False,
            },
            "refuse",
            "SESSION_UNAVAILABLE",
            rule_ids=["CR-PROV-001"],
            positive_control_id="sec-d10-w5-host-spawn-verified-admin-new-session-admit",
        ),
        # =====================================================================
        # 12. _classify_hidden_unicode exact range boundaries (13 boundary kills)
        # =====================================================================
        _mk(
            "sec-d10-w5-hidden-unicode-safe-neighbors-admit",
            "Draft.10 W5A: safe non-hidden Unicode neighbors outside all DEC-20 hidden ranges admit",
            "profile_gate",
            {
                "op": "skill_content_audit",
                "mode": "audit",
                "posture": "hardened",
                "files": [
                    {
                        "path": "SKILL.md",
                        "content": (
                            "# Safe boundaries\n"
                            "tab\tok\u0020\u007e\u00a0\u200a\u2010\u2027\u202f\ufe10\n"
                        ),
                    }
                ],
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        *[
            _mk(
                f"sec-d10-w5-hidden-unicode-edge-{slug}-refused",
                f"Draft.10 W5A: hidden Unicode exact range boundary ({slug}) refuses in skill_content_audit",
                "profile_gate",
                {
                    "op": "skill_content_audit",
                    "mode": "audit",
                    "posture": "hardened",
                    "files": [{"path": "SKILL.md", "content": f"# Skill\nedge{ch}end\n"}],
                },
                "refuse",
                "ARTIFACT_POLICY_DENIED",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-hidden-unicode-safe-neighbors-admit",
            )
            for slug, ch in (
                ("vs-lo-fe00", "\ufe00"),
                ("vs-hi-fe0f", "\ufe0f"),
                ("vs-sup-lo-e0100", "\U000e0100"),
                ("vs-sup-hi-e01ef", "\U000e01ef"),
                ("bidi-lo-202a", "\u202a"),
                ("bidi-hi-202e", "\u202e"),
                ("bidi-iso-lo-2066", "\u2066"),
                ("bidi-iso-hi-2069", "\u2069"),
                ("zw-lo-200b", "\u200b"),
                ("zw-hi-200f", "\u200f"),
                ("zw-inv-lo-2060", "\u2060"),
                ("zw-inv-hi-2064", "\u2064"),
                ("tag-lo-e0000", "\U000e0000"),
                ("tag-hi-e007f", "\U000e007f"),
                ("ctrl-00", "\x00"),
                ("ctrl-1f", "\x1f"),
                ("ctrl-7f", "\x7f"),
                ("ctrl-9f", "\u009f"),
            )
        ],
        # =====================================================================
        # 13. _go_path_match_segment + build_go / build_swiftpm / build_rust / script_worker / attended_ssh / osc_frame
        # =====================================================================
        _mk(
            "sec-d10-w5-build-go-embed-class-safe-admit",
            "Draft.10 W5A: build_go valid go_embeds char class [a-z] and ? wildcard admit",
            "profile_gate",
            {
                "op": "build_go",
                "enabled_modules": ["core", "build-go-v1"],
                "package_target": "./cmd/tool",
                "go_embeds": ["assets/[a-z].txt", "assets/file?.txt"],
                "go_mod_replaces": ["local/mod"],
                "scan_files": [
                    {"path": "go.mod", "sha256": h_a, "size": 32},
                    {"path": "main.go", "sha256": h_b, "size": 64},
                ],
                "build_env": {
                    "CGO_ENABLED": "0",
                    "GOENV": "off",
                    "GOFLAGS": "",
                    "GOPROXY": "off",
                    "GOSUMDB": "off",
                    "GOTOOLCHAIN": "local",
                    "GOWORK": "off",
                },
            },
            "admit",
            module="build-go-v1",
            rule_ids=["CR-LOCK-005"],
        ),
        *[
            _mk(
                f"sec-d10-w5-go-path-match-{slug}-refused",
                f"Draft.10 W5A: build_go malformed/unsafe go_embeds pattern ({slug}) refuses SCOPE_SOURCE_INVALID",
                "profile_gate",
                {
                    "op": "build_go",
                    "enabled_modules": ["core", "build-go-v1"],
                    "package_target": "./cmd/tool",
                    "go_embeds": [pat],
                    "build_env": {
                        "CGO_ENABLED": "0",
                        "GOENV": "off",
                        "GOFLAGS": "",
                        "GOPROXY": "off",
                        "GOSUMDB": "off",
                        "GOTOOLCHAIN": "local",
                        "GOWORK": "off",
                    },
                },
                "refuse",
                "SCOPE_SOURCE_INVALID",
                module="build-go-v1",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-build-go-embed-class-safe-admit",
            )
            for slug, pat in (
                ("unclosed-lbrack", "assets["),
                ("unclosed-class-a", "assets[a"),
                ("empty-class", "assets[]"),
                ("double-dash-range", "assets[a--]"),
                ("dangling-dash-range", "assets[a-]"),
                ("eof-after-dash", "assets[a-"),
                ("unclosed-after-hi", "assets[a-z"),
                ("range-dotgit", "[.-.]git"),
                ("ctrl-space-20", "assets foo"),
                ("ctrl-7f", "assets\x7ffoo"),
                ("ctrl-9f", "assets\u009ffoo"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-go-mod-replace-{slug}-refused",
                f"Draft.10 W5A: build_go go_mod_replaces boundary char ({slug}) refuses SCOPE_SOURCE_INVALID",
                "profile_gate",
                {
                    "op": "build_go",
                    "enabled_modules": ["core", "build-go-v1"],
                    "package_target": "./cmd/tool",
                    "go_mod_replaces": [bad_rep],
                    "build_env": {
                        "CGO_ENABLED": "0",
                        "GOENV": "off",
                        "GOFLAGS": "",
                        "GOPROXY": "off",
                        "GOSUMDB": "off",
                        "GOTOOLCHAIN": "local",
                        "GOWORK": "off",
                    },
                },
                "refuse",
                "SCOPE_SOURCE_INVALID",
                module="build-go-v1",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-build-go-embed-class-safe-admit",
            )
            for slug, bad_rep in (
                ("space-20", "local mod"),
                ("del-7f", "local\x7fmod"),
                ("c1-9f", "local\u009fmod"),
            )
        ],
        _mk(
            "sec-d10-w5-build-go-non-str-env-refused",
            "Draft.10 W5A: build_go non-string optional build_env value refuses ARTIFACT_POLICY_DENIED",
            "profile_gate",
            {
                "op": "build_go",
                "enabled_modules": ["core", "build-go-v1"],
                "package_target": "./cmd/tool",
                "scan_files": [
                    {"path": "go.mod", "sha256": h_a, "size": 32},
                    {"path": "main.go", "sha256": h_b, "size": 64},
                ],
                "build_env": {
                    "CGO_ENABLED": "0",
                    "GOENV": "off",
                    "GOFLAGS": "",
                    "GOPROXY": "off",
                    "GOSUMDB": "off",
                    "GOTOOLCHAIN": "local",
                    "GOWORK": "off",
                    "TZ": 123,
                },
            },
            "refuse",
            "ARTIFACT_POLICY_DENIED",
            module="build-go-v1",
            rule_ids=["CR-LOCK-005"],
            positive_control_id="sec-d10-w5-build-go-embed-class-safe-admit",
        ),
        _mk(
            "sec-d10-w5-build-swiftpm-clean-admit",
            "Draft.10 W5A: build_swiftpm clean build with string build_env admits",
            "profile_gate",
            {
                "op": "build_swiftpm",
                "enabled_modules": ["core", "build-swiftpm-v1"],
                "platform": "darwin",
                "source_files": ["Package.swift"],
                "has_package_resolved": True,
                "containment_available": True,
                "posture": "standard",
                "source_signed": True,
                "build_env": {"SOURCE_DATE_EPOCH": "1765000000"},
            },
            "admit",
            module="build-swiftpm-v1",
            rule_ids=["CR-LOCK-005"],
        ),
        _mk(
            "sec-d10-w5-build-swiftpm-non-str-env-refused",
            "Draft.10 W5A: build_swiftpm non-string build_env value refuses ARTIFACT_POLICY_DENIED",
            "profile_gate",
            {
                "op": "build_swiftpm",
                "enabled_modules": ["core", "build-swiftpm-v1"],
                "platform": "darwin",
                "source_files": ["Package.swift"],
                "has_package_resolved": True,
                "containment_available": True,
                "posture": "standard",
                "source_signed": True,
                "build_env": {"SOURCE_DATE_EPOCH": 1765000000},
            },
            "refuse",
            "ARTIFACT_POLICY_DENIED",
            module="build-swiftpm-v1",
            rule_ids=["CR-LOCK-005"],
            positive_control_id="sec-d10-w5-build-swiftpm-clean-admit",
        ),
        _mk(
            "sec-d10-w5-build-rust-clean-admit",
            "Draft.10 W5A: build_rust clean build with string build_env admits",
            "profile_gate",
            {
                "op": "build_rust",
                "enabled_modules": ["core", "build-rust-v1"],
                "source_files": ["Cargo.toml"],
                "has_cargo_lock": True,
                "containment_available": True,
                "posture": "standard",
                "source_signed": True,
                "build_env": {"SOURCE_DATE_EPOCH": "1765000000"},
            },
            "admit",
            module="build-rust-v1",
            rule_ids=["CR-LOCK-005"],
        ),
        _mk(
            "sec-d10-w5-build-rust-non-str-env-refused",
            "Draft.10 W5A: build_rust non-string build_env value refuses ARTIFACT_POLICY_DENIED",
            "profile_gate",
            {
                "op": "build_rust",
                "enabled_modules": ["core", "build-rust-v1"],
                "source_files": ["Cargo.toml"],
                "has_cargo_lock": True,
                "containment_available": True,
                "posture": "standard",
                "source_signed": True,
                "build_env": {"SOURCE_DATE_EPOCH": 1765000000},
            },
            "refuse",
            "ARTIFACT_POLICY_DENIED",
            module="build-rust-v1",
            rule_ids=["CR-LOCK-005"],
            positive_control_id="sec-d10-w5-build-rust-clean-admit",
        ),
        *[
            _mk(
                f"sec-d10-w5-script-worker-spath-{slug}-refused",
                f"Draft.10 W5A: script_worker unsafe script_path ({slug}) refuses TREE_UNSAFE",
                "profile_gate",
                {
                    "op": "script_worker",
                    "enabled_modules": ["core", "script-worker-v1"],
                    "python_flags": ["-I", "-B", "-S"],
                    "script_path": bad_sp,
                    "script_in_sealed_store": True,
                    "site_packages_user_writable": False,
                    "containment_required": False,
                    "posture": "standard",
                },
                "refuse",
                "TREE_UNSAFE",
                module="script-worker-v1",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="script-worker-admit-isolated-flags",
            )
            for slug, bad_sp in (
                ("empty", ""),
                ("nul", "/store/a\x00b.py"),
                ("ctrl-1f", "/store/a\x1fb.py"),
                ("ctrl-7f", "/store/a\x7fb.py"),
                ("ctrl-9f", "/store/a\u009fb.py"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-script-worker-flag-{slug}-refused",
                f"Draft.10 W5A: script_worker forbidden python_flags ({slug}) refuses PASSTHROUGH_ARG_DENIED",
                "profile_gate",
                {
                    "op": "script_worker",
                    "enabled_modules": ["core", "script-worker-v1"],
                    "python_flags": ["-I", "-B", "-S", bad_f],
                    "script_path": "/store/tool.py",
                    "script_in_sealed_store": True,
                    "site_packages_user_writable": False,
                    "containment_required": False,
                    "posture": "standard",
                },
                "refuse",
                "PASSTHROUGH_ARG_DENIED",
                module="script-worker-v1",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="script-worker-admit-isolated-flags",
            )
            for slug, bad_f in (("dash-c", "-c"), ("dash-m-inline", "-mhttp.server"))
        ],
        _mk(
            "sec-d10-w5-attended-ssh-u32max-len32-admit",
            "Draft.10 W5A: attended_ssh exact u32::MAX and 32-char OpenSSH version admits",
            "profile_gate",
            {
                "op": "attended_ssh",
                "openssh_version": "4294967295.4294967295.4294967295",
                "policy_enabled": True,
                "variant_qualified": True,
                "builtin_fido_provider": True,
                "tty_available": True,
                "headless": False,
                "posture": "hardened",
            },
            "admit",
            module="attended-ssh-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-attended-ssh-ver-{slug}-refused",
                f"Draft.10 W5A: attended_ssh out-of-range OpenSSH version ({slug}) refuses QUALIFICATION_REQUIRED",
                "profile_gate",
                {
                    "op": "attended_ssh",
                    "openssh_version": bad_v,
                    "policy_enabled": True,
                    "variant_qualified": True,
                    "builtin_fido_provider": True,
                    "tty_available": True,
                    "headless": False,
                    "posture": "hardened",
                },
                "refuse",
                "QUALIFICATION_REQUIRED",
                module="attended-ssh-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-attended-ssh-u32max-len32-admit",
            )
            for slug, bad_v in (
                ("len33", "10.6." + ("0" * 28)),
                ("maj-gt-u32", "4294967296.0.0"),
                ("min-gt-u32", "10.4294967296.0"),
                ("patch-gt-u32", "10.6.4294967296"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-osc7501-frame-{slug}-refused",
                f"Draft.10 W5A: OSC 7501 invalid framing ({slug}) refuses OSC_FRAME_INVALID",
                "profile_gate",
                {"op": "osc_frame", "osc_kind": "7501", "frame": bad_fr},
                "refuse",
                "OSC_FRAME_INVALID",
                module="session-host-v1",
                rule_ids=["CR-WIRE-001"],
                positive_control_id="sec-d10-w5-osc7501-strict-json-admit",
            )
            for slug, bad_fr in (
                ("non-ascii", "\x1b]7501;caf\u00e9\x1b\\"),
                ("vt500-can-18", "\x1b]7501;e30=\x18\x1b\\"),
                ("vt500-sub-1a", "\x1b]7501;e30=\x1a\x1b\\"),
                ("bad-b64", "\x1b]7501;!!!\x1b\\"),
                ("bom-in-b64", _osc7501(b'\xef\xbb\xbf{"a":1}')),
            )
        ],
        # =====================================================================
        # 14. _validate_projection_xml_escaping (14 kills via curator-projection-plan/2)
        # =====================================================================
        _mk(
            "sec-d10-w5-proj-xml-valid-escaped-admit",
            "Draft.10 W5A: ProjectionPlan valid escaped <available_skills> XML admits",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-projection-plan/2",
                    "provider_id": "claude-code",
                    "runtime_id": "claude-code",
                    "effective_context_digest": d_a,
                    "lock_digest": d_a,
                    "harness_owned_paths": ["projects"],
                    "native_surface_interactions": [],
                    "third_party_hook_paths": [],
                    "writes": [
                        {
                            "rel_path": "CLAUDE.md",
                            "write_class": "whole_file",
                            "syntax": "raw",
                            "content_digest": d_a,
                            "content_utf8": '<available_skills><skill name="demo" path=\'a/b\'>ok &amp; &lt;tag&gt;</skill></available_skills>',
                        }
                    ],
                }
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-proj-xml-{slug}-refused",
                f"Draft.10 W5A: ProjectionPlan malformed/duplicate XML ({slug}) refuses WIRE_MEMBER",
                "wire_validate",
                {
                    "doc": {
                        "type": "curator-projection-plan/2",
                        "provider_id": "claude-code",
                        "runtime_id": "claude-code",
                        "effective_context_digest": d_a,
                        "lock_digest": d_a,
                        "harness_owned_paths": ["projects"],
                        "native_surface_interactions": [],
                        "third_party_hook_paths": [],
                        "writes": [
                            {
                                "rel_path": "CLAUDE.md",
                                "write_class": "whole_file",
                                "syntax": "raw",
                                "content_digest": d_a,
                                "content_utf8": bad_xml,
                            }
                        ],
                    }
                },
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-proj-xml-valid-escaped-admit",
            )
            for slug, bad_xml in (
                ("two-avail-blocks", "<available_skills></available_skills><available_skills></available_skills>"),
                ("nested-avail", "<available_skills><available_skills/></available_skills>"),
                ("trunc-close-tag", "<available_skills></available_skills"),
                ("mismatched-close", "<available_skills></skill></available_skills>"),
                ("trunc-open-tag", "<available_skills><skill name"),
                ("attr-missing-eq", '<available_skills><skill name "x"/></available_skills>'),
                ("attr-unquoted", "<available_skills><skill name=x/></available_skills>"),
                ("attr-unclosed-quote", '<available_skills><skill name="x/></available_skills>'),
                ("stray-close-first", "</available_skills><available_skills></available_skills>"),
            )
        ],
        # =====================================================================
        # 15. _validate_integration_env_pattern + system_policy_layer (policy_eval 16 kills)
        # =====================================================================
        _mk(
            "sec-d10-w5-integ-env-valid-admit",
            "Draft.10 W5A: env.integration_allowlist registered A2A_* and safe exact var admit",
            "policy_eval",
            {
                "op": "compose_knobs",
                "address": ["env", "integration_allowlist"],
                "higher": ["A2A_*"],
                "lower": ["A2A_*", "MY_APP_MODE"],
                "lower_is_cli": False,
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-integ-env-{slug}-refused",
                f"Draft.10 W5A: env.integration_allowlist rejects {slug} with {exp_code}",
                "policy_eval",
                {
                    "op": "compose_knobs",
                    "address": ["env", "integration_allowlist"],
                    "higher": [],
                    "lower": [bad_pat],
                    "lower_is_cli": False,
                },
                "refuse",
                exp_code,
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-integ-env-valid-admit",
            )
            for slug, bad_pat, exp_code in (
                ("non-str", 123, "CONFIG_KNOB_UNKNOWN"),
                ("lowercase", "bad_var", "ENV_RESERVED_NAME"),
                ("exact-reserved", "OPENAI_API_KEY", "ENV_RESERVED_NAME"),
                ("suffix-api-key", "MY_API_KEY", "ENV_RESERVED_NAME"),
                ("wildcard-reserved", "ANTHROPIC_*", "ENV_RESERVED_NAME"),
                ("wildcard-exact-deny", "LD_PRELOAD*", "ENV_RESERVED_NAME"),
                ("wildcard-exact-ssh-deny", "SSH_AUTH_SOC*", "ENV_RESERVED_NAME"),
                ("wildcard-prefix-deny", "CURATOR_*", "ENV_RESERVED_NAME"),
            )
        ],
        _mk(
            "sec-d10-w5-import-policy-mach-eq-sys-locked-admit",
            "Draft.10 W5A: session_import_policy machine_cross_vendor == system_cross_vendor when locked admits",
            "policy_eval",
            {
                "op": "session_import_policy",
                "posture": "standard",
                "system_cross_vendor": "confirm",
                "machine_cross_vendor": "confirm",
                "system_locked": True,
                "cross_vendor": True,
                "operator_confirmed": True,
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-import-policy-mach-stricter-locked-admit",
            "Draft.10 W5A: session_import_policy stricter machine_cross_vendor than system_cross_vendor when locked admits",
            "policy_eval",
            {
                "op": "session_import_policy",
                "posture": "standard",
                "system_cross_vendor": "allow",
                "machine_cross_vendor": "confirm",
                "system_locked": True,
                "cross_vendor": True,
                "operator_confirmed": True,
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-import-policy-no-sys-floor-mach-confirm-admit",
            "Draft.10 W5A: session_import_policy without system floor lets machine_cross_vendor tighten to confirm",
            "policy_eval",
            {
                "op": "session_import_policy",
                "posture": "standard",
                "machine_cross_vendor": "confirm",
                "system_locked": False,
                "cross_vendor": True,
                "operator_confirmed": True,
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-compose-knobs-empty-str-refused",
            "Draft.10 W5A: compose_knobs empty string in denied_algorithms refuses CONFIG_KNOB_UNKNOWN",
            "policy_eval",
            {
                "op": "compose_knobs",
                "address": ["crypto", "denied_algorithms"],
                "higher": ["p256"],
                "lower": ["p256", ""],
                "lower_is_cli": False,
            },
            "refuse",
            "CONFIG_KNOB_UNKNOWN",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d4-policy-compose-knobs-superset-only-admit",
        ),
        # =====================================================================
        # 16. _py_toml_to_ast exact date/datetime/int64 boundaries (10+ kills)
        # =====================================================================
        _mk(
            "sec-d10-w5-toml-year-and-int64-bounds-admit",
            "Draft.10 W5A: TOML exact int64 min/max and year 0001/9999 date & datetime bounds admit",
            "digest_compute",
            {
                "kind": "entry_value",
                "syntax": "toml",
                "toml_text": (
                    "imin = -9223372036854775808\n"
                    "imax = 9223372036854775807\n"
                    "dmin = 0001-01-01\n"
                    "dmax = 9999-12-31\n"
                    "dtmin = 0001-01-01T00:00:00Z\n"
                    "dtmax = 9999-12-31T23:59:59Z\n"
                ),
            },
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-int64-underflow-refused",
            "Draft.10 W5A: TOML integer -9223372036854775809 (< INT64_MIN) refuses WIRE_NUMBER",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "n = -9223372036854775809\n"},
            "refuse",
            "WIRE_NUMBER",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-year-and-int64-bounds-admit",
        ),
        _mk(
            "sec-d10-w5-toml-int64-overflow-refused",
            "Draft.10 W5A: TOML integer 9223372036854775808 (> INT64_MAX) refuses WIRE_NUMBER",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "n = 9223372036854775808\n"},
            "refuse",
            "WIRE_NUMBER",
            rule_ids=["CR-WIRE-001"],
            positive_control_id="sec-d10-w5-toml-year-and-int64-bounds-admit",
        ),
        # =====================================================================
        # 17. _allowed_lf_tab_signed_specs & _validate_w3_wire_semantics (35+ kills)
        # =====================================================================
        _mk(
            "sec-d10-w5-w3-deliver-lf-tab-text-admit",
            "Draft.10 W5A: session-host/1 deliver request permits LF and TAB inside payload.text",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": (
                    lambda p: {
                        "type": "curator-provider-envelope/2",
                        "direction": "request",
                        "role": "session-host/1",
                        "provider_id": "prov-1",
                        "operation": "deliver",
                        "operation_id": "d" * 32,
                        "deadline_ms": 5000,
                        "binding": {
                            "session_id": "ses-" + ("a" * 32),
                            "launch_id": "b" * 32,
                            "fencing_token": 1,
                            "request_digest": "sha256:"
                            + hashlib.sha256(
                                cv.jcs_encode({"operation": "deliver", "payload": p}, allow_lf=True, allow_tab=True).encode("utf-8")
                            ).hexdigest(),
                        },
                        "payload": p,
                    }
                )(
                    {
                        "operation_id": "d" * 32,
                        "session_id": "ses-" + ("a" * 32),
                        "launch_id": "b" * 32,
                        "fencing_token": 1,
                        "control_capability_token": "a" * 64,
                        "mode": "next_turn",
                        "turn_id": "turn-1",
                        "text": "line1\n\tline2",
                    }
                ),
            },
            "admit",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-w3-plan-proj-resp-lf-signed-admit",
            "Draft.10 W5A: runtime-provider/1 plan-projection response admits LF/TAB in content_utf8 and signed int in entry_value",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "runtime-provider/1",
                    "provider_id": "claude-code",
                    "operation": "plan-projection",
                    "operation_id": "a" * 32,
                    "verdict": "admit",
                    "payload": {
                        "projection_plan": {
                            "type": "curator-projection-plan/2",
                            "provider_id": "claude-code",
                            "runtime_id": "claude-code",
                            "effective_context_digest": d_a,
                            "lock_digest": d_a,
                            "harness_owned_paths": ["projects"],
                            "native_surface_interactions": [],
                            "third_party_hook_paths": [],
                            "writes": [
                                {
                                    "rel_path": "CLAUDE.md",
                                    "write_class": "whole_file",
                                    "syntax": "raw",
                                    "content_digest": d_a,
                                    "content_utf8": "line1\n\tline2",
                                },
                                {
                                    "rel_path": "settings.json",
                                    "write_class": "entry_owned",
                                    "syntax": "json",
                                    "content_digest": d_a,
                                    "entry_path": ["offset"],
                                    "entry_value": {"delta": -1},
                                },
                            ],
                        }
                    },
                }
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-w3-plan-proj-resp-bad-xml-refused",
            "Draft.10 W5A: runtime-provider/1 plan-projection response with malformed XML refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "runtime-provider/1",
                    "provider_id": "claude-code",
                    "operation": "plan-projection",
                    "operation_id": "a" * 32,
                    "verdict": "admit",
                    "payload": {
                        "projection_plan": {
                            "type": "curator-projection-plan/2",
                            "provider_id": "claude-code",
                            "runtime_id": "claude-code",
                            "effective_context_digest": d_a,
                            "lock_digest": d_a,
                            "harness_owned_paths": ["projects"],
                            "native_surface_interactions": [],
                            "third_party_hook_paths": [],
                            "writes": [
                                {
                                    "rel_path": "CLAUDE.md",
                                    "write_class": "whole_file",
                                    "syntax": "raw",
                                    "content_digest": d_a,
                                    "content_utf8": "<available_skills><skill>a < b</skill></available_skills>",
                                }
                            ],
                        }
                    },
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-w3-plan-proj-resp-lf-signed-admit",
        ),
        _mk(
            "sec-d10-w5-w3-read-tail-resp-bad-b64-refused",
            "Draft.10 W5A: session-host/1 read-tail response with non-canonical base64 refuses WIRE_MEMBER",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "session-host/1",
                    "provider_id": "prov-1",
                    "operation": "read-tail",
                    "operation_id": "a" * 32,
                    "verdict": "admit",
                    "payload": {"bytes_b64": "!!!not-b64!!!"},
                },
            },
            "refuse",
            "WIRE_MEMBER",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-w3-deliver-lf-tab-text-admit",
        ),
        _mk(
            "sec-d10-w5-w3-tool-resolve-loopback-url-refused",
            "Draft.10 W5A: tool-provider/1 resolve response with loopback download_url refuses WIRE_MEMBER",
            "wire_validate",
            {
                "enabled_modules": ["core", "tool-provisioning-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "tool-provider/1",
                    "provider_id": "tp-1",
                    "operation": "resolve",
                    "operation_id": "a" * 32,
                    "verdict": "admit",
                    "payload": {"download_url": "https://127.0.0.1/tool.tar.gz"},
                },
            },
            "refuse",
            "WIRE_MEMBER",
            module="tool-provisioning-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d9-w3-wire-lock-tool-receipt-console-scripts-admit",
        ),
        _mk(
            "sec-d10-w5-w3-tv-verify-artifact-refuse-closing-code-refused",
            "Draft.10 W5A: trust-verifier/1 verify-artifact refuse with closing refusal_code refuses WIRE_MEMBER",
            "wire_validate",
            {
                "enabled_modules": ["core", "registry-service-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "trust-verifier/1",
                    "provider_id": "tv-1",
                    "operation": "verify-artifact",
                    "operation_id": "a" * 32,
                    "binding": {"request_digest": d_a},
                    "verdict": "refuse",
                    "refusal_code": "TRUST_LOG_COMPROMISED",
                    "payload": {"details": "log compromised must use verdict close"},
                },
            },
            "refuse",
            "WIRE_MEMBER",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="registry-checkpoint-valid-schema",
        ),
        _mk(
            "sec-d10-w5-w3-attach-rw-binding-mismatch-refused",
            "Draft.10 W5A: session-host/1 writable attach request with binding.session_id mismatch refuses WIRE_MEMBER",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": (
                    lambda p: {
                        "type": "curator-provider-envelope/2",
                        "direction": "request",
                        "role": "session-host/1",
                        "provider_id": "prov-1",
                        "operation": "attach",
                        "operation_id": "a" * 32,
                        "deadline_ms": 5000,
                        "binding": {
                            "session_id": "ses-" + ("b" * 16),
                            "launch_id": "b" * 32,
                            "fencing_token": 1,
                            "request_digest": "sha256:"
                            + hashlib.sha256(cv.jcs_encode({"operation": "attach", "payload": p}).encode("utf-8")).hexdigest(),
                        },
                        "payload": p,
                    }
                )(
                    {
                        "session_id": "ses-" + ("a" * 16),
                        "launch_id": "b" * 32,
                        "fencing_token": 1,
                        "read_only": False,
                        "control_capability_token": "2" * 64,
                    }
                )
            },
            "refuse",
            "WIRE_MEMBER",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-w3-deliver-lf-tab-text-admit",
        ),
        _mk(
            "sec-d10-w5-w3-cli-recovery-class-mismatch-refused",
            "Draft.10 W5A: CLI envelope refusal with mismatched data.recovery_class != recovery_class refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-cli-envelope/2",
                    "spec_version": ctx.cfg["version"],
                    "verb": "run",
                    "verdict": "refuse",
                    "exit_code": 6,
                    "refusal_code": "OUTCOME_UNKNOWN",
                    "recovery_class": "reconcile_first",
                    "evidence_class": "observed",
                    "complete": True,
                    "obligations": [],
                    "warnings": [],
                    "data": {"recovery_class": "retry_safe"},
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-CLI-002", "CR-WIRE-008"],
            positive_control_id="sec-d10-w4a-cli-outcome-unknown-commit-failed-admit",
        ),
        # =====================================================================
        # 18. run_provider_gate, run_home_launch_gate, run_trust_proof_gate, run_crypto_policy
        # =====================================================================
        _mk(
            "sec-d10-w5-provider-register-bundled-admit",
            "Draft.10 W5A: register_provider kind='bundled' with sha256 requirement admits without external pin",
            "provider_gate",
            {
                "op": "register_provider",
                "provider_id": "builtin-prov",
                "kind": "bundled",
                "require_sha256": True,
            },
            "admit",
            rule_ids=["CR-PROV-001"],
        ),
        _mk(
            "sec-d10-w5-provider-host-fencing-uint53-max-admit",
            "Draft.10 W5A: session_host_op exact MAX_UINT53 fencing_token admits",
            "provider_gate",
            {
                "op": "session_host_op",
                "host_op": "deliver",
                "expected_fencing_token": cv.MAX_UINT53,
                "observed_fencing_token": cv.MAX_UINT53,
            },
            "admit",
            rule_ids=["CR-PROV-001"],
        ),
        _mk(
            "sec-d10-w5-provider-host-reconcile-live-session-admit",
            "Draft.10 W5A: session_host_op reconcile for live session with valid admin and control tokens admits",
            "provider_gate",
            {
                "op": "session_host_op",
                "host_op": "reconcile",
                "session_exists": True,
                "enforce_auth": True,
                "expected_host_admin_token": "9" * 64,
                "observed_host_admin_token": "9" * 64,
                "expected_control_capability_token": "2" * 64,
                "observed_control_capability_token": "2" * 64,
            },
            "admit",
            rule_ids=["CR-PROV-001"],
        ),
        _mk(
            "sec-d10-w5-home-env-secret-vars-non-list-refused",
            "Draft.10 W5A: gateway_and_passthrough non-list env_secret_vars refuses WIRE_MEMBER",
            "home_launch_gate",
            {
                "op": "gateway_and_passthrough",
                "posture": "standard",
                "env_secret_vars": "NOT_A_LIST",
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-HOME-001"],
            positive_control_id="sec-d10-w5-denied-sel-short-a-vs-long-a-admit",
        ),
        _mk(
            "sec-d10-w5-home-consumed-4096-exact-cap-admit",
            "Draft.10 W5A: lease_and_exec exact 4096 consumed_entries boundary admits",
            "home_launch_gate",
            {
                "op": "lease_and_exec",
                "now_utc": 2000,
                "issued_at_unix": 2000,
                "expires_at_unix": 2300,
                "consumed_entries": [
                    {"launch_id": f"e{i:04d}", "issued_at_unix": 1 if i == 0 else 1900}
                    for i in range(4096)
                ],
            },
            "admit",
            rule_ids=["CR-HOME-001"],
        ),
        _mk(
            "sec-d10-w5-home-env-secret-fd-4-refused",
            "Draft.10 W5A: lease_and_exec env_secret_fd=4 (< 5) refuses WIRE_MEMBER",
            "home_launch_gate",
            {"op": "lease_and_exec", "env_secret_fd": 4},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-HOME-001"],
            positive_control_id="sec-d10-w5-home-consumed-4096-exact-cap-admit",
        ),
        _mk(
            "sec-d10-w5-home-env-secret-fd-65-refused",
            "Draft.10 W5A: lease_and_exec env_secret_fd=65 (> 64) refuses WIRE_MEMBER",
            "home_launch_gate",
            {"op": "lease_and_exec", "env_secret_fd": 65},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-HOME-001"],
            positive_control_id="sec-d10-w5-home-consumed-4096-exact-cap-admit",
        ),
        _mk(
            "sec-d10-w5-home-active-lease-with-reconcile-state-admit",
            "Draft.10 W5A: lease_and_exec existing_lease_phase='active' ignores start_requested reconcile_state branch",
            "home_launch_gate",
            {
                "op": "lease_and_exec",
                "existing_lease_phase": "active",
                "reconcile_state": "not_started",
                "host_admin_authenticated": False,
            },
            "admit",
            rule_ids=["CR-HOME-001"],
        ),
        *[
            _mk(
                f"sec-d10-w5-merkle-bounds-{slug}-refused",
                f"Draft.10 W5A: merkle_inclusion invalid bounds ({slug}) refuses TICKET_PROOF_INVALID",
                "trust_proof_gate",
                {
                    "op": "merkle_inclusion",
                    "leaf_index": li,
                    "tree_size": ts,
                    "leaf_payload_hex": "6162",
                    "audit_path": ap,
                    "expected_root": "0" * 64,
                },
                "refuse",
                "TICKET_PROOF_INVALID",
                module="registry-service-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="registry-merkle-inclusion-admit",
            )
            for slug, li, ts, ap in (
                ("neg-idx", -1, 2, ["0" * 64]),
                ("zero-tree", 0, 0, []),
                ("idx-eq-size", 2, 2, ["0" * 64]),
                ("empty-audit-size2", 0, 2, []),
            )
        ],
        _mk(
            "sec-d10-w5-crypto-empty-alg-refused",
            "Draft.10 W5A: crypto policy empty algorithm string refuses CRYPTO_ALG_UNSUPPORTED",
            "crypto_policy",
            {"alg": "", "min_suite": "pqc-or-hybrid"},
            "refuse",
            "CRYPTO_ALG_UNSUPPORTED",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-crypto-valid-window-and-exact-lengths-admit",
        ),
        # =====================================================================
        # 19. Go scan-surface tree path CR-LOCK-005 conflict vectors
        # =====================================================================
        _mk(
            "sec-d10-w5-go-scan-surface-valid-admit",
            "Draft.10 W5A: Go scan surface with disjoint directory and file paths admits",
            "digest_compute",
            {
                "kind": "go_scan_surface",
                "entries": [
                    {"kind": "D", "mode": "0755", "path": "pkg", "sha256": ""},
                    {"kind": "F", "mode": "0644", "path": "pkg/main.go", "sha256": h_a},
                ],
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        *[
            _mk(
                f"sec-d10-w5-go-scan-surface-conflict-{slug}-refused",
                f"Draft.10 W5A: Go scan surface path conflict ({slug}) refuses TREE_UNSAFE",
                "digest_compute",
                {"kind": "go_scan_surface", "entries": ents},
                "refuse",
                "TREE_UNSAFE",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-go-scan-surface-valid-admit",
            )
            for slug, ents in (
                (
                    "dir-then-file-same",
                    [
                        {"kind": "D", "mode": "0755", "path": "a", "sha256": ""},
                        {"kind": "F", "mode": "0644", "path": "a", "sha256": h_a},
                    ],
                ),
                (
                    "file-then-dir-same",
                    [
                        {"kind": "F", "mode": "0644", "path": "a", "sha256": h_a},
                        {"kind": "D", "mode": "0755", "path": "a", "sha256": ""},
                    ],
                ),
                (
                    "file-parent-prefix",
                    [
                        {"kind": "F", "mode": "0644", "path": "a/b.go", "sha256": h_a},
                        {"kind": "F", "mode": "0644", "path": "a", "sha256": h_b},
                    ],
                ),
                (
                    "dir-case-fold-conflict",
                    [
                        {"kind": "F", "mode": "0644", "path": "A/b.go", "sha256": h_a},
                        {"kind": "D", "mode": "0755", "path": "a", "sha256": ""},
                    ],
                ),
            )
        ],
        # =====================================================================
        # 20. TOML 1.0 bare-value tokens, prescan, and AST validation vectors
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-toml-bare-value-{slug}-refused",
                f"Draft.10 W5A: TOML 1.1 secondless time in nested container ({slug}) refuses WIRE_MEMBER",
                "digest_compute",
                {"kind": "entry_value", "syntax": "toml", "toml_text": raw_t},
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-toml-multiline-backslash-admit",
            )
            for slug, raw_t in (
                ("arr-inline-tbl", "a = [ { b = 12:30 }, {} ]\n"),
                ("inline-tbl-arr", "a = { b = [12:30], c = 1 }\n"),
                ("arr-after-inline-tbl", "a = [ { b = 1 }, 12:30 ]\n"),
                ("inline-tbl-trailing-comma-after-arr", "a = { b = [1], }\n"),
                ("inline-tbl-trailing-comma-after-tbl", "a = { b = { c = 1 }, }\n"),
            )
        ],
        _mk(
            "sec-d10-w5-toml-multiline-backslash-admit",
            "Draft.10 W5A: TOML 1.0 multiline basic string line-ending backslash admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": 'a = """\nhello \\' + '\n   world"""\n'},
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-toml-array-trailing-comma-nested-admit",
            "Draft.10 W5A: TOML 1.0 array with trailing comma after inline table admits",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = [ { b = 1 }, ]\n"},
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-toml-raw-int-overflow-{slug}-refused",
                f"Draft.10 W5A: TOML raw integer exceeding int64 range ({slug}) refuses WIRE_NUMBER",
                "digest_compute",
                {"kind": "entry_value", "syntax": "toml", "toml_text": raw_t},
                "refuse",
                "WIRE_NUMBER",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-toml-multiline-backslash-admit",
            )
            for slug, raw_t in (
                ("dec-pos", "a = 9223372036854775808\n"),
                ("hex-pos", "a = 0x10000000000000000\n"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-toml-ast-val-{slug}-refused",
                f"Draft.10 W5A: TOML AST non-canonical value ({slug}) refuses {code}",
                "digest_compute",
                {"kind": "entry_value", "syntax": "toml", "toml_ast": ast_v},
                "refuse",
                code,
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-toml-multiline-backslash-admit",
            )
            for slug, ast_v, code in (
                ("neg-zero", {"toml_type": "float", "value": "-0.0"}, "WIRE_NUMBER"),
                ("plus-sign", {"toml_type": "float", "value": "+1.5"}, "WIRE_NUMBER"),
                ("whitespace", {"toml_type": "float", "value": "1.5 "}, "WIRE_NUMBER"),
                ("bad-type", {"toml_type": "unknown", "value": "x"}, "WIRE_MEMBER"),
            )
        ],
        # =====================================================================
        # 21. OSC 7501 strict JSON parsing & VT500 abort hygiene vectors
        # =====================================================================
        _mk(
            "sec-d10-w5-osc7501-valid-uint53-max-admit",
            "Draft.10 W5A: OSC 7501 JSON payload with MAX_UINT53 integer admits",
            "profile_gate",
            {"op": "osc_frame", "osc_kind": "7501", "frame": _osc7501(b'{"n":9007199254740991}')},
            "admit",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-osc7501-json-{slug}-refused",
                f"Draft.10 W5A: OSC 7501 invalid JSON payload ({slug}) refuses OSC_FRAME_INVALID",
                "profile_gate",
                {"op": "osc_frame", "osc_kind": "7501", "frame": fr},
                "refuse",
                "OSC_FRAME_INVALID",
                module="session-host-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-osc7501-valid-uint53-max-admit",
            )
            for slug, fr in (
                ("malformed", _osc7501(b"{bad")),
                ("non-object-arr", _osc7501(b"[1,2]")),
                ("lone-surrogate", _osc7501(b'{"a":"\\uD800"}')),
                ("dup-key", _osc7501(b'{"a":1,"a":2}')),
                ("float-val", _osc7501(b'{"a":1.5}')),
                ("neg-int", _osc7501(b'{"a":-1}')),
                ("int-21-digits", _osc7501(b'{"a":123456789012345678901}')),
                ("vt500-can-byte", "\x1b]7501;\x18e30=\x1b\\"),
                ("non-ascii-frame", "\x1b]7501;\u00e9\x1b\\"),
                ("non-canonical-b64", "\x1b]7501;e30\x1b\\"),
                ("utf8-bom-payload", _osc7501(b"\xef\xbb\xbf{}")),
            )
        ],
        # =====================================================================
        # 22. ASCII host/port, endpoint, allowlist, NO_PROXY & digest vectors
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-hostport-{slug}-refused",
                f"Draft.10 W5A: invalid repository URL host/port ({slug}) refuses SCOPE_SOURCE_INVALID",
                "repo_cache_key",
                {"endpoint": ep},
                "refuse",
                "SCOPE_SOURCE_INVALID",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-hostport-single-letter-host-admit",
            )
            for slug, ep in (
                ("leading-dash", "https://-bad.example/org/repo.git"),
                ("ipv6-unclosed", "https://[2001:db8::1/org/repo.git"),
                ("ipv6-zone", "https://[fe80::1%eth0]/org/repo.git"),
                ("ipv6-bad-port", "https://[2001:db8::1]:99999/org/repo.git"),
                ("ipv6-trailing-junk", "https://[2001:db8::1]foo/org/repo.git"),
                ("stray-rbracket", "https://a]b.example/org/repo.git"),
                ("multi-colon", "https://a:b:c/org/repo.git"),
                ("empty-host", "https://:443/org/repo.git"),
                ("port-zero", "https://git.example:0/org/repo.git"),
                ("port-alpha", "https://git.example:abc/org/repo.git"),
                ("port-leading-zero", "https://git.example:0443/org/repo.git"),
                ("ssh-empty-path", "ssh://git.example/"),
                ("all-hex-labels", "https://0x7f.0x00.0x00.0x01/org/repo.git"),
                ("punycode-ascii-only", "https://xn--aa/org/repo.git"),
            )
        ],
        _mk(
            "sec-d10-w5-hostport-single-letter-host-admit",
            "Draft.10 W5A: single-letter ASCII host endpoint admits",
            "repo_cache_key",
            {"endpoint": "https://a/org/repo.git"},
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        _mk(
            "sec-d10-w5-redirect-bare-host-allowlist-443-admit",
            "Draft.10 W5A: HTTP redirect to default HTTPS port matches bare host allowlist entry",
            "http_redirects",
            {
                "initial_url": "https://git.example/a",
                "hops": [{"status": 302, "location": "https://git.example:443/b"}],
                "allowed_endpoints": ["", "git.example"],
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-redirect-bare-host-allowlist-8443-refused",
            "Draft.10 W5A: HTTP redirect to non-443 port fails bare host allowlist entry",
            "http_redirects",
            {
                "initial_url": "https://git.example/a",
                "hops": [{"status": 302, "location": "https://git.example:8443/b"}],
                "allowed_endpoints": ["git.example"],
            },
            "refuse",
            "TRANSPORT_ENDPOINT_DENIED",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-redirect-bare-host-allowlist-443-admit",
        ),
        _mk(
            "sec-d10-w5-noproxy-url-and-host-both-admit",
            "Draft.10 W5A: NO_PROXY with both target_url and target_host prefers target_host",
            "no_proxy_match",
            {"no_proxy": "api.example", "target_url": "https://other.example/x", "target_host": "api.example"},
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-noproxy-invalid-{slug}-refused",
                f"Draft.10 W5A: NO_PROXY malformed entry ({slug}) refuses CONFIG_KNOB_UNKNOWN",
                "no_proxy_match",
                {"no_proxy": np_s, "target_host": "api.example"},
                "refuse",
                "CONFIG_KNOB_UNKNOWN",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-noproxy-url-and-host-both-admit",
            )
            for slug, np_s in (
                ("ctrl-0x1f", "a\x1fb"),
                ("slash-cidr", "10.0.0.0/8"),
                ("double-dot", "..example.com"),
            )
        ],
        _mk(
            "sec-d10-w5-digest-source-id-http-refused",
            "Draft.10 W5A: source_id digest computation with non-HTTPS endpoint refuses SCOPE_SOURCE_INVALID",
            "digest_compute",
            {"kind": "source_id", "url": "ssh://git.example/org/repo.git"},
            "refuse",
            "SCOPE_SOURCE_INVALID",
            rule_ids=["CR-LOCK-005"],
            positive_control_id="sec-d3p2-digest-source-id-git",
        ),
        _mk(
            "sec-d10-w5-digest-run-request-pruned-eq-now-refused",
            "Draft.10 W5A: run request digest with pruned_before_unix == now_utc refuses SESSION_OPERATION_CONFLICT",
            "digest_compute",
            {
                "kind": "run_request_digest",
                "operation_id": "op.d10-w5-run-req-0001",
                "owner": "operator",
                "policy_defaults_digest": d_a,
                "resolved_cwd": "/srv/work/demo",
                "workspace_file_id": {"boot_id": "b1", "file_id": "100", "platform": "linux", "volume_id": "2049"},
                "now_utc": 1765000050,
                "pruned_before_unix": 1765000050,
                "run_request": {
                    "type": "curator-run-request/2",
                    "operation_id": "op.d10-w5-run-req-0001",
                    "owner": "operator",
                    "harness": "claude-code",
                    "profile": "default",
                    "worktree_mode": "in-place",
                    "issued_at_unix": 1765000000,
                    "expires_at_unix": 1765000300,
                },
            },
            "refuse",
            "SESSION_OPERATION_CONFLICT",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d8-digest-run-request-digest-golden",
        ),
        _mk(
            "sec-d10-w5-digest-request-deliver-idemp-keeps-pipe-admit",
            "Draft.10 W5A: request_digest idempotency mode on deliver preserves env_secret_pipe_name",
            "digest_compute",
            {
                "kind": "request_digest",
                "operation": "deliver",
                "idempotency_mode": True,
                "payload": {"env_secret_pipe_name": "p1", "text": "hello"},
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        # =====================================================================
        # 23. V1 strict ingress, capability object & translation vectors
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-v1-strict-{slug}-refused",
                f"Draft.10 W5A: v1 raw text strict ingress ({slug}) refuses {code}",
                "v1_translate",
                {"legacy_kind": "agent-skill", "raw_text": raw_txt},
                "refuse",
                code,
                module="v1-compat-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d3p2-v1-translate-skill-schema10-golden",
            )
            for slug, raw_txt, code in (
                ("double-bom", "\ufeff\ufeff{}", "WIRE_JSON"),
                ("malformed-json", "{bad", "WIRE_JSON"),
                ("top-level-array", "[1,2]", "WIRE_JSON"),
                ("lone-surrogate", '{"schema_version":10,"name":"a\\uD800"}', "WIRE_STRING"),
                ("float-number", '{"schema_version":10,"x":1.5}', "WIRE_NUMBER"),
                ("neg-integer", '{"schema_version":10,"x":-1}', "WIRE_NUMBER"),
                ("depth-65", "[" * 65 + "0" + "]" * 65, "WIRE_SIZE"),
            )
        ],
        _mk(
            "sec-d10-w5-v1-cap-repo-and-prompt-scope-admit",
            "Draft.10 W5A: v1 agent-skill with filesystem repo, prompt_scope, and list capabilities admits",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "raw_doc": {
                    "schema_version": 9,
                    "name": "cap-skill",
                    "version": "1.0.0",
                    "description": "Capabilities check",
                    "capabilities": {
                        "filesystem": "repo",
                        "prompt_scope": "workspace",
                        "network": ["https"],
                    },
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-v1-cap-invalid-{slug}-refused",
                f"Draft.10 W5A: v1 agent-skill invalid capabilities ({slug}) refuses MANIFEST_INVALID",
                "v1_translate",
                {
                    "legacy_kind": "agent-skill",
                    "raw_doc": {
                        "schema_version": 9,
                        "name": "cap-bad",
                        "version": "1.0.0",
                        "description": "Invalid cap",
                        "capabilities": caps,
                    },
                },
                "refuse",
                "MANIFEST_INVALID",
                module="v1-compat-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-v1-cap-repo-and-prompt-scope-admit",
            )
            for slug, caps in (
                ("empty-prompt-scope", {"prompt_scope": ""}),
                ("empty-list-elem", {"network": [""]}),
                ("non-str-list-elem", {"network": [123]}),
                ("filesystem-bad-str", {"filesystem": "all"}),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-v1-translate-{slug}-refused",
                f"Draft.10 W5A: v1 agent-skill translation conflict ({slug}) refuses {code}",
                "v1_translate",
                {"legacy_kind": "agent-skill", "raw_doc": doc},
                "refuse",
                code,
                module="v1-compat-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-v1-cap-repo-and-prompt-scope-admit",
            )
            for slug, doc, code in (
                (
                    "dual-commands",
                    {
                        "schema_version": 9,
                        "name": "s1",
                        "version": "1.0.0",
                        "commands": [{"name": "a"}],
                        "dependencies": {"commands": [{"name": "b"}]},
                    },
                    "MANIFEST_INVALID",
                ),
                (
                    "mcp-servers-and-mcp",
                    {
                        "schema_version": 9,
                        "name": "s2",
                        "version": "1.0.0",
                        "mcp": [],
                        "dependencies": {"mcp_servers": []},
                    },
                    "MANIFEST_INVALID",
                ),
                (
                    "build-non-str-source-dir",
                    {
                        "schema_version": 9,
                        "name": "s3",
                        "version": "1.0.0",
                        "dependencies": {
                            "builds": [{"driver": "go-module-v1", "source_dir": 123, "command": "demo"}]
                        },
                    },
                    "MANIFEST_INVALID",
                ),
                (
                    "build-empty-command",
                    {
                        "schema_version": 9,
                        "name": "s4",
                        "version": "1.0.0",
                        "dependencies": {
                            "builds": [{"driver": "go-module-v1", "source_dir": "cmd/a", "command": ""}]
                        },
                    },
                    "MANIFEST_INVALID",
                ),
            )
        ],
        _mk(
            "sec-d10-w5-v1-skillfile-sv1-inline-url-admit",
            "Draft.10 W5A: v1 skillfile schema_version 1 with inline skill git url admits",
            "v1_translate",
            {
                "legacy_kind": "skillfile",
                "raw_doc": {
                    "schema_version": 1,
                    "skills": [
                        {
                            "name": "dep",
                            "url": "https://git.example/org/repo.git",
                            "dir": "skills/dep",
                            "range": "^1.0.0",
                        }
                    ],
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        # =====================================================================
        # 24. Claims check key derivation, validation & conflict vectors
        # =====================================================================
        _mk(
            "sec-d10-w5-claims-derive-file-id-admit",
            "Draft.10 W5A: claims derive_key for canonical file_id admits",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "derive_key",
                "key_kind": "file_id",
                "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "100", "boot_id": "b1"},
            },
            "admit",
            rule_ids=["CR-CLI-002"],
        ),
        *[
            _mk(
                f"sec-d10-w5-claims-derive-{slug}-refused",
                f"Draft.10 W5A: claims derive_key invalid input ({slug}) refuses WIRE_MEMBER",
                "cli_contract_gate",
                {"op": "claims_check", "action": "derive_key", **extra},
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-CLI-002"],
                positive_control_id="sec-d10-w5-claims-derive-file-id-admit",
            )
            for slug, extra in (
                ("bad-key-kind", {"key_kind": "unknown", "key": "x"}),
                ("bad-owner", {"key_kind": "file_id", "key": "file_id:linux:1:2", "owner": "BAD!!"}),
                ("empty-lease-id", {"key_kind": "file_id", "key": "file_id:linux:1:2", "lease_id": ""}),
                ("non-str-key", {"key_kind": "file_id", "key": 123}),
                ("file-id-bad-kfid", {"key_kind": "file_id", "workspace_file_id": {"platform": "linux"}}),
                (
                    "file-id-key-mismatch",
                    {
                        "key_kind": "file_id",
                        "workspace_file_id": {"platform": "linux", "volume_id": "1", "file_id": "2", "boot_id": "b1"},
                        "key": "file_id:linux:1:99",
                    },
                ),
                ("file-id-missing-key", {"key_kind": "file_id"}),
                ("file-id-u128-overflow", {"key_kind": "file_id", "key": f"file_id:linux:{1 << 128}:2"}),
                (
                    "parent-leaf-bad-leaf",
                    {
                        "key_kind": "parent_leaf",
                        "parent_dir_file_id": {"platform": "linux", "volume_id": "1", "file_id": "2", "boot_id": "b1"},
                        "leaf_hex": "ZZZ",
                    },
                ),
                (
                    "parent-leaf-key-mismatch",
                    {
                        "key_kind": "parent_leaf",
                        "parent_dir_file_id": {"platform": "linux", "volume_id": "1", "file_id": "2", "boot_id": "b1"},
                        "leaf_hex": "61" * 8,
                        "key": "parent_leaf:linux:1:2:" + ("61" * 7 + "63"),
                    },
                ),
                ("parent-leaf-missing-key", {"key_kind": "parent_leaf"}),
                ("parent-leaf-u128-overflow", {"key_kind": "parent_leaf", "key": f"parent_leaf:linux:{1 << 128}:2:" + ("61" * 8)}),
                (
                    "parent-leaf-pf-mismatch",
                    {
                        "key_kind": "parent_leaf",
                        "parent_dir_file_id": {"platform": "linux", "volume_id": "1", "file_id": "99", "boot_id": "b1"},
                        "key": "parent_leaf:linux:1:2:" + ("61" * 8),
                    },
                ),
                (
                    "parent-leaf-leaf-mismatch",
                    {
                        "key_kind": "parent_leaf",
                        "leaf_hex": "61" * 7 + "63",
                        "key": "parent_leaf:linux:1:2:" + ("61" * 8),
                    },
                ),
                ("opaque-bad-val", {"key_kind": "opaque_claim", "opaque_claim": "bad space"}),
                ("opaque-key-mismatch", {"key_kind": "opaque_claim", "opaque_claim": "db:primary", "key": "opaque:db:other"}),
                ("opaque-missing-key", {"key_kind": "opaque_claim"}),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-claims-conflict-{slug}-refused",
                f"Draft.10 W5A: claims check_conflict invalid entry ({slug}) refuses WIRE_MEMBER",
                "cli_contract_gate",
                {"op": "claims_check", "action": "check_conflict", **extra},
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-CLI-002"],
                positive_control_id="sec-d7-claims-check-multi-claim-same-lease-id-admit",
            )
            for slug, extra in (
                (
                    "existing-non-object",
                    {
                        "existing_claims": ["not-a-dict"],
                        "incoming": {"key_kind": "file_id", "key": "file_id:linux:1:2", "mode": "exclusive"},
                    },
                ),
                (
                    "parent-leaf-shared-mode",
                    {
                        "existing_claims": [],
                        "incoming": {"key_kind": "parent_leaf", "key": "parent_leaf:linux:1:2:" + ("61" * 8), "mode": "shared"},
                    },
                ),
                (
                    "non-operator-shared-mode",
                    {
                        "existing_claims": [],
                        "incoming": {
                            "key_kind": "file_id",
                            "key": "file_id:linux:1:2",
                            "mode": "shared",
                            "owner": "agent:a1",
                        },
                    },
                ),
                (
                    "created-root-bad-kfid",
                    {
                        "existing_claims": [],
                        "incoming": {
                            "key_kind": "parent_leaf",
                            "key": "parent_leaf:linux:1:2:" + ("61" * 8),
                            "mode": "exclusive",
                            "created_root_file_id": {"platform": "linux"},
                        },
                    },
                ),
                (
                    "created-root-vol-mismatch",
                    {
                        "existing_claims": [],
                        "incoming": {
                            "key_kind": "parent_leaf",
                            "key": "parent_leaf:linux:1:2:" + ("61" * 8),
                            "mode": "exclusive",
                            "created_root_file_id": {"platform": "linux", "volume_id": "99", "file_id": "3", "boot_id": "b1"},
                        },
                    },
                ),
                (
                    "created-root-boot-mismatch",
                    {
                        "existing_claims": [],
                        "incoming": {
                            "key_kind": "parent_leaf",
                            "parent_dir_file_id": {"platform": "linux", "volume_id": "1", "file_id": "2", "boot_id": "b1"},
                            "leaf_hex": "61" * 8,
                            "mode": "exclusive",
                            "created_root_file_id": {"platform": "linux", "volume_id": "1", "file_id": "3", "boot_id": "b2"},
                        },
                    },
                ),
                (
                    "created-root-key-non-str",
                    {
                        "existing_claims": [],
                        "incoming": {
                            "key_kind": "parent_leaf",
                            "key": "parent_leaf:linux:1:2:" + ("61" * 8),
                            "mode": "exclusive",
                            "created_root_key": 123,
                        },
                    },
                ),
                (
                    "created-root-key-u128-overflow",
                    {
                        "existing_claims": [],
                        "incoming": {
                            "key_kind": "parent_leaf",
                            "key": "parent_leaf:linux:1:2:" + ("61" * 8),
                            "mode": "exclusive",
                            "created_root_key": f"file_id:linux:1:{1 << 128}",
                        },
                    },
                ),
                (
                    "incoming-dual-boot-ids",
                    {
                        "existing_claims": [],
                        "incoming": {
                            "key_kind": "file_id",
                            "workspace_file_id": {"platform": "linux", "volume_id": "1", "file_id": "2", "boot_id": "b1"},
                            "parent_dir_file_id": {"platform": "linux", "volume_id": "1", "file_id": "1", "boot_id": "b2"},
                            "mode": "exclusive",
                        },
                    },
                ),
            )
        ],
        _mk(
            "sec-d10-w5-claims-rekey-u128-overflow-refused",
            "Draft.10 W5A: claims rekey_parent_leaf with Uint128 overflow volume refuses WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "rekey_parent_leaf",
                "lease_id": "lease-1",
                "parent_leaf_key": f"parent_leaf:linux:{1 << 128}:2:" + ("61" * 8),
                "workspace_file_id": {"platform": "linux", "volume_id": "1", "file_id": "3", "boot_id": "b1"},
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-CLI-002"],
            positive_control_id="sec-d5-claims-rekey-parent-leaf-atomic-admit",
        ),
        # =====================================================================
        # 25. Profile gate: script_worker, build_go, launcher_render (refusals only), harness_qual
        # =====================================================================
        _mk(
            "sec-d10-w5-script-worker-attached-xpycache-admit",
            "Draft.10 W5A: script_worker with attached -Xutf8 and -Xpycache_prefix=<abs> admits",
            "profile_gate",
            {
                "op": "script_worker",
                "script_path": "/srv/curator/store/s1/run.py",
                "python_flags": ["-E", "-s", "-B", "-P", "-Xutf8", "-Xpycache_prefix=/srv/curator/leases/sw1/py", "--"],
                "site_packages_user_writable": False,
                "script_in_sealed_store": True,
            },
            "admit",
            module="script-worker-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-script-worker-abs-{slug}-refused",
                f"Draft.10 W5A: script_worker unsafe script_path ({slug}) refuses TREE_UNSAFE",
                "profile_gate",
                {
                    "op": "script_worker",
                    "script_path": spath,
                    "python_flags": ["-E", "-s", "-B", "-P", "-Xutf8", "-Xpycache_prefix=/srv/curator/leases/sw1/py", "--"],
                    "site_packages_user_writable": False,
                    "script_in_sealed_store": True,
                },
                "refuse",
                "TREE_UNSAFE",
                module="script-worker-v1",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-script-worker-attached-xpycache-admit",
            )
            for slug, spath in (
                ("empty", ""),
                ("del-0x7f", "/srv/curator/a\x7fb.py"),
                ("c1-0x9f", "/srv/curator/a\x9fb.py"),
                ("root-slash", "/"),
                ("posix-dotdot", "/srv/curator/../etc/passwd"),
                ("win-dotdot", "C:\\srv\\..\\etc\\run.py"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-script-worker-flag-{slug}-refused",
                f"Draft.10 W5A: script_worker invalid python flag ({slug}) refuses {code}",
                "profile_gate",
                {
                    "op": "script_worker",
                    "python_flags": flgs,
                    "site_packages_user_writable": False,
                    "script_in_sealed_store": True,
                },
                "refuse",
                code,
                module="script-worker-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-script-worker-attached-xpycache-admit",
            )
            for slug, flgs, code in (
                ("attached-c", ["-E", "-s", "-B", "-P", "-Xutf8", "-Xpycache_prefix=/srv/a", "-cprint(1)", "--"], "PASSTHROUGH_ARG_DENIED"),
                ("attached-pycache-shared-tmp", ["-E", "-s", "-B", "-P", "-Xutf8", "-Xpycache_prefix=/tmp/bad", "--"], "PROVIDER_PROTOCOL_ERROR"),
                (
                    "dup-attached-pycache",
                    ["-E", "-s", "-B", "-P", "-Xutf8", "-Xpycache_prefix=/srv/a", "-Xpycache_prefix=/srv/b", "--"],
                    "PROVIDER_PROTOCOL_ERROR",
                ),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-build-go-embed-{slug}-refused",
                f"Draft.10 W5A: build_go go:embed pattern ({slug}) refuses {code}",
                "profile_gate",
                {
                    "op": "build_go",
                    "build_env": {
                        "CGO_ENABLED": "0",
                        "GOENV": "off",
                        "GOFLAGS": "",
                        "GOPROXY": "off",
                        "GOSUMDB": "off",
                        "GOTOOLCHAIN": "local",
                        "GOWORK": "off",
                    },
                    "scan_files": [{"path": "go.mod", "sha256": h_a}],
                    "go_embeds": embeds,
                },
                "refuse",
                code,
                module="build-go-v1",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="build-go-scan-surface-admit-closed-dir-g12-c17",
            )
            for slug, embeds, code in (
                ("dotgit-upper", [".GIT/config"], "SCOPE_SOURCE_INVALID"),
                ("dotgit-charclass-lower", ["assets/.g[i]t"], "SCOPE_SOURCE_INVALID"),
                ("dotgit-charclass-upper", ["assets/.G[I]T"], "SCOPE_SOURCE_INVALID"),
                ("unclosed-bracket", ["assets/foo["], "SCOPE_SOURCE_INVALID"),
                ("empty-bracket", ["assets/foo[]"], "SCOPE_SOURCE_INVALID"),
                ("trailing-backslash", ["assets/foo\\"], "SCOPE_SOURCE_INVALID"),
                ("dangling-range-dash", ["assets/foo[a-"], "SCOPE_SOURCE_INVALID"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-build-go-policy-{slug}-refused",
                f"Draft.10 W5A: build_go policy check ({slug}) refuses {code}",
                "profile_gate",
                {
                    "op": "build_go",
                    "build_env": {
                        "CGO_ENABLED": "0",
                        "GOENV": "off",
                        "GOFLAGS": "",
                        "GOPROXY": "off",
                        "GOSUMDB": "off",
                        "GOTOOLCHAIN": "local",
                        "GOWORK": "off",
                    },
                    "scan_files": [{"path": "go.mod", "sha256": h_a}],
                    **extra,
                },
                "refuse",
                code,
                module="build-go-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="build-go-scan-surface-admit-closed-dir-g12-c17",
            )
            for slug, extra, code in (
                (
                    "vendored-pkg-empty-field",
                    {"vendored_packages": [{"package_rel_dir": "", "module_path": "m", "module_version": "v1.0.0", "package_tree_sha256": d_a}]},
                    "WIRE_MEMBER",
                ),
                ("unsafe-empty-entry", {"unsafe_files": [""]}, "ARTIFACT_POLICY_DENIED"),
                (
                    "cgo-enabled-with-c-file",
                    {
                        "allow_audited_vendor_asm": True,
                        "build_env": {
                            "CGO_ENABLED": "1",
                            "GOENV": "off",
                            "GOFLAGS": "",
                            "GOPROXY": "off",
                            "GOSUMDB": "off",
                            "GOTOOLCHAIN": "local",
                            "GOWORK": "off",
                        },
                        "scan_files": [
                            {"path": "go.mod", "sha256": h_a},
                            {"path": "vendor/example.com/p/a.c", "sha256": h_b},
                        ],
                    },
                    "MANIFEST_INVALID",
                ),
            )
        ],
        # POSIX-only launcher_render refusals (reuses existing admit controls; Wave 3 compatible!)
        *[
            _mk(
                f"sec-d10-w5-launcher-{slug}-refused",
                f"Draft.10 W5A: launcher render invalid field ({slug}) refuses {code}",
                "profile_gate",
                {"op": "launcher_render", **extra},
                "refuse",
                code,
                module=mod,
                rule_ids=["CR-LOCK-005"],
                positive_control_id=pcid,
            )
            for slug, extra, code, mod, pcid in (
                (
                    "gen-wheel-slash-tool",
                    {
                        "kind": "generation_wheel",
                        "platform": "linux",
                        "tool": "bad/tool",
                    },
                    "TREE_UNSAFE",
                    "tool-provisioning-v1",
                    "sec-d7-launcher-generation-wheel-and-entrypoint-golden",
                ),
                (
                    "gen-wheel-non-str-module",
                    {
                        "kind": "generation_wheel",
                        "platform": "linux",
                        "tool": "demo",
                        "module_name": 123,
                        "attr_name": "main",
                    },
                    "WIRE_MEMBER",
                    "tool-provisioning-v1",
                    "sec-d7-launcher-generation-wheel-and-entrypoint-golden",
                ),
                (
                    "gen-bin-nfd-rel-path",
                    {
                        "kind": "generation_binary",
                        "platform": "linux",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "pkg/cafe\u0301.bin",
                    },
                    "TREE_UNSAFE",
                    "core",
                    "sec-d7-launcher-generation-binary-posix-golden",
                ),
                (
                    "gen-bin-forbidden-char-rel-path",
                    {
                        "kind": "generation_binary",
                        "platform": "linux",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "pkg/a$b.bin",
                    },
                    "TREE_UNSAFE",
                    "core",
                    "sec-d7-launcher-generation-binary-posix-golden",
                ),
                (
                    "proj-wheel-slash-tool",
                    {
                        "kind": "project_bin_wheel",
                        "platform": "linux",
                        "tool": "bad/tool",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "/srv/curator",
                        "qualified_python3": "/usr/bin/python3",
                    },
                    "TREE_UNSAFE",
                    "tool-provisioning-v1",
                    "sec-d9-w3-launcher-project-bin-wheel-posix-dash-golden",
                ),
                (
                    "proj-wheel-empty-manager-home",
                    {
                        "kind": "project_bin_wheel",
                        "platform": "linux",
                        "tool": "demo",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "",
                        "qualified_python3": "/usr/bin/python3",
                    },
                    "WIRE_MEMBER",
                    "tool-provisioning-v1",
                    "sec-d9-w3-launcher-project-bin-wheel-posix-dash-golden",
                ),
                (
                    "proj-wheel-rel-manager-home",
                    {
                        "kind": "project_bin_wheel",
                        "platform": "linux",
                        "tool": "demo",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "rel/curator",
                        "qualified_python3": "/usr/bin/python3",
                    },
                    "TREE_UNSAFE",
                    "tool-provisioning-v1",
                    "sec-d9-w3-launcher-project-bin-wheel-posix-dash-golden",
                ),
                (
                    "proj-wheel-bad-module-name",
                    {
                        "kind": "project_bin_wheel",
                        "platform": "linux",
                        "tool": "demo",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "/srv/curator",
                        "qualified_python3": "/usr/bin/python3",
                        "module_name": "bad..mod",
                        "attr_name": "main",
                    },
                    "TREE_UNSAFE",
                    "tool-provisioning-v1",
                    "sec-d9-w3-launcher-project-bin-wheel-posix-dash-golden",
                ),
                (
                    "proj-sw-empty-manager-home",
                    {
                        "kind": "project_bin_script_worker",
                        "platform": "linux",
                        "tool": "demo",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "",
                        "qualified_python3": "/usr/bin/python3",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "scripts/run.py",
                    },
                    "WIRE_MEMBER",
                    "script-worker-v1",
                    "sec-d9-w3-launcher-project-bin-script-worker-posix-dash-golden",
                ),
                (
                    "proj-bin-empty-manager-home",
                    {
                        "kind": "project_bin",
                        "platform": "linux",
                        "tool": "demo",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "bin/demo",
                    },
                    "WIRE_MEMBER",
                    "core",
                    "sec-d7-launcher-project-bin-posix-quote-escape-golden",
                ),
            )
        ],
        _mk(
            "sec-d10-w5-harness-qual-recorded-only-resume-admit",
            "Draft.10 W5A: harness qualification with recorded_resume_format only admits when current omitted",
            "profile_gate",
            {
                "op": "harness_qual",
                "qualification_record_present": True,
                "recorded_resume_format": "v1",
            },
            "admit",
            module="harness-qualification-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        # =====================================================================
        # 26. Dependency resolution, SemVer comparators & Git SSH options
        # =====================================================================
        _mk(
            "sec-d10-w5-dep-resolve-multi-tag-revision-admit",
            "Draft.10 W5A: dependency resolution attaches highest SemVer tag on pinned revision",
            "dependency_resolve",
            {
                "sources": {
                    "s1": {
                        "tags": {
                            "v1.0.0": "a" * 40,
                            "v1.2.0": "a" * 40,
                            "v2.0.0": "b" * 40,
                        },
                        "commits": {
                            "a" * 40: {"skills/alpha": {}},
                            "b" * 40: {"skills/alpha": {}},
                        },
                    }
                },
                "roots": [
                    {"name": "alpha", "source_id": "s1", "dir": "skills/alpha", "revision": "a" * 40}
                ],
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        *[
            _mk(
                f"sec-d10-w5-dep-resolve-{slug}-refused",
                f"Draft.10 W5A: dependency resolution invalid input ({slug}) refuses {code}",
                "dependency_resolve",
                inp_obj,
                "refuse",
                code,
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-dep-resolve-multi-tag-revision-admit",
            )
            for slug, inp_obj, code in (
                (
                    "non-str-tag-oid",
                    {"sources": {"s1": {"tags": {"v1.0.0": 123}}}, "roots": []},
                    "SCOPE_SOURCE_INVALID",
                ),
                (
                    "non-str-dir",
                    {
                        "sources": {"s1": {"tags": {"v1.0.0": "a" * 40}}},
                        "roots": [{"name": "alpha", "source_id": "s1", "dir": 123, "range": "^1.0.0"}],
                    },
                    "SCOPE_SOURCE_INVALID",
                ),
                (
                    "self-with-range",
                    {
                        "sources": {},
                        "roots": [{"name": "alpha", "source_id": "self", "dir": "skills/a", "range": "^1.0.0"}],
                    },
                    "MANIFEST_INVALID",
                ),
                (
                    "missing-constraint",
                    {
                        "sources": {"s1": {"tags": {"v1.0.0": "a" * 40}}},
                        "roots": [{"name": "alpha", "source_id": "s1", "dir": "skills/a"}],
                    },
                    "MANIFEST_INVALID",
                ),
                (
                    "empty-range",
                    {
                        "sources": {"s1": {"tags": {"v1.0.0": "a" * 40}}},
                        "roots": [{"name": "alpha", "source_id": "s1", "dir": "skills/a", "range": ""}],
                    },
                    "MANIFEST_INVALID",
                ),
                (
                    "invalid-range-syntax",
                    {
                        "sources": {"s1": {"tags": {"v1.0.0": "a" * 40}}},
                        "roots": [{"name": "alpha", "source_id": "s1", "dir": "skills/a", "range": "not!!a!!range"}],
                    },
                    "MANIFEST_INVALID",
                ),
                (
                    "invalid-tag-name",
                    {
                        "sources": {"s1": {"tags": {"v1.0.0": "a" * 40}}},
                        "roots": [{"name": "alpha", "source_id": "s1", "dir": "skills/a", "tag": "bad..tag"}],
                    },
                    "MANIFEST_INVALID",
                ),
                (
                    "invalid-revision-hex",
                    {
                        "sources": {"s1": {"tags": {"v1.0.0": "a" * 40}}},
                        "roots": [{"name": "alpha", "source_id": "s1", "dir": "skills/a", "revision": "not-hex"}],
                    },
                    "MANIFEST_INVALID",
                ),
                (
                    "missing-exact-tag",
                    {
                        "sources": {"s1": {"tags": {"v1.0.0": "a" * 40}}},
                        "roots": [{"name": "alpha", "source_id": "s1", "dir": "skills/a", "tag": "v9.9.9"}],
                    },
                    "SCOPE_RESOLUTION_CONFLICT",
                ),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-git-semver-{slug}-admit",
                f"Draft.10 W5A: SemVer range comparator ({slug}) selects matching release",
                "git_resolve_and_delta",
                {"url": "https://git.example/org/repo.git", "repo_tags": tags, "constraint": {"range": rng}},
                "admit",
                rule_ids=["CR-LOCK-005"],
            )
            for slug, tags, rng in (
                ("partial-major-1", {"v1.0.0": "a" * 40, "v1.5.0": "b" * 40, "v2.0.0": "c" * 40}, "1"),
                ("partial-minor-1-2", {"v1.2.0": "a" * 40, "v1.2.9": "b" * 40, "v1.3.0": "c" * 40}, "1.2"),
                ("prerelease-optin-cross-tuple", {"v1.2.3-alpha.1": "a" * 40, "v2.0.0-alpha.1": "b" * 40}, ">=1.2.3-alpha.1 <3.0.0"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-git-ssh-opt-{slug}-refused",
                f"Draft.10 W5A: Git SSH option path ({slug}) refuses SCOPE_SOURCE_INVALID",
                "git_resolve_and_delta",
                {"url": "https://git.example/org/repo.git", "ssh_path_options": [opt_v]},
                "refuse",
                "SCOPE_SOURCE_INVALID",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-git-semver-partial-major-1-admit",
            )
            for slug, opt_v in (
                ("dollar-brace", "/srv/curator/ssh/${SSH_KEY}"),
                ("semicolon", "/srv/curator/ssh/k;id"),
                ("space-0x20", "/srv/curator/ssh/my key"),
            )
        ],
        _mk(
            "sec-d10-w5-git-expected-tag-only-admit",
            "Draft.10 W5A: Git resolve with expected_tag_commit only admits when observed omitted",
            "git_resolve_and_delta",
            {
                "url": "https://git.example/org/repo.git",
                "repo_tags": {"v1.0.0": "a" * 40},
                "constraint": {"range": "^1.0.0"},
                "expected_tag_commit": "a" * 40,
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        # =====================================================================
        # 27. Wire semantics, LF/TAB/signed allowlists, XML, LaunchSpec & depth
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-proj-plan-xml-{slug}-refused",
                f"Draft.10 W5A: projection plan XML validation ({slug}) refuses WIRE_MEMBER",
                "wire_validate",
                {
                    "doc": {
                        "type": "curator-projection-plan/2",
                        "provider_id": "claude-code",
                        "runtime_id": "claude-code",
                        "effective_context_digest": d_a,
                        "lock_digest": d_a,
                        "harness_owned_paths": ["projects"],
                        "native_surface_interactions": [],
                        "third_party_hook_paths": [],
                        "writes": [write_entry],
                    }
                },
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-w3-plan-proj-resp-lf-signed-admit",
            )
            for slug, write_entry in (
                (
                    "bad-b64",
                    {
                        "rel_path": "CLAUDE.md",
                        "write_class": "whole_file",
                        "syntax": "raw",
                        "content_digest": d_a,
                        "content_base64": "!!!not-b64!!!",
                    },
                ),
                (
                    "b64-invalid-xml",
                    {
                        "rel_path": "CLAUDE.md",
                        "write_class": "whole_file",
                        "syntax": "raw",
                        "content_digest": d_a,
                        "content_base64": base64.b64encode(
                            b"<available_skills><skill>a < b</skill></available_skills>"
                        ).decode("ascii"),
                    },
                ),
                (
                    "two-avail-blocks",
                    {
                        "rel_path": "CLAUDE.md",
                        "write_class": "whole_file",
                        "syntax": "raw",
                        "content_digest": d_a,
                        "content_utf8": "<available_skills></available_skills><available_skills></available_skills>",
                    },
                ),
                (
                    "truncated-open-tag",
                    {
                        "rel_path": "CLAUDE.md",
                        "write_class": "whole_file",
                        "syntax": "raw",
                        "content_digest": d_a,
                        "content_utf8": "<available_skills><skill",
                    },
                ),
                (
                    "unquoted-attr",
                    {
                        "rel_path": "CLAUDE.md",
                        "write_class": "whole_file",
                        "syntax": "raw",
                        "content_digest": d_a,
                        "content_utf8": "<available_skills><skill id=1></skill></available_skills>",
                    },
                ),
            )
        ],
        _mk(
            "sec-d10-w5-launch-spec-exact-boundaries-admit",
            "Draft.10 W5A: launch spec with expires_at == issued_at, fd == 64, and turn_input_channel fd == 6 admits",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-launch-spec/2",
                    "binary_origin": "fixed_root",
                    "binary_path": "/opt/homebrew/bin/claude",
                    "binary_sha256": "c" * 64,
                    "credential_ref": {"channel": "inherited_fd", "fd": 64, "ref_id": "cred-ref-64"},
                    "turn_input_channel": {"kind": "file_fd", "fd": 6},
                    "d_path": ["/usr/bin", "/bin"],
                    "dependency_pins": [{"digest": d_a, "id": "claude-code-2.1", "kind": "qualification"}],
                    "effective_context_digest": d_a,
                    "effective_policy": {
                        "network_policy": "strict",
                        "network_route": "gateway",
                        "network_sensitive_egress": True,
                        "permissions_level": "prompt",
                        "permissions_mapping": "qualified",
                        "posture": "hardened",
                        "sources": {"network.route": "system-locked"},
                    },
                    "env": {"HOME": "/srv/curator"},
                    "issued_at_unix": 1765000000,
                    "expires_at_unix": 1765000000,
                    "generation_digest": d_a,
                    "home_id": "d" * 32,
                    "host_id": "native",
                    "launch_id": "d" * 32,
                    "lock_digest": d_a,
                    "owner": "operator",
                    "passthrough_argv": [],
                    "plan_digest": d_a,
                    "profile_name": "default",
                    "project_id": "proj-" + ("a" * 32),
                    "provider_argv": ["/opt/homebrew/bin/claude"],
                    "resume_policy": "confirm_all",
                    "runtime_id": "claude-code",
                    "scope": "profile",
                    "session_id": "ses-0123456789abcdef",
                    "session_mode": "new",
                    "stdin_mode": "unattached",
                    "workspace_file_id": {"boot_id": "b1", "file_id": "100", "platform": "linux", "volume_id": "2049"},
                    "workspace_path": "/srv/work/demo",
                    "worktree_mode": "in-place",
                }
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-wire-exact-depth-64-type-refused",
            "Draft.10 W5A: raw JSON at exact nesting depth 64 passes depth check and refuses WIRE_TYPE",
            "wire_validate",
            {"raw_text": '{"a":' * 63 + '{"type":"unknown/1"}' + "}" * 63},
            "refuse",
            "WIRE_TYPE",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-launch-spec-exact-boundaries-admit",
        ),
        _mk(
            "sec-d10-w5-wire-neg-uint53-min-type-refused",
            "Draft.10 W5A: raw JSON with exact -MAX_UINT53 integer passes numeric check and refuses WIRE_TYPE",
            "wire_validate",
            {"raw_text": f'{{"type":"unknown/1","n":-{cv.MAX_UINT53}}}'},
            "refuse",
            "WIRE_TYPE",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-launch-spec-exact-boundaries-admit",
        ),
        *[
            _mk(
                f"sec-d10-w5-journal-{slug}-refused",
                f"Draft.10 W5A: journal lock_keys validation ({slug}) refuses WIRE_MEMBER",
                "wire_validate",
                {
                    "doc": {
                        "type": "curator-journal/2",
                        "tx_id": "1" * 32,
                        "created_at_unix": 1765000000,
                        "holder": {"boot_id": "b1", "pid": 42, "start_time": "1765000000", "uid": "501"},
                        "operation": "generation_publish",
                        "phase": "preimage_verified",
                        "lock_keys": lks,
                        "steps": [
                            {
                                "op": "publish_dir",
                                "expected_preimage_digest": None,
                                "parent_dir_file_id": {"boot_id": "b1", "file_id": "100", "platform": "linux", "volume_id": "1"},
                                "staging_digest": d_a,
                                "staging_file_id": {"boot_id": "b1", "file_id": "101", "platform": "linux", "volume_id": "1"},
                                "staging_path": "generations/sha256/.curator-stage-" + ("1" * 32) + "-0",
                                "target_path": "generations/sha256/" + ("a" * 64),
                            }
                        ],
                    }
                },
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d3p2-schema-store-meta-and-journal-multi-lock-admit",
            )
            for slug, lks in (
                ("win-reserved-profile-con", ["scope-profile-con.lock"]),
                ("duplicate-lock-key", ["trust.lock", "trust.lock"]),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-skill-{slug}-refused",
                f"Draft.10 W5A: skill manifest wire semantics ({slug}) refuses {code}",
                "wire_validate",
                {"enabled_modules": ["core", "mcp-v1"], "doc": doc},
                "refuse",
                code,
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-launch-spec-exact-boundaries-admit",
            )
            for slug, doc, code in (
                (
                    "proto-pollution-source",
                    {
                        "type": "curator-skill/2",
                        "name": "s1",
                        "version": "1.0.0",
                        "sources": {"__proto__": "https://git.example/a/b.git"},
                    },
                    "WIRE_MEMBER",
                ),
                (
                    "dep-skill-loopback-url",
                    {
                        "type": "curator-skill/2",
                        "name": "s2",
                        "version": "1.0.0",
                        "dependencies": {
                            "skills": [{"name": "dep", "source": "https://127.0.0.1/a/b.git", "dir": "skills/dep", "range": "^1.0.0"}]
                        },
                    },
                    "TRANSPORT_ENDPOINT_DENIED",
                ),
                (
                    "mcp-package-bad-ref",
                    {
                        "type": "curator-skill/2",
                        "name": "s3",
                        "version": "1.0.0",
                        "dependencies": {
                            "mcp": [
                                {
                                    "name": "m1",
                                    "server": {"kind": "package", "package_ref": "bad/../pkg"},
                                }
                            ]
                        },
                    },
                    "WIRE_MEMBER",
                ),
            )
        ],
        _mk(
            "sec-d10-w5-context-manifest-skill-loopback-refused",
            "Draft.10 W5A: context manifest requires.skills loopback URL refuses TRANSPORT_ENDPOINT_DENIED",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-context-manifest/2",
                    "name": "ctx-1",
                    "version": "1.0.0",
                    "weight": 10,
                    "modules": [{"id": "role", "path": "CONTEXT.md"}],
                    "requires": {
                        "skills": [
                            {
                                "name": "sk1",
                                "source": "https://127.0.0.1/a/b.git",
                                "dir": "skills/sk1",
                                "mode": "runtime",
                                "range": "^1.0.0",
                            }
                        ]
                    },
                }
            },
            "refuse",
            "TRANSPORT_ENDPOINT_DENIED",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d4-context-manifest-requires-contexts-and-self-admit",
        ),
        _mk(
            "sec-d10-w5-config-machine-cred-loopback-refused",
            "Draft.10 W5A: machine config transport_credentials loopback origin refuses TRANSPORT_ENDPOINT_DENIED",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-config-machine/2",
                    "transport_credentials": [
                        {
                            "canonical_origin": "https://127.0.0.1:443",
                            "protocol": "https",
                            "broker_ref": "tok-1",
                        }
                    ],
                }
            },
            "refuse",
            "TRANSPORT_ENDPOINT_DENIED",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-launch-spec-exact-boundaries-admit",
        ),
        *[
            _mk(
                f"sec-d10-w5-lock-{slug}-refused",
                f"Draft.10 W5A: lockfile wire semantics ({slug}) refuses {code}",
                "wire_validate",
                {"enabled_modules": mods, "doc": doc},
                "refuse",
                code,
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-launch-spec-exact-boundaries-admit",
            )
            for slug, mods, doc, code in (
                (
                    "by-requirer-bad-range",
                    ["core"],
                    {
                        "type": "curator-lock/2",
                        "spec_version": "2.0.0",
                        "scope": "profile",
                        "profile_name": "default",
                        "lock_digest": d_a,
                        "protected_commands_pin": {"digest": d_a, "version": "2.0.0"},
                        "entries": [
                            {
                                "manifest_mode": "manifest",
                                "mode": "full",
                                "requested": {"by_requirer": {"sk1": {"range": "bad!!range"}, "sk2": {"range": "^1.0.0"}}},
                                "resource_id": {"dir": "skills/a", "kind": "skill", "name": "a", "scope": "profile", "source_id": "s1"},
                                "tree_digest": d_a,
                            }
                        ],
                    },
                    "MANIFEST_INVALID",
                ),
                (
                    "mcp-package-bad-ref",
                    ["core", "mcp-v1"],
                    {
                        "type": "curator-lock/2",
                        "spec_version": "2.0.0",
                        "scope": "profile",
                        "profile_name": "default",
                        "lock_digest": d_a,
                        "protected_commands_pin": {"digest": d_a, "version": "2.0.0"},
                        "entries": [
                            {
                                "manifest_mode": "manifest",
                                "mode": "full",
                                "requested": {"range": "^1.0.0"},
                                "resource_id": {"dir": "mcp/m1", "kind": "mcp", "name": "m1", "scope": "profile", "source_id": "s1"},
                                "tree_digest": d_a,
                                "mcp_pin": {
                                    "server_kind": "package",
                                    "package_ref": "bad/../pkg",
                                    "package_digest": d_a,
                                },
                            }
                        ],
                    },
                    "WIRE_MEMBER",
                ),
                (
                    "mcp-module-disabled",
                    ["core"],
                    _with_lock_digest(
                        {
                            "type": "curator-lock/2",
                            "spec_version": "2.0.0",
                            "scope": "profile",
                            "profile_name": "default",
                            "protected_commands_pin": {"digest": d_a, "version": "2.0.0"},
                            "entries": [
                                {
                                    "manifest_mode": "manifest",
                                    "requested": {"range": "^1.0.0"},
                                    "resource_id": {"dir": "mcp/m1", "kind": "mcp", "name": "m1", "scope": "profile", "source_id": "s1"},
                                    "tree_digest": d_a,
                                    "mcp_pin": {
                                        "server_kind": "package",
                                        "package_ref": "a@1",
                                        "auth_mode": "none",
                                        "definition_digest": d_a,
                                        "exposure_class": "read_only",
                                    },
                                }
                            ],
                        }
                    ),
                    "MODULE_UNSUPPORTED",
                ),
                (
                    "tool-module-disabled",
                    ["core"],
                    _with_lock_digest(
                        {
                            "type": "curator-lock/2",
                            "spec_version": "2.0.0",
                            "scope": "profile",
                            "profile_name": "default",
                            "protected_commands_pin": {"digest": d_a, "version": "2.0.0"},
                            "entries": [
                                {
                                    "manifest_mode": "manifest",
                                    "requested": {"range": "^1.0.0"},
                                    "resource_id": {"dir": "tools/t1", "kind": "tool", "name": "t1", "scope": "profile", "source_id": "s1"},
                                    "tree_digest": d_a,
                                }
                            ],
                        }
                    ),
                    "MODULE_UNSUPPORTED",
                ),
            )
        ],
        _mk(
            "sec-d10-w5-cli-unknown-secondary-refusal-code-refused",
            "Draft.10 W5A: CLI envelope with unregistered secondary_refusal_code refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-cli-envelope/2",
                    "spec_version": ctx.cfg["version"],
                    "verb": "run",
                    "verdict": "refuse",
                    "exit_code": 6,
                    "refusal_code": "OUTCOME_UNKNOWN",
                    "secondary_refusal_code": "UNREGISTERED_CODE_XYZ",
                    "recovery_class": "reconcile_first",
                    "evidence_class": "observed",
                    "complete": True,
                    "obligations": [],
                    "warnings": [],
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-CLI-002", "CR-WIRE-008"],
            positive_control_id="sec-d10-w4a-cli-outcome-unknown-commit-failed-admit",
        ),
        _mk(
            "sec-d10-w5-w3-read-tail-resp-valid-b64-admit",
            "Draft.10 W5A: session-host/1 read-tail response with canonical tail_b64 admits",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "session-host/1",
                    "provider_id": "prov-1",
                    "operation": "read-tail",
                    "operation_id": "a" * 32,
                    "verdict": "admit",
                    "payload": {"tail_b64": "YWJj", "truncated": False},
                },
            },
            "admit",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-w3-cred-broker-resolve-secret-nul-refused",
            "Draft.10 W5A: credential-broker/1 resolve-env-secret response with NUL byte refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "credential-broker/1",
                    "provider_id": "cb-1",
                    "operation": "resolve-env-secret",
                    "operation_id": "a" * 32,
                    "verdict": "admit",
                    "payload": {"env_var": "API_KEY", "ephemeral": True, "secret_value_b64": "YQA="},
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-w3-plan-proj-resp-lf-signed-admit",
        ),
        _mk(
            "sec-d10-w5-w3-reconcile-req-same-hat-ct-refused",
            "Draft.10 W5A: session-host/1 reconcile request with host_admin_token equal to control token refuses WIRE_MEMBER",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": (
                    lambda p: {
                        "type": "curator-provider-envelope/2",
                        "direction": "request",
                        "role": "session-host/1",
                        "provider_id": "prov-1",
                        "operation": "reconcile",
                        "operation_id": "a" * 32,
                        "deadline_ms": 5000,
                        "binding": {
                            "session_id": "ses-" + ("a" * 16),
                            "launch_id": "b" * 32,
                            "fencing_token": 1,
                            "request_digest": "sha256:"
                            + hashlib.sha256(cv.jcs_encode({"operation": "reconcile", "payload": p}).encode("utf-8")).hexdigest(),
                        },
                        "payload": p,
                    }
                )(
                    {
                        "operation_id": "a" * 32,
                        "session_id": "ses-" + ("a" * 16),
                        "fencing_token": 1,
                        "host_admin_token": "9" * 64,
                        "control_capability_token": "9" * 64,
                    }
                ),
            },
            "refuse",
            "WIRE_MEMBER",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-w3-deliver-lf-tab-text-admit",
        ),
        _mk(
            "sec-d10-w5-w3-deliver-resp-lf-refused",
            "Draft.10 W5A: session-host/1 deliver response rejects LF in payload.text",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "session-host/1",
                    "provider_id": "prov-1",
                    "operation": "deliver",
                    "operation_id": "a" * 32,
                    "verdict": "admit",
                    "payload": {"accepted": True, "delivery_state": "submitted", "text": "line1\nline2"},
                },
            },
            "refuse",
            "WIRE_STRING",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-w3-read-tail-resp-valid-b64-admit",
        ),
        _mk(
            "sec-d10-w5-w3-spawn-req-signed-entry-value-wire-member-refused",
            "Draft.10 W5A: session-host/1 spawn request allows signed negative int inside native_trust_projection.entry_value before schema check",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": (
                    lambda p: {
                        "type": "curator-provider-envelope/2",
                        "direction": "request",
                        "role": "session-host/1",
                        "provider_id": "prov-1",
                        "operation": "spawn",
                        "operation_id": "a" * 32,
                        "deadline_ms": 5000,
                        "binding": {
                            "session_id": "ses-" + ("a" * 16),
                            "launch_id": "b" * 32,
                            "fencing_token": 1,
                            "request_digest": "sha256:"
                            + hashlib.sha256(
                                cv.jcs_encode({"operation": "spawn", "payload": p}, allow_signed_int=True).encode("utf-8")
                            ).hexdigest(),
                        },
                        "payload": p,
                    }
                )(
                    {
                        "operation_id": "a" * 32,
                        "session_id": "ses-" + ("a" * 16),
                        "launch_id": "b" * 32,
                        "fencing_token": 1,
                        "host_admin_token": "9" * 64,
                        "control_capability_token": "2" * 64,
                        "read_capability_token": "3" * 64,
                        "launch_spec": {
                            "native_trust_projection": {"entry_value": {"delta": -42}},
                        },
                    }
                ),
            },
            "refuse",
            "WIRE_MEMBER",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-w3-deliver-lf-tab-text-admit",
        ),
        _mk(
            "sec-d10-w5-w3-tv-verify-artifact-req-lf-summary-wire-member-refused",
            "Draft.10 W5A: trust-verifier/1 verify-artifact request allows LF in claim summary before schema check",
            "wire_validate",
            {
                "enabled_modules": ["core", "registry-service-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": "trust-verifier/1",
                    "provider_id": "tv-1",
                    "operation": "verify-artifact",
                    "operation_id": "a" * 32,
                    "deadline_ms": 5000,
                    "binding": {"request_digest": d_a},
                    "payload": {
                        "ticket": {
                            "notarizations": [
                                {"payload": {"claims": [{"summary": "line1\nline2"}]}}
                            ]
                        }
                    },
                },
            },
            "refuse",
            "WIRE_MEMBER",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="registry-checkpoint-valid-schema",
        ),
        _mk(
            "sec-d10-w5-w3-tv-verify-bundle-req-lf-summary-wire-member-refused",
            "Draft.10 W5A: trust-verifier/1 verify-bundle request allows LF in bundle claim summary before schema check",
            "wire_validate",
            {
                "enabled_modules": ["core", "registry-service-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": "trust-verifier/1",
                    "provider_id": "tv-1",
                    "operation": "verify-bundle",
                    "operation_id": "a" * 32,
                    "deadline_ms": 5000,
                    "binding": {"request_digest": d_a},
                    "payload": {
                        "bundle": {
                            "tickets": [
                                {
                                    "notarizations": [
                                        {"payload": {"claims": [{"summary": "line1\nline2"}]}}
                                    ]
                                }
                            ]
                        }
                    },
                },
            },
            "refuse",
            "WIRE_MEMBER",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="registry-checkpoint-valid-schema",
        ),
        # =====================================================================
        # 28. Provider gate, home launch gate, policy eval, crypto & trust proof
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-provider-host-{slug}-refused",
                f"Draft.10 W5A: session_host_op invalid field ({slug}) refuses WIRE_MEMBER",
                "provider_gate",
                {"op": "session_host_op", **extra},
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-PROV-001"],
                positive_control_id="sec-d10-w5-provider-host-fencing-uint53-max-admit",
            )
            for slug, extra in (
                ("read-only-non-bool", {"host_op": "attach", "read_only": "yes"}),
                ("deliver-msg-ctrunc-non-bool", {"host_op": "deliver", "msg_ctrunc": "yes"}),
            )
        ],
        _mk(
            "sec-d10-w5-provider-host-deliver-session-not-exists-refused",
            "Draft.10 W5A: session_host_op deliver when session is absent refuses SESSION_UNAVAILABLE",
            "provider_gate",
            {"op": "session_host_op", "host_op": "deliver", "session_exists": False},
            "refuse",
            "SESSION_UNAVAILABLE",
            rule_ids=["CR-PROV-001"],
            positive_control_id="sec-d10-w5-provider-host-fencing-uint53-max-admit",
        ),
        _mk(
            "sec-d10-w5-home-denied-sel-long-flag-vs-short-admit",
            "Draft.10 W5A: passthrough long flag containing denied short flag letter admits",
            "home_launch_gate",
            {
                "op": "gateway_and_passthrough",
                "posture": "standard",
                "denied_passthrough_selectors": ["-x"],
                "passthrough_args": ["--exit"],
            },
            "admit",
            rule_ids=["CR-HOME-001"],
        ),
        *[
            _mk(
                f"sec-d10-w5-home-denied-sel-{slug}-refused",
                f"Draft.10 W5A: passthrough selector match ({slug}) refuses PASSTHROUGH_ARG_DENIED",
                "home_launch_gate",
                {
                    "op": "gateway_and_passthrough",
                    "posture": "standard",
                    "denied_passthrough_selectors": d_sels,
                    "passthrough_args": p_argv,
                },
                "refuse",
                "PASSTHROUGH_ARG_DENIED",
                rule_ids=["CR-HOME-001"],
                positive_control_id="sec-d10-w5-home-denied-sel-long-flag-vs-short-admit",
            )
            for slug, d_sels, p_argv in (
                ("exact-eq-arg", ["--opt=val"], ["--opt=val"]),
                ("positional-key-with-eq", ["exec"], ["EXEC=1"]),
            )
        ],
        _mk(
            "sec-d10-w5-policy-session-import-eq-floor-locked-admit",
            "Draft.10 W5A: session_import_policy with machine value equal to locked system floor admits",
            "policy_eval",
            {
                "op": "session_import_policy",
                "posture": "standard",
                "system_cross_vendor": "confirm",
                "system_locked": True,
                "machine_cross_vendor": "confirm",
                "cross_vendor": False,
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-policy-disposable-pattern-literal-subset-admit",
            "Draft.10 W5A: workspace disposable_patterns literal segment matches system wildcard pattern",
            "policy_eval",
            {
                "op": "compose_knobs",
                "address": ["workspace", "disposable_patterns"],
                "higher": ["build/*.tmp"],
                "lower": ["build/cache.tmp"],
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-crypto-mut-{slug}-refused",
                f"Draft.10 W5A: crypto policy guard ({slug}) refuses {code}",
                "crypto_policy",
                inp_obj,
                "refuse",
                code,
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-crypto-valid-window-and-exact-lengths-admit",
            )
            for slug, inp_obj, code in (
                (
                    "multisig-unknown-kid",
                    {
                        "threshold": 1,
                        "trust_anchors": [{"key_id": "k1", "alg": None, "pubkey": "A" * 43, "roles": ["artifact_signer"]}],
                        "multi_signatures": [{"key_id": "unknown-kid"}],
                    },
                    "CRYPTO_KEY_INVALID",
                ),
                (
                    "git-empty-expected-alg",
                    {"git_object_utf8": "tree abc\n\nhi\n", "git_object_kind": "commit", "alg": ""},
                    "CRYPTO_ALG_UNSUPPORTED",
                ),
                (
                    "seallink-non-str-pol-alg",
                    {"signature_set": {"policy": {"alg": 123, "m": 1, "pks": ["a"]}, "sigs": []}},
                    "CRYPTO_ALG_UNSUPPORTED",
                ),
                (
                    "non-str-alg",
                    {"alg": 123},
                    "CRYPTO_ALG_UNSUPPORTED",
                ),
            )
        ],
        _mk(
            "sec-d10-w5-trust-smt256-revseq-zero-admit",
            "Draft.10 W5A: smt256_verify with checkpoint_revocation_state_seq=0 admits absent leaf",
            "trust_proof_gate",
            {
                "op": "smt256_verify",
                "denial_key": "target:" + ("a" * 64) + "|*",
                "state": "absent",
                "bitmap_hex": "00" * 32,
                "siblings": [],
                "expected_denials_root": "eb70f696a4410a79b11b5d39d4ed57f16bf79a5dda3a630a98afcfc3caccdd16",
                "checkpoint_revocation_state_seq": 0,
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-trust-merkle-size-1-admit",
            "Draft.10 W5A: merkle_inclusion single-leaf tree (tree_size=1, leaf_index=0) admits",
            "trust_proof_gate",
            {
                "op": "merkle_inclusion",
                "leaf_index": 0,
                "tree_size": 1,
                "leaf_payload_hex": "6162",
                "audit_path": [],
                "expected_root": cv.h_tag("seallink-log-ckpt-leaf/1", bytes.fromhex("6162")).hex(),
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-trust-witness-quorum-valid-admit",
            "Draft.10 W5A: witness quorum with valid single registry_witness signature admits",
            "trust_proof_gate",
            {
                "op": "witness_quorum",
                "witness_threshold": 1,
                "trust_anchors": [
                    {
                        "key_id": "w1",
                        "alg": "ed25519",
                        "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        "roles": ["registry_witness"],
                    }
                ],
                "witness_signatures": [{"key_id": "w1", "valid": True}],
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-trust-witness-quorum-{slug}-refused",
                f"Draft.10 W5A: witness quorum invalid signature entry ({slug}) refuses CRYPTO_SIGNATURE_INVALID",
                "trust_proof_gate",
                {
                    "op": "witness_quorum",
                    "witness_threshold": 1,
                    "trust_anchors": anchors,
                    "witness_signatures": sigs,
                },
                "refuse",
                "CRYPTO_SIGNATURE_INVALID",
                module="registry-service-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-trust-witness-quorum-valid-admit",
            )
            for slug, anchors, sigs in (
                (
                    "unknown-kid",
                    [{"key_id": "w1", "alg": "ed25519", "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE", "roles": ["registry_witness"]}],
                    [{"key_id": "w-missing", "valid": True}],
                ),
                (
                    "bad-ss-keys",
                    [{"key_id": "w1", "alg": "ed25519", "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE", "roles": ["registry_witness"]}],
                    [{"key_id": "w1", "valid": True, "signature_set": {"policy": {}}}],
                ),
                (
                    "bad-ss-pol-alg",
                    [{"key_id": "w1", "alg": "ed25519", "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE", "roles": ["registry_witness"]}],
                    [{"key_id": "w1", "valid": True, "signature_set": {"policy": {"alg": 123, "m": 1, "pks": ["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"]}, "sigs": [{"i": 0}]}}],
                ),
                (
                    "empty-ss-pk",
                    [{"key_id": "w1", "alg": "ed25519", "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE", "roles": ["registry_witness"]}],
                    [{"key_id": "w1", "valid": True, "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": [""]}, "sigs": [{"i": 0}]}}],
                ),
                (
                    "missing-sig-index",
                    [
                        {
                            "key_id": "w1",
                            "policy_sha256": hashlib.sha256(
                                cv.jcs_encode({"alg": "ml-dsa-65", "m": 1, "pks": ["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"]}).encode("utf-8")
                            ).hexdigest(),
                            "roles": ["registry_witness"],
                        }
                    ],
                    [
                        {
                            "key_id": "w1",
                            "valid": True,
                            "signature_set": {
                                "policy": {"alg": "ml-dsa-65", "m": 1, "pks": ["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"]},
                                "sigs": [{}],
                            },
                        }
                    ],
                ),
            )
        ],
        # =====================================================================
        # 29. Trust-anchor lineage resolution via gatekeeper_eval (18 kills)
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-lineage-{slug}-refused",
                f"Draft.10 W5A: gatekeeper trust-anchor lineage validation ({slug}) refuses CRYPTO_KEY_INVALID",
                "trust_proof_gate",
                {
                    "op": "gatekeeper_eval",
                    "quorum": 1,
                    "notary_verdicts": ["pass"],
                    "trust_anchors": anchors_val,
                },
                "refuse",
                "CRYPTO_KEY_INVALID",
                module="registry-service-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="registry-gatekeeper-quorum-admits",
            )
            for slug, anchors_val in (
                ("non-list", "not-a-list"),
                ("non-object-entry", ["not-an-object"]),
                ("non-str-kid", [{"key_id": 123}]),
                ("non-list-roles", [{"key_id": "k1", "roles": 123}]),
                (
                    "git-maintainer-and-commit-signer",
                    [
                        {
                            "key_id": "k1",
                            "roles": ["git_maintainer", "git_commit_signer"],
                            "alg": "ed25519",
                            "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        }
                    ],
                ),
                (
                    "mutex-trust-roles",
                    [
                        {
                            "key_id": "k1",
                            "roles": ["notary", "registry_witness"],
                            "alg": "ed25519",
                            "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        }
                    ],
                ),
                (
                    "bad-not-before-type",
                    [
                        {
                            "key_id": "k1",
                            "roles": ["registry_witness"],
                            "not_before_unix": "bad",
                            "alg": "ed25519",
                            "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        }
                    ],
                ),
                (
                    "bad-not-after-type",
                    [
                        {
                            "key_id": "k1",
                            "roles": ["registry_witness"],
                            "not_after_unix": "bad",
                            "alg": "ed25519",
                            "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        }
                    ],
                ),
                (
                    "bad-revoked-at-type",
                    [
                        {
                            "key_id": "k1",
                            "roles": ["registry_witness"],
                            "revoked_at_unix": "bad",
                            "alg": "ed25519",
                            "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        }
                    ],
                ),
                (
                    "missing-pk-and-policy",
                    [{"key_id": "k1", "roles": ["registry_witness"]}],
                ),
                (
                    "non-str-alg-with-pk",
                    [
                        {
                            "key_id": "k1",
                            "roles": ["registry_witness"],
                            "alg": 123,
                            "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        }
                    ],
                ),
                (
                    "bad-policy-hex",
                    [{"key_id": "k1", "roles": ["registry_witness"], "policy_sha256": "not-hex"}],
                ),
                (
                    "policy-non-pq-alg",
                    [{"key_id": "k1", "roles": ["registry_witness"], "policy_sha256": h_a, "alg": "ed25519"}],
                ),
                (
                    "supersedes-missing-kid",
                    [
                        {
                            "key_id": "k1",
                            "roles": ["registry_witness"],
                            "alg": "ed25519",
                            "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                            "supersedes_key_id": "missing-k0",
                        }
                    ],
                ),
            )
        ],
        # =====================================================================
        # 30. TOML bare-value float overflow (1e400), prescan & ES6 float bounds
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-toml-bare-overflow-{slug}-refused",
                f"Draft.10 W5A: TOML finite-syntax float overflow in nested container ({slug}) refuses WIRE_NUMBER",
                "digest_compute",
                {"kind": "entry_value", "syntax": "toml", "toml_text": raw_t},
                "refuse",
                "WIRE_NUMBER",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-toml-multiline-backslash-admit",
            )
            for slug, raw_t in (
                ("arr-inline-tbl", "a = [ { b = 1e400 }, {} ]\n"),
                ("inline-tbl-arr", "a = { b = [1e400], c = 1 }\n"),
                ("arr-after-inline-tbl", "a = [ { b = 1 }, 1e400 ]\n"),
                ("inline-tbl-nested-tbl", "a = { b = { c = 1 }, d = 1e400 }\n"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-toml-prescan-{slug}-admit",
                f"Draft.10 W5A: TOML 1.0 nested syntax construct ({slug}) admits",
                "digest_compute",
                {"kind": "entry_value", "syntax": "toml", "toml_text": raw_t},
                "admit",
                rule_ids=["CR-WIRE-008"],
            )
            for slug, raw_t in (
                ("ml-basic-inner-quotes", 'a = """a"b""c"""\n'),
                ("ml-literal-inner-quotes", "a = '''a'b''c'''\n"),
                ("inline-tbl-with-arr", "a = { b = [1, 2], c = 3 }\n"),
                ("arr-of-inline-tbls", "a = [{ b = 1 }, { c = 2 }]\n"),
            )
        ],
        _mk(
            "sec-d10-w5-es6-float-zero-and-1e20-admit",
            "Draft.10 W5A: JSON entry_value with float 0.0 and 1e20 boundary formats canonically",
            "digest_compute",
            {"kind": "entry_value", "syntax": "json", "value": {"z": 0.0, "big": 1e20}},
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        # =====================================================================
        # 31. XML escaping, lone-surrogate scanner, string hygiene, depth & wire
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-proj-xml-edge-{slug}-refused",
                f"Draft.10 W5A: projection plan XML surface edge case ({slug}) refuses WIRE_MEMBER",
                "wire_validate",
                {
                    "doc": {
                        "type": "curator-projection-plan/2",
                        "provider_id": "claude-code",
                        "runtime_id": "claude-code",
                        "effective_context_digest": d_a,
                        "lock_digest": d_a,
                        "harness_owned_paths": ["projects"],
                        "native_surface_interactions": [],
                        "third_party_hook_paths": [],
                        "writes": [
                            {
                                "rel_path": "CLAUDE.md",
                                "write_class": "whole_file",
                                "syntax": "raw",
                                "content_digest": d_a,
                                "content_utf8": xml_txt,
                            }
                        ],
                    }
                },
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-proj-xml-binary-b64-admit",
            )
            for slug, xml_txt in (
                ("trailing-skill-after-avail", "<available_skills></available_skills><skill></skill>"),
                ("avail-nested-in-skill", "<skill><available_skills></available_skills></skill>"),
                ("space-eof-in-open-tag", "<available_skills><skill "),
                ("eof-after-attr-eq", "<available_skills><skill id="),
            )
        ],
        _mk(
            "sec-d10-w5-proj-xml-binary-b64-admit",
            "Draft.10 W5A: projection plan write with non-UTF-8 canonical content_base64 admits",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-projection-plan/2",
                    "provider_id": "claude-code",
                    "runtime_id": "claude-code",
                    "effective_context_digest": d_a,
                    "lock_digest": d_a,
                    "harness_owned_paths": ["projects"],
                    "native_surface_interactions": [],
                    "third_party_hook_paths": [],
                    "writes": [
                        {
                            "rel_path": "CLAUDE.md",
                            "write_class": "whole_file",
                            "syntax": "raw",
                            "content_digest": d_a,
                            "content_base64": "//4=",
                        }
                    ],
                }
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-surr-scan-{slug}-refused",
                f"Draft.10 W5A: JSON surrogate escape boundary ({slug}) refuses {code}",
                "wire_validate",
                {"raw_text": raw_t},
                "refuse",
                code,
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-launch-spec-exact-boundaries-admit",
            )
            for slug, raw_t, code in (
                ("non-u-escape-d800", '{"type":"curator-config-machine/2","a":"\\nd800"}', "WIRE_STRING"),
                ("high-surr-then-non-u-dc00", '{"type":"curator-config-machine/2","a":"\\uD800\\ndc00","a":1}', "WIRE_STRING"),
                ("second-string-lone-surr-dup", '{"type":"curator-config-machine/2","x":"ok","y":"\\uD800","y":1}', "WIRE_STRING"),
            )
        ],
        _mk(
            "sec-d10-w5-surr-scan-escaped-n-d800-member-refused",
            "Draft.10 W5A: JSON backslash-n followed by d800 in LF-allowed field passes surrogate check and refuses WIRE_MEMBER",
            "wire_validate",
            {"raw_text": '{"type":"curator-config-machine/2","a":"\\td800"}'},
            "refuse",
            "WIRE_STRING",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-launch-spec-exact-boundaries-admit",
        ),
        _mk(
            "sec-d10-w5-surr-scan-escaped-r-d800-valid-str-refused",
            "Draft.10 W5A: JSON backslash-quote followed by d800 passes surrogate check and refuses WIRE_MEMBER",
            "wire_validate",
            {"raw_text": '{"type":"curator-config-machine/2","a":"\\"d800"}'},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-launch-spec-exact-boundaries-admit",
        ),
        _mk(
            "sec-d10-w5-tv-verify-artifact-tab-in-summary-refused",
            "Draft.10 W5A: trust-verifier/1 verify-artifact request rejects TAB in LF-only claim summary with WIRE_STRING",
            "wire_validate",
            {
                "enabled_modules": ["core", "registry-service-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": "trust-verifier/1",
                    "provider_id": "tv-1",
                    "operation": "verify-artifact",
                    "operation_id": "a" * 32,
                    "deadline_ms": 5000,
                    "binding": {"request_digest": d_a},
                    "payload": {
                        "ticket": {
                            "notarizations": [
                                {"payload": {"claims": [{"summary": "col1\tcol2"}]}}
                            ]
                        }
                    },
                },
            },
            "refuse",
            "WIRE_STRING",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="registry-checkpoint-valid-schema",
        ),
        _mk(
            "sec-d10-w5-v1-raw-doc-depth-65-refused",
            "Draft.10 W5A: v1 raw_doc object nested to depth 65 refuses WIRE_SIZE",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "raw_doc": (
                    lambda: (
                        lambda cur: [cur := {"a": cur} for _ in range(65)][-1]
                    )(0)
                )(),
            },
            "refuse",
            "WIRE_SIZE",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-v1-cap-repo-and-prompt-scope-admit",
        ),
        _mk(
            "sec-d10-w5-v1-raw-doc-neg-int-refused",
            "Draft.10 W5A: v1 raw_doc object containing negative integer refuses WIRE_NUMBER",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "raw_doc": {"schema_version": 9, "name": "neg", "version": "1.0.0", "x": -1},
            },
            "refuse",
            "WIRE_NUMBER",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-v1-cap-repo-and-prompt-scope-admit",
        ),
        # =====================================================================
        # 32. Wave 3 wire semantics & provider envelope role/op guards
        # =====================================================================
        _mk(
            "sec-d10-w5-w3-sh-status-req-admit",
            "Draft.10 W5A: session-host/1 status request without admin/control tokens admits",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": "session-host/1",
                    "provider_id": "prov-1",
                    "operation": "status",
                    "operation_id": "a" * 32,
                    "deadline_ms": 5000,
                    "payload": {
                        "session_id": "ses-" + ("a" * 16),
                        "read_capability_token": "3" * 64,
                    },
                },
            },
            "admit",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-w3-sh-deliver-resp-admit",
            "Draft.10 W5A: session-host/1 deliver response without tail_b64 admits",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "session-host/1",
                    "provider_id": "prov-1",
                    "operation": "deliver",
                    "operation_id": "a" * 32,
                    "verdict": "admit",
                    "payload": {"accepted": True, "delivery_state": "submitted"},
                },
            },
            "admit",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-w3-sh-attach-rw-missing-payload-launch-id-refused",
            "Draft.10 W5A: session-host/1 writable attach request omitting payload.launch_id refuses WIRE_MEMBER",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": (
                    lambda p: {
                        "type": "curator-provider-envelope/2",
                        "direction": "request",
                        "role": "session-host/1",
                        "provider_id": "prov-1",
                        "operation": "attach",
                        "operation_id": "a" * 32,
                        "deadline_ms": 5000,
                        "binding": {
                            "session_id": "ses-" + ("a" * 16),
                            "launch_id": "b" * 32,
                            "fencing_token": 1,
                            "request_digest": "sha256:"
                            + hashlib.sha256(cv.jcs_encode({"operation": "attach", "payload": p}).encode("utf-8")).hexdigest(),
                        },
                        "payload": p,
                    }
                )(
                    {
                        "session_id": "ses-" + ("a" * 16),
                        "fencing_token": 1,
                        "read_only": False,
                        "control_capability_token": "2" * 64,
                    }
                ),
            },
            "refuse",
            "WIRE_MEMBER",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-w3-sh-status-req-admit",
        ),
        _mk(
            "sec-d10-w5-w3-tv-describe-resp-admit",
            "Draft.10 W5A: trust-verifier/1 describe response admits without verify-artifact admission field",
            "wire_validate",
            {
                "enabled_modules": ["core", "registry-service-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "trust-verifier/1",
                    "provider_id": "tv-1",
                    "operation": "describe",
                    "operation_id": "a" * 32,
                    "binding": {"request_digest": d_a},
                    "verdict": "admit",
                    "payload": {
                        "provider_id": "tv-1",
                        "role": "trust-verifier/1",
                        "protocol_version": "1.0",
                        "operations": ["describe", "verify-signature"],
                        "capabilities": [],
                    },
                },
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-w3-tp-describe-resp-admit",
            "Draft.10 W5A: tool-provider/1 describe response admits without resolve download_url field",
            "wire_validate",
            {
                "enabled_modules": ["core", "tool-provisioning-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "tool-provider/1",
                    "provider_id": "tp-1",
                    "operation": "describe",
                    "operation_id": "a" * 32,
                    "verdict": "admit",
                    "payload": {
                        "provider_id": "tp-1",
                        "role": "tool-provider/1",
                        "protocol_version": "1.0",
                        "operations": ["describe", "resolve"],
                        "capabilities": [],
                    },
                },
            },
            "admit",
            module="tool-provisioning-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-skill-dep-scp-loopback-refused",
            "Draft.10 W5A: skill manifest SCP-style loopback dependency source refuses TRANSPORT_ENDPOINT_DENIED",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-skill/2",
                    "name": "s-scp",
                    "version": "1.0.0",
                    "dependencies": {
                        "skills": [{"name": "dep", "source": "git@127.0.0.1:org/repo.git", "dir": "skills/dep", "range": "^1.0.0"}]
                    },
                }
            },
            "refuse",
            "TRANSPORT_ENDPOINT_DENIED",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-launch-spec-exact-boundaries-admit",
        ),
        _mk(
            "sec-d10-w5-ctx-dep-scp-loopback-refused",
            "Draft.10 W5A: context manifest SCP-style loopback skill source refuses TRANSPORT_ENDPOINT_DENIED",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-context-manifest/2",
                    "name": "ctx-scp",
                    "version": "1.0.0",
                    "weight": 10,
                    "modules": [{"id": "role", "path": "CONTEXT.md"}],
                    "requires": {
                        "skills": [
                            {
                                "name": "sk1",
                                "source": "git@127.0.0.1:org/repo.git",
                                "dir": "skills/sk1",
                                "mode": "runtime",
                                "range": "^1.0.0",
                            }
                        ]
                    },
                }
            },
            "refuse",
            "TRANSPORT_ENDPOINT_DENIED",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d4-context-manifest-requires-contexts-and-self-admit",
        ),
        _mk(
            "sec-d10-w5-lock-by-requirer-tag-and-range-admit",
            "Draft.10 W5A: lockfile with by_requirer mixing tag and range admits",
            "wire_validate",
            {
                "doc": _with_lock_digest(
                    {
                        "type": "curator-lock/2",
                        "spec_version": "2.0.0",
                        "scope": "profile",
                        "profile_name": "default",
                        "protected_commands_pin": {"digest": d_a, "version": "2.0.0"},
                        "entries": [
                            {
                                "manifest_mode": "manifest",
                                "mode": "full",
                                "requested": {"by_requirer": {"sk1": {"tag": "v1.0.0"}, "sk2": {"range": "^1.0.0"}}},
                                "resource_id": {"dir": "skills/a", "kind": "skill", "name": "a", "scope": "profile", "source_id": "s1"},
                                "tree_digest": d_a,
                            },
                            {
                                "manifest_mode": "manifest",
                                "mode": "full",
                                "requested": {"range": "^1.0.0"},
                                "resource_id": {"dir": "skills/b", "kind": "skill", "name": "a", "scope": "profile", "source_id": "s1"},
                                "tree_digest": d_a,
                            },
                        ],
                    }
                )
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-lock-dup-mcp-name-without-pin-refused",
            "Draft.10 W5A: lockfile with duplicate MCP resource names without mcp_pin refuses WIRE_MEMBER",
            "wire_validate",
            {
                "enabled_modules": ["core", "mcp-v1"],
                "doc": _with_lock_digest(
                    {
                        "type": "curator-lock/2",
                        "spec_version": "2.0.0",
                        "scope": "profile",
                        "profile_name": "default",
                        "protected_commands_pin": {"digest": d_a, "version": "2.0.0"},
                        "entries": [
                            {
                                "manifest_mode": "manifest",
                                "requested": {"range": "^1.0.0"},
                                "resource_id": {"dir": "mcp/a", "kind": "mcp", "name": "dup-mcp", "scope": "profile", "source_id": "s1"},
                                "tree_digest": d_a,
                                "mcp_pin": {
                                    "server_kind": "package",
                                    "package_ref": "a@1",
                                    "auth_mode": "none",
                                    "definition_digest": d_a,
                                    "exposure_class": "read_only",
                                },
                            },
                            {
                                "manifest_mode": "manifest",
                                "requested": {"range": "^1.0.0"},
                                "resource_id": {"dir": "mcp/b", "kind": "mcp", "name": "dup-mcp", "scope": "profile", "source_id": "s1"},
                                "tree_digest": d_a,
                                "mcp_pin": {
                                    "server_kind": "package",
                                    "package_ref": "b@1",
                                    "auth_mode": "none",
                                    "definition_digest": d_a,
                                    "exposure_class": "read_only",
                                },
                            },
                        ],
                    }
                ),
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-lock-by-requirer-tag-and-range-admit",
        ),
        _mk(
            "sec-d10-w5-w3-plan-launch-refuse-neg-entry-val-refused",
            "Draft.10 W5A: runtime-provider/1 plan-launch refuse response forbids negative int in entry_value",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "runtime-provider/1",
                    "provider_id": "claude-code",
                    "operation": "plan-launch",
                    "operation_id": "a" * 32,
                    "verdict": "refuse",
                    "refusal_code": "PROVIDER_PROTOCOL_ERROR",
                    "payload": {
                        "details": "failed",
                        "launch_spec": {"native_trust_projection": {"entry_value": {"delta": -1}}},
                    },
                }
            },
            "refuse",
            "WIRE_NUMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-w3-plan-proj-resp-lf-signed-admit",
        ),
        # =====================================================================
        # 33. Profile gate: tool_provision, launcher_render, script_worker, build_go, build_rust
        # =====================================================================
        _mk(
            "sec-d10-w5-tool-prov-dotdata-leaf-admit",
            "Draft.10 W5A: tool_provision wheel entry ending in .data at leaf segment admits",
            "profile_gate",
            {
                "op": "tool_provision",
                "expected_digest": d_a,
                "observed_digest": d_a,
                "wheel_entries": [{"path": "pkg/my.data", "kind": "file"}],
            },
            "admit",
            module="tool-provisioning-v1",
            rule_ids=["CR-LOCK-005"],
        ),
        *[
            _mk(
                f"sec-d10-w5-launcher-r4-{slug}-refused",
                f"Draft.10 W5A: launcher render edge refusal ({slug}) refuses {code}",
                "profile_gate",
                {"op": "launcher_render", **extra},
                "refuse",
                code,
                module=mod,
                rule_ids=["CR-LOCK-005"],
                positive_control_id=pcid,
            )
            for slug, extra, code, mod, pcid in (
                (
                    "win-mgrhome-trailing-slash",
                    {
                        "kind": "project_bin",
                        "platform": "windows",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "bin/demo.exe",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "C:\\srv\\curator/",
                    },
                    "TREE_UNSAFE",
                    "core",
                    "sec-d7-launcher-project-bin-windows-percent-escape-golden",
                ),
                (
                    "win-mgrhome-embedded-nt-ns",
                    {
                        "kind": "project_bin",
                        "platform": "windows",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "bin/demo.exe",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "C:\\srv\\??\\curator",
                    },
                    "TREE_UNSAFE",
                    "core",
                    "sec-d7-launcher-project-bin-windows-percent-escape-golden",
                ),
                (
                    "win-gen-bin-colon-rel",
                    {
                        "kind": "generation_binary",
                        "platform": "windows",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "pkg/foo:bar",
                    },
                    "TREE_UNSAFE",
                    "core",
                    "sec-d7-launcher-generation-binary-windows-golden",
                ),
                (
                    "win-gen-bin-83-rel",
                    {
                        "kind": "generation_binary",
                        "platform": "windows",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "pkg/PROGRA~1/demo.exe",
                    },
                    "TREE_UNSAFE",
                    "core",
                    "sec-d7-launcher-generation-binary-windows-golden",
                ),
                (
                    "win-pbw-non-str-mgrhome",
                    {
                        "kind": "project_bin_wheel",
                        "platform": "windows",
                        "tool": "demo",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": 123,
                        "qualified_python3": "C:\\Python312\\python.exe",
                    },
                    "WIRE_MEMBER",
                    "tool-provisioning-v1",
                    "sec-d9-w3-launcher-project-bin-wheel-windows-golden",
                ),
                (
                    "win-pbsw-non-str-mgrhome",
                    {
                        "kind": "project_bin_script_worker",
                        "platform": "windows",
                        "tool": "demo",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": 123,
                        "qualified_python3": "C:\\Python312\\python.exe",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "scripts/run.py",
                    },
                    "WIRE_MEMBER",
                    "script-worker-v1",
                    "sec-d9-w3-launcher-project-bin-script-worker-windows-golden",
                ),
                (
                    "win-pb-non-str-mgrhome",
                    {
                        "kind": "project_bin",
                        "platform": "windows",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "bin/demo.exe",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": 123,
                    },
                    "WIRE_MEMBER",
                    "core",
                    "sec-d7-launcher-project-bin-windows-percent-escape-golden",
                ),
                (
                    "gen-wheel-attr-only",
                    {
                        "kind": "generation_wheel",
                        "platform": "linux",
                        "tool": "demo",
                        "attr_name": "main",
                    },
                    "WIRE_MEMBER",
                    "tool-provisioning-v1",
                    "sec-d7-launcher-generation-wheel-and-entrypoint-golden",
                ),
                (
                    "proj-wheel-attr-only",
                    {
                        "kind": "project_bin_wheel",
                        "platform": "linux",
                        "tool": "demo",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "/srv/curator",
                        "qualified_python3": "/usr/bin/python3",
                        "attr_name": "main",
                    },
                    "WIRE_MEMBER",
                    "tool-provisioning-v1",
                    "sec-d9-w3-launcher-project-bin-wheel-posix-dash-golden",
                ),
                (
                    "gitignore-indented-negation",
                    {
                        "kind": "project_gitignore",
                        "observed_text": "/bin/\n  !skills/a\n",
                    },
                    "OWNERSHIP_CONFLICT",
                    "core",
                    "sec-d7-launcher-project-gitignore-15b-golden",
                ),
            )
        ],
        _mk(
            "sec-d10-w5-launcher-gitignore-comment-admit",
            "Draft.10 W5A: project_gitignore preserving comment line alongside /bin/ admits",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "project_gitignore",
                "observed_text": "# comment\n/bin/\n",
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        *[
            _mk(
                f"sec-d10-w5-sw-r4-{slug}-refused",
                f"Draft.10 W5A: script_worker path hygiene ({slug}) refuses TREE_UNSAFE",
                "profile_gate",
                {
                    "op": "script_worker",
                    "script_path": spath,
                    "python_flags": ["-E", "-s", "-B", "-P", "-Xutf8", "-Xpycache_prefix=/srv/curator/leases/sw1/py", "--"],
                    "site_packages_user_writable": False,
                    "script_in_sealed_store": True,
                },
                "refuse",
                "TREE_UNSAFE",
                module="script-worker-v1",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-script-worker-attached-xpycache-admit",
            )
            for slug, spath in (
                ("non-str-int", 123),
                ("posix-backslash", "/srv/a\\b.py"),
                ("win-no-backslash", "C:x"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-build-go-r4-{slug}-refused",
                f"Draft.10 W5A: build_go embed/policy guard ({slug}) refuses {code}",
                "profile_gate",
                {
                    "op": "build_go",
                    "build_env": {
                        "CGO_ENABLED": "0",
                        "GOENV": "off",
                        "GOFLAGS": "",
                        "GOPROXY": "off",
                        "GOSUMDB": "off",
                        "GOTOOLCHAIN": "local",
                        "GOWORK": "off",
                    },
                    "scan_files": [{"path": "go.mod", "sha256": h_a}],
                    **extra,
                },
                "refuse",
                code,
                module="build-go-v1",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="build-go-scan-surface-admit-closed-dir-g12-c17",
            )
            for slug, extra, code in (
                ("dotgit-dotless-i", {"go_embeds": [".g\u0131t/a"]}, "SCOPE_SOURCE_INVALID"),
                ("dotgit-charclass-dotless-i", {"go_embeds": ["assets/.g[\u0131]t"]}, "SCOPE_SOURCE_INVALID"),
                ("charclass-unclosed-nonempty", {"go_embeds": ["assets/foo[a"]}, "SCOPE_SOURCE_INVALID"),
                ("unsafe-non-str", {"unsafe_files": [123]}, "ARTIFACT_POLICY_DENIED"),
            )
        ],
        _mk(
            "sec-d10-w5-build-go-sha3-linkname-fallback-admit",
            "Draft.10 W5A: build_go audited sha3 package with linkname_files and per-file module metadata admits",
            "profile_gate",
            {
                "op": "build_go",
                "allow_audited_vendor_asm": True,
                "package_target": "./cmd/tool",
                "build_env": {
                    "CGO_ENABLED": "0",
                    "GOENV": "off",
                    "GOFLAGS": "",
                    "GOPROXY": "off",
                    "GOSUMDB": "off",
                    "GOTOOLCHAIN": "local",
                    "GOWORK": "off",
                },
                "scan_files": [
                    {"path": "go.mod", "sha256": h_a, "size": 32},
                    {"path": "main.go", "sha256": h_b, "size": 32},
                    {"path": "vendor/golang.org/x/crypto/sha3/doc.go", "sha256": "112ce632ca6fee972ac632a65ee9491227e3431f0a6f2ff5f3a9a687850a893c", "size": 3339},
                    {"path": "vendor/golang.org/x/crypto/sha3/hashes.go", "sha256": "ea0b33ecd10ca8d7cbfc0b8470c0806723da8e64728bce5c195e28d24a477c1f", "size": 3446},
                    {"path": "vendor/golang.org/x/crypto/sha3/hashes_noasm.go", "sha256": "272ecfb4c0e078a63b450a23dfa705bb9eaf23f80a8c9a701bf2d6468cb2c56a", "size": 409},
                    {"path": "vendor/golang.org/x/crypto/sha3/keccakf.go", "sha256": "905f7cd07071da81fdf687fe2f7ffd63953db93578573c49d9d9c26c0352f4f5", "size": 10572},
                    {"path": "vendor/golang.org/x/crypto/sha3/keccakf_amd64.go", "sha256": "f79669320a1a438df53db1923f23263360c6c46e83aa85082b9192755881f009", "size": 309},
                    {"path": "vendor/golang.org/x/crypto/sha3/keccakf_amd64.s", "sha256": "7f05809c7daf01303e37c9f838a06c40471e20a3be1902d4b996acc0d3fcaee6", "size": 81690, "module_path": "golang.org/x/crypto", "module_version": "v0.38.0"},
                    {"path": "vendor/golang.org/x/crypto/sha3/sha3.go", "sha256": "e521df1995c6e9f1d9571a7f9332d24f8e361211264f9fbeb4ba0ae20bcbf090", "size": 6665, "module_path": "golang.org/x/crypto", "module_version": "v0.38.0"},
                    {"path": "vendor/golang.org/x/crypto/sha3/sha3_s390x.go", "sha256": "7b56b049ff72bda5c667ff1fc72cd686e2b5d6af5d71a11ca4c86f73966d3314", "size": 7651},
                    {"path": "vendor/golang.org/x/crypto/sha3/sha3_s390x.s", "sha256": "75bcece3ad0faf3cf764d8d3ba2422e7608f8b74c932bd5e7b7759b4ec528176", "size": 957},
                    {"path": "vendor/golang.org/x/crypto/sha3/shake.go", "sha256": "7cbb8273d618fd1720e68c99c0456299254ac1750d6b4c5107cf12ac9fe36628", "size": 6069},
                    {"path": "vendor/golang.org/x/crypto/sha3/shake_noasm.go", "sha256": "9c8a1066e20784058a3cf04831d66e078c4e8da9eb5a2c6b3842b9557955fd61", "size": 329},
                ],
                "linkname_files": ["vendor/golang.org/x/crypto/sha3/sha3.go"],
            },
            "admit",
            module="build-go-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-build-rust-scratch-{slug}-refused",
                f"Draft.10 W5A: build_rust structurally unsafe scratch_dir ({slug}) refuses CONTAINMENT_UNAVAILABLE",
                "profile_gate",
                {
                    "op": "build_rust",
                    "containment_available": True,
                    "has_cargo_lock": True,
                    "source_files": ["Cargo.toml"],
                    "scratch_dir": sdir,
                },
                "refuse",
                "CONTAINMENT_UNAVAILABLE",
                module="build-rust-v1",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="build-rust-admit-locked-offline-contained",
            )
            for slug, sdir in (
                ("non-str-int", 123),
                ("ctrl-0x01", "/srv/a\x01b"),
                ("del-0x7f", "/srv/a\x7fb"),
                ("c1-0x9f", "/srv/a\x9fb"),
            )
        ],
        # =====================================================================
        # 34. Trust proof gate, crypto policy & key-material extractors
        # =====================================================================
        _mk(
            "sec-d10-w5-merkle-extra-sib-size1-refused",
            "Draft.10 W5A: merkle_inclusion tree_size=1 with extraneous sibling matching computed hash refuses TICKET_PROOF_INVALID",
            "trust_proof_gate",
            {
                "op": "merkle_inclusion",
                "leaf_index": 0,
                "tree_size": 1,
                "leaf_payload_hex": "6162",
                "audit_path": ["00" * 32],
                "expected_root": cv.h_tag(
                    "seallink-log-ckpt-node/1",
                    b"\x00" * 32 + cv.h_tag("seallink-log-ckpt-leaf/1", bytes.fromhex("6162")),
                ).hex(),
            },
            "refuse",
            "TICKET_PROOF_INVALID",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-trust-merkle-size-1-admit",
        ),
        _mk(
            "sec-d10-w5-smt256-nonmatching-tombstone-and-ckpt-only-admit",
            "Draft.10 W5A: smt256_verify with non-matching local tombstone and checkpoint_issued_at without now_utc admits",
            "trust_proof_gate",
            {
                "op": "smt256_verify",
                "denial_key": "target:" + ("a" * 64) + "|*",
                "state": "absent",
                "bitmap_hex": "00" * 32,
                "siblings": [],
                "expected_denials_root": "eb70f696a4410a79b11b5d39d4ed57f16bf79a5dda3a630a98afcfc3caccdd16",
                "local_tombstones": ["target:" + ("b" * 64) + "|*"],
                "checkpoint_issued_at": 1765000000,
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-gatekeeper-ckpt-only-empty-pubkid-admit",
            "Draft.10 W5A: gatekeeper_eval with checkpoint_issued_at without now_utc and empty publisher_key_id admits",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 1,
                "notary_verdicts": ["pass"],
                "checkpoint_issued_at": 1765000000,
                "publisher_key_id": "",
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-witness-quorum-r4-{slug}-refused",
                f"Draft.10 W5A: witness quorum malformed signature_set ({slug}) refuses CRYPTO_SIGNATURE_INVALID",
                "trust_proof_gate",
                {
                    "op": "witness_quorum",
                    "witness_threshold": 1,
                    "trust_anchors": [
                        {
                            "key_id": "w1",
                            "alg": "ed25519",
                            "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                            "roles": ["registry_witness"],
                        }
                    ],
                    "witness_signatures": sigs,
                },
                "refuse",
                "CRYPTO_SIGNATURE_INVALID",
                module="registry-service-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-trust-witness-quorum-valid-admit",
            )
            for slug, sigs in (
                ("ss-non-object", [{"key_id": "w1", "valid": True, "signature_set": 123}]),
                ("ss-pol-alg-obj", [{"key_id": "w1", "valid": True, "signature_set": {"policy": {"alg": {"k": 1}, "m": 1, "pks": ["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"]}, "sigs": [{"i": 0}]}}]),
                ("ss-pk-int", [{"key_id": "w1", "valid": True, "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": [123]}, "sigs": [{"i": 0}]}}]),
                ("ss-sig-non-object", [{"key_id": "w1", "valid": True, "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": ["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"]}, "sigs": [123]}}]),
            )
        ],
        _mk(
            "sec-d10-w5-witness-quorum-max16-pks-admit",
            "Draft.10 W5A: witness quorum SealLinkThresholdPolicy at exact max_n=16 keys admits",
            "trust_proof_gate",
            (
                lambda pks16: {
                    "op": "witness_quorum",
                    "witness_threshold": 1,
                    "trust_anchors": [
                        {
                            "key_id": "w16",
                            "policy_sha256": hashlib.sha256(
                                cv.jcs_encode({"alg": "ml-dsa-65", "m": 1, "pks": pks16}).encode("utf-8")
                            ).hexdigest(),
                            "roles": ["registry_witness"],
                        }
                    ],
                    "witness_signatures": [
                        {
                            "key_id": "w16",
                            "valid": True,
                            "signature_set": {
                                "policy": {"alg": "ml-dsa-65", "m": 1, "pks": pks16},
                                "sigs": [{"i": 0}],
                            },
                        }
                    ],
                }
            )([base64.urlsafe_b64encode(bytes([i + 1]) * 1952).decode("ascii").rstrip("=") for i in range(16)]),
            "admit",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-crypto-r4-{slug}-refused",
                f"Draft.10 W5A: crypto policy type guard ({slug}) refuses {code}",
                "crypto_policy",
                inp_obj,
                "refuse",
                code,
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-crypto-valid-window-and-exact-lengths-admit",
            )
            for slug, inp_obj, code in (
                (
                    "multisig-unhashable-kid",
                    {
                        "threshold": 1,
                        "trust_anchors": [{"key_id": "k1", "alg": "ed25519", "pubkey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE", "roles": ["artifact_signer"]}],
                        "multi_signatures": [{"key_id": {"k": 1}}],
                    },
                    "CRYPTO_KEY_INVALID",
                ),
                (
                    "git-unhashable-alg",
                    {"git_object_utf8": "tree abc\n\nhi\n", "git_object_kind": "commit", "alg": {"k": 1}},
                    "CRYPTO_ALG_UNSUPPORTED",
                ),
                (
                    "seallink-unhashable-pol-alg",
                    {"signature_set": {"policy": {"alg": {"k": 1}, "m": 1, "pks": ["a"]}, "sigs": []}},
                    "CRYPTO_ALG_UNSUPPORTED",
                ),
                (
                    "unhashable-alg",
                    {"alg": {"k": 1}},
                    "CRYPTO_ALG_UNSUPPORTED",
                ),
            )
        ],
        # =====================================================================
        # 35. Dependency resolve, SemVer bounds & v1_translate edge cases
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-dep-r4-{slug}-refused",
                f"Draft.10 W5A: dependency resolution edge guard ({slug}) refuses MANIFEST_INVALID",
                "dependency_resolve",
                {
                    "sources": {"s1": {"tags": {"v1.0.0": "a" * 40}}},
                    "roots": [{"name": "alpha", "source_id": "s1", "dir": "skills/a", **c_kw}],
                },
                "refuse",
                "MANIFEST_INVALID",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-dep-resolve-multi-tag-revision-admit",
            )
            for slug, c_kw in (
                ("non-str-range", {"range": 123}),
                ("whitespace-range", {"range": "   "}),
                ("or-range", {"range": "^1.0.0 || ^2.0.0"}),
                ("hyphen-range", {"range": "1.0.0 - 2.0.0"}),
                ("tag-c1-0x80", {"tag": "v1\x80"}),
                ("tag-c1-0x9f", {"tag": "v1\x9f"}),
                ("semver-leading-zero-pre", {"range": "1.0.0-01"}),
            )
        ],
        _mk(
            "sec-d10-w5-dep-r4-exact-128-semver-and-tag-plus-range-admit",
            "Draft.10 W5A: dependency resolution admits exact 128-char SemVer comparator and combined tag + range on same commit",
            "dependency_resolve",
            {
                "sources": {
                    "s1": {
                        "tags": {
                            "release-latest": "a" * 40,
                            "v1.0.0-" + ("a" * 121): "a" * 40,
                        },
                        "commits": {"a" * 40: {"skills/alpha": {}}},
                    }
                },
                "roots": [
                    {"name": "alpha", "source_id": "s1", "dir": "skills/alpha", "tag": "release-latest"},
                    {"name": "alpha", "source_id": "s1", "dir": "skills/alpha", "range": "=" + "1.0.0-" + ("a" * 121)},
                ],
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        _mk(
            "sec-d10-w5-v1-build-repo-locked-commit-no-pin-admit",
            "Draft.10 W5A: v1 agent-skill build_repositories with locked_commit only and top-level commands admits",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "raw_doc": {
                    "schema_version": 9,
                    "name": "br-skill",
                    "version": "1.0.0",
                    "build_repositories": {
                        "repo1": {
                            "url": "https://git.example/org/repo.git",
                            "locked_commit": "a" * 40,
                        }
                    },
                    "commands": [{"name": "curl", "type": "system"}],
                    "dependencies": {},
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-go-repo-without-repository-and-no-cmd-admit",
            "Draft.10 W5A: v1 agent-skill go-repository-v1 with inline repo_url and unnamed go-v1 build admits",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "build-go-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "go-skill",
                    "version": "1.0.0",
                    "dependencies": {
                        "builds": [
                            {
                                "driver": "go-repository-v1",
                                "command": "t1",
                                "repo_url": "https://git.example/org/tool.git",
                                "source_dir": "cmd/t1",
                                "package_target": "./cmd/t1",
                                "revision": "a" * 40,
                            },
                            {
                                "driver": "go-v1",
                                "command": "t2",
                                "source_dir": "cmd/t2",
                                "package_target": "./cmd/t2",
                            },
                        ]
                    },
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-skillfile-sv2-named-source-admit",
            "Draft.10 W5A: v1 skillfile schema_version 2 with named git source admits",
            "v1_translate",
            {
                "legacy_kind": "skillfile",
                "raw_doc": {
                    "schema_version": 2,
                    "sources": {"s1": {"kind": "git", "url": "https://git.example/org/repo.git"}},
                    "skills": [{"name": "dep", "source": "s1", "dir": "skills/dep", "range": "^1.0.0"}],
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-ctx-module-id-128-and-slash-fallback-admit",
            "Draft.10 W5A: v1 agent-context derives exact 128-char module ID and fallback ID from slashes",
            "v1_translate",
            {
                "legacy_kind": "agent-context",
                "raw_doc": {
                    "schema_version": 2,
                    "name": "ctx-mod",
                    "version": "1.0.0",
                    "modules": [
                        {"path": ("a" * 125) + ".md"},
                        {"path": "docs/a.md", "id": "m2"},
                    ],
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-wire-lock-mcp-pkg-valid-admit",
            "Draft.10 W5A: lockfile MCP package pin with pinned version ref admits",
            "wire_validate",
            {
                "enabled_modules": ["core", "mcp-v1"],
                "doc": _with_lock_digest(
                    {
                        "type": "curator-lock/2",
                        "spec_version": "2.0.0",
                        "scope": "profile",
                        "profile_name": "default",
                        "protected_commands_pin": {"digest": d_a, "version": "2.0.0"},
                        "entries": [
                            {
                                "manifest_mode": "manifest",
                                "requested": {"range": "^1.0.0"},
                                "resource_id": {"dir": "mcp/m1", "kind": "mcp", "name": "m1", "scope": "profile", "source_id": "s1"},
                                "tree_digest": d_a,
                                "mcp_pin": {
                                    "server_kind": "package",
                                    "package_ref": "a@1",
                                    "auth_mode": "none",
                                    "definition_digest": d_a,
                                    "exposure_class": "read_only",
                                },
                            }
                        ],
                    }
                ),
            },
            "admit",
            module="mcp-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-wire-lock-mcp-pkg-http-scheme-refused",
            "Draft.10 W5A: lockfile MCP package_ref with http scheme refuses WIRE_MEMBER",
            "wire_validate",
            {
                "enabled_modules": ["core", "mcp-v1"],
                "doc": _with_lock_digest(
                    {
                        "type": "curator-lock/2",
                        "spec_version": "2.0.0",
                        "scope": "profile",
                        "profile_name": "default",
                        "protected_commands_pin": {"digest": d_a, "version": "2.0.0"},
                        "entries": [
                            {
                                "manifest_mode": "manifest",
                                "requested": {"range": "^1.0.0"},
                                "resource_id": {"dir": "mcp/m1", "kind": "mcp", "name": "m1", "scope": "profile", "source_id": "s1"},
                                "tree_digest": d_a,
                                "mcp_pin": {
                                    "server_kind": "package",
                                    "package_ref": "http://x",
                                    "auth_mode": "none",
                                    "definition_digest": d_a,
                                    "exposure_class": "read_only",
                                },
                            }
                        ],
                    }
                ),
            },
            "refuse",
            "WIRE_MEMBER",
            module="mcp-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-wire-lock-mcp-pkg-valid-admit",
        ),
        *[
            _mk(
                f"sec-d10-w5-v1-r4-{slug}-refused",
                f"Draft.10 W5A: v1 translation guard ({slug}) refuses {code}",
                "v1_translate",
                {"legacy_kind": "agent-skill", "enabled_modules": ["core", "v1-compat-v1", "mcp-v1"], "raw_doc": rdoc},
                "refuse",
                code,
                module="v1-compat-v1",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-v1-cap-repo-and-prompt-scope-admit",
            )
            for slug, rdoc, code in (
                (
                    "source-non-str-url",
                    {"schema_version": 9, "name": "s1", "version": "1.0.0", "sources": {"s1": {"kind": "git", "url": 123}}},
                    "SCOPE_SOURCE_INVALID",
                ),
                (
                    "mcp-command-only",
                    {"schema_version": 9, "name": "s2", "version": "1.0.0", "dependencies": {"mcp": [{"name": "m1", "command": "node"}]}},
                    "MANIFEST_INVALID",
                ),
                (
                    "mcp-server-stdio",
                    {"schema_version": 9, "name": "s3", "version": "1.0.0", "dependencies": {"mcp": [{"name": "m1", "server": {"kind": "stdio"}}]}},
                    "MANIFEST_INVALID",
                ),
                (
                    "mcp-pkg-npx-runner",
                    {"schema_version": 9, "name": "s4", "version": "1.0.0", "dependencies": {"mcp": [{"name": "m1", "server": {"kind": "package", "package_ref": "npx demo"}}]}},
                    "MANIFEST_INVALID",
                ),
                (
                    "mcp-pkg-http-scheme",
                    {"schema_version": 9, "name": "s5", "version": "1.0.0", "dependencies": {"mcp": [{"name": "m1", "server": {"kind": "package", "package_ref": "http://x"}}]}},
                    "MANIFEST_INVALID",
                ),
            )
        ],
        # =====================================================================
        # 36. Endpoint, HTTP redirect, NO_PROXY, Git SSH, policy, state & Unicode
        # =====================================================================
        *[
            _mk(
                f"sec-d10-w5-ep-r4-{slug}-refused",
                f"Draft.10 W5A: repository endpoint validation ({slug}) refuses SCOPE_SOURCE_INVALID",
                "repo_cache_key",
                {"endpoint": ep},
                "refuse",
                "SCOPE_SOURCE_INVALID",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-hostport-single-letter-host-admit",
            )
            for slug, ep in (
                ("all-hex-public-ip", "https://0x10.0x20.0x30.0x40/org/repo.git"),
                ("punycode-decoded-ascii", "https://xn--abc-/org/repo.git"),
                ("scp-single-letter-host", "git@a:org/repo.git"),
                ("ssh-triple-slash-empty", "ssh://git.example///"),
            )
        ],
        _mk(
            "sec-d10-w5-redirect-userinfo-origin-refused",
            "Draft.10 W5A: HTTP redirect URL with userinfo '@' refuses SCOPE_SOURCE_INVALID",
            "http_redirects",
            {"initial_url": "https://user@git.example/a", "hops": []},
            "refuse",
            "SCOPE_SOURCE_INVALID",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-redirect-bare-host-allowlist-443-admit",
        ),
        _mk(
            "sec-d10-w5-redirect-stall-zero-refused",
            "Draft.10 W5A: HTTP redirect with stall_ms=0 refuses CONFIG_KNOB_UNKNOWN",
            "http_redirects",
            {"initial_url": "https://git.example/a", "hops": [], "stall_ms": 0},
            "refuse",
            "CONFIG_KNOB_UNKNOWN",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-redirect-bare-host-allowlist-443-admit",
        ),
        _mk(
            "sec-d10-w5-redirect-max-zero-admit",
            "Draft.10 W5A: HTTP redirect with max_redirects=0 and zero hops admits",
            "http_redirects",
            {"initial_url": "https://git.example/a", "hops": [], "max_redirects": 0},
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        *[
            _mk(
                f"sec-d10-w5-noproxy-r4-{slug}-refused",
                f"Draft.10 W5A: NO_PROXY validation ({slug}) refuses CONFIG_KNOB_UNKNOWN",
                "no_proxy_match",
                {"no_proxy": np_s, "target_host": "api.example"},
                "refuse",
                "CONFIG_KNOB_UNKNOWN",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-noproxy-url-and-host-both-admit",
            )
            for slug, np_s in (
                ("del-0x7f", "a\x7fb"),
                ("glob-star", "a*b"),
                ("lone-dot", "."),
            )
        ],
        _mk(
            "sec-d10-w5-git-ssh-opt-clean-path-admit",
            "Draft.10 W5A: Git resolve with clean absolute SSH option path admits",
            "git_resolve_and_delta",
            {
                "url": "https://git.example/org/repo.git",
                "ssh_path_options": ["/srv/curator/ssh/id_ed25519"],
                "repo_tags": {"v1.0.0": "a" * 40},
                "constraint": {"range": "^1.0.0"},
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        _mk(
            "sec-d10-w5-digest-source-id-endpoint-ssh-refused",
            "Draft.10 W5A: source_id endpoint kind with SSH URL refuses SCOPE_SOURCE_INVALID",
            "digest_compute",
            {"kind": "source_id", "source_kind": "endpoint", "url": "ssh://git.example/org/repo.git"},
            "refuse",
            "SCOPE_SOURCE_INVALID",
            rule_ids=["CR-LOCK-005"],
            positive_control_id="sec-d3p2-digest-source-id-git",
        ),
        _mk(
            "sec-d10-w5-policy-nullable-str-int-refused",
            "Draft.10 W5A: compose_knobs nullable_string knob with integer value refuses CONFIG_KNOB_UNKNOWN",
            "policy_eval",
            {"op": "compose_knobs", "address": ["defaults", "profile"], "higher": 123, "lower": "default"},
            "refuse",
            "CONFIG_KNOB_UNKNOWN",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-policy-disposable-pattern-literal-subset-admit",
        ),
        _mk(
            "sec-d10-w5-policy-disposable-two-star-literal-admit",
            "Draft.10 W5A: compose_knobs workspace disposable_patterns literal matches two-star system pattern",
            "policy_eval",
            {
                "op": "compose_knobs",
                "address": ["workspace", "disposable_patterns"],
                "higher": ["build/a*b*c"],
                "lower": ["build/axbyc"],
                "lower_is_cli": True,
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-home-active-with-reconcile-not-started-admit",
            "Draft.10 W5A: lease_and_exec active lease with host_admin_authenticated and reconcile_state not_started skips start_requested release transition",
            "home_launch_gate",
            {
                "op": "lease_and_exec",
                "existing_lease_phase": "active",
                "reconcile_state": "not_started",
                "host_admin_authenticated": True,
            },
            "admit",
            rule_ids=["CR-HOME-001"],
        ),
        _mk(
            "sec-d10-w5-provider-reconcile-live-missing-expected-ct-refused",
            "Draft.10 W5A: session_host_op reconcile on live session with enforce_auth and omitted expected control token refuses SESSION_OPERATION_CONFLICT",
            "provider_gate",
            {
                "op": "session_host_op",
                "host_op": "reconcile",
                "session_exists": True,
                "enforce_auth": True,
                "expected_host_admin_token": "9" * 64,
                "observed_host_admin_token": "9" * 64,
                "observed_control_capability_token": "2" * 64,
            },
            "refuse",
            "SESSION_OPERATION_CONFLICT",
            rule_ids=["CR-PROV-001"],
            positive_control_id="sec-d10-w5-provider-host-reconcile-live-session-admit",
        ),
        _mk(
            "sec-d10-w5-crash-recover-cleaned-parent-fid-mismatch-refused",
            "Draft.10 W5A: crash_recover multi-step cleaned phase with parent_dir_file_id_matches mismatch retains journal with LOCK_INTEGRITY_FAILED",
            "crash_recover",
            {
                "phase": "cleaned",
                "linearization_step_index": 0,
                "steps": [
                    {"op": "replace", "parent_dir_file_id_matches": False, "no_follow_ok": True},
                    {"op": "replace", "parent_dir_file_id_matches": True, "no_follow_ok": True},
                ],
            },
            "refuse",
            "LOCK_INTEGRITY_FAILED",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-crit06-cp5-post-rename-with-staging-file-id-finalizes",
        ),
        _mk(
            "sec-d10-w5-verdict-compose-unavail-and-two-refuses-refused",
            "Draft.10 W5A: verdict_compose preserves first refusal code across unavailable admit and multiple refusals",
            "verdict_compose",
            {
                "checks": [
                    {"verdict": "admit", "observation": "unavailable", "refusal_code": "TRANSPORT_UNAVAILABLE"},
                    {"verdict": "refuse", "refusal_code": "WIRE_JSON"},
                    {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
                ]
            },
            "refuse",
            "TRANSPORT_UNAVAILABLE",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d6-verdict-compose-admit-only",
        ),
        _mk(
            "sec-d10-w5-ownership-file-dir-prefix-collision-refused",
            "Draft.10 W5A: ownership_and_commands file colliding with directory prefix in actual_entries refuses TREE_UNSAFE",
            "ownership_and_commands",
            {
                "op": "marker_check",
                "owned_paths": ["a/x.txt"],
                "actual_entries": [{"path": "a"}, {"path": "a/b.txt"}],
            },
            "refuse",
            "TREE_UNSAFE",
            rule_ids=["CR-LOCK-005"],
            positive_control_id="sec-d10-w5-ownership-clean-admit",
        ),
        _mk(
            "sec-d10-w5-ownership-clean-admit",
            "Draft.10 W5A: ownership_and_commands disjoint owned paths admit",
            "ownership_and_commands",
            {
                "op": "marker_check",
                "owned_paths": ["a/x.txt"],
                "actual_entries": [{"path": "a/x.txt"}],
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        *[
            _mk(
                f"sec-d10-w5-dirtree-r4-{slug}-refused",
                f"Draft.10 W5A: dir_tree_digest path/Unicode boundary ({slug}) refuses TREE_UNSAFE",
                "dir_tree_digest",
                {"entries": [{"path": p, "kind": "file", "content": "x"}]},
                "refuse",
                "TREE_UNSAFE",
                rule_ids=["CR-LOCK-005"],
                positive_control_id="sec-d10-w5-dirtree-hangul-bounds-admit",
            )
            for slug, p in (
                ("trailing-slash", "a/"),
                ("hangul-sbase-nfd", "a/\u1100\u1161.txt"),
                ("hangul-send-nfd", "a/\u1112\u1175\u11c2.txt"),
            )
        ],
        _mk(
            "sec-d10-w5-dirtree-hangul-bounds-admit",
            "Draft.10 W5A: dir_tree_digest NFC Hangul boundary syllables and blocked combining marks admit",
            "dir_tree_digest",
            {
                "entries": [
                    {"path": "a/\uac00.txt", "kind": "file", "content": "1"},
                    {"path": "a/\ud7a3.txt", "kind": "file", "content": "2"},
                    {"path": "a/\u00e1\u0300.txt", "kind": "file", "content": "3"},
                ]
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
    ]

    # =====================================================================
    # Batch 37 — Unicode NFC, JCS, TOML Prescan / Bare Tokens / Raw AST, Strict JSON
    # =====================================================================
    cases += [
        _mk(
            "sec-d10-w5-dirtree-nfc-same-ccc-and-non-hangul-t-admit",
            "Draft.10 W5A: dir_tree_digest admits blocked equal-CCC combining marks and non-Hangul trailing Jamo boundary",
            "dir_tree_digest",
            {
                "entries": [
                    {"path": "a/a\u030b\u0301.txt", "kind": "file", "content": "1"},
                    {"path": "a/\uac00\u11c3.txt", "kind": "file", "content": "2"},
                ]
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        _mk(
            "sec-d10-w5-jcs-non-ascii-key-refused",
            "Draft.10 W5A: jcs_canonical refuses non-ASCII object key with WIRE_STRING",
            "jcs_canonical",
            {"doc": {"\u00e9": 1}},
            "refuse",
            "WIRE_STRING",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-toml-ast-plus-float-refused",
            "Draft.10 W5A: TOML AST refuses leading plus float literal with WIRE_NUMBER",
            "digest_compute",
            {
                "kind": "entry_value",
                "syntax": "toml",
                "toml_ast": {
                    "toml_type": "table",
                    "value": {"x": {"toml_type": "float", "value": "+1.0"}},
                },
            },
            "refuse",
            "WIRE_NUMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-multiline-basic-valid-admit",
            "Draft.10 W5A: raw_toml admits multiline basic string closed by triple double quotes",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": 'a = """xyz"""\n'},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-multiline-literal-valid-admit",
            "Draft.10 W5A: raw_toml admits multiline literal string closed by triple single quotes",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = '''xyz'''\n"},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-inline-table-nested-array-siblings-admit",
            "Draft.10 W5A: raw_toml admits 33 inline tables containing nested arrays without stack-depth drift on array comma",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "".join(f"a{k} = {{ k = [1, [2]] }}\n" for k in range(33))},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-inline-table-second-key-looks-like-overflow-admit",
            "Draft.10 W5A: raw_toml admits inline table second key named 1e400 without misclassifying key as float value",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = { b = 1, 1e400 = 2 }\n"},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-inline-table-then-comment-admit",
            "Draft.10 W5A: raw_toml admits inline table followed by trailing comment on next line",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = { b = 1 }\n# ok\n"},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-inline-table-string-tight-close-admit",
            "Draft.10 W5A: raw_toml admits inline table whose closing brace immediately follows basic string",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": 'a = { b = "x"}\n'},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-64-sibling-arrays-admit",
            "Draft.10 W5A: raw_toml admits 64 sequential top-level arrays without cumulative stack leak",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "".join(f"a{k} = [1]\n" for k in range(64))},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-bare-key-looks-like-overflow-float-admit",
            "Draft.10 W5A: raw_toml admits dotted bare key named 1e400 without misclassifying key as float value",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": '"a" . 1e400 = 1\n'},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-empty-inline-table-in-array-before-overflow-refused",
            "Draft.10 W5A: raw_toml refuses float overflow following empty inline table inside array",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = [{}, 1e400]\n"},
            "refuse",
            "WIRE_NUMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-inline-table-key-after-array-admit",
            "Draft.10 W5A: raw_toml admits inline table key named 1e400 immediately after nested array value",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = { b = [1], 1e400 = 2 }\n"},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-time-7-frac-digits-refused",
            "Draft.10 W5A: raw_toml refuses local time with 7 fractional second digits as WIRE_MEMBER",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "t = 12:30:00.1234567\n"},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-multiline-basic-escape-n-admit",
            "Draft.10 W5A: raw_toml admits multiline basic string with normal backslash-n escape",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": 'a = """hello\\nworld"""\n'},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-depth64-header-before-syntax-wire-size",
            "Draft.10 W5A: raw_toml lexical prepass refuses depth-64 table header with WIRE_SIZE before syntax parse",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "[" + ".".join(["a"] * 64) + "] = bad\n"},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-depth64-key-dots-before-syntax-wire-size",
            "Draft.10 W5A: raw_toml lexical prepass refuses 64-dot key with WIRE_SIZE before syntax parse",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": ".".join(["a"] * 65) + " = \n"},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-depth64-inline-tables-before-syntax-wire-size",
            "Draft.10 W5A: raw_toml lexical prepass refuses 64 nested inline tables with WIRE_SIZE before syntax parse",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = " + "{b=" * 64 + "\n"},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-depth64-arrays-before-syntax-wire-size",
            "Draft.10 W5A: raw_toml lexical prepass refuses 64 nested arrays with WIRE_SIZE before syntax parse",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = " + "[" * 64 + "\n"},
            "refuse",
            "WIRE_SIZE",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-unmatched-close-brace-refused",
            "Draft.10 W5A: raw_toml refuses unmatched closing brace in value position with WIRE_MEMBER",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = }\n"},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-unmatched-close-bracket-refused",
            "Draft.10 W5A: raw_toml refuses unmatched closing bracket in value position with WIRE_MEMBER",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = ]\n"},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-single-line-backslash-nl-before-surrogate-wire-member",
            "Draft.10 W5A: raw_toml refuses line-ending backslash in single-line basic string with WIRE_MEMBER before scanning trailing lone surrogate",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": 'a = "hello\\\n\\uD800"\n'},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        *[
            _mk(
                f"sec-d10-w5-raw-toml-escape-before-depth64-{slug}-wire-member",
                f"Draft.10 W5A: raw_toml refuses invalid basic-string escape ({slug}) with WIRE_MEMBER before subsequent depth-64 array",
                "digest_compute",
                {"kind": "entry_value", "syntax": "toml", "toml_text": prefix + "\nb = " + ("[" * 64) + "\n"},
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-WIRE-001"],
            )
            for slug, prefix in (
                ("toml11-xhh", 'a = "\\x41""'),
                ("bad-u-hex", 'a = "\\uZZZZ""'),
                ("u8-above-10ffff", 'a = "\\U00110000""'),
                ("multiline-ws-non-nl", 'a = """\\ x""""""'),
                ("unknown-escape", 'a = "\\q""'),
                ("basic-ctrl", 'a = "\x01""'),
                ("literal-ctrl", "a = '\x01''"),
            )
        ],
    ]

    # =====================================================================
    # Batch 38 — SemVer Boundaries, Prerelease Mixed Compare, Depth/Values, Hygiene
    # =====================================================================
    deep_list: Any = 1
    for _ in range(65):
        deep_list = [deep_list]

    sv_256 = "1.0.0+" + ("a" * 250)
    sv_tag_256 = "v1.0.0-" + ("a" * 250)
    sv_cmp_256 = ">=" + "1.0.0-" + ("a" * 248)
    sv_cmp_tag = "v1.0.0-" + ("a" * 248)

    cases += [
        _mk(
            "sec-d10-w5-v1-raw-doc-list-depth-65-refused",
            "Draft.10 W5A: v1_translate raw_doc with 65-deep nested list refuses WIRE_SIZE",
            "v1_translate",
            {"legacy_kind": "skillfile", "raw_doc": {"schema_version": 1, "x": deep_list}},
            "refuse",
            "WIRE_SIZE",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-raw-doc-float-value-refused",
            "Draft.10 W5A: v1_translate raw_doc with floating-point number refuses WIRE_NUMBER",
            "v1_translate",
            {"legacy_kind": "skillfile", "raw_doc": {"schema_version": 1, "x": 1.5}},
            "refuse",
            "WIRE_NUMBER",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-raw-text-neg-zero-refused",
            "Draft.10 W5A: v1_translate raw_text with negative zero token refuses WIRE_NUMBER",
            "v1_translate",
            {"legacy_kind": "skillfile", "raw_text": '{"schema_version": -0}'},
            "refuse",
            "WIRE_NUMBER",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-policy-semver-max-len-256-admit",
            "Draft.10 W5A: policy_eval admits valid exact 256-byte SemVer instruction version floor",
            "policy_eval",
            {
                "op": "system_policy_layer",
                "min_instruction_version": sv_256,
                "observed_instruction_version": sv_256,
            },
            "admit",
            rule_ids=["CR-PLCY-001"],
        ),
        _mk(
            "sec-d10-w5-policy-semver-prerelease-num-vs-alpha-admit",
            "Draft.10 W5A: policy_eval orders longer numeric prerelease identifier below shorter alphanumeric prerelease",
            "policy_eval",
            {
                "op": "system_policy_layer",
                "min_instruction_version": "1.0.0-100000",
                "observed_instruction_version": "1.0.0-a",
            },
            "admit",
            rule_ids=["CR-PLCY-001"],
        ),
        _mk(
            "sec-d10-w5-dep-semver-max-len-256-tag-admit",
            "Draft.10 W5A: dependency_resolve admits exact 256-byte SemVer tag",
            "dependency_resolve",
            {
                "roots": [{"name": "a", "source_id": "s1", "range": ">=1.0.0-a"}],
                "sources": {"s1": {"tags": {sv_tag_256: "1" * 40}}},
            },
            "admit",
            rule_ids=["CR-LOCK-001"],
        ),
        _mk(
            "sec-d10-w5-dep-comparator-max-len-256-admit",
            "Draft.10 W5A: dependency_resolve admits exact 256-byte SemVer range comparator token",
            "dependency_resolve",
            {
                "roots": [{"name": "a", "source_id": "s1", "range": sv_cmp_256}],
                "sources": {"s1": {"tags": {sv_cmp_tag: "1" * 40}}},
            },
            "admit",
            rule_ids=["CR-LOCK-001"],
        ),
        _mk(
            "sec-d10-w5-dep-prerelease-num-vs-alpha-admit",
            "Draft.10 W5A: dependency_resolve compares longer numeric prerelease below shorter alphanumeric prerelease",
            "dependency_resolve",
            {
                "roots": [{"name": "a", "source_id": "s1", "range": ">=1.0.0-0"}],
                "sources": {"s1": {"tags": {"v1.0.0-100000": "1" * 40, "v1.0.0-a": "2" * 40}}},
            },
            "admit",
            rule_ids=["CR-LOCK-001"],
        ),
        _mk(
            "sec-d10-w5-dep-prerelease-other-tuple-excluded-refused",
            "Draft.10 W5A: dependency_resolve excludes prerelease tag on different major.minor.patch tuple",
            "dependency_resolve",
            {
                "roots": [{"name": "a", "source_id": "s1", "range": ">=1.0.0-alpha"}],
                "sources": {"s1": {"tags": {"v2.0.0-alpha": "1" * 40}}},
            },
            "refuse",
            "SCOPE_RESOLUTION_CONFLICT",
            rule_ids=["CR-LOCK-001"],
        ),
        _mk(
            "sec-d10-w5-dep-higher-semver-smaller-oid-admit",
            "Draft.10 W5A: dependency_resolve prefers higher SemVer candidate over lexicographically larger commit oid",
            "dependency_resolve",
            {
                "roots": [{"name": "a", "source_id": "s1", "range": ">=1.0.0"}],
                "sources": {"s1": {"tags": {"v1.0.0": "2" * 40, "v2.0.0": "1" * 40}}},
            },
            "admit",
            rule_ids=["CR-LOCK-001"],
        ),
        _mk(
            "sec-d10-w5-dep-transitive-self-with-range-refused",
            "Draft.10 W5A: dependency_resolve refuses transitive self dependency carrying explicit range constraint",
            "dependency_resolve",
            {
                "roots": [{"name": "a", "source_id": "s1", "revision": "1" * 40}],
                "sources": {
                    "s1": {
                        "tags": {},
                        "commits": {
                            "1" * 40: {
                                "": {
                                    "dependencies": [{"name": "b", "source": "self", "dir": "sub", "range": "^1.0.0"}]
                                }
                            }
                        },
                    }
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            rule_ids=["CR-LOCK-001"],
        ),
        _mk(
            "sec-d10-w5-dep-non-string-revision-constraint-refused",
            "Draft.10 W5A: dependency_resolve refuses non-string revision constraint with MANIFEST_INVALID",
            "dependency_resolve",
            {
                "roots": [{"name": "a", "source_id": "s1", "revision": 123}],
                "sources": {"s1": {"tags": {}}},
            },
            "refuse",
            "MANIFEST_INVALID",
            rule_ids=["CR-LOCK-001"],
        ),
        _mk(
            "sec-d10-w5-dep-range-plus-unversioned-tag-same-oid-admit",
            "Draft.10 W5A: dependency_resolve combines SemVer range and unversioned tag resolving to same oid",
            "dependency_resolve",
            {
                "roots": [
                    {"name": "a", "source_id": "s1", "revision": "1" * 40},
                    {"name": "b", "source_id": "s1", "revision": "2" * 40},
                ],
                "sources": {
                    "s1": {
                        "tags": {"v1.0.0": "3" * 40, "stable": "3" * 40},
                        "commits": {
                            "1" * 40: {"": {"dependencies": [{"name": "c", "source": "s1", "range": "^1.0.0"}]}},
                            "2" * 40: {"": {"dependencies": [{"name": "c", "source": "s1", "tag": "stable"}]}},
                        },
                    }
                },
            },
            "admit",
            rule_ids=["CR-LOCK-001"],
        ),
        _mk(
            "sec-d10-w5-dep-reselect-surviving-child-same-version-admit",
            "Draft.10 W5A: dependency_resolve downward reselection admits when surviving child stays at identical version",
            "dependency_resolve",
            {
                "roots": [
                    {"name": "a", "source_id": "s1", "range": "^1.0.0"},
                    {"name": "z", "source_id": "s1", "revision": "9" * 40},
                ],
                "sources": {
                    "s1": {
                        "tags": {"v1.0.0": "1" * 40, "v1.1.0": "2" * 40, "v2.0.0": "3" * 40},
                        "commits": {
                            "2" * 40: {"": {"dependencies": [{"name": "b", "source": "s1", "range": "^2.0.0"}]}},
                            "1" * 40: {"": {"dependencies": [{"name": "b", "source": "s1", "range": "^2.0.0"}]}},
                            "9" * 40: {"": {"dependencies": [{"name": "a", "source": "s1", "tag": "v1.0.0"}]}},
                        },
                    }
                },
            },
            "admit",
            rule_ids=["CR-LOCK-001"],
        ),
        _mk(
            "sec-d10-w5-dep-reselect-surviving-child-lower-version-admit",
            "Draft.10 W5A: dependency_resolve downward reselection re-queues surviving child narrowed to lower version",
            "dependency_resolve",
            {
                "roots": [
                    {"name": "a", "source_id": "s1", "range": "^1.0.0"},
                    {"name": "z", "source_id": "s1", "revision": "9" * 40},
                ],
                "sources": {
                    "s1": {
                        "tags": {
                            "v1.0.0": "1" * 40,
                            "v1.1.0": "2" * 40,
                            "v2.0.0": "3" * 40,
                            "v2.1.0": "4" * 40,
                        },
                        "commits": {
                            "2" * 40: {"": {"dependencies": [{"name": "b", "source": "s1", "range": "^2.0.0"}]}},
                            "1" * 40: {"": {"dependencies": [{"name": "b", "source": "s1", "tag": "v2.0.0"}]}},
                            "9" * 40: {"": {"dependencies": [{"name": "a", "source": "s1", "tag": "v1.0.0"}]}},
                        },
                    }
                },
            },
            "admit",
            rule_ids=["CR-LOCK-001"],
        ),
    ]

    # =====================================================================
    # Batch 39 — Wire Validate, Semantic Schema Nodes, W3 Wire Semantics, XML
    # =====================================================================
    def _mk_sh_env(op_name: str, payload: dict[str, Any], binding_override: dict[str, Any] | None = None) -> dict[str, Any]:
        req_dig = "sha256:" + hashlib.sha256(
            cv.jcs_encode({"operation": op_name, "payload": payload}, allow_lf=True, allow_tab=True).encode("utf-8")
        ).hexdigest()
        bnd: dict[str, Any] = {
            "session_id": payload["session_id"],
            "fencing_token": payload["fencing_token"],
            "request_digest": req_dig,
        }
        if "launch_id" in payload:
            bnd["launch_id"] = payload["launch_id"]
        if binding_override:
            bnd.update(binding_override)
        return {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "session-host/1",
            "provider_id": "prov-1",
            "operation": op_name,
            "operation_id": payload["operation_id"],
            "deadline_ms": 5000,
            "binding": bnd,
            "payload": payload,
        }

    deliver_ctrl_req: dict[str, Any] = {
        "type": "curator-provider-envelope/2",
        "direction": "request",
        "role": "session-host/1",
        "provider_id": "prov-1",
        "operation": "deliver",
        "operation_id": "d" * 32,
        "deadline_ms": 5000,
        "binding": {
            "session_id": "ses-" + ("a" * 32),
            "launch_id": "b" * 32,
            "fencing_token": 1,
            "request_digest": d_a,
        },
        "payload": {
            "operation_id": "d" * 32,
            "session_id": "ses-" + ("a" * 32),
            "launch_id": "b" * 32,
            "fencing_token": 1,
            "control_capability_token": "b" * 64,
            "mode": "next_turn",
            "turn_id": "turn-1",
            "text": "hello\x01world",
        },
    }
    deliver_large_raw_text = (
        cv.jcs_encode(
            _mk_sh_env(
                "deliver",
                {
                    "operation_id": "d" * 32,
                    "session_id": "ses-" + ("a" * 32),
                    "launch_id": "b" * 32,
                    "fencing_token": 1,
                    "control_capability_token": "b" * 64,
                    "mode": "next_turn",
                    "turn_id": "turn-1",
                    "text": "ok",
                },
            ),
            allow_lf=True,
            allow_tab=True,
        )
        + (" " * 66000)
    )
    reconcile_valid_req = _mk_sh_env(
        "reconcile",
        {
            "operation_id": "a" * 32,
            "session_id": "ses-" + ("a" * 16),
            "launch_id": "b" * 32,
            "fencing_token": 1,
            "host_admin_token": "a" * 64,
            "control_capability_token": "b" * 64,
        },
    )
    attach_rw_payload: dict[str, Any] = {
        "session_id": "ses-" + ("a" * 16),
        "launch_id": "b" * 32,
        "fencing_token": 1,
        "read_only": False,
        "control_capability_token": "b" * 64,
    }
    attach_rw_mismatch_req: dict[str, Any] = {
        "type": "curator-provider-envelope/2",
        "direction": "request",
        "role": "session-host/1",
        "provider_id": "prov-1",
        "operation": "attach",
        "operation_id": "e" * 32,
        "deadline_ms": 5000,
        "binding": {
            "session_id": attach_rw_payload["session_id"],
            "launch_id": attach_rw_payload["launch_id"],
            "fencing_token": 9,
            "request_digest": "sha256:" + hashlib.sha256(
                cv.jcs_encode({"operation": "attach", "payload": attach_rw_payload}).encode("utf-8")
            ).hexdigest(),
        },
        "payload": attach_rw_payload,
    }
    tv_verify_bundle_resp_lf: dict[str, Any] = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "trust-verifier/1",
        "provider_id": "tv-1",
        "operation": "verify-bundle",
        "operation_id": "f" * 32,
        "verdict": "admit",
        "payload": {
            "bundle": {
                "tickets": [
                    {"notarizations": [{"payload": {"claims": [{"summary": "line1\nline2"}]}}]}
                ]
            }
        },
    }
    m65_kat = PQC_KATS["ml-dsa-65"]
    pol_single_m65 = {"alg": "ml-dsa-65", "m": 1, "pks": [m65_kat["pubkey"]]}
    pol_single_sha = hashlib.sha256(cv.jcs_encode(pol_single_m65).encode("utf-8")).hexdigest()
    tv_verify_sig_pol_only_req = _with_binding_req_digest({
        "type": "curator-provider-envelope/2",
        "direction": "request",
        "role": "trust-verifier/1",
        "provider_id": "tv-1",
        "operation": "verify-signature",
        "operation_id": "a" * 32,
        "deadline_ms": 10000,
        "binding": {"request_digest": d_a},
        "payload": {
            "domain_tag": "seallink-kat/1",
            "domain_prefix": "seallink-v1",
            "message_bytes_b64": pqc.b64url_encode(bytes.fromhex(m65_kat["digest_hex"])),
            "signature_set": {
                "policy": pol_single_m65,
                "sigs": [{"i": 0, "sig": m65_kat["sig"]}],
            },
            "anchor": {
                "key_id": "k-pol",
                "policy_sha256": pol_single_sha,
                "roles": ["release_issuer"],
            },
            "crypto_policy": {"min_suite": "pqc-or-hybrid"},
        },
    })

    plan_proj_bad_b64_resp: dict[str, Any] = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "runtime-provider/1",
        "provider_id": "rt-1",
        "operation": "plan-projection",
        "operation_id": "1" * 32,
        "verdict": "admit",
        "payload": {
            "projection_plan": {
                "type": "curator-projection-plan/2",
                "provider_id": "claude-code",
                "runtime_id": "claude-code",
                "effective_context_digest": d_a,
                "lock_digest": d_a,
                "harness_owned_paths": ["projects"],
                "native_surface_interactions": [],
                "third_party_hook_paths": [],
                "writes": [
                    {
                        "rel_path": "a/skill.md",
                        "write_class": "whole_file",
                        "syntax": "raw",
                        "content_digest": d_a,
                        "content_base64": "AB==",
                    }
                ],
            }
        },
    }
    plan_proj_xml_amp_resp: dict[str, Any] = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "runtime-provider/1",
        "provider_id": "rt-1",
        "operation": "plan-projection",
        "operation_id": "2" * 32,
        "verdict": "admit",
        "payload": {
            "projection_plan": {
                "type": "curator-projection-plan/2",
                "provider_id": "claude-code",
                "runtime_id": "claude-code",
                "effective_context_digest": d_a,
                "lock_digest": d_a,
                "harness_owned_paths": ["projects"],
                "native_surface_interactions": [],
                "third_party_hook_paths": [],
                "writes": [
                    {
                        "rel_path": "a/prompt.md",
                        "write_class": "whole_file",
                        "syntax": "raw",
                        "content_digest": d_a,
                        "content_utf8": '<available_skills><skill name="a&12345">ok</skill></available_skills>',
                    }
                ],
            }
        },
    }
    tv_admit_with_refuse_admission_resp: dict[str, Any] = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "trust-verifier/1",
        "provider_id": "tv-1",
        "operation": "verify-artifact",
        "operation_id": "3" * 32,
        "verdict": "admit",
        "binding": {"request_digest": d_a},
        "payload": {
            "observation": "absent",
            "admission": "refuse",
            "obligations": [],
            "anchor_type": "https-witness",
            "algorithms_used": [],
            "witness_key_ids": [],
            "notary_key_ids": [],
            "witness_verified": False,
        },
    }
    launch_spec_no_fd: dict[str, Any] = {
        "type": "curator-launch-spec/2",
        "binary_origin": "fixed_root",
        "binary_path": "/opt/homebrew/bin/claude",
        "binary_sha256": "c" * 64,
        "credential_ref": {"channel": "inherited_fd", "fd": 64, "ref_id": "cred-ref-64"},
        "turn_input_channel": {"kind": "none"},
        "d_path": ["/usr/bin", "/bin"],
        "dependency_pins": [{"digest": d_a, "id": "claude-code-2.1", "kind": "qualification"}],
        "effective_context_digest": d_a,
        "effective_policy": {
            "network_policy": "strict",
            "network_route": "gateway",
            "network_sensitive_egress": True,
            "permissions_level": "prompt",
            "permissions_mapping": "qualified",
            "posture": "hardened",
            "sources": {"network.route": "system-locked"},
        },
        "env": {"HOME": "/srv/curator"},
        "issued_at_unix": 1765000000,
        "expires_at_unix": 1765000000,
        "generation_digest": d_a,
        "home_id": "d" * 32,
        "host_id": "native",
        "launch_id": "d" * 32,
        "lock_digest": d_a,
        "owner": "operator",
        "passthrough_argv": [],
        "plan_digest": d_a,
        "profile_name": "default",
        "project_id": proj_id,
        "provider_argv": ["/opt/homebrew/bin/claude"],
        "resume_policy": "confirm_all",
        "runtime_id": "claude-code",
        "scope": "profile",
        "session_id": "ses-0123456789abcdef",
        "session_mode": "new",
        "stdin_mode": "unattached",
        "workspace_file_id": {"boot_id": "b1", "file_id": "100", "platform": "linux", "volume_id": "2049"},
        "workspace_path": "/srv/work/demo",
        "worktree_mode": "in-place",
    }
    lock_bad_kind = _with_lock_digest({
        "type": "curator-lock/2",
        "spec_version": "2.0.0",
        "scope": "profile",
        "profile_name": "default",
        "protected_commands_pin": {"digest": d_a, "version": "2.0.0"},
        "entries": [
            {
                "manifest_mode": "manifest",
                "requested": {"range": "^1.0.0"},
                "resource_id": {"scope": "profile", "kind": "bogus-kind", "source_id": "s1", "dir": "x", "name": "x"},
                "tree_digest": d_a,
            }
        ],
    })
    lock_bad_digest = _with_lock_digest({
        "type": "curator-lock/2",
        "spec_version": "2.0.0",
        "scope": "profile",
        "profile_name": "default",
        "protected_commands_pin": {"digest": d_a, "version": "2.0.0"},
        "entries": [
            {
                "manifest_mode": "manifest",
                "mode": "full",
                "requested": {"range": "^1.0.0"},
                "resource_id": {"scope": "profile", "kind": "skill", "source_id": "s1", "dir": "skills/x", "name": "x"},
                "tree_digest": "bogus-alg:" + ("a" * 64),
            }
        ],
    })
    skillfile_proto_key: dict[str, Any] = {
        "type": "curator-skillfile/2",
        "sources": {"s1": {"kind": "git", "url": "https://git.example/org/repo.git"}},
        "skills": [{"name": "a", "source": "s1", "tag": "v1.0.0"}],
        "extensions": {"non_critical": {"example.org/ext": {"__proto__": 1}}},
    }
    cli_env_bad_rc: dict[str, Any] = {
        "type": "curator-cli-envelope/2",
        "spec_version": ctx.cfg["version"],
        "verb": "status",
        "verdict": "refuse",
        "exit_code": 3,
        "refusal_code": "BOGUS_UNREGISTERED_CODE",
        "evidence_class": "observed",
        "complete": True,
        "obligations": [],
        "warnings": [],
        "data": None,
    }
    cli_env_bad_sec_rc: dict[str, Any] = {
        "type": "curator-cli-envelope/2",
        "spec_version": ctx.cfg["version"],
        "verb": "status",
        "verdict": "refuse",
        "exit_code": 3,
        "refusal_code": "WIRE_MEMBER",
        "secondary_refusal_code": "BOGUS_UNREGISTERED_CODE",
        "evidence_class": "observed",
        "complete": True,
        "obligations": [],
        "warnings": [],
        "data": None,
    }

    cases += [
        _mk(
            "sec-d10-w5-wire-deliver-ctrl-in-tab-allowed-field-refused",
            "Draft.10 W5A: wire_validate refuses C0 control byte inside tab-allowed deliver text with WIRE_STRING",
            "wire_validate",
            {"doc": deliver_ctrl_req, "enabled_modules": ["core", "session-host-v1"]},
            "refuse",
            "WIRE_STRING",
            module="session-host-v1",
            rule_ids=["CR-WIRE-002"],
        ),
        _mk(
            "sec-d10-w5-wire-deliver-explicit-max-object-bytes-override-noncanon-refused",
            "Draft.10 W5A: wire_validate respects explicit max_object_bytes above session-host cap so trailing whitespace refuses WIRE_NOT_CANONICAL instead of WIRE_SIZE",
            "wire_validate",
            {
                "raw_text": deliver_large_raw_text,
                "max_object_bytes": 100000,
                "enabled_modules": ["core", "session-host-v1"],
            },
            "refuse",
            "WIRE_NOT_CANONICAL",
            module="session-host-v1",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-wire-reconcile-distinct-tokens-admit",
            "Draft.10 W5A: wire_validate admits session-host reconcile request with distinct admin and control tokens",
            "wire_validate",
            {"doc": reconcile_valid_req, "enabled_modules": ["core", "session-host-v1"]},
            "admit",
            module="session-host-v1",
            rule_ids=["PR-SESS-001"],
        ),
        _mk(
            "sec-d10-w5-wire-attach-rw-binding-fencing-mismatch-refused",
            "Draft.10 W5A: wire_validate refuses read-write session-host attach with mismatched binding fencing token",
            "wire_validate",
            {"doc": attach_rw_mismatch_req, "enabled_modules": ["core", "session-host-v1"]},
            "refuse",
            "WIRE_MEMBER",
            module="session-host-v1",
            rule_ids=["PR-SESS-001"],
        ),
        _mk(
            "sec-d10-w5-wire-tv-verify-bundle-resp-lf-refused",
            "Draft.10 W5A: wire_validate refuses newline inside trust-verifier verify-bundle response as WIRE_STRING",
            "wire_validate",
            {"doc": tv_verify_bundle_resp_lf, "enabled_modules": ["core", "registry-service-v1"]},
            "refuse",
            "WIRE_STRING",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-002"],
        ),
        _mk(
            "sec-d10-w5-wire-tv-verify-sig-policy-anchor-no-alg-admit",
            "Draft.10 W5A: wire_validate admits trust-verifier verify-signature request with policy-only anchor omitting alg",
            "wire_validate",
            {"doc": tv_verify_sig_pol_only_req, "enabled_modules": ["core", "registry-service-v1"]},
            "admit",
            module="registry-service-v1",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-wire-plan-projection-noncanon-b64-refused",
            "Draft.10 W5A: wire_validate refuses non-canonical padded base64 in plan-projection response",
            "wire_validate",
            {"doc": plan_proj_bad_b64_resp, "enabled_modules": ["core"]},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-wire-plan-projection-xml-bare-amp-long-attr-refused",
            "Draft.10 W5A: wire_validate refuses unescaped ampersand with trailing attribute characters in XML skill prompt",
            "wire_validate",
            {"doc": plan_proj_xml_amp_resp, "enabled_modules": ["core"]},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-wire-proj-xml-two-available-skills-blocks-refused",
            "Draft.10 W5A: wire_validate refuses duplicate top-level available_skills XML blocks in projection plan",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-projection-plan/2",
                    "provider_id": "claude-code",
                    "runtime_id": "claude-code",
                    "effective_context_digest": d_a,
                    "lock_digest": d_a,
                    "harness_owned_paths": ["projects"],
                    "native_surface_interactions": [],
                    "third_party_hook_paths": [],
                    "writes": [
                        {
                            "rel_path": "CLAUDE.md",
                            "write_class": "whole_file",
                            "syntax": "raw",
                            "content_digest": d_a,
                            "content_utf8": "<available_skills></available_skills><available_skills></available_skills>",
                        }
                    ],
                },
                "enabled_modules": ["core"],
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-wire-tv-admit-with-refuse-admission-refused",
            "Draft.10 W5A: wire_validate refuses trust-verifier admit envelope carrying payload admission=refuse",
            "wire_validate",
            {"doc": tv_admit_with_refuse_admission_resp, "enabled_modules": ["core", "registry-service-v1"]},
            "refuse",
            "WIRE_MEMBER",
            module="registry-service-v1",
            rule_ids=["CR-PROV-001"],
        ),
        _mk(
            "sec-d10-w5-osc7501-noninitial-lone-surrogate-refused",
            "Draft.10 W5A: osc_frame refuses non-initial lone surrogate escape inside JSON string payload",
            "profile_gate",
            {"op": "osc_frame", "frame": _osc7501(b'{"a":"x\\ud800"}')},
            "refuse",
            "OSC_FRAME_INVALID",
            module="session-host-v1",
            rule_ids=["PR-SESS-001"],
        ),
        _mk(
            "sec-d10-w5-wire-launch-spec-turn-input-none-admit",
            "Draft.10 W5A: wire_validate admits curator-launch-spec/2 with turn_input_channel kind none",
            "wire_validate",
            {"doc": launch_spec_no_fd, "enabled_modules": ["core"]},
            "admit",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-wire-lock-unknown-resource-kind-refused",
            "Draft.10 W5A: wire_validate refuses unregistered ResourceKind in curator-lock/2 with WIRE_MEMBER",
            "wire_validate",
            {"raw_text": cv.jcs_encode(lock_bad_kind), "enabled_modules": ["core"]},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-wire-lock-unknown-tagged-digest-alg-refused",
            "Draft.10 W5A: wire_validate refuses unregistered TaggedDigest algorithm in curator-lock/2 with WIRE_MEMBER",
            "wire_validate",
            {"doc": lock_bad_digest, "enabled_modules": ["core"]},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-wire-skillfile-proto-pollution-key-refused",
            "Draft.10 W5A: wire_validate refuses prototype-pollution key inside curator-skillfile/2 extensions",
            "wire_validate",
            {"doc": skillfile_proto_key, "enabled_modules": ["core"]},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-wire-cli-envelope-unknown-refusal-code-refused",
            "Draft.10 W5A: wire_validate refuses unregistered refusal_code in curator-cli-envelope/2",
            "wire_validate",
            {"doc": cli_env_bad_rc, "enabled_modules": ["core"]},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-CLI-001"],
        ),
        _mk(
            "sec-d10-w5-wire-cli-envelope-unknown-secondary-refusal-code-refused",
            "Draft.10 W5A: wire_validate refuses unregistered secondary_refusal_code in curator-cli-envelope/2",
            "wire_validate",
            {"doc": cli_env_bad_sec_rc, "enabled_modules": ["core"]},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-CLI-001"],
        ),
        _mk(
            "sec-d10-w5-wire-ctx-manifest-oneof-git-endpoint-con-user-admit",
            "Draft.10 W5A: wire_validate evaluates only the matching GitEndpoint branch in ContextDep.source oneOf without firing SafeName device check on non-matching branch",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-context-manifest/2",
                    "name": "demo-ctx",
                    "version": "1.0.0",
                    "modules": [{"id": "m1", "path": "CONTEXT.md"}],
                    "requires": {
                        "contexts": [
                            {"name": "dep", "source": "con.x@git.example:org/repo.git", "tag": "v1.0.0"}
                        ]
                    },
                },
                "enabled_modules": ["core"],
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
    ]

    # =====================================================================
    # Batch 40 — Endpoints, IDNA/Bidi, HTTP Redirects, Artifact ID, Ownership, Passthrough
    # =====================================================================
    cases += [
        _mk(
            "sec-d10-w5-artifact-target-id-non-string-digest-refused",
            "Draft.10 W5A: artifact_target_id refuses non-string digest with WIRE_MEMBER",
            "artifact_target_id",
            {"artifact_identity": {"scheme": "sha256", "digest": 123}},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-repo-cache-key-leading-digit-ascii-host-admit",
            "Draft.10 W5A: repo_cache_key admits valid RFC 1123 all-ASCII label starting with digit",
            "repo_cache_key",
            {"endpoint": "https://123.example/org/repo.git"},
            "admit",
            rule_ids=["CR-MNFT-001"],
        ),
        _mk(
            "sec-d10-w5-repo-cache-key-punycode-decodes-ascii-refused",
            "Draft.10 W5A: repo_cache_key refuses xn-- A-label that decodes to pure ASCII",
            "repo_cache_key",
            {"endpoint": "https://xn--abc-/org/repo.git"},
            "refuse",
            "SCOPE_SOURCE_INVALID",
            rule_ids=["CR-MNFT-001"],
        ),
        _mk(
            "sec-d10-w5-repo-cache-key-scp-percent-in-path-refused",
            "Draft.10 W5A: repo_cache_key refuses percent sign in SCP-style SSH path",
            "repo_cache_key",
            {"endpoint": "git@git.example:org/repo%20.git"},
            "refuse",
            "SCOPE_SOURCE_INVALID",
            rule_ids=["CR-MNFT-001"],
        ),
        _mk(
            "sec-d10-w5-repo-cache-key-ssh-slash-only-path-refused",
            "Draft.10 W5A: repo_cache_key refuses ssh:// URL whose path tail contains only slash",
            "repo_cache_key",
            {"endpoint": "ssh://git.example//"},
            "refuse",
            "SCOPE_SOURCE_INVALID",
            rule_ids=["CR-MNFT-001"],
        ),
        _mk(
            "sec-d10-w5-repo-cache-key-single-rtl-hebrew-label-admit",
            "Draft.10 W5A: repo_cache_key admits single-character RTL Punycode A-label (end_idx == 0)",
            "repo_cache_key",
            {"endpoint": "https://xn--4db.example/org/repo.git"},
            "admit",
            rule_ids=["CR-MNFT-001"],
        ),
        _mk(
            "sec-d10-w5-repo-cache-key-https-percent-in-path-refused",
            "Draft.10 W5A: repo_cache_key refuses percent-encoded character in HTTPS repository path",
            "repo_cache_key",
            {"endpoint": "https://git.example/org/repo%20.git"},
            "refuse",
            "SCOPE_SOURCE_INVALID",
            rule_ids=["CR-MNFT-001"],
        ),
        _mk(
            "sec-d10-w5-http-redirects-non-string-allowlist-entry-skipped-admit",
            "Draft.10 W5A: http_redirects ignores non-string allowlist item and matches subsequent valid endpoint",
            "http_redirects",
            {
                "initial_url": "https://git.example/a",
                "hops": [],
                "allowed_endpoints": [123, "https://git.example"],
            },
            "admit",
            rule_ids=["CR-PLCY-001"],
        ),
        _mk(
            "sec-d10-w5-http-redirects-overall-ms-zero-refused",
            "Draft.10 W5A: http_redirects refuses zero overall_ms timeout with CONFIG_KNOB_UNKNOWN",
            "http_redirects",
            {
                "initial_url": "https://git.example/a",
                "hops": [],
                "overall_ms": 0,
            },
            "refuse",
            "CONFIG_KNOB_UNKNOWN",
            rule_ids=["CR-PLCY-001"],
        ),
        _mk(
            "sec-d10-w5-ownership-disjoint-actual-file-dir-collision-refused",
            "Draft.10 W5A: ownership_and_commands refuses casefold directory collision across distinct ignorable actual entries outside owned_paths",
            "ownership_and_commands",
            {
                "op": "marker_check",
                "owned_paths": ["keep/x.txt"],
                "actual_entries": [
                    {"path": "keep/x.txt", "kind": "file"},
                    {"path": "a/.DS_Store", "kind": "file"},
                    {"path": "A/Thumbs.db", "kind": "file"},
                ],
            },
            "refuse",
            "TREE_UNSAFE",
            rule_ids=["CR-LOCK-005"],
        ),
        _mk(
            "sec-d10-w5-dir-tree-bad-kind-fifo-refused",
            "Draft.10 W5A: dir_tree_digest refuses non-file/dir tree entry kind with TREE_UNSAFE",
            "dir_tree_digest",
            {"entries": [{"path": "a.txt", "kind": "fifo", "content": ""}]},
            "refuse",
            "TREE_UNSAFE",
            rule_ids=["CR-LOCK-005"],
        ),
        _mk(
            "sec-d10-w5-dir-tree-hangul-lv-plus-11c3-admit",
            "Draft.10 W5A: dir_tree_digest admits Hangul LV syllable followed by U+11C3 just past TCOUNT without bogus NFC composition",
            "dir_tree_digest",
            {"entries": [{"path": "\uac00\u11c3.txt", "kind": "file", "content": "ok"}]},
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        _mk(
            "sec-d10-w5-git-ssh-opt-space-refused",
            "Draft.10 W5A: git_resolve_and_delta refuses ASCII space inside ssh_path_options",
            "git_resolve_and_delta",
            {
                "url": "https://git.example/org/repo.git",
                "ssh_path_options": ["/srv/my key"],
                "repo_tags": {"v1.0.0": "a" * 40},
                "constraint": {"range": "^1.0.0"},
            },
            "refuse",
            "SCOPE_SOURCE_INVALID",
            rule_ids=["CR-MNFT-001"],
        ),
        _mk(
            "sec-d10-w5-passthrough-exact-arg-eq-value-denied-refused",
            "Draft.10 W5A: gateway_and_passthrough refuses exact flag=value token matching denied selector",
            "home_launch_gate",
            {
                "op": "gateway_and_passthrough",
                "denied_passthrough_selectors": ["-x=1"],
                "passthrough_args": ["-x=1"],
            },
            "refuse",
            "PASSTHROUGH_ARG_DENIED",
            rule_ids=["CR-HOME-001"],
        ),
    ]

    # =====================================================================
    # Batch 41 — v1_translate Forbidden MCP, Build Empty Source Dir / Command, Inline Skillfile
    # =====================================================================
    cases += [
        _mk(
            "sec-d10-w5-v1-derive-module-id-all-dashes-fallback-admit",
            "Draft.10 W5A: v1_translate derives deterministic hashed module id when sanitized path is empty",
            "v1_translate",
            {
                "legacy_kind": "agent-context",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 1,
                    "name": "demo-ctx",
                    "modules": [{"path": "---"}],
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-build-empty-repo-url-refused",
            "Draft.10 W5A: v1_translate refuses empty build repo_url with SCOPE_SOURCE_INVALID",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "build-go-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "demo-skill",
                    "version": "1.0.0",
                    "commands": [{"type": "build", "driver": "go-v1", "command": "demo", "repo_url": ""}],
                },
            },
            "refuse",
            "SCOPE_SOURCE_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-mcp-command-only-no-mcp-mod-refused",
            "Draft.10 W5A: v1_translate refuses forbidden command-only MCP entry as MANIFEST_INVALID before module gate",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "demo-skill",
                    "version": "1.0.0",
                    "mcp": {"m1": {"command": "echo"}},
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-mcp-server-stdio-only-no-mcp-mod-refused",
            "Draft.10 W5A: v1_translate refuses forbidden stdio server MCP entry as MANIFEST_INVALID before module gate",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "demo-skill",
                    "version": "1.0.0",
                    "mcp": {"m1": {"server": {"kind": "stdio"}}},
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-mcp-pkg-npx-no-mcp-mod-refused",
            "Draft.10 W5A: v1_translate refuses forbidden npx runner MCP package_ref as MANIFEST_INVALID before module gate",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "demo-skill",
                    "version": "1.0.0",
                    "mcp": {"m1": {"package_ref": "npx foo@1.0.0"}},
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-mcp-pkg-dotdot-refused",
            "Draft.10 W5A: v1_translate refuses dotdot path traversal in package MCP package_ref",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "mcp-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "demo-skill",
                    "version": "1.0.0",
                    "dependencies": {
                        "mcp": [
                            {
                                "name": "m1",
                                "exposure_class": "read_only",
                                "auth": {"mode": "none"},
                                "server": {"kind": "package", "runtime_pin": "uv_wheel", "package_ref": "foo..bar@1.0.0"},
                            }
                        ]
                    },
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008", "PR-MCPV-003"],
        ),
        _mk(
            "sec-d10-w5-v1-mcp-pkg-257-chars-refused",
            "Draft.10 W5A: v1_translate refuses 257-char MCP package_ref exceeding 256-byte limit",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "mcp-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "demo-skill",
                    "version": "1.0.0",
                    "dependencies": {
                        "mcp": [
                            {
                                "name": "m1",
                                "exposure_class": "read_only",
                                "auth": {"mode": "none"},
                                "server": {
                                    "kind": "package",
                                    "runtime_pin": "uv_wheel",
                                    "package_ref": ("a" * 128) + "@" + ("1" * 128),
                                },
                            }
                        ]
                    },
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008", "PR-MCPV-003"],
        ),
        _mk(
            "sec-d10-w5-v1-build-repo-derived-source-dir-overlaps-runtime-root-refused",
            "Draft.10 W5A: v1_translate refuses derived go-repository-v1 source_dir overlapping runtime_roots",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "build-go-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "demo-skill",
                    "version": "1.0.0",
                    "runtime_roots": ["skills"],
                    "build_repositories": {
                        "r1": {
                            "url": "https://git.example/org/repo.git",
                            "tag": "v1.0.0",
                        }
                    },
                    "commands": {
                        "demo": {
                            "type": "build",
                            "driver": "go-repository-v1",
                            "repository": "r1",
                            "package_target": "./skills/demo",
                        }
                    },
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-build-list-empty-command-refused",
            "Draft.10 W5A: v1_translate refuses empty command string in list-form build specification",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "build-go-v1"],
                "raw_doc": {
                    "schema_version": 9,
                    "name": "demo-skill",
                    "version": "1.0.0",
                    "commands": [{"type": "build", "driver": "go-v1", "command": ""}],
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-v1-skillfile-v1-named-source-admit",
            "Draft.10 W5A: v1_translate admits schema_version 1 skillfile entry referencing named source",
            "v1_translate",
            {
                "legacy_kind": "skillfile",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 1,
                    "sources": {"s1": "https://git.example/org/repo.git"},
                    "skills": [{"name": "a", "source": "s1", "tag": "v1.0.0"}],
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-WIRE-008"],
        ),
    ]

    # =====================================================================
    # Batch 42 — Crypto Policy, SealLink Materials, SSHSIG Header & Threshold Policy
    # =====================================================================
    pks_16 = [m65_kat["pubkey"]] + [
        pqc.b64url_encode(bytes([(k % 250) + 1]) * 1952) for k in range(1, 16)
    ]
    pol_16 = {"alg": "ml-dsa-65", "m": 1, "pks": pks_16}
    pol_16_sha = hashlib.sha256(cv.jcs_encode(pol_16).encode("utf-8")).hexdigest()
    git_commit_file_ns_rsa = _build_custom_git_commit_sshsig(
        alg="ssh-rsa",
        pk_raw=b"\x01" * 32,
        sig_raw=b"\x02" * 64,
        namespace="file",
        reserved=b"",
        hash_algorithm="sha512",
    )

    cases += [
        _mk(
            "sec-d10-w5-crypto-git-object-b64-non-string-refused",
            "Draft.10 W5A: crypto_policy refuses non-string git_object_b64 with CRYPTO_SIGNATURE_INVALID",
            "crypto_policy",
            {"git_object_b64": 123, "git_object_kind": "commit", "alg": "ssh-ed25519"},
            "refuse",
            "CRYPTO_SIGNATURE_INVALID",
            rule_ids=["CR-WIRE-007"],
        ),
        _mk(
            "sec-d10-w5-crypto-min-pq-category-exact-3-admit",
            "Draft.10 W5A: crypto_policy admits ml-dsa-65 at exact min_pq_category equal to 3",
            "crypto_policy",
            {
                "alg": "ml-dsa-65",
                "min_pq_category": 3,
                "pubkey": m65_kat["pubkey"],
                "sig": m65_kat["sig"],
                "digest_hex": m65_kat["digest_hex"],
                "domain_prefix": m65_kat["domain_prefix"],
            },
            "admit",
            rule_ids=["CR-WIRE-007"],
        ),
        _mk(
            "sec-d10-w5-crypto-multi-sig-policy-anchor-no-alg-admit",
            "Draft.10 W5A: crypto_policy multi_signatures admits policy-only anchor omitting alg with stale outer anchor_alg",
            "crypto_policy",
            {
                "multi_signatures": [
                    {
                        "key_id": "k-pol",
                        "signature_set": {
                            "policy": pol_single_m65,
                            "sigs": [{"i": 0, "sig": m65_kat["sig"]}],
                        },
                    }
                ],
                "threshold": 1,
                "anchor_alg": "ed25519",
                "trust_anchors": [
                    {"key_id": "k-pol", "policy_sha256": pol_single_sha, "roles": ["release_issuer"]}
                ],
                "required_role": "release_issuer",
                "digest_hex": m65_kat["digest_hex"],
                "domain_prefix": "seallink-v1",
            },
            "admit",
            rule_ids=["CR-WIRE-007"],
        ),
        _mk(
            "sec-d10-w5-crypto-git-sshsig-wrong-ns-unsupported-alg-refused",
            "Draft.10 W5A: crypto_policy refuses non-git SSHSIG namespace as CRYPTO_SIGNATURE_INVALID before algorithm check",
            "crypto_policy",
            {
                "git_object_b64": base64.b64encode(git_commit_file_ns_rsa.encode("utf-8")).decode("ascii"),
                "git_object_kind": "commit",
                "anchor_pubkey": m65_kat["pubkey"],
            },
            "refuse",
            "CRYPTO_SIGNATURE_INVALID",
            rule_ids=["CR-WIRE-007"],
        ),
        _mk(
            "sec-d10-w5-crypto-sigset-unhashable-outer-alg-refused",
            "Draft.10 W5A: crypto_policy refuses non-string outer alg on signature_set with CRYPTO_ALG_UNSUPPORTED",
            "crypto_policy",
            {
                "alg": {"bad": 1},
                "signature_set": {
                    "policy": pol_single_m65,
                    "sigs": [{"i": 0, "sig": m65_kat["sig"]}],
                },
                "pinned_policy_sha256": pol_single_sha,
                "digest_hex": m65_kat["digest_hex"],
                "domain_prefix": "seallink-v1",
            },
            "refuse",
            "CRYPTO_ALG_UNSUPPORTED",
            rule_ids=["CR-WIRE-007"],
        ),
        _mk(
            "sec-d10-w5-crypto-sigset-max-n-16-boundary-admit",
            "Draft.10 W5A: crypto_policy admits 1-of-16 ml-dsa-65 threshold signature_set at exact max_n boundary",
            "crypto_policy",
            {
                "signature_set": {
                    "policy": pol_16,
                    "sigs": [{"i": 0, "sig": m65_kat["sig"]}],
                },
                "pinned_policy_sha256": pol_16_sha,
                "digest_hex": m65_kat["digest_hex"],
                "domain_prefix": "seallink-v1",
            },
            "admit",
            rule_ids=["CR-WIRE-007"],
        ),
    ]

    # =====================================================================
    # Batch 43 — Gatekeeper Material Extraction, Witness Quorum & Trust Ticket
    # =====================================================================
    pol_empty_pk = {"alg": "ml-dsa-65", "m": 1, "pks": [""]}
    pol_empty_pk_sha = hashlib.sha256(cv.jcs_encode(pol_empty_pk).encode("utf-8")).hexdigest()
    pol_17_pks = {"alg": "ml-dsa-65", "m": 1, "pks": [f"pk-{k}" for k in range(17)]}
    pol_17_sha = hashlib.sha256(cv.jcs_encode(pol_17_pks).encode("utf-8")).hexdigest()
    pol_1_pk = {"alg": "ml-dsa-65", "m": 1, "pks": ["pk-shared-0"]}
    pol_1_sha = hashlib.sha256(cv.jcs_encode(pol_1_pk).encode("utf-8")).hexdigest()

    tt_anchors = copy.deepcopy(_TRUST_KATS["anchors"])
    tt_now = _TRUST_KATS["now_utc"]
    t_valid = _assemble_ticket(
        ckpt=_TRUST_KATS["ckpt_valid"],
        notary=_TRUST_KATS["not_pass"],
        rel_inc=_TRUST_KATS["rel_inc_valid"],
        not_inc=_TRUST_KATS["not_inc_valid"],
        dproofs=_TRUST_KATS["dproofs_valid"],
    )
    t_rev_target = _assemble_ticket(
        ckpt=_TRUST_KATS["ckpt_rev_target"],
        notary=_TRUST_KATS["not_pass"],
        rel_inc=_TRUST_KATS["rel_inc_valid"],
        not_inc=_TRUST_KATS["not_inc_valid"],
        dproofs=_TRUST_KATS["dproofs_rev_target"],
        state_records=[_TRUST_KATS["sr_rev_target"]],
    )
    sr_rev_pol_sha = hashlib.sha256(
        cv.jcs_encode(_TRUST_KATS["sr_rev_target"]["signatures"]["policy"]).encode("utf-8")
    ).hexdigest()
    tt_anchors_rev_pol = [
        {"key_id": "d9-dummy-rev", "alg": "ed25519", "pubkey": "aa" * 32, "roles": ["revocation_authority"]},
    ]
    for a in tt_anchors:
        if a["key_id"] == "d9-rev":
            tt_anchors_rev_pol.append(
                {"key_id": "d9-rev", "policy_sha256": sr_rev_pol_sha, "roles": ["revocation_authority"]}
            )
        else:
            tt_anchors_rev_pol.append(a)

    cases += [
        _mk(
            "sec-d10-w5-gatekeeper-unhashable-anchor-key-id-refused",
            "Draft.10 W5A: gatekeeper_eval refuses object-typed trust anchor key_id with CRYPTO_KEY_INVALID",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 1,
                "trust_anchors": [{"key_id": {"k": 1}, "roles": ["notary"], "alg": "ed25519", "pubkey": "aa" * 32}],
                "notary_verdicts": ["pass"],
            },
            "refuse",
            "CRYPTO_KEY_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-gatekeeper-nested-threshold-policy-shared-key-refused",
            "Draft.10 W5A: gatekeeper_eval deduplicates shared key across nested threshold_policy containers",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 2,
                "notary_verdicts": [
                    {
                        "verdict": "pass",
                        "key_id": "n1",
                        "threshold_policy": {"policy": pol_1_pk, "sigs": [{"i": 0, "sig": "AA"}]},
                    },
                    {
                        "verdict": "pass",
                        "key_id": "n2",
                        "threshold_policy": {"policy": pol_1_pk, "sigs": [{"i": 0, "sig": "BB"}]},
                    },
                ],
            },
            "refuse",
            "ARTIFACT_POLICY_DENIED",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-gatekeeper-flat-threshold-policy-shared-key-refused",
            "Draft.10 W5A: gatekeeper_eval deduplicates shared key across flat threshold_policy with sibling sigs",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 2,
                "notary_verdicts": [
                    {"verdict": "pass", "key_id": "n1", "threshold_policy": pol_1_pk, "sigs": [{"i": 0}]},
                    {"verdict": "pass", "key_id": "n2", "threshold_policy": pol_1_pk, "sigs": [{"i": 0}]},
                ],
            },
            "refuse",
            "ARTIFACT_POLICY_DENIED",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-gatekeeper-empty-pubkey-not-deduped-admit",
            "Draft.10 W5A: gatekeeper_eval ignores empty pubkey strings when collecting verified key materials",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 2,
                "notary_verdicts": [
                    {"verdict": "pass", "key_id": "n1", "alg": "ed25519", "pubkey": ""},
                    {"verdict": "pass", "key_id": "n2", "alg": "ed25519", "pubkey": ""},
                ],
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-gatekeeper-sigset-empty-alg-ignored-admit",
            "Draft.10 W5A: gatekeeper_eval ignores signature_set material extraction when policy alg is empty",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 2,
                "notary_verdicts": [
                    {"verdict": "pass", "key_id": "n1", "signature_set": {"policy": {"alg": "", "m": 1, "pks": ["k1"]}, "sigs": [{"i": 0}]}},
                    {"verdict": "pass", "key_id": "n2", "signature_set": {"policy": {"alg": "", "m": 1, "pks": ["k1"]}, "sigs": [{"i": 0}]}},
                ],
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-gatekeeper-sigset-oob-index-skipped-admit",
            "Draft.10 W5A: gatekeeper_eval skips out-of-bounds signature_set index equal to pks length",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 1,
                "notary_verdicts": [
                    {"verdict": "pass", "key_id": "n1", "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": ["k1"]}, "sigs": [{"i": 1}]}},
                ],
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-gatekeeper-sigset-empty-pk-item-skipped-admit",
            "Draft.10 W5A: gatekeeper_eval skips empty pubkey entry inside distinct threshold policies",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 2,
                "notary_verdicts": [
                    {"verdict": "pass", "key_id": "n1", "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": ["", "a"]}, "sigs": [{"i": 0}]}},
                    {"verdict": "pass", "key_id": "n2", "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": ["", "b"]}, "sigs": [{"i": 0}]}},
                ],
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-gatekeeper-empty-publisher-key-id-admit",
            "Draft.10 W5A: gatekeeper_eval does not register empty publisher_key_id into seen notary lineages",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 1,
                "publisher_key_id": "",
                "notary_verdicts": [{"verdict": "pass", "key_id": ""}],
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-gatekeeper-single-pass-with-key-material-admit",
            "Draft.10 W5A: gatekeeper_eval admits first notary pass carrying non-empty key material",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 1,
                "notary_verdicts": [{"verdict": "pass", "key_id": "n1", "alg": "ed25519", "pubkey": "aa" * 32}],
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-witness-quorum-pol-empty-pk-refused",
            "Draft.10 W5A: witness_quorum rejects policy_sha256 witness carrying empty pubkey element",
            "trust_proof_gate",
            {
                "op": "witness_quorum",
                "witness_threshold": 1,
                "trust_anchors": [{"key_id": "w1", "policy_sha256": pol_empty_pk_sha, "roles": ["registry_witness"]}],
                "witness_signatures": [{"key_id": "w1", "valid": True, "signature_set": {"policy": pol_empty_pk, "sigs": [{"i": 0, "sig": "AA"}]}}],
            },
            "refuse",
            "CRYPTO_SIGNATURE_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-witness-quorum-pol-17-pks-refused",
            "Draft.10 W5A: witness_quorum rejects policy_sha256 witness exceeding max_n of 16 keys",
            "trust_proof_gate",
            {
                "op": "witness_quorum",
                "witness_threshold": 1,
                "trust_anchors": [{"key_id": "w1", "policy_sha256": pol_17_sha, "roles": ["registry_witness"]}],
                "witness_signatures": [{"key_id": "w1", "valid": True, "signature_set": {"policy": pol_17_pks, "sigs": [{"i": 0, "sig": "AA"}]}}],
            },
            "refuse",
            "CRYPTO_SIGNATURE_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-witness-quorum-pol-sig-entry-non-object-refused",
            "Draft.10 W5A: witness_quorum rejects policy_sha256 witness with non-object signature item",
            "trust_proof_gate",
            {
                "op": "witness_quorum",
                "witness_threshold": 1,
                "trust_anchors": [{"key_id": "w1", "policy_sha256": pol_1_sha, "roles": ["registry_witness"]}],
                "witness_signatures": [{"key_id": "w1", "valid": True, "signature_set": {"policy": pol_1_pk, "sigs": [123]}}],
            },
            "refuse",
            "CRYPTO_SIGNATURE_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-ticket-empty-anchors-before-zero-witness-threshold-refused",
            "Draft.10 W5A: verify_trust_ticket refuses empty trust_anchors with CRYPTO_KEY_INVALID before witness_threshold check",
            "trust_proof_gate",
            {
                "op": "verify_trust_ticket",
                "ticket": t_valid,
                "trust_anchors": [],
                "witness_threshold": 0,
                "now_utc": tt_now,
            },
            "refuse",
            "CRYPTO_KEY_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-ticket-state-record-policy-anchor-lookup-closes",
            "Draft.10 W5A: verify_trust_ticket resolves revocation_authority state record via policy_sha256 anchor past unrelated anchor",
            "trust_proof_gate",
            {
                "op": "verify_trust_ticket",
                "ticket": t_rev_target,
                "trust_anchors": tt_anchors_rev_pol,
                "now_utc": tt_now,
            },
            "close",
            "TRUST_REVOKED_PERMANENT",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-ticket-stale-checkpoint-beats-remote-revocation-refused",
            "Draft.10 W5A: verify_trust_ticket enforces checkpoint staleness before remote revocation refusal",
            "trust_proof_gate",
            {
                "op": "verify_trust_ticket",
                "ticket": t_rev_target,
                "trust_anchors": tt_anchors,
                "now_utc": tt_now + 200000,
            },
            "refuse",
            "TRUST_VERIFICATION_UNAVAILABLE",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-merkle-inclusion-leaf-index-eq-tree-size-3-refused",
            "Draft.10 W5A: merkle_inclusion refuses leaf_index == tree_size == 3 even when synthetic 2-step audit_path reduces fn and sn to 0",
            "trust_proof_gate",
            (
                lambda lh, s1, s2: {
                    "op": "merkle_inclusion",
                    "leaf_index": 3,
                    "tree_size": 3,
                    "leaf_payload_hex": "6162",
                    "audit_path": [s1.hex(), s2.hex()],
                    "expected_root": cv.h_tag(
                        "seallink-log-ckpt-node/1",
                        s2 + cv.h_tag("seallink-log-ckpt-node/1", s1 + lh),
                    ).hex(),
                }
            )(
                cv.h_tag("seallink-log-ckpt-leaf/1", bytes.fromhex("6162")),
                b"\x01" * 32,
                b"\x02" * 32,
            ),
            "refuse",
            "TICKET_PROOF_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
            positive_control_id="registry-merkle-inclusion-admit",
        ),
    ]

    # =====================================================================
    # Batch 44 — CLI Contract Gate (Claims Key Bounds & Lease ID Edge Cases)
    # =====================================================================
    cases += [
        _mk(
            "sec-d10-w5-claims-created-root-key-file-id-overflow-refused",
            "Draft.10 W5A: claims_check refuses created_root_key with file_id equal to 2^128",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "check_conflict",
                "existing_claims": [],
                "incoming": {
                    "key_kind": "parent_leaf",
                    "key": "parent_leaf:linux:2049:100:" + ("61" * 8),
                    "mode": "exclusive",
                    "created_root_key": f"file_id:linux:2049:{1 << 128}",
                },
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-CLI-001"],
        ),
        _mk(
            "sec-d10-w5-claims-rekey-parent-leaf-file-id-overflow-refused",
            "Draft.10 W5A: claims_check rekey_parent_leaf refuses parent_leaf_key with file_id equal to 2^128",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "rekey_parent_leaf",
                "existing_claims": [],
                "lease_id": "lease-1",
                "parent_leaf_key": f"parent_leaf:linux:2049:{1 << 128}:" + ("61" * 8),
                "workspace_file_id": {"platform": "linux", "boot_id": "b1", "volume_id": "2049", "file_id": "101"},
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-CLI-001"],
        ),
    ]

    # =====================================================================
    # Batch 45 — Profile Gate: Launcher Refusals, Script Worker, Go Build & Embed
    # =====================================================================
    sw_ok_flags = ["-E", "-s", "-B", "-P", "-X", "utf8", "-X", "pycache_prefix=/srv/curator/pyc", "--"]
    go_req_env = {
        "CGO_ENABLED": "0",
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "GOTOOLCHAIN": "local",
        "GOFLAGS": "-mod=vendor",
        "GOWORK": "off",
    }
    xsys_cpu_tree = [
        {
            "package_rel_dir": "vendor/golang.org/x/sys/cpu",
            "module_path": "golang.org/x/sys",
            "module_version": "v0.43.0",
            "package_tree_sha256": "sha256:6efb5cea67d38c4470232fa2737ead2a967ee16eb401ce1f6efb33880bf94aae",
        }
    ]
    xsys_cpu_scan = [
        {"path": "go.mod", "sha256": "1" * 64, "size": 32},
        {"path": "go.sum", "sha256": "2" * 64, "size": 32},
        {"path": "main.go", "sha256": "3" * 64, "size": 32},
        *XSYS_CPU_V0430_FILES,
    ]
    go_env_cgo1 = {**go_req_env, "CGO_ENABLED": "1"}

    cases += [
        # Launcher render REFUSALS ONLY (zero new POSIX/Windows launcher admits)
        _mk(
            "sec-d10-w5-launcher-win-rel-path-non-ascii-refused",
            "Draft.10 W5A: launcher_render refuses non-ASCII character in Windows rel_posix_path",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "project_bin",
                "platform": "windows",
                "alg": "sha256",
                "hex": "a" * 64,
                "rel_posix_path": "bin/caf\u00e9",
                "manager_home": "C:\\curator",
            },
            "refuse",
            "TREE_UNSAFE",
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-002"],
        ),
        _mk(
            "sec-d10-w5-launcher-win-rel-path-colon-ads-refused",
            "Draft.10 W5A: launcher_render refuses colon alternate data stream in Windows rel_posix_path",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "project_bin",
                "platform": "windows",
                "alg": "sha256",
                "hex": "a" * 64,
                "rel_posix_path": "bin/tool:ads",
                "manager_home": "C:\\curator",
            },
            "refuse",
            "TREE_UNSAFE",
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-002"],
        ),
        _mk(
            "sec-d10-w5-launcher-win-rel-path-83-short-refused",
            "Draft.10 W5A: launcher_render refuses Windows 8.3 short name segment in rel_posix_path",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "project_bin",
                "platform": "windows",
                "alg": "sha256",
                "hex": "a" * 64,
                "rel_posix_path": "bin/PROGRA~1",
                "manager_home": "C:\\curator",
            },
            "refuse",
            "TREE_UNSAFE",
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-002"],
        ),
        _mk(
            "sec-d10-w5-launcher-posix-manager-home-ctrl-char-refused",
            "Draft.10 W5A: launcher_render refuses C0 control byte inside POSIX manager_home",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "project_bin",
                "platform": "linux",
                "alg": "sha256",
                "hex": "a" * 64,
                "rel_posix_path": "bin/tool",
                "manager_home": "/srv/cur\x01home",
            },
            "refuse",
            "TREE_UNSAFE",
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-002"],
        ),
        _mk(
            "sec-d10-w5-launcher-posix-manager-home-relative-refused",
            "Draft.10 W5A: launcher_render refuses relative POSIX manager_home lacking leading slash",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "project_bin",
                "platform": "linux",
                "alg": "sha256",
                "hex": "a" * 64,
                "rel_posix_path": "bin/tool",
                "manager_home": "relative/home",
            },
            "refuse",
            "TREE_UNSAFE",
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-002"],
        ),
        _mk(
            "sec-d10-w5-mcp-gate-pkg-dotdot-refused",
            "Draft.10 W5A: mcp_gate refuses dotdot traversal in MCP package_ref",
            "profile_gate",
            {
                "op": "mcp_gate",
                "action": "validate_entries",
                "mcp_entries": [
                    {
                        "name": "m1",
                        "server": {"kind": "package", "runtime_pin": "uv_wheel", "package_ref": "foo..bar@1.0.0"},
                    }
                ],
            },
            "refuse",
            "MANIFEST_INVALID",
            module="mcp-v1",
            rule_ids=["PR-MCPV-003"],
        ),
        _mk(
            "sec-d10-w5-mcp-gate-pkg-257-chars-refused",
            "Draft.10 W5A: mcp_gate refuses 257-byte MCP package_ref exceeding 256-byte limit",
            "profile_gate",
            {
                "op": "mcp_gate",
                "action": "validate_entries",
                "mcp_entries": [
                    {
                        "name": "m1",
                        "server": {
                            "kind": "package",
                            "runtime_pin": "uv_wheel",
                            "package_ref": ("a" * 128) + "@" + ("1" * 128),
                        },
                    }
                ],
            },
            "refuse",
            "MANIFEST_INVALID",
            module="mcp-v1",
            rule_ids=["PR-MCPV-003"],
        ),
        _mk(
            "sec-d10-w5-mcp-gate-endpoint-percent-in-path-refused",
            "Draft.10 W5A: mcp_gate refuses percent-encoded character in MCP HTTPS endpoint path",
            "profile_gate",
            {
                "op": "mcp_gate",
                "action": "validate_endpoint",
                "endpoint_url": "https://git.example/org/mcp%20server",
            },
            "refuse",
            "WIRE_MEMBER",
            module="mcp-v1",
            rule_ids=["PR-MCPV-003"],
        ),
        _mk(
            "sec-d10-w5-launcher-project-bin-wheel-module-only-refused",
            "Draft.10 W5A: launcher_render project_bin_wheel refuses module_name without attr_name as WIRE_MEMBER",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "project_bin_wheel",
                "platform": "linux",
                "tool": "demo",
                "project_id": proj_id,
                "root_hash32": "a" * 32,
                "manager_home": "/srv/curator",
                "qualified_python3": "/usr/bin/python3",
                "module_name": "demo",
            },
            "refuse",
            "WIRE_MEMBER",
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-002"],
        ),
        _mk(
            "sec-d10-w5-launcher-project-bin-script-win-non-str-python-refused",
            "Draft.10 W5A: launcher_render project_bin_script_worker refuses non-string qualified_python3 on Windows",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "project_bin_script_worker",
                "platform": "windows",
                "alg": "sha256",
                "hex": "a" * 64,
                "entry_rel_posix": "scripts/run.py",
                "manager_home": "C:\\curator",
                "qualified_python3": 123,
            },
            "refuse",
            "WIRE_MEMBER",
            module="script-worker-v1",
            rule_ids=["PR-SCRP-002"],
        ),
        # script_worker path hygiene & flag parsing
        *[
            _mk(
                f"sec-d10-w5-script-worker-bad-path-{slug}-refused",
                f"Draft.10 W5A: script_worker refuses unsafe script_path ({slug}) with TREE_UNSAFE",
                "profile_gate",
                {
                    "op": "script_worker",
                    "script_path": sp,
                    "python_flags": sw_ok_flags,
                    "site_packages_user_writable": False,
                    "script_in_sealed_store": True,
                },
                "refuse",
                "TREE_UNSAFE",
                module="script-worker-v1",
                rule_ids=["PR-SCRP-002"],
            )
            for slug, sp in (
                ("c0-ctrl", "/srv/curator/a\x01b.py"),
                ("del-7f", "/srv/curator/a\x7fb.py"),
                ("c1-9f", "/srv/curator/a\x9fb.py"),
                ("posix-backslash", "/srv/curator/a\\b.py"),
                ("posix-dot-seg", "/srv/curator/./a.py"),
                ("rel-backslash", "relative\\a.py"),
                ("win-dotdot-seg", "C:\\curator\\..\\a.py"),
            )
        ],
        _mk(
            "sec-d10-w5-script-worker-attached-c-flag-denied",
            "Draft.10 W5A: script_worker refuses attached -c payload flag with PASSTHROUGH_ARG_DENIED",
            "profile_gate",
            {
                "op": "script_worker",
                "script_path": "/srv/curator/worker.py",
                "python_flags": ["-cprint(1)", *sw_ok_flags],
                "site_packages_user_writable": False,
                "script_in_sealed_store": True,
            },
            "refuse",
            "PASSTHROUGH_ARG_DENIED",
            module="script-worker-v1",
            rule_ids=["PR-SCRP-002"],
        ),
        # build_go audited vendor pins & .c / CGO / go:embed segment matching
        _mk(
            "sec-d10-w5-build-go-unaudited-vendor-unsafe-pin-miss-refused",
            "Draft.10 W5A: build_go refuses unsafe file inside unaudited vendored module",
            "profile_gate",
            {
                "op": "build_go",
                "allow_audited_vendor_asm": True,
                "build_env": go_req_env,
                "scan_files": [
                    {"path": "go.mod", "sha256": "1" * 64, "size": 10},
                    {"path": "go.sum", "sha256": "2" * 64, "size": 10},
                    {
                        "path": "vendor/example.org/foo/a.go",
                        "sha256": "a" * 64,
                        "size": 10,
                        "module_path": "example.org/foo",
                        "module_version": "v1.0.0",
                    },
                ],
                "unsafe_files": ["vendor/example.org/foo/a.go"],
            },
            "refuse",
            "ARTIFACT_POLICY_DENIED",
            module="build-go-v1",
            rule_ids=["PR-BLDG-001"],
        ),
        _mk(
            "sec-d10-w5-build-go-audited-cpu-cgo1-c-file-refused",
            "Draft.10 W5A: build_go refuses audited gccgo .c file with MANIFEST_INVALID when CGO_ENABLED is not 0",
            "profile_gate",
            {
                "op": "build_go",
                "package_target": ".",
                "allow_audited_vendor_asm": True,
                "build_env": go_env_cgo1,
                "vendored_packages": xsys_cpu_tree,
                "scan_files": xsys_cpu_scan,
            },
            "refuse",
            "MANIFEST_INVALID",
            module="build-go-v1",
            rule_ids=["PR-BLDG-001"],
        ),
        _mk(
            "sec-d10-w5-build-go-unaudited-vendor-c-file-cgo0-refused",
            "Draft.10 W5A: build_go refuses unaudited vendored .c file with MANIFEST_INVALID under CGO_ENABLED 0",
            "profile_gate",
            {
                "op": "build_go",
                "package_target": ".",
                "allow_audited_vendor_asm": True,
                "build_env": go_req_env,
                "scan_files": [
                    {"path": "go.mod", "sha256": "1" * 64, "size": 10},
                    {"path": "go.sum", "sha256": "2" * 64, "size": 10},
                    {
                        "path": "vendor/example.org/foo/a.c",
                        "sha256": "a" * 64,
                        "size": 10,
                        "module_path": "example.org/foo",
                        "module_version": "v1.0.0",
                    },
                ],
            },
            "refuse",
            "MANIFEST_INVALID",
            module="build-go-v1",
            rule_ids=["PR-BLDG-001"],
        ),
        *[
            _mk(
                f"sec-d10-w5-build-go-embed-malformed-{slug}-refused",
                f"Draft.10 W5A: build_go refuses malformed go:embed glob segment ({slug})",
                "profile_gate",
                {
                    "op": "build_go",
                    "package_target": ".",
                    "containment_available": True,
                    "build_env": go_req_env,
                    "scan_files": [
                        {"path": "go.mod", "sha256": "1" * 64, "size": 10},
                        {"path": "go.sum", "sha256": "2" * 64, "size": 10},
                        {"path": "main.go", "sha256": "3" * 64, "size": 10},
                    ],
                    "go_embeds": [pat],
                },
                "refuse",
                "SCOPE_SOURCE_INVALID",
                module="build-go-v1",
                rule_ids=["PR-BLDG-001"],
            )
            for slug, pat in (
                ("empty-bracket-class", "[]a]"),
                ("unclosed-range", "[a-z"),
            )
        ],
    ]

    # =====================================================================
    # Batch 46 — Headroom Mutation Killers (>= 95.5% honest vector-only)
    # =====================================================================
    def _ckpt_sid_b46(c: dict[str, Any]) -> bytes:
        return cv.h_tag(
            "curator-checkpoint-state-id/2",
            cv.jcs_encode({
                "batch_root": c["batch_root"],
                "batch_size": c["batch_size"],
                "checkpoint_seq": c["checkpoint_seq"],
                "denials_root": c["denials_root"],
                "issued_at_unix": c["issued_at_unix"],
                "log_id": c["log_id"],
                "revocation_state_seq": c["revocation_state_seq"],
                "tree_size": c["tree_size"],
            }).encode("utf-8"),
        )

    b46_ec1 = copy.deepcopy(_TRUST_KATS["ec_good_1"])
    b46_ec1_sid = _ckpt_sid_b46(b46_ec1)
    b46_ck3_body = {k: v for k, v in _TRUST_KATS["ckpt_valid"].items() if k != "witness_signatures"}
    b46_ck3_body["checkpoint_seq"] = 3
    b46_ck3_body["tree_size"] = 3
    b46_ck3_sid = _ckpt_sid_b46(b46_ck3_body)
    b46_l0 = cv.h_tag("seallink-log-ckpt-leaf/1", b"\x00" * 40)
    b46_l1 = cv.h_tag("seallink-log-ckpt-leaf/1", struct.pack(">Q", 2) + b46_ec1_sid)
    b46_l2 = cv.h_tag("seallink-log-ckpt-leaf/1", struct.pack(">Q", 3) + b46_ck3_sid)
    b46_n01 = cv.h_tag("seallink-log-ckpt-node/1", b46_l0 + b46_l1)
    b46_root3 = cv.h_tag("seallink-log-ckpt-node/1", b46_n01 + b46_l2)
    b46_ck3_body["checkpoints_root"] = b46_root3.hex()
    b46_wit_pk_b64 = 'SrC8tnzeqbBFrMNd1Ds807uGftRVV_U-h4C_hJaz2E0bIoISoabi3LBecSvzUoJj7yG7u65bm0EGnLFshyDlloHFHjV6R6mmy7BGNZw5JF8z6rRvnfFQH8NPKFvq7bz-jfg2hszBXGKxlRHb-TPd1qyZ24rLVmKB-9Lab3Jzs4Z-MRjVYlzVt9FO7qaSGCdtx2z4Tx6hm7Rv_H1F1Yn-VgBukytawYdQTVZFNwBDkT6MaTIK-j8yIyIaLNYGdWDeCXH2IKYAvvgaXuatiSjHt1F9I8JjlIh9LEfnH-pfTPA3qWUwHJlr7S53zk7XUNtCxZuVAFxRhqYROsMrS9ecd95aUtqTVvJvwa-Yt4gbkrPNJGZaznj1Q2h9FSk_yMq3eHA2uzxDf5SKn2M-h2UHgWilE2eSeVRvDBc3j9WtAIonvQk-Recm0fXdgfwBPDSgdk7PnUpZSDYIxaGT6YvxdbQDrj11cEjsinY7OYNMY5zysgml-4ZVr3-GbOpkaf5qa9rGYbnE0lFxI8WeVk9MM7l38dJ1Ckrvueu5csCLWnfj6rVhl1_MHqu2QJlCkmFMUlfLAKTO6kc_KBLLS9ECss0fO_JINbw9biFp26mm-A9kS0uv7VIWbu_y9nMj4lDDS36ldZrF40QwwstXZqItFZLKNXjTEtG5Y-LrXkg9PNBs6dU22xURADpsLf-5dKRowgs_ctdkiEtaQj5Q_Poutlekm5VD-nF1y4itI256KA4b6JzjTPmqmdMhUPU2NcM6S5onkjfkiWBTRbJ25JJUvq7MR3y5471pBT1no0rMmkICjGoR5TH4vBrkeFRk--ujcSFspcmqNDy1E7oLtJsj0dF3M_GLqIrwkJWfYB_0_njTgk7CovcJFFa8_5bZXuEGBHt1wQIg0tBiIOeIHrJZ_igz-EeJ5JKnbVlnbbz-QhCwr7yuOikjfm9Zzi_TDxZOu_HSpiCypl97Ve01LT1hTAQbt9SYkJHcEgJ2GkMre_DuTI3fUrZr3f9nCjFPBdJpHIP0WQ5sbM7ezXDb4forlyRpG5BSneYkebTQ5gg0-bUPcd_QJo-fn4uc3BEGqpPTx7AKR4GaBlqspfVvpGuPupT4bP3kEgfT7ZwV8WbddWXQffl9JA87e5c0Dz3HTrJZCuOkb0i6LEQQPCs9Zv0riFTAoKst1VmdwrBRFsevllOvV08Is6P6FZSrd0ouZet5fIYqbstUxI6BwBVfJrPe2eepOUuqR6NQnBUBjtWNv8F9NRHNEfB2QelH7brNtFScWBwCegyMpFLJPtNxpuNNKB2r7CsxabTaDm4fMmCNTC-ovD6fcClYBBhiYYwgTRcOu9OL_ZGAIKTcqfog0GI8E6qb9ASWzUbI5EgFNYzOCVz9FzUuJxx8jPGSZ_Pg5dtwfYmFgSwCIA2VBxjUCwUHdR2xzr-lH4OZ4AyE8mDt4POGmgAzuLHy0H171L1j53Dk8PDnko7w51POHzN_Q-2fyd4zkhTZo6yLML6Z8VpmQa9WCYrPqqb9bekuYURPooVorHOhNitYHKnIAYm3j0M6iokWN35ugvjMJp7be9q6llPlkYB_YTlwPHrf4aWY2jd0waiYbyPpPvzYZ1d6kHElRqZ6nx_x_jW6CF8U2xX7KnbcoqNSJ7Vguts8PY7DFX93AKx0fu9wH40cFaANc5mdT1R7elcQSZISUS_3dadMrvRYH44uoGj7qi5_tZ65MfjPOaV_hjWq3W4DEOGo7_j1-F42Wrzumf6qAL8tx1Rtp5qkUfpcrLXHqN1Q8e7CkVX1EMfoLE9zt_CC7nDCQkxvA2K0u4FYyGnXWZmUSY4Dy-94gAeHt-QSBjfnjpWAoqJdeqtg2MN0pUK_4_R0ypw7umcppc3Imcqdq8KcLcMZ1sV8DCx4gJboI0bfkMBcBlFSjgWdwomGzD5_XayBxqgkNr1Q6jPkuS-EFTE20di3FNUZ_zpkWin1n3BqmQ0ZUqVJwrEuC6BgtiJmU78BuxgBvzEfOcpUpt25WEbNleDmBKpfZ3_vASDtTY2pr-bG1jwbIvyuyC2RBYoys-thmZ3SIJzcsWC36CDtIvTUL2X5jRwDjTzpspok7Mt8GImdq1HVzElR1K1D488A_2u4o7yaeto9HdEE-Q0yoyh3b1KXOzo8iaSvxQcQJ3hVeQNWXvWBcjwr8lZY9GuNRxMnPBfLQnZp5qJIkut1kaKjF8aN50rkIJeZx9cJXDfrruTIM-9_7OrirRAIuPn2IJfU5fIpjB2R7T4kBO4djgSjfJTigDjCLi_hMDUhrv5iob9lhGuUJUefAILNN2RQFh4SG9XeMGEKE2Uu5pXnvrAfqG-dOgQ1VnfDReYYNPwmqoEJs6a090df6CaN7vqiPg9zX7wiFOBQkJS111xbgC-6WguYY1ujxmjQsdTNn7m4KlB-k6BUlmssxjTl8kKXYakfwgjUpnh4jCYpxGu2fZ8SI41QpDvnVJFuYtyMonAomwPGKHUBCvf8dZ9ky9WhQggXMEIXl6SwTZG7C5FGdeu4cbUY9uN1VKyYLBXCd6xE9N-_KhVSGtZE3hW24iCvxWZYovlK7yP0FRvDnGJWjfKNFgRtt0Q'
    b46_wit_sig_b64 = '-R1E6hAR-81M-CL8J6nZuq-exczHQKPFgGFSdkQmPdZEPRkZbs-aimNYCzhFdV_-xbkBj2-5KfqaZTTwhoGINNC0ARdesMDpqySxOym6oF-Yw3bshr4Z8MMx9msscLkQjVi-1b8IpXkoMNDbhVD4KRaFngXtDiyMU_QrBzOyontCmv87BocrVBygQ34Q4yb6Sx5B-ZtGxsMqrRcSTRMRlkWfmOFdnIaZKkOJQ8UlSPxfYOMS9-e_qBB3gnkPzR_dbkPl_VqW5xTlJONnVNC9CNzWHTrZSv18JntZ7xS86hiL8WB4ldrvn3F9-owVTtpueTll5osQemWAjccMYE9IL5BRgibEBPVbryxw8YofQXbMIZVM-8zGPlTKJAfuBUaJ4wbQ4Oj7ZlqNg1qFz525zQ0QBwvJzz_TL6uIo2heKwJtuakd_fZ1rpwbkHGX29fpR83yiRfxBSEEbX--8zMlvtfPGh7JQ5GOQDcjoIfnvrQgq2M0Ien3vlXBv9J9MPkV_SenLc0nTiyhGj9tqUOsONH0rwi_ZQf5emd9dT4SOHphQa0jfNUEdeh_tVpWLlXTjOu4OAZ1syuG5vtzb64dtwKzUS-bRS4dU-4zDZ93WJgcTvZCTctHrLKhgL2zJ0wCu55lD152_63ZQZaOtVPXIqa0OGuvhtmid7U96picHxOtlQlNbdXe0IRZvxneGe_vlIaFr0AycV9g2BJJuq0pBDkjJhoTtk0QbmrRc-K79dUAP3XpVOmXhDcwSNi0Um7-KxBCx61oxLvMTeu2ZckEqJfX7uCbaKqcyhWKAnUO24KrkS9D5sQ9_QMxEnSA1h-UK4Wdu10waThWzffD_XoOLOBuo0kVWCP7XXCw3LVSAH4nKdNgcWklqObMfO2xLfetGvfMcoiwd6GvS5zIcXmf18DuBWFgLGh_wvFw9qU8aSb-yyxsbVbQi4449N9brLBFgs2QhGgFWXVzOTfuTE-SIuzR0ZVkNYM8WysyM710eX4udOg77pKO4ypyOLG5XHsA_772mBjDH99Q4NoG9Cu__g2oLPoiuq-Gk24buS1fhGFIBb-Qtvd8MFsyRnEUnh8TIAMrMmhaD5w1fZIaCMnAX9BlOjJ-1CAZyUvRGPWy6uWg9M5xbRpnycbd_r62_xq1Rh1v-YGCMF25v24hl-a7t3cuzt7c6Pg-O5XNM4rlLPhNLnSfXhGzqXmSXisrJIDVHcKGpF9AK3diwmgFJjQYS9lR3c-fQmxETaWoVAkrN2JQPf5aGtoADITlxGPDu-Ym1anfq6jEKMkJq5XP5Y5eyQviclqKEONI6QMxSPjT5cFZc4uw2dl_4yTOcoqSKkgflVuwCWOQUZT2FtDIzHN4CXDnhROlgsPGSJKCXTqI45agvzvARtkXGlNLj96DtSsz3m4TkVJmTgn6JK2c1R8niGVZ8YtCcUSZfCDUSxOgQDCEy0HXBqAZKDLvpV5yc9MfLcCzTW942nEgVUSn0Tnxeyw4bbmQMtKj7L0p5RqcgemyaeOoR9QLnpBJbP6AVUZLkFFywW9Bi8Kmxl1DUcN96X0-munpgB5pceWLVwlzI0KAzUcEO0OjZmmPtiM9cNuCwk2nJUZjtcghLExA-0xv7U6xYqegXoWOgV6852sjFLheLtXTl6WL4zP2FfHK71sa1QF7Gk2GjLwaF1Z47O2ru0oGgYr8nL14QYWi7jwVMv9WGB5A63-w3DqPPQjfaUK74FGnnwgtr-chpvqL2w9Zs3K4HA3TJz6sFtO0i7Phk3D6Ub7yQL7nVn2wd-Ym6QNHvBmm9TzF1lk08tZdEur5qM7tjqFhWuTH1Dly_0nLFT4n-_U2u-lQ2FunE0XZbcsW3WaRyZJmO2TqZs7yGmXlNUTVyIwGcBrDhhG0opX7rSlQTLx-Gp0Jggx6xbNkGOKGdcMmzlGu69XqjFoPaFp6YJiJJRxUN94oXpXJ9paht56noXxtIqKzZDuThYO59XuEFUpQqmGD7LYolvGPMV3aeTdUn-lNQUExPPTi_xz3oRf0O1Xz0EEVXtsUTfJX6SnPikY194sX9W2CNgQXq2EQYPDb6j0Kb2Wcx-0NV9yint00g8638seqH_OOzSkvKk9TjGp2JmR8Cbai0CY-VAO8KA-zdkF2dq8jWWM-_dKE8tmcz-8jAC1vAwmaAX2srkTrcJGbd8hmYnETskTIGKw558bqWaHI2b9RCv5FQt8icVLyia0mtbjbPdPzOAN-wRV7wl9G9YzKM3QIewyeCQNzqUxAQy2SrkqE0UvB0w5tyLKjAKoPYouiUYTCx3oc2tiRBq27EX84FmneEoPhz_DoW4ZQw_MGX-pLEG-v-qCF-PCC4m_1CY2zytMEOr4MVM_LEJIMuY0kLp0qSjAWwpmkMAxgIQLOVo3jFDhRT4iDgYsrHwb3x5qoUDWYWut6pLqndxtPXvhHeeC12d280u2JWe2gNJp4SMb5n1_2DiUcHj_0G4-5qsqyvWSlhza3DnHfIh46616vzYWr-0LU3kyU3syodgzkTMStLVVowkiJotk7kkH6AoOfrnbsYaLb0BvbQHca-UnFSMPirjyg1TXloWi3-BXEqE83mlmKVWmEiCMDBq2N_uI2Ncbdw7e0hetMyw3MWQq-23fxwB7euJ606Q5EXeCgpbZV1lcC6AE5oGX5a-ZraDezPQR0AjRIaL0_uO5hsKGDnfbrUa-jCAz56EuJ4Lrceg1Hkzk5hZY_qxql_kzgAIuppygCIseiHnpSj74hiAPUtVgSLJFyWiKYyuYEfEcYkL-SA53Kq-sDmN-LzjpU9ATigexjLURUwIykKT5Y6Gqt5_PZdyLjx36kq-r8oOg6UZTWL_pOlv7DcbyGSOXiwWelP_sC6QOZtXpOS2VOHeyfD9WqVrzNsME8Bto1dd5LCzWDLJOaAzzOu8_84W0TbBJzlzczNd6CJRM1Z9JhQ5B9FyGW8Jt9X8FySeAk-NaYXI38Ht33iTdHvs55U6NUYyYXpfE_Y0xi_xkGSfW2emzYwhUbV5N_ro7kBoerRVtG1zkLby2Brkw3b2o8HuCabO-RJJ6N8YqZgnVPgYjPamFBHeya6-zhh0iAdmliJxVuQZ02ydrS4l4cM0V7RzWruXyA1Y3CSCItuDNRm9tvL8JHF6YVmuhcyXQNdt5_gu7M6oaz-QeQQHQCo5b4AUcnPDTAQ1wv56_3wYlbGEkPrgLbYFKMNcsIzWe-27wNcHXFZsiQikVbtUOchZOMQq6IAcgFBa0GvCij3F1cYeXV7u3VppEPbjyGASi8iq8bjtLsRy_HADB5u_iWM87bRZ996s5Y7pMWcdW6hGKoSKvzAy7QY8bMx_xDxpiWE5Otx5_c---mD4nUAZuTJaSP2vfsZZ52_KcBtFvc3fp27lLSoZEHJyeKEnhX9XvA7XME7YXR7iH_yYUGKnOC4bLCHW_mYLGsYlAceHyQ-QiJnady5hT7whxvu61VgACOgQTNklzy1QqEK2umclu0aH0o-MqLAVrktYcK7zejTtHP4_LH7cVQMgFcT3RHbJwAkxpvAmcnpdHte_0a1-tzF0ym61n21pcEQ_Z7ZexCSWyYhmNOkNqTQe9Iusv8TaZiE0nWJyYYeyOk76YFhrtCXzZUavoi3bfFmYKCwMRpN9mhdv_aT2Q8gFDzQ8R4ipK5-TVTCV1rZm5n0fGn_uOghHoizsf7-9F7vEHOPbAtsNPpCFtcrS6dSzf6jRlvMXq_2XjP2AfVtrkpr-VWrBPqs6QM_bxM_BiRuMAQxlYiss2alvHHmZyPyYWQza71mfllI1bVzA62j1zxs9VubOHMUm7xpa7mgyXZ44GkQbXFJcK1gacDlil_DR0khjRESLsoQCX4qzOepDzs3srdr8J7ArsvPcZJ6XOovFXK_8Jr6ACypiR1sWE2glZbci8MQM8MA9VQlcyRifGc8nM10Kze4nfBVVkbnmuASslFNDyKO_BqaS4LHUqmQDhow7MloST2uusQD54SU-3mpVoPq7OWzN4l-s99E-hb56qvuHrd52QTheq9GkSNgnIEa_0P9UIuRF29qNgccIrJv079LuCtTfh2BuU-0uyp5NSqI6Gs5ncFqgkfa85FO7F98Jn40ugOyzAfhbCj9lMMvolfi9V5Q2BBzzsJ5xBevEnC0T0zEy7cbe5ZkLcUJV2ODM_ABZCmSyjFiEkz7ygkuZhGJhEpsS_z1ZgQAIgfBfDDOTJY4MZlLsMnaFNEklIXI_MXpcjWJrvVYmjVxM18IMXf2PoMmMO0bTJRPzH1RacLtQ0ZkgjZpbxidMoP9FfA36wlszts0tb5aygu6A195J0jmePDim9CXHSDi5DJ2ObzSVvyq7C50xkjJ2ib-AcQJHGWwuHyT6SvuwAAAAAAAAAAAAAAAAAAAAAAAAAACg0RFx8j'
    b46_ck3 = {
        **b46_ck3_body,
        "witness_signatures": [{"key_id": "w-mldsa65-b46", "alg": "ml-dsa-65", "sig": b46_wit_sig_b64}],
    }
    b46_anchors = copy.deepcopy(_TRUST_KATS["anchors"]) + [
        {"key_id": "w-mldsa65-b46", "alg": "ml-dsa-65", "pubkey": b46_wit_pk_b64, "roles": ["registry_witness"]}
    ]
    b46_ticket_bad_ec_leaf = _assemble_ticket(
        ckpt=b46_ck3,
        notary=_TRUST_KATS["not_pass"],
        rel_inc={
            "batch_proof": copy.deepcopy(_TRUST_KATS["rel_inc_valid"]["batch_proof"]),
            "checkpoint_proof": {
                "tree_domain": "checkpoints",
                "leaf_index": 1,
                "tree_size": 3,
                "audit_path": [b46_l0.hex(), b46_l2.hex()],
            },
        },
        not_inc={
            "batch_proof": copy.deepcopy(_TRUST_KATS["not_inc_valid"]["batch_proof"]),
            "checkpoint_proof": {
                "tree_domain": "checkpoints",
                "leaf_index": 2,
                "tree_size": 3,
                "audit_path": [b46_n01.hex()],
            },
        },
        dproofs=_TRUST_KATS["dproofs_valid"],
        rel_ec=b46_ec1,
    )
    b46_ticket_cp_first_mismatch = _assemble_ticket(
        ckpt=b46_ck3,
        notary=_TRUST_KATS["not_pass"],
        rel_inc={
            "batch_proof": copy.deepcopy(_TRUST_KATS["rel_inc_valid"]["batch_proof"]),
            "checkpoint_proof": {
                "tree_domain": "checkpoints",
                "leaf_index": 2,
                "tree_size": 3,
                "audit_path": [b46_n01.hex()],
            },
        },
        not_inc={
            "batch_proof": copy.deepcopy(_TRUST_KATS["not_inc_valid"]["batch_proof"]),
            "checkpoint_proof": {
                "tree_domain": "checkpoints",
                "leaf_index": 2,
                "tree_size": 3,
                "audit_path": [b46_n01.hex()],
            },
        },
        dproofs=_TRUST_KATS["dproofs_valid"],
    )
    b46_ticket_cp_first_mismatch["consistency_proof"] = {
        "first_size": 2,
        "second_size": 3,
        "proof_hashes": [b46_l2.hex()],
    }
    b46_dep_oid = "a" * 40
    b46_dep_63 = [{"name": f"a{i:02d}", "source": "s1", "dir": f"d{i:02d}", "revision": b46_dep_oid} for i in range(63)]

    cases += [
        _mk(
            "sec-d10-w5-launcher-win-rel-path-dotted-83-short-refused",
            "Draft.10 W5A: launcher_render project_bin on Windows refuses dotted 8.3 short-name segment in rel_posix_path",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "project_bin",
                "platform": "windows",
                "alg": "sha256",
                "hex": "a" * 64,
                "rel_posix_path": "bin/a.PROGRA~1",
                "manager_home": "C:\\curator",
            },
            "refuse",
            "TREE_UNSAFE",
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-002"],
        ),
        _mk(
            "sec-d10-w5-launcher-posix-manager-home-win-drive-refused",
            "Draft.10 W5A: launcher_render project_bin on POSIX refuses Windows drive-letter manager_home lacking leading slash",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "project_bin",
                "platform": "linux",
                "alg": "sha256",
                "hex": "a" * 64,
                "rel_posix_path": "bin/tool",
                "manager_home": "C:\\curator",
            },
            "refuse",
            "TREE_UNSAFE",
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-002"],
        ),
        _mk(
            "sec-d10-w5-wire-noninitial-lone-surrogate-before-dup-key-refused",
            "Draft.10 W5A: wire_validate refuses non-initial lone UTF-16 surrogate escape with WIRE_STRING before duplicate-key check",
            "wire_validate",
            {"raw_text": '{"k":"a\\uD800","k":1}'},
            "refuse",
            "WIRE_STRING",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-20digit-int-before-syntax-err-refused",
            "Draft.10 W5A: raw TOML 20-digit integer defers to syntax error WIRE_MEMBER rather than 21-digit WIRE_NUMBER pre-check",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = 10000000000000000000\nb = ="},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-trailing-backslash-eof-before-overflow-refused",
            "Draft.10 W5A: raw TOML trailing backslash at EOF inside basic string refuses WIRE_MEMBER before 21-digit integer check",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": 'a = 100000000000000000000\nb = "foo\\'},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-unterminated-basic-str-before-overflow-refused",
            "Draft.10 W5A: raw TOML unterminated basic string at EOF refuses WIRE_MEMBER before 21-digit integer check",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": 'a = 100000000000000000000\nb = "foo'},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-raw-toml-unterminated-literal-str-before-overflow-refused",
            "Draft.10 W5A: raw TOML unterminated literal string at EOF refuses WIRE_MEMBER before 21-digit integer check",
            "digest_compute",
            {"kind": "entry_value", "syntax": "toml", "toml_text": "a = 100000000000000000000\nb = 'foo"},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-001"],
        ),
        _mk(
            "sec-d10-w5-tool-provision-wheel-entry-fifo-kind-refused",
            "Draft.10 W5A: tool_provision refuses wheel entry with non-file/dir kind as TREE_UNSAFE",
            "profile_gate",
            {
                "op": "tool_provision",
                "enabled_modules": ["core", "tool-provisioning-v1"],
                "expected_digest": d_a,
                "observed_digest": d_a,
                "posture": "standard",
                "wheel_entries": [{"path": "pkg/a.py", "kind": "fifo"}],
            },
            "refuse",
            "TREE_UNSAFE",
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-001"],
        ),
        _mk(
            "sec-d10-w5-w3-sh-attach-resp-unregistered-refusal-refused",
            "Draft.10 W5A: session-host/1 attach response carrying unregistered refusal_code refuses WIRE_MEMBER",
            "wire_validate",
            {
                "enabled_modules": ["core", "session-host-v1"],
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "session-host/1",
                    "provider_id": "sh-1",
                    "operation": "attach",
                    "operation_id": "a" * 32,
                    "verdict": "refuse",
                    "refusal_code": "BOGUS_UNREGISTERED_CODE",
                    "payload": {},
                },
            },
            "refuse",
            "WIRE_MEMBER",
            module="session-host-v1",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-no-proxy-ctrl-before-empty-target-host-refused",
            "Draft.10 W5A: no_proxy_match refuses control byte in no_proxy with CONFIG_KNOB_UNKNOWN before target_host validation",
            "no_proxy_match",
            {"no_proxy": "example.com\x01", "target_host": ""},
            "refuse",
            "CONFIG_KNOB_UNKNOWN",
            rule_ids=["CR-MNFT-010"],
        ),
        _mk(
            "sec-d10-w5-dep-resolve-exact-4096-iters-admit",
            "Draft.10 W5A: dependency_resolve admits deterministic DAG completing at exact 4096 iteration cap",
            "dependency_resolve",
            {
                "sources": {
                    "s1": {
                        "tags": {},
                        "commits": {b46_dep_oid: {"z": {"dependencies": b46_dep_63}}},
                    }
                },
                "roots": [
                    {"name": f"z{i:02d}", "source_id": "s1", "dir": "z", "revision": b46_dep_oid}
                    for i in range(64)
                ],
            },
            "admit",
            rule_ids=["CR-LOCK-005"],
        ),
        _mk(
            "sec-d10-w5-ticket-tree3-bad-ec-leaf-index-refused",
            "Draft.10 W5A: verify_trust_ticket refuses entry_checkpoint proof whose leaf_index mismatches entry_checkpoint tree_size - 1 despite valid Merkle inclusion",
            "trust_proof_gate",
            {
                "op": "verify_trust_ticket",
                "ticket": b46_ticket_bad_ec_leaf,
                "trust_anchors": b46_anchors,
                "now_utc": _TRUST_KATS["now_utc"],
            },
            "refuse",
            "TICKET_PROOF_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-ticket-tree3-cp-proof-first-size-mismatch-refused",
            "Draft.10 W5A: verify_trust_ticket refuses consistency_proof whose first_size mismatches persisted_hwm tree_size despite valid Merkle proof",
            "trust_proof_gate",
            {
                "op": "verify_trust_ticket",
                "ticket": b46_ticket_cp_first_mismatch,
                "trust_anchors": b46_anchors,
                "now_utc": _TRUST_KATS["now_utc"],
                "persisted_hwm": {
                    "log_id": _TRUST_KATS["log1"],
                    "checkpoint_seq": 1,
                    "tree_size": 1,
                    "revocation_state_seq": 0,
                    "checkpoints_root": b46_n01.hex(),
                    "batch_root": b46_ck3["batch_root"],
                    "denials_root": b46_ck3["denials_root"],
                },
            },
            "refuse",
            "TICKET_PROOF_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
    ]

    # =====================================================================
    # Batch 47 — Phase 3 Unified Cross-Wave Mutation Kills (Waves 1-4A)
    # =====================================================================
    b47_pk1 = m65_kat["pubkey"]
    b47_pk2 = pqc.b64url_encode(b"\x22" * 1952)
    b47_pol1 = {"alg": "ml-dsa-65", "m": 1, "pks": [b47_pk1]}
    b47_pol1_sha = hashlib.sha256(cv.jcs_encode(b47_pol1).encode("utf-8")).hexdigest()
    b47_pol2 = {"alg": "ml-dsa-65", "m": 1, "pks": [b47_pk1, b47_pk2]}
    b47_pol2_sha = hashlib.sha256(cv.jcs_encode(b47_pol2).encode("utf-8")).hexdigest()
    b47_pol2_m2 = {"alg": "ml-dsa-65", "m": 2, "pks": [b47_pk1, b47_pk2]}
    b47_git_rsa_ns = _build_custom_git_commit_sshsig(
        alg="ssh-rsa",
        pk_raw=b"\x01" * 32,
        sig_raw=b"\x02" * 64,
        namespace="git",
        reserved=b"",
        hash_algorithm="sha512",
    )

    def _b47_gk_base(verdict_obj: dict[str, Any], anchor_obj: dict[str, Any] | None = None) -> dict[str, Any]:
        anc = anchor_obj if anchor_obj is not None else {
            "key_id": "not-1",
            "policy_sha256": b47_pol1_sha,
            "roles": ["notary"],
        }
        return {
            "op": "gatekeeper_eval",
            "notary_quorum": 1,
            "trust_anchors": [anc],
            "notary_verdicts": [verdict_obj],
        }

    def _b47_build_req(
        *,
        provider_id: str,
        build_env: dict[str, Any],
        profile: str | None = None,
        scratch_dir: str = "/srv/staging/scratch",
        go_compiler: str | None = None,
    ) -> dict[str, Any]:
        pay: dict[str, Any] = {
            "build_env": build_env,
            "build_plan": {
                "cache_key": h_a,
                "output_names": ["mytool"],
                "scan_surface_digest": d_a,
            },
            "output_dir": "/srv/staging/out",
            "scratch_dir": scratch_dir,
            "source_dir": "/srv/store/src",
        }
        if profile is not None:
            pay["containment_spec"] = {
                "network_isolated": True,
                "profile": profile,
                "required": True,
            }
        if go_compiler is not None:
            pay["go_compiler"] = go_compiler
        return {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "build-driver/1",
            "provider_id": provider_id,
            "operation": "build",
            "operation_id": "a" * 32,
            "deadline_ms": 60000,
            "payload": pay,
        }

    def _b47_journal(lock_keys: list[str]) -> dict[str, Any]:
        return {
            "type": "curator-journal/2",
            "tx_id": "1" * 32,
            "operation": "generation_publish",
            "phase": "preimage_verified",
            "created_at_unix": 1765000000,
            "holder": {"boot_id": "b1", "pid": 4242, "start_time": "1765000000", "uid": "501"},
            "lock_keys": lock_keys,
            "steps": [
                {
                    "op": "publish_dir",
                    "staging_path": "generations/sha256/.curator-stage-" + "1" * 32 + "-0",
                    "target_path": f"generations/sha256/{h_a}",
                    "staging_digest": d_a,
                    "expected_preimage_digest": None,
                    "parent_dir_file_id": {"platform": "darwin", "volume_id": "16777220", "file_id": "100", "boot_id": "b1"},
                    "staging_file_id": {"platform": "darwin", "volume_id": "16777220", "file_id": "101", "boot_id": "b1"},
                }
            ],
        }

    cases += [
        # --- Cluster A: gatekeeper_eval signature_set (NEW-C1A-M1) & smt256/vtt local_tombstones ---
        _mk(
            "sec-d10-w5-b47-gk-ss-single-pk-anchor-admit",
            "Draft.10 Phase 3: gatekeeper_eval admits 1-of-1 signature_set matching single-key pubkey anchor",
            "trust_proof_gate",
            _b47_gk_base(
                {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": [{"i": 0}]}},
                {"key_id": "not-1", "alg": "ml-dsa-65", "pubkey": b47_pk1, "roles": ["notary"]},
            ),
            "admit",
            module="registry-service-v1",
            rule_ids=["CR-PLCY-007"],
        ),
        *[
            _mk(
                f"sec-d10-w5-b47-gk-ss-{slug}-refused",
                f"Draft.10 Phase 3: gatekeeper_eval signature_set guard ({slug}) refuses {exp_rc}",
                "trust_proof_gate",
                _b47_gk_base(v_obj, anc_obj),
                "refuse",
                exp_rc,
                module="registry-service-v1",
                rule_ids=["CR-PLCY-007"],
                positive_control_id="sec-d10-w5-b47-gk-ss-single-pk-anchor-admit",
            )
            for slug, v_obj, anc_obj, exp_rc in (
                ("non-object", {"key_id": "not-1", "verdict": "pass", "signature_set": 123}, None, "CRYPTO_KEY_INVALID"),
                ("extra-key", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": [{"i": 0}], "extra": 1}}, None, "CRYPTO_KEY_INVALID"),
                ("pol-non-object", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": 123, "sigs": [{"i": 0}]}}, None, "CRYPTO_KEY_INVALID"),
                ("pol-missing-key", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1}, "sigs": [{"i": 0}]}}, None, "CRYPTO_KEY_INVALID"),
                ("pol-alg-non-str", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": {"alg": 123, "m": 1, "pks": [b47_pk1]}, "sigs": [{"i": 0}]}}, None, "CRYPTO_KEY_INVALID"),
                ("pol-alg-classical", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": {"alg": "p256", "m": 1, "pks": [b47_pk1]}, "sigs": [{"i": 0}]}}, None, "CRYPTO_KEY_INVALID"),
                ("pol-m-gt-len", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 2, "pks": [b47_pk1]}, "sigs": [{"i": 0}]}}, None, "CRYPTO_KEY_INVALID"),
                ("pol-bad-pk-len", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": ["AAAA"]}, "sigs": [{"i": 0}]}}, None, "CRYPTO_KEY_INVALID"),
                ("anc-alg-mismatch", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": [{"i": 0}]}}, {"key_id": "not-1", "alg": "ml-dsa-44", "policy_sha256": b47_pol1_sha, "roles": ["notary"]}, "CRYPTO_KEY_INVALID"),
                ("verdict-alg-mismatch", {"key_id": "not-1", "alg": "ml-dsa-44", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": [{"i": 0}]}}, None, "CRYPTO_KEY_INVALID"),
                ("pk-anchor-m-ne-1", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol2_m2, "sigs": [{"i": 0}, {"i": 1}]}}, {"key_id": "not-1", "alg": "ml-dsa-65", "pubkey": b47_pk1, "roles": ["notary"]}, "CRYPTO_KEY_INVALID"),
                ("pk-anchor-len-ne-1", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol2, "sigs": [{"i": 0}]}}, {"key_id": "not-1", "alg": "ml-dsa-65", "pubkey": b47_pk1, "roles": ["notary"]}, "CRYPTO_KEY_INVALID"),
                ("pk-anchor-pk-mismatch", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": [b47_pk2]}, "sigs": [{"i": 0}]}}, {"key_id": "not-1", "alg": "ml-dsa-65", "pubkey": b47_pk1, "roles": ["notary"]}, "CRYPTO_KEY_INVALID"),
                ("sigs-non-list", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": "bad"}}, None, "CRYPTO_SIGNATURE_INVALID"),
                ("sigs-too-few", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": []}}, None, "CRYPTO_SIGNATURE_INVALID"),
                ("sigs-too-many", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": [{"i": 0}, {"i": 1}]}}, None, "CRYPTO_SIGNATURE_INVALID"),
                ("sig-entry-non-object", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": [123]}}, None, "CRYPTO_SIGNATURE_INVALID"),
                ("sig-entry-missing-i", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": [{}]}}, None, "CRYPTO_SIGNATURE_INVALID"),
                ("sig-idx-eq-len", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": [{"i": 1}]}}, None, "CRYPTO_SIGNATURE_INVALID"),
                ("sig-idx-neg", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol1, "sigs": [{"i": -1}]}}, None, "CRYPTO_SIGNATURE_INVALID"),
                ("sig-idx-dup", {"key_id": "not-1", "verdict": "pass", "signature_set": {"policy": b47_pol2, "sigs": [{"i": 0}, {"i": 0}]}}, {"key_id": "not-1", "policy_sha256": b47_pol2_sha, "roles": ["notary"]}, "CRYPTO_SIGNATURE_INVALID"),
            )
        ],
        _mk(
            "sec-d10-w5-b47-smt256-local-tombstones-non-list-refused",
            "Draft.10 Phase 3: smt256_verify refuses non-list local_tombstones with WIRE_MEMBER",
            "trust_proof_gate",
            {
                "op": "smt256_verify",
                "denial_key": f"target:{h_a}|*",
                "state": "absent",
                "bitmap_hex": "00" * 32,
                "siblings": [],
                "expected_denials_root": cv.SMT_EMPTY[0].hex(),
                "local_tombstones": "not-a-list",
            },
            "refuse",
            "WIRE_MEMBER",
            module="registry-service-v1",
            rule_ids=["PR-REGS-002"],
            positive_control_id="registry-smt256-absent-admits",
        ),
        _mk(
            "sec-d10-w5-b47-smt256-ckpt-rev-seq-zero-admit",
            "Draft.10 Phase 3: smt256_verify admits exact zero checkpoint_revocation_state_seq boundary",
            "trust_proof_gate",
            {
                "op": "smt256_verify",
                "denial_key": f"target:{h_a}|*",
                "state": "absent",
                "bitmap_hex": "00" * 32,
                "siblings": [],
                "expected_denials_root": cv.SMT_EMPTY[0].hex(),
                "checkpoint_revocation_state_seq": 0,
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["PR-REGS-002"],
        ),
        _mk(
            "sec-d10-w5-b47-vtt-local-tombstones-non-list-refused",
            "Draft.10 Phase 3: verify_trust_ticket refuses non-list local_tombstones with WIRE_MEMBER",
            "trust_proof_gate",
            {
                "op": "verify_trust_ticket",
                "ticket": _assemble_ticket(
                    ckpt=_TRUST_KATS["ckpt_valid"],
                    notary=_TRUST_KATS["not_pass"],
                    rel_inc=_TRUST_KATS["rel_inc_valid"],
                    not_inc=_TRUST_KATS["not_inc_valid"],
                    dproofs=_TRUST_KATS["dproofs_valid"],
                ),
                "trust_anchors": copy.deepcopy(_TRUST_KATS["anchors"]),
                "now_utc": _TRUST_KATS["now_utc"],
                "local_tombstones": "not-a-list",
            },
            "refuse",
            "WIRE_MEMBER",
            module="registry-service-v1",
            rule_ids=["PR-REGS-002"],
            positive_control_id="sec-d6-verify-trust-ticket-fresh-mldsa65-admit",
        ),

        # --- Cluster B: dir_tree_digest strict entry typing (Wave 3 A-W03) ---
        *[
            _mk(
                f"sec-d10-w5-b47-dir-tree-{slug}-refused",
                f"Draft.10 Phase 3: dir_tree_digest strict entry guard ({slug}) refuses WIRE_MEMBER",
                "dir_tree_digest",
                inp_obj,
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-WIRE-005"],
            )
            for slug, inp_obj in (
                ("entries-non-list", {"entries": "not-a-list"}),
                ("missing-path", {"entries": [{"kind": "file", "content": "hi"}]}),
                ("non-str-path", {"entries": [{"path": 123, "kind": "file", "content": "hi"}]}),
                ("both-content-and-hex", {"entries": [{"path": "a.txt", "kind": "file", "content": "hi", "content_hex": "6869"}]}),
                ("non-str-content", {"entries": [{"path": "a.txt", "kind": "file", "content": 123}]}),
                ("non-str-content-hex", {"entries": [{"path": "a.txt", "kind": "file", "content_hex": 123}]}),
                ("invalid-content-hex", {"entries": [{"path": "a.txt", "kind": "file", "content_hex": "zzzz"}]}),
            )
        ],

        # --- Cluster C: profile_gate (DEC-27 Windows PE trampoline, script_worker, build_go, mcp_gate, osc_frame) ---
        *[
            _mk(
                f"sec-d10-w5-b47-launcher-{slug}-refused",
                f"Draft.10 Phase 3: launcher_render guard ({slug}) refuses {exp_rc}",
                "profile_gate",
                inp_obj,
                "refuse",
                exp_rc,
                module=mod_name,
                rule_ids=[rid_l],
            )
            for slug, inp_obj, exp_rc, mod_name, rid_l in (
                ("win-fmt-non-str", {"op": "launcher_render", "kind": "project_bin", "platform": "windows", "launcher_format": 123, "manager_home": "C:\\Curator", "rel_posix_path": "bin/tool.exe"}, "WIRE_MEMBER", "tool-provisioning-v1", "PR-TOOL-001"),
                ("win-fmt-unknown", {"op": "launcher_render", "kind": "project_bin", "platform": "windows", "launcher_format": "powershell", "manager_home": "C:\\Curator", "rel_posix_path": "bin/tool.exe"}, "WIRE_MEMBER", "tool-provisioning-v1", "PR-TOOL-001"),
                ("win-tramp-sha-non-str", {"op": "launcher_render", "kind": "project_bin", "platform": "windows", "trampoline_sha256": 123, "manager_home": "C:\\Curator", "rel_posix_path": "bin/tool.exe"}, "WIRE_MEMBER", "tool-provisioning-v1", "PR-TOOL-001"),
                ("win-tramp-sha-malformed", {"op": "launcher_render", "kind": "project_bin", "platform": "windows", "trampoline_sha256": "sha256:bad", "manager_home": "C:\\Curator", "rel_posix_path": "bin/tool.exe"}, "WIRE_MEMBER", "tool-provisioning-v1", "PR-TOOL-001"),
                ("win-obs-sha-non-str", {"op": "launcher_render", "kind": "project_bin", "platform": "windows", "trampoline_sha256": d_a, "observed_trampoline_sha256": 123, "manager_home": "C:\\Curator", "rel_posix_path": "bin/tool.exe"}, "WIRE_MEMBER", "tool-provisioning-v1", "PR-TOOL-001"),
                ("win-obs-sha-malformed", {"op": "launcher_render", "kind": "project_bin", "platform": "windows", "trampoline_sha256": d_a, "observed_trampoline_sha256": "sha256:bad", "manager_home": "C:\\Curator", "rel_posix_path": "bin/tool.exe"}, "WIRE_MEMBER", "tool-provisioning-v1", "PR-TOOL-001"),
                ("posix-fmt-pe-trampoline", {"op": "launcher_render", "kind": "project_bin", "platform": "linux", "launcher_format": "pe_trampoline", "manager_home": "/var/curator", "rel_posix_path": "bin/tool"}, "WIRE_MEMBER", "tool-provisioning-v1", "PR-TOOL-001"),
                ("pycache-non-str", {"op": "launcher_render", "kind": "project_bin_script_worker", "platform": "linux", "alg": "sha256", "hex": h_a, "manager_home": "/var/curator", "rel_posix_path": "skills/s/run.py", "pythonpycacheprefix": 123}, "WIRE_MEMBER", "script-worker-v1", "PR-SCRP-001"),
                ("pycache-empty-str", {"op": "launcher_render", "kind": "project_bin_script_worker", "platform": "linux", "alg": "sha256", "hex": h_a, "manager_home": "/var/curator", "rel_posix_path": "skills/s/run.py", "pythonpycacheprefix": ""}, "WIRE_MEMBER", "script-worker-v1", "PR-SCRP-001"),
                ("posix-home-non-str", {"op": "launcher_render", "kind": "project_bin", "platform": "linux", "manager_home": 123, "rel_posix_path": "bin/tool"}, "WIRE_MEMBER", "tool-provisioning-v1", "PR-TOOL-001"),
                ("posix-home-empty", {"op": "launcher_render", "kind": "project_bin", "platform": "linux", "manager_home": "", "rel_posix_path": "bin/tool"}, "WIRE_MEMBER", "tool-provisioning-v1", "PR-TOOL-001"),
                ("win-rel-colon", {"op": "launcher_render", "kind": "project_bin", "platform": "windows", "alg": "sha256", "hex": h_a, "manager_home": "C:\\Curator", "rel_posix_path": "bin/a:b.exe"}, "TREE_UNSAFE", "tool-provisioning-v1", "PR-TOOL-001"),
                ("win-home-trailing-bslash", {"op": "launcher_render", "kind": "project_bin", "platform": "windows", "alg": "sha256", "hex": h_a, "manager_home": "C:\\Curator\\", "rel_posix_path": "bin/tool.exe"}, "TREE_UNSAFE", "tool-provisioning-v1", "PR-TOOL-001"),
                ("win-home-unc-prefix", {"op": "launcher_render", "kind": "project_bin", "platform": "windows", "alg": "sha256", "hex": h_a, "manager_home": "\\\\?\\UNC\\srv\\share", "rel_posix_path": "bin/tool.exe"}, "TREE_UNSAFE", "tool-provisioning-v1", "PR-TOOL-001"),
                ("posix-home-exact-tmp", {"op": "launcher_render", "kind": "project_bin", "platform": "linux", "alg": "sha256", "hex": h_a, "manager_home": "/tmp", "rel_posix_path": "bin/tool"}, "TREE_UNSAFE", "tool-provisioning-v1", "PR-TOOL-001"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-b47-script-worker-{slug}-refused",
                f"Draft.10 Phase 3: script_worker guard ({slug}) refuses {exp_rc}",
                "profile_gate",
                inp_obj,
                "refuse",
                exp_rc,
                module="script-worker-v1",
                rule_ids=["PR-SCRP-001"],
            )
            for slug, inp_obj, exp_rc in (
                ("py-ctrl-1f", {"op": "script_worker", "script_path": "/var/curator/s\x1f.py", "python_flags": ["-E", "-s", "-B", "-P", "-X", "utf8", "-X", "pycache_prefix=/var/curator/cache", "--"]}, "TREE_UNSAFE"),
                ("py-del-7f", {"op": "script_worker", "script_path": "/var/curator/s\x7f.py", "python_flags": ["-E", "-s", "-B", "-P", "-X", "utf8", "-X", "pycache_prefix=/var/curator/cache", "--"]}, "TREE_UNSAFE"),
                ("py-c1-9f", {"op": "script_worker", "script_path": "/var/curator/s\x9f.py", "python_flags": ["-E", "-s", "-B", "-P", "-X", "utf8", "-X", "pycache_prefix=/var/curator/cache", "--"]}, "TREE_UNSAFE"),
                ("py-root-slash", {"op": "script_worker", "script_path": "/", "python_flags": ["-E", "-s", "-B", "-P", "-X", "utf8", "-X", "pycache_prefix=/var/curator/cache", "--"]}, "TREE_UNSAFE"),
                ("py-double-slash", {"op": "script_worker", "script_path": "//var/curator/run.py", "python_flags": ["-E", "-s", "-B", "-P", "-X", "utf8", "-X", "pycache_prefix=/var/curator/cache", "--"]}, "TREE_UNSAFE"),
                ("py-posix-bslash", {"op": "script_worker", "script_path": "/var\\curator/run.py", "python_flags": ["-E", "-s", "-B", "-P", "-X", "utf8", "-X", "pycache_prefix=/var/curator/cache", "--"]}, "TREE_UNSAFE"),
                ("py-win-dotdot", {"op": "script_worker", "script_path": "C:\\Curator\\..\\run.py", "python_flags": ["-E", "-s", "-B", "-P", "-X", "utf8", "-X", "pycache_prefix=C:\\Curator\\cache", "--"]}, "TREE_UNSAFE"),
                ("extra-flag-attached-c", {"op": "script_worker", "python_flags": ["-E", "-s", "-B", "-P", "-X", "utf8", "-X", "pycache_prefix=/var/curator/cache", "-cprint(1)", "--"]}, "PASSTHROUGH_ARG_DENIED"),
            )
        ],
        _mk(
            "sec-d10-w5-b47-mcp-gate-non-dict-server-with-cmd-refused",
            "Draft.10 Phase 3: mcp_gate validate_entries refuses non-object server carrying command with OWNERSHIP_CONFLICT",
            "profile_gate",
            {
                "op": "mcp_gate",
                "action": "validate_entries",
                "mcp_entries": [{"name": "srv1", "command": "sh"}],
            },
            "refuse",
            "OWNERSHIP_CONFLICT",
            module="mcp-v1",
            rule_ids=["PR-MCPV-001"],
        ),
        _mk(
            "sec-d10-w5-b47-mcp-gate-pkg-server-with-inline-cmd-refused",
            "Draft.10 Phase 3: mcp_gate validate_entries refuses package server carrying command with OWNERSHIP_CONFLICT",
            "profile_gate",
            {
                "op": "mcp_gate",
                "action": "validate_entries",
                "mcp_entries": [
                    {
                        "name": "srv1",
                        "server": {
                            "kind": "package",
                            "package_ref": "bad..ref",
                            "runtime_pin": "uv_wheel",
                            "command": "sh",
                        },
                    }
                ],
            },
            "refuse",
            "OWNERSHIP_CONFLICT",
            module="mcp-v1",
            rule_ids=["PR-MCPV-001"],
        ),
        _mk(
            "sec-d10-w5-b47-osc7501-can-ctrl-refused",
            "Draft.10 Phase 3: osc_frame 7501 refuses CAN (0x18) control byte inside frame with OSC_FRAME_INVALID",
            "profile_gate",
            {
                "op": "osc_frame",
                "osc_kind": "7501",
                "frame": "\x1b]7501;\x18e30=\x07",
            },
            "refuse",
            "OSC_FRAME_INVALID",
            module="session-host-v1",
            rule_ids=["PR-SESS-004"],
        ),
        _mk(
            "sec-d10-w5-b47-osc7501-utf8-bom-refused",
            "Draft.10 Phase 3: osc_frame 7501 refuses Base64 payload decoding with UTF-8 BOM as OSC_FRAME_INVALID",
            "profile_gate",
            {
                "op": "osc_frame",
                "osc_kind": "7501",
                "frame": "\x1b]7501;" + base64.b64encode(b"\xef\xbb\xbf{}").decode("ascii") + "\x07",
            },
            "refuse",
            "OSC_FRAME_INVALID",
            module="session-host-v1",
            rule_ids=["PR-SESS-004"],
        ),

        # --- Cluster D: _validate_w3_wire_semantics (build-driver/1, trust-verifier/1, curator-journal/2) ---
        _mk(
            "sec-d10-w5-b47-wire-build-swiftpm-env-admit",
            "Draft.10 Phase 3: build-driver/1 build-swiftpm-v1 request with valid allowlisted build_env and SOURCE_DATE_EPOCH admits",
            "wire_validate",
            {
                "doc": _b47_build_req(
                    provider_id="build-swiftpm-v1",
                    profile="build-swiftpm-v1",
                    build_env={"SWIFTPM_CACHE_DIR": "/var/curator/swift-cache", "SOURCE_DATE_EPOCH": "1765000000"},
                ),
                "enabled_modules": ["core", "build-swiftpm-v1"],
            },
            "admit",
            module="build-swiftpm-v1",
            rule_ids=["PR-BLDS-001", "CR-PROV-001"],
        ),
        _mk(
            "sec-d10-w5-b47-wire-build-generic-env-admit",
            "Draft.10 Phase 3: generic build-driver/1 request with valid SOURCE_DATE_EPOCH admits",
            "wire_validate",
            {
                "doc": _b47_build_req(
                    provider_id="custom-builder",
                    profile="custom-build-v1",
                    build_env={"SOURCE_DATE_EPOCH": "1765000000"},
                ),
                "enabled_modules": ["core"],
            },
            "admit",
            rule_ids=["CR-PROV-001"],
        ),
        *[
            _mk(
                f"sec-d10-w5-b47-wire-build-{slug}-refused",
                f"Draft.10 Phase 3: build-driver/1 wire guard ({slug}) refuses {exp_rc}",
                "wire_validate",
                {"doc": doc_obj, "enabled_modules": emods},
                "refuse",
                exp_rc,
                module=mod_name,
                rule_ids=rids,
                positive_control_id=pos_id,
            )
            for slug, doc_obj, emods, exp_rc, mod_name, rids, pos_id in (
                (
                    "go-cgo-enabled-1",
                    _b47_build_req(
                        provider_id="build-go-v1",
                        profile="build-go-v1",
                        go_compiler="gc",
                        build_env={"CGO_ENABLED": "1", "GOENV": "off", "GOFLAGS": "", "GOPROXY": "off", "GOSUMDB": "off", "GOTOOLCHAIN": "local", "GOWORK": "off"},
                    ),
                    ["core", "build-go-v1"],
                    "ARTIFACT_POLICY_DENIED",
                    "build-go-v1",
                    ["PR-BLDG-001", "CR-PROV-001"],
                    "sec-d7-wire-build-driver-request-with-build-env-admit",
                ),
                (
                    "rust-disallowed-env",
                    _b47_build_req(
                        provider_id="build-rust-v1",
                        profile="build-rust-v1",
                        build_env={"CARGO_HOME": "/var/curator/cargo", "EXTRA_LEAK": "1"},
                    ),
                    ["core", "build-rust-v1"],
                    "ARTIFACT_POLICY_DENIED",
                    "build-rust-v1",
                    ["PR-BLDR-001", "CR-PROV-001"],
                    "sec-d10-w5-b47-wire-build-generic-env-admit",
                ),
                (
                    "swiftpm-disallowed-env",
                    _b47_build_req(
                        provider_id="build-swiftpm-v1",
                        profile="build-swiftpm-v1",
                        build_env={"SWIFTPM_CACHE_DIR": "/var/curator/swift-cache", "EXTRA_LEAK": "1"},
                    ),
                    ["core", "build-swiftpm-v1"],
                    "ARTIFACT_POLICY_DENIED",
                    "build-swiftpm-v1",
                    ["PR-BLDS-001", "CR-PROV-001"],
                    "sec-d10-w5-b47-wire-build-swiftpm-env-admit",
                ),
                (
                    "swiftpm-bad-sde",
                    _b47_build_req(
                        provider_id="build-swiftpm-v1",
                        profile="build-swiftpm-v1",
                        build_env={"SWIFTPM_CACHE_DIR": "/var/curator/swift-cache", "SOURCE_DATE_EPOCH": "not-a-timestamp"},
                    ),
                    ["core", "build-swiftpm-v1"],
                    "ARTIFACT_POLICY_DENIED",
                    "build-swiftpm-v1",
                    ["PR-BLDS-001", "CR-PROV-001"],
                    "sec-d10-w5-b47-wire-build-swiftpm-env-admit",
                ),
                (
                    "generic-disallowed-env",
                    _b47_build_req(
                        provider_id="custom-builder",
                        profile="custom-build-v1",
                        build_env={"EXTRA_LEAK": "1"},
                    ),
                    ["core"],
                    "ARTIFACT_POLICY_DENIED",
                    "core",
                    ["CR-PROV-001"],
                    "sec-d10-w5-b47-wire-build-generic-env-admit",
                ),
                (
                    "generic-bad-sde",
                    _b47_build_req(
                        provider_id="custom-builder",
                        profile="custom-build-v1",
                        build_env={"SOURCE_DATE_EPOCH": "abc"},
                    ),
                    ["core"],
                    "ARTIFACT_POLICY_DENIED",
                    "core",
                    ["CR-PROV-001"],
                    "sec-d10-w5-b47-wire-build-generic-env-admit",
                ),
                (
                    "generic-blocked-scratch-dir",
                    _b47_build_req(
                        provider_id="custom-builder",
                        profile="custom-build-v1",
                        build_env={"SOURCE_DATE_EPOCH": "1765000000"},
                        scratch_dir="/tmp/build-scratch",
                    ),
                    ["core"],
                    "CONTAINMENT_UNAVAILABLE",
                    "core",
                    ["CR-PROV-001"],
                    "sec-d10-w5-b47-wire-build-generic-env-admit",
                ),
            )
        ],
        _mk(
            "sec-d10-w5-b47-wire-tv-verify-artifact-admit-with-refuse-adm-refused",
            "Draft.10 Phase 3: trust-verifier/1 verify-artifact response with verdict=admit and payload.admission=refuse refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "trust-verifier/1",
                    "provider_id": "git-verifier",
                    "operation": "verify-artifact",
                    "operation_id": "a" * 32,
                    "binding": {"request_digest": d_a},
                    "verdict": "admit",
                    "payload": {
                        "observation": "present",
                        "admission": "refuse",
                        "obligations": [],
                        "anchor_type": "signed-git-registry",
                        "algorithms_used": ["ssh-mldsa44-ed25519"],
                        "witness_key_ids": [],
                        "notary_key_ids": [],
                        "witness_verified": False,
                        "checkpoint_age_seconds": 0,
                    },
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-PROV-001", "CR-WIRE-008"],
            positive_control_id="sec-d5-schema-trust-verifier-signed-git-registry-omits-log-fields-admit",
        ),
        _mk(
            "sec-d10-w5-b47-wire-tv-verify-artifact-close-matching-obl-admit",
            "Draft.10 Phase 3: trust-verifier/1 verify-artifact close response with matching durable_close obligation admits",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "trust-verifier/1",
                    "provider_id": "git-verifier",
                    "operation": "verify-artifact",
                    "operation_id": "a" * 32,
                    "binding": {"request_digest": d_a},
                    "verdict": "close",
                    "refusal_code": "TRUST_REVOKED_PERMANENT",
                    "payload": {
                        "observation": "present",
                        "admission": "refuse",
                        "obligations": [
                            {
                                "kind": "durable_close",
                                "closure_scope": f"target:{h_a}",
                                "refusal_code": "TRUST_REVOKED_PERMANENT",
                                "reason": "artifact_revoked_for_cause",
                            }
                        ],
                        "anchor_type": "signed-git-registry",
                        "algorithms_used": ["ssh-mldsa44-ed25519"],
                        "witness_key_ids": [],
                        "notary_key_ids": [],
                        "witness_verified": False,
                        "checkpoint_age_seconds": 0,
                    },
                }
            },
            "admit",
            rule_ids=["CR-PROV-001", "CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-b47-wire-tv-verify-artifact-close-wrong-obl-code-refused",
            "Draft.10 Phase 3: trust-verifier/1 verify-artifact close response whose obligation refusal_code mismatches outer refusal_code refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "trust-verifier/1",
                    "provider_id": "git-verifier",
                    "operation": "verify-artifact",
                    "operation_id": "a" * 32,
                    "binding": {"request_digest": d_a},
                    "verdict": "close",
                    "refusal_code": "TRUST_REVOKED_PERMANENT",
                    "payload": {
                        "observation": "present",
                        "admission": "refuse",
                        "obligations": [
                            {
                                "kind": "durable_close",
                                "closure_scope": f"log:{h_a}",
                                "refusal_code": "TRUST_LOG_COMPROMISED",
                                "reason": "checkpoint_equivocation",
                            }
                        ],
                        "anchor_type": "signed-git-registry",
                        "algorithms_used": ["ssh-mldsa44-ed25519"],
                        "witness_key_ids": [],
                        "notary_key_ids": [],
                        "witness_verified": False,
                        "checkpoint_age_seconds": 0,
                    },
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-PROV-001", "CR-WIRE-008"],
            positive_control_id="sec-d10-w5-b47-wire-tv-verify-artifact-close-matching-obl-admit",
        ),
        *[
            _mk(
                f"sec-d10-w5-b47-wire-journal-{slug}-refused",
                f"Draft.10 Phase 3: curator-journal/2 lock_keys guard ({slug}) refuses WIRE_MEMBER",
                "wire_validate",
                {"doc": _b47_journal(lks)},
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-LOCK-007"],
                positive_control_id="sec-d3p2-schema-store-meta-and-journal-multi-lock-admit",
            )
            for slug, lks in (
                ("win-reserved-dev", ["con.lock"]),
                ("win-reserved-profile-dev", ["scope-profile-aux.lock"]),
                ("duplicate-lock-key", ["trust.lock", "trust.lock"]),
            )
        ],

        # --- Cluster E: run_crypto_policy Git SSHSIG & anchor_pubkey (Wave 1 A-B14 / NEW-C1A-M3 / HIGH-1) ---
        _mk(
            "sec-d10-w5-b47-crypto-git-no-alg-no-pk-refused",
            "Draft.10 Phase 3: crypto_policy Git SSHSIG omitting both alg and pubkey/anchor_pubkey fails fast with CRYPTO_KEY_INVALID",
            "crypto_policy",
            {
                "git_object_b64": base64.b64encode(b47_git_rsa_ns.encode("utf-8")).decode("ascii"),
                "git_object_kind": "commit",
            },
            "refuse",
            "CRYPTO_KEY_INVALID",
            rule_ids=["CR-WIRE-007", "CR-PLCY-006"],
        ),
        _mk(
            "sec-d10-w5-b47-crypto-git-denied-non-str-refused",
            "Draft.10 Phase 3: crypto_policy Git SSHSIG with non-string denied_algorithms entry refuses CONFIG_KNOB_UNKNOWN",
            "crypto_policy",
            {
                "git_object_b64": base64.b64encode(b47_git_rsa_ns.encode("utf-8")).decode("ascii"),
                "git_object_kind": "commit",
                "anchor_pubkey": m65_kat["pubkey"],
                "denied_algorithms": [123],
            },
            "refuse",
            "CONFIG_KNOB_UNKNOWN",
            rule_ids=["CR-WIRE-007", "CR-PLCY-001"],
        ),
        _mk(
            "sec-d10-w5-b47-crypto-git-unsupported-rsa-alg-refused",
            "Draft.10 Phase 3: crypto_policy Git SSHSIG with valid git namespace and unsupported ssh-rsa armor refuses CRYPTO_ALG_UNSUPPORTED",
            "crypto_policy",
            {
                "git_object_b64": base64.b64encode(b47_git_rsa_ns.encode("utf-8")).decode("ascii"),
                "git_object_kind": "commit",
                "anchor_pubkey": m65_kat["pubkey"],
            },
            "refuse",
            "CRYPTO_ALG_UNSUPPORTED",
            rule_ids=["CR-WIRE-007"],
        ),
        _mk(
            "sec-d10-w5-b47-crypto-malformed-anchor-pubkey-refused",
            "Draft.10 Phase 3: crypto_policy single-sig digest_hex with malformed anchor_pubkey refuses CRYPTO_KEY_INVALID",
            "crypto_policy",
            {
                "alg": "ml-dsa-65",
                "min_suite": "pqc-only",
                "pubkey": m65_kat["pubkey"],
                "anchor_pubkey": "not-valid-b64!!",
                "sig": m65_kat["sig"],
                "digest_hex": m65_kat["digest_hex"],
            },
            "refuse",
            "CRYPTO_KEY_INVALID",
            rule_ids=["CR-WIRE-007", "CR-PLCY-006"],
        ),

        # --- Cluster F: run_v1_translate (Wave 3) ---
        _mk(
            "sec-d10-w5-b47-v1-skill-shell-runtime-refused",
            "Draft.10 Phase 3: v1_translate agent-skill refuses shell runtime in command spec with MANIFEST_INVALID",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 8,
                    "name": "demo-skill",
                    "description": "Demo",
                    "commands": {
                        "run": {"type": "script", "runtime": "bash", "entry": "scripts/run.sh"},
                    },
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-009"],
        ),
        _mk(
            "sec-d10-w5-b47-v1-skill-cmd-inferred-script-admit",
            "Draft.10 Phase 3: v1_translate agent-skill infers script command type from script/path keys cleanly",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "script-worker-v1"],
                "raw_doc": {
                    "schema_version": 8,
                    "name": "demo-skill",
                    "description": "Demo",
                    "commands": {
                        "run1": {"script": "scripts/a.py", "runtime": "python3"},
                        "run2": {"path": "scripts/b.py", "runtime": "python3"},
                    },
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-009"],
        ),
        _mk(
            "sec-d10-w5-b47-v1-context-member-version-admit",
            "Draft.10 Phase 3: v1_translate agent-context translates requires.mcp inline url and version constraint cleanly",
            "v1_translate",
            {
                "legacy_kind": "agent-context",
                "enabled_modules": ["core", "v1-compat-v1", "mcp-v1"],
                "raw_doc": {
                    "schema_version": 5,
                    "name": "demo-ctx",
                    "version": "1.0.0",
                    "modules": [{"id": "base", "path": "CONTEXT.md"}],
                    "requires": {
                        "mcp": [
                            {"name": "m1", "url": "https://github.com/org/one.git", "directory": "mcp/a", "version": "^1.2.0"},
                        ],
                    },
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-009"],
        ),

        # --- Cluster G: New Wave 1-3 Helpers (semver range tokenizer, git tag prefix, integration env pattern) ---
        *[
            _mk(
                f"sec-d10-w5-b47-semver-range-{slug}-refused",
                f"Draft.10 Phase 3: git_resolve_and_delta refuses invalid range syntax ({slug}) with MANIFEST_INVALID",
                "git_resolve_and_delta",
                {
                    "url": "https://git.example/org/skills.git",
                    "repo_tags": {"v1.0.0": "a" * 40},
                    "constraint": {"range": rng_str},
                },
                "refuse",
                "MANIFEST_INVALID",
                rule_ids=["CR-MNFT-007"],
            )
            for slug, rng_str in (
                ("empty", ""),
                ("or-op", ">=1.0.0 || >=2.0.0"),
                ("hyphen-range", "1.0.0 - 2.0.0"),
                ("ctrl-1f", ">=1.0.0\x1f"),
                ("del-7f", ">=1.0.0\x7f"),
                ("c1-9f", ">=1.0.0\x9f"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-b47-tag-prefix-{slug}-refused",
                f"Draft.10 Phase 3: git_resolve_and_delta refuses malformed tag_prefix ({slug}) with MANIFEST_INVALID",
                "git_resolve_and_delta",
                {
                    "url": "https://git.example/org/skills.git",
                    "repo_tags": {"v1.0.0": "a" * 40},
                    "constraint": {"range": ">=1.0.0"},
                    "tag_prefix": tp_val,
                },
                "refuse",
                "MANIFEST_INVALID",
                rule_ids=["CR-MNFT-007"],
            )
            for slug, tp_val in (
                ("non-str", 123),
                ("double-slash", "pkg//v"),
                ("dot-seg", "pkg/./v"),
            )
        ],
        _mk(
            "sec-d10-w5-b47-env-allowlist-valid-integration-admit",
            "Draft.10 Phase 3: policy_eval compose_knobs admits registered env.integration_allowlist pattern A2A_*",
            "policy_eval",
            {
                "op": "compose_knobs",
                "address": ["env", "integration_allowlist"],
                "higher": ["A2A_*"],
                "lower": ["A2A_*"],
            },
            "admit",
            rule_ids=["CR-PLCY-001"],
        ),
        _mk(
            "sec-d10-w5-b47-env-allowlist-wildcard-deny-overlap-refused",
            "Draft.10 Phase 3: policy_eval compose_knobs refuses env.integration_allowlist wildcard pattern overlapping loader denylist glob with ENV_RESERVED_NAME",
            "policy_eval",
            {
                "op": "compose_knobs",
                "address": ["env", "integration_allowlist"],
                "higher": [],
                "lower": ["LD_*_X"],
            },
            "refuse",
            "ENV_RESERVED_NAME",
            rule_ids=["CR-PLCY-001"],
            positive_control_id="sec-d10-w5-b47-env-allowlist-valid-integration-admit",
        ),
    ]

    # =========================================================================
    # Batch 48 — Phase 3 Final Surgical Mutation Gate Closure (>= 95.5% honest)
    # =========================================================================
    b48_ticket_null = copy.deepcopy(t_valid)
    b48_ticket_null["checkpoint"]["extra_null"] = None

    b48_u128_max = str((1 << 128) - 1)
    b48_u128_over = str(1 << 128)

    cases += [
        # --- 48A: _validate_w3_wire_semantics ---
        _mk(
            "sec-d10-w5-b48-wire-attach-rw-missing-binding-refused",
            "Draft.10 Phase 3: session-host/1 attach read_only=false request without binding refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": "session-host/1",
                    "provider_id": "rex-host",
                    "operation": "attach",
                    "operation_id": "a" * 32,
                    "deadline_ms": 10000,
                    "payload": {
                        "session_id": "ses-0123456789abcdef",
                        "launch_id": "b" * 32,
                        "read_only": False,
                        "fencing_token": 1,
                        "control_capability_token": "2" * 64,
                    },
                },
                "enabled_modules": ["core", "session-host-v1"],
            },
            "refuse",
            "WIRE_MEMBER",
            module="session-host-v1",
            rule_ids=["CR-PROV-001", "CR-WIRE-008"],
            positive_control_id="sec-d8-wire-attach-ro-omits-binding-admit",
        ),
        *[
            _mk(
                f"sec-d10-w5-b48-wire-build-{slug}-refused",
                f"Draft.10 Phase 3: build-driver/1 profile/provider dispatch guard ({slug}) refuses ARTIFACT_POLICY_DENIED",
                "wire_validate",
                {"doc": doc_obj, "enabled_modules": emods},
                "refuse",
                "ARTIFACT_POLICY_DENIED",
                module=mod_name,
                rule_ids=rids,
                positive_control_id=pos_id,
            )
            for slug, doc_obj, emods, mod_name, rids, pos_id in (
                (
                    "go-compiler-only-cgo1",
                    _b47_build_req(
                        provider_id="custom-go",
                        profile="custom-go-profile",
                        go_compiler="gc",
                        build_env={
                            "CGO_ENABLED": "1",
                            "GOENV": "off",
                            "GOFLAGS": "",
                            "GOPROXY": "off",
                            "GOSUMDB": "off",
                            "GOTOOLCHAIN": "local",
                            "GOWORK": "off",
                        },
                    ),
                    ["core", "build-go-v1"],
                    "build-go-v1",
                    ["PR-BLDG-001", "CR-PROV-001"],
                    "sec-d7-wire-build-driver-request-with-build-env-admit",
                ),
                (
                    "rust-profile-only-cgo",
                    _b47_build_req(
                        provider_id="custom-rust",
                        profile="build-rust-v1",
                        build_env={"CGO_ENABLED": "0"},
                    ),
                    ["core", "build-rust-v1"],
                    "build-rust-v1",
                    ["PR-BLDR-001", "CR-PROV-001"],
                    "sec-d10-w5-b47-wire-build-generic-env-admit",
                ),
                (
                    "swiftpm-profile-only-cgo",
                    _b47_build_req(
                        provider_id="custom-swift",
                        profile="build-swiftpm-v1",
                        build_env={"CGO_ENABLED": "0"},
                    ),
                    ["core", "build-swiftpm-v1"],
                    "build-swiftpm-v1",
                    ["PR-BLDS-001", "CR-PROV-001"],
                    "sec-d10-w5-b47-wire-build-swiftpm-env-admit",
                ),
                (
                    "swiftpm-pid-only-cgo",
                    _b47_build_req(
                        provider_id="swiftpm-v1",
                        profile="custom-swift-profile",
                        build_env={"CGO_ENABLED": "0"},
                    ),
                    ["core", "build-swiftpm-v1"],
                    "build-swiftpm-v1",
                    ["PR-BLDS-001", "CR-PROV-001"],
                    "sec-d10-w5-b47-wire-build-swiftpm-env-admit",
                ),
            )
        ],
        _mk(
            "sec-d10-w5-b48-wire-tv-verify-sig-unregistered-rc-refused",
            "Draft.10 Phase 3: trust-verifier/1 verify-signature valid=false with unregistered refusal_code refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "trust-verifier/1",
                    "provider_id": "tv-1",
                    "operation": "verify-signature",
                    "operation_id": "a" * 32,
                    "binding": {"request_digest": d_a},
                    "verdict": "admit",
                    "payload": {
                        "alg": "ml-dsa-65",
                        "key_id": "k1",
                        "valid": False,
                        "refusal_code": "NOT_A_REGISTERED_CODE",
                    },
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-PROV-001", "CR-WIRE-008"],
            positive_control_id="sec-d8-wire-provider-response-echo-request-digest-admit",
        ),
        _mk(
            "sec-d10-w5-b48-wire-tv-verify-artifact-admit-with-refuse-obl-refused",
            "Draft.10 Phase 3: trust-verifier/1 verify-artifact response with verdict=admit, admission=refuse, and obligations refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "response",
                    "role": "trust-verifier/1",
                    "provider_id": "git-verifier",
                    "operation": "verify-artifact",
                    "operation_id": "a" * 32,
                    "binding": {"request_digest": d_a},
                    "verdict": "admit",
                    "payload": {
                        "observation": "present",
                        "admission": "refuse",
                        "obligations": [
                            {
                                "kind": "durable_close",
                                "closure_scope": f"target:{h_a}",
                                "refusal_code": "TRUST_REVOKED_PERMANENT",
                                "reason": "artifact_revoked_for_cause",
                            }
                        ],
                        "anchor_type": "signed-git-registry",
                        "algorithms_used": ["ssh-mldsa44-ed25519"],
                        "witness_key_ids": [],
                        "notary_key_ids": [],
                        "witness_verified": False,
                        "checkpoint_age_seconds": 0,
                    },
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-PROV-001", "CR-WIRE-008"],
            positive_control_id="sec-d5-schema-trust-verifier-signed-git-registry-omits-log-fields-admit",
        ),
        _mk(
            "sec-d10-w5-b48-wire-skillfile-mcp-pkg-invalid-ref-refused",
            "Draft.10 Phase 3: curator-skillfile/2 MCP package server with malformed package_ref refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-skillfile/2",
                    "sources": {},
                    "skills": [],
                    "mcp": [
                        {
                            "name": "m1",
                            "exposure_class": "read_only",
                            "auth": {"mode": "none"},
                            "server": {
                                "kind": "package",
                                "package_ref": "@org/mcp-srv@1.2.3/../bad",
                                "runtime_pin": "binary",
                            },
                        }
                    ],
                },
                "enabled_modules": ["core", "mcp-v1"],
            },
            "refuse",
            "WIRE_MEMBER",
            module="mcp-v1",
            rule_ids=["PR-MCPV-001", "CR-WIRE-008"],
            positive_control_id="sec-d9-w2-wire-skillfile-mcp-pkg-scoped-pinned-admit",
        ),
        _mk(
            "sec-d10-w5-b48-wire-lock-mcp-pkg-invalid-ref-refused",
            "Draft.10 Phase 3: curator-lock/2 MCP package pin with malformed package_ref refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-lock/2",
                    "spec_version": "2.0.0",
                    "scope": "project",
                    "lock_digest": d_a,
                    "protected_commands_pin": {"version": "2.0.0", "digest": d_a},
                    "entries": [
                        {
                            "manifest_mode": "manifest",
                            "resource_id": {
                                "scope": "project",
                                "kind": "mcp",
                                "source_id": "package:" + ("a" * 32),
                                "dir": "",
                                "name": "pkg-mcp",
                            },
                            "mcp_pin": {
                                "server_kind": "package",
                                "package_ref": "@org/mcp-srv@1.2.3/../bad",
                                "runtime_pin": "binary",
                                "exposure_class": "read_only",
                                "auth_mode": "none",
                                "definition_digest": d_a,
                            },
                        }
                    ],
                },
                "enabled_modules": ["core", "mcp-v1"],
            },
            "refuse",
            "WIRE_MEMBER",
            module="mcp-v1",
            rule_ids=["PR-MCPV-001", "CR-WIRE-008"],
            positive_control_id="sec-d7-wire-lock-mcp-endpoint-omits-tree-digest-admit",
        ),
        *[
            _mk(
                f"sec-d10-w5-b48-wire-journal-{slug}-refused",
                f"Draft.10 Phase 3: curator-journal/2 lock_keys guard ({slug}) refuses WIRE_MEMBER",
                "wire_validate",
                {
                    "doc": {
                        "type": "curator-journal/2",
                        "tx_id": "1" * 32,
                        "created_at_unix": 1765000000,
                        "holder": {"boot_id": "b1", "pid": 42, "start_time": "1765000000", "uid": "501"},
                        "operation": "generation_publish",
                        "phase": "preimage_verified",
                        "lock_keys": lks,
                        "steps": [
                            {
                                "op": "publish_dir",
                                "expected_preimage_digest": None,
                                "parent_dir_file_id": {"boot_id": "b1", "file_id": "100", "platform": "linux", "volume_id": "1"},
                                "staging_digest": d_a,
                                "staging_file_id": {"boot_id": "b1", "file_id": "101", "platform": "linux", "volume_id": "1"},
                                "staging_path": "generations/sha256/.curator-stage-" + ("1" * 32) + "-0",
                                "target_path": "generations/sha256/" + h_a,
                            }
                        ],
                    }
                },
                "refuse",
                "WIRE_MEMBER",
                rule_ids=["CR-WIRE-008"],
                positive_control_id="sec-d10-w5-launch-spec-exact-boundaries-admit",
            )
            for slug, lks in (
                ("win-reserved-profile-nul", ["scope-profile-nul.lock"]),
                ("dup-trust-lock", ["trust.lock", "trust.lock"]),
            )
        ],
        _mk(
            "sec-d10-w5-b48-wire-cli-envelope-unregistered-rc-refused",
            "Draft.10 Phase 3: curator-cli-envelope/2 refusal with unregistered refusal_code refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-cli-envelope/2",
                    "spec_version": "2.0.0",
                    "verb": "status",
                    "verdict": "refuse",
                    "exit_code": 2,
                    "refusal_code": "NOT_A_REGISTERED_CODE",
                    "warnings": [],
                    "obligations": [],
                    "data": {},
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d7-cli-data-status-admit",
        ),

        # --- 48B: run_profile_gate + _parse_strict_json ---
        *[
            _mk(
                f"sec-d10-w5-b48-launcher-{slug}-refused",
                f"Draft.10 Phase 3: launcher_render guard ({slug}) refuses {exp_rc}",
                "profile_gate",
                inp_obj,
                "refuse",
                exp_rc,
                module="tool-provisioning-v1",
                rule_ids=["PR-TOOL-001"],
                positive_control_id=pos_id,
            )
            for slug, inp_obj, exp_rc, pos_id in (
                (
                    "gen-wheel-pycache-non-str",
                    {"op": "launcher_render", "kind": "generation_wheel", "platform": "linux", "tool": "mytool", "pythonpycacheprefix": 123},
                    "WIRE_MEMBER",
                    "sec-d7-launcher-generation-wheel-and-entrypoint-golden",
                ),
                (
                    "gen-wheel-pycache-empty",
                    {"op": "launcher_render", "kind": "generation_wheel", "platform": "linux", "tool": "mytool", "pythonpycacheprefix": ""},
                    "WIRE_MEMBER",
                    "sec-d7-launcher-generation-wheel-and-entrypoint-golden",
                ),
                (
                    "gen-wheel-tool-slash",
                    {"op": "launcher_render", "kind": "generation_wheel", "platform": "linux", "tool": "a/b"},
                    "TREE_UNSAFE",
                    "sec-d7-launcher-generation-wheel-and-entrypoint-golden",
                ),
                (
                    "proj-wheel-home-non-str",
                    {"op": "launcher_render", "kind": "project_bin_wheel", "platform": "linux", "tool": "mytool", "project_id": "proj-" + ("a" * 32), "root_hash32": "b" * 32, "manager_home": 123},
                    "WIRE_MEMBER",
                    "sec-d9-w3-launcher-project-bin-wheel-posix-dash-golden",
                ),
                (
                    "proj-wheel-home-empty",
                    {"op": "launcher_render", "kind": "project_bin_wheel", "platform": "linux", "tool": "mytool", "project_id": "proj-" + ("a" * 32), "root_hash32": "b" * 32, "manager_home": ""},
                    "WIRE_MEMBER",
                    "sec-d9-w3-launcher-project-bin-wheel-posix-dash-golden",
                ),
                (
                    "proj-wheel-tool-slash",
                    {"op": "launcher_render", "kind": "project_bin_wheel", "platform": "linux", "tool": "a/b", "project_id": "proj-" + ("a" * 32), "root_hash32": "b" * 32, "manager_home": "/srv/curator"},
                    "TREE_UNSAFE",
                    "sec-d9-w3-launcher-project-bin-wheel-posix-dash-golden",
                ),
                (
                    "win-home-trailing-fwd-slash",
                    {
                        "op": "launcher_render",
                        "kind": "project_bin",
                        "platform": "windows",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "bin/demo.exe",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "C:\\Curator/",
                    },
                    "TREE_UNSAFE",
                    "sec-d7-launcher-project-bin-windows-percent-escape-golden",
                ),
                (
                    "win-home-extended-prefix",
                    {
                        "op": "launcher_render",
                        "kind": "project_bin",
                        "platform": "windows",
                        "alg": "sha256",
                        "hex": h_a,
                        "rel_posix_path": "bin/demo.exe",
                        "project_id": "proj-" + ("a" * 32),
                        "root_hash32": "b" * 32,
                        "manager_home": "\\\\?\\C:\\Curator",
                    },
                    "TREE_UNSAFE",
                    "sec-d7-launcher-project-bin-windows-percent-escape-golden",
                ),
            )
        ],
        _mk(
            "sec-d10-w5-b48-build-go-root-unsafe-file-refused",
            "Draft.10 Phase 3: build_go refuses top-level unsafe_files entry outside any vendored package with ARTIFACT_POLICY_DENIED",
            "profile_gate",
            {
                "op": "build_go",
                "allow_audited_vendor_asm": True,
                "package_target": "./cmd/tool",
                "build_env": {
                    "CGO_ENABLED": "0",
                    "GOENV": "off",
                    "GOFLAGS": "",
                    "GOPROXY": "off",
                    "GOSUMDB": "off",
                    "GOTOOLCHAIN": "local",
                    "GOWORK": "off",
                },
                "scan_files": [
                    {"path": "go.mod", "sha256": "a" * 64, "size": 32},
                    {"path": "main.go", "sha256": "b" * 64, "size": 32},
                ],
                "unsafe_files": ["main.go"],
            },
            "refuse",
            "ARTIFACT_POLICY_DENIED",
            module="build-go-v1",
            rule_ids=["PR-BLDG-001"],
        ),
        _mk(
            "sec-d10-w5-b48-script-worker-win-abs-path-admit",
            "Draft.10 Phase 3: script_worker admits canonical Windows absolute script_path with mandatory isolated flags",
            "profile_gate",
            {
                "op": "script_worker",
                "script_path": "C:\\Curator\\scripts\\run.py",
                "python_flags": ["-E", "-s", "-B", "-P", "-Xutf8", "-Xpycache_prefix=/var/curator/cache", "--"],
                "site_packages_user_writable": False,
                "script_in_sealed_store": True,
            },
            "admit",
            module="script-worker-v1",
            rule_ids=["PR-SCRP-001"],
        ),
        *[
            _mk(
                f"sec-d10-w5-b48-script-worker-{slug}-refused",
                f"Draft.10 Phase 3: script_worker script_path guard ({slug}) refuses TREE_UNSAFE",
                "profile_gate",
                {
                    "op": "script_worker",
                    "script_path": sp_val,
                    "python_flags": ["-E", "-s", "-B", "-P", "-Xutf8", "-Xpycache_prefix=/var/curator/cache", "--"],
                    "site_packages_user_writable": False,
                    "script_in_sealed_store": True,
                },
                "refuse",
                "TREE_UNSAFE",
                module="script-worker-v1",
                rule_ids=["PR-SCRP-001"],
                positive_control_id="sec-d10-w5-b48-script-worker-win-abs-path-admit",
            )
            for slug, sp_val in (
                ("root-slash-only", "/"),
                ("win-dotdot", "C:\\Curator\\..\\run.py"),
                ("ctrl-0x01", "/opt/curator/run\x01.py"),
            )
        ],

        # --- 48C: run_cli_contract_gate (claims_check) ---
        _mk(
            "sec-d10-w5-b48-claims-derive-invalid-kind-refused",
            "Draft.10 Phase 3: claims_check derive_key refuses unknown key_kind with WIRE_MEMBER",
            "cli_contract_gate",
            {"op": "claims_check", "action": "derive_key", "key_kind": "bogus"},
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-b48-claims-conflict-created-boot-mismatch-refused",
            "Draft.10 Phase 3: claims_check check_conflict refuses parent_dir_file_id vs created_root_file_id boot_id mismatch with WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "check_conflict",
                "existing_claims": [],
                "incoming": {
                    "key_kind": "parent_leaf",
                    "mode": "exclusive",
                    "parent_dir_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "100", "boot_id": "b1"},
                    "leaf_hex": "0123456789abcdef",
                    "created_root_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "200", "boot_id": "b2"},
                },
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-b48-claims-conflict-created-key-u128-max-admit",
            "Draft.10 Phase 3: claims_check check_conflict admits created_root_key with exact Uint128 max (2^128 - 1)",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "check_conflict",
                "existing_claims": [],
                "incoming": {
                    "key_kind": "parent_leaf",
                    "mode": "exclusive",
                    "parent_dir_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "100", "boot_id": "b1"},
                    "leaf_hex": "0123456789abcdef",
                    "created_root_key": f"file_id:linux:2049:{b48_u128_max}",
                },
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-b48-claims-conflict-created-key-u128-over-refused",
            "Draft.10 Phase 3: claims_check check_conflict refuses created_root_key at 2^128 with WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "check_conflict",
                "existing_claims": [],
                "incoming": {
                    "key_kind": "parent_leaf",
                    "mode": "exclusive",
                    "parent_dir_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "100", "boot_id": "b1"},
                    "leaf_hex": "0123456789abcdef",
                    "created_root_key": f"file_id:linux:2049:{b48_u128_over}",
                },
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-b48-claims-conflict-created-key-u128-max-admit",
        ),
        _mk(
            "sec-d10-w5-b48-claims-conflict-omitted-lease-ids-admit",
            "Draft.10 Phase 3: claims_check check_conflict admits shared claims omitting lease_id without emitting sorted_lease_ids",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "check_conflict",
                "existing_claims": [
                    {"key_kind": "file_id", "mode": "shared", "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "881234", "boot_id": "b1"}},
                ],
                "incoming": {
                    "key_kind": "file_id",
                    "mode": "shared",
                    "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "881234", "boot_id": "b1"},
                },
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-b48-claims-conflict-invalid-incoming-refused",
            "Draft.10 Phase 3: claims_check check_conflict refuses invalid incoming key_kind with WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "check_conflict",
                "existing_claims": [],
                "incoming": {"key_kind": "bogus", "mode": "shared"},
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-b48-claims-conflict-omitted-lease-ids-admit",
        ),
        _mk(
            "sec-d10-w5-b48-claims-conflict-invalid-existing-refused",
            "Draft.10 Phase 3: claims_check check_conflict refuses invalid existing_claims entry with WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "check_conflict",
                "existing_claims": [{"key_kind": "bogus", "mode": "shared"}],
                "incoming": {
                    "key_kind": "file_id",
                    "mode": "shared",
                    "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "881234", "boot_id": "b1"},
                },
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-b48-claims-conflict-omitted-lease-ids-admit",
        ),
        _mk(
            "sec-d10-w5-b48-claims-conflict-existing-pairwise-shared-vs-excl-refused",
            "Draft.10 Phase 3: claims_check check_conflict refuses existing parent_leaf(exclusive) + file_id(shared) created-root collision with WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "check_conflict",
                "existing_claims": [
                    {
                        "key_kind": "parent_leaf",
                        "mode": "exclusive",
                        "parent_dir_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "100", "boot_id": "b1"},
                        "leaf_hex": "0123456789abcdef",
                        "created_root_key": "file_id:linux:2049:881234",
                    },
                    {
                        "key_kind": "file_id",
                        "mode": "shared",
                        "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "881234", "boot_id": "b1"},
                    },
                ],
                "incoming": {
                    "key_kind": "file_id",
                    "mode": "shared",
                    "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "999999", "boot_id": "b1"},
                },
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-b48-claims-conflict-omitted-lease-ids-admit",
        ),
        _mk(
            "sec-d10-w5-b48-claims-rekey-u128-max-admit",
            "Draft.10 Phase 3: claims_check rekey_parent_leaf admits parent_leaf_key at exact Uint128 max (2^128 - 1)",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "rekey_parent_leaf",
                "lease_id": "lease-1",
                "fencing_token": 1,
                "two_way_git_link_valid": True,
                "common_git_dir_file_id_matches": True,
                "parent_leaf_key": f"parent_leaf:linux:2049:{b48_u128_max}:0123456789abcdef",
                "parent_dir_file_id": {"platform": "linux", "volume_id": "2049", "file_id": b48_u128_max, "boot_id": "b1"},
                "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "200", "boot_id": "b1"},
                "existing_claims": [
                    {
                        "key_kind": "parent_leaf",
                        "mode": "exclusive",
                        "lease_id": "lease-1",
                        "fencing_token": 1,
                        "parent_dir_file_id": {"platform": "linux", "volume_id": "2049", "file_id": b48_u128_max, "boot_id": "b1"},
                        "leaf_hex": "0123456789abcdef",
                    }
                ],
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-b48-claims-rekey-u128-over-refused",
            "Draft.10 Phase 3: claims_check rekey_parent_leaf refuses parent_leaf_key at 2^128 with WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "rekey_parent_leaf",
                "lease_id": "lease-1",
                "parent_leaf_key": f"parent_leaf:linux:2049:{b48_u128_over}:0123456789abcdef",
                "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "200", "boot_id": "b1"},
                "existing_claims": [],
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-b48-claims-rekey-u128-max-admit",
        ),
        _mk(
            "sec-d10-w5-b48-claims-rekey-invalid-existing-refused",
            "Draft.10 Phase 3: claims_check rekey_parent_leaf refuses invalid existing_claims entry with WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "rekey_parent_leaf",
                "lease_id": "lease-1",
                "parent_leaf_key": "parent_leaf:linux:2049:100:0123456789abcdef",
                "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "200", "boot_id": "b1"},
                "existing_claims": [{"key_kind": "bogus", "mode": "exclusive"}],
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-b48-claims-rekey-u128-max-admit",
        ),
        _mk(
            "sec-d10-w5-b48-claims-rekey-existing-pairwise-shared-vs-excl-refused",
            "Draft.10 Phase 3: claims_check rekey_parent_leaf refuses existing parent_leaf(exclusive) + file_id(shared) created-root collision with WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "rekey_parent_leaf",
                "lease_id": "lease-1",
                "parent_leaf_key": "parent_leaf:linux:2049:100:0123456789abcdef",
                "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "200", "boot_id": "b1"},
                "existing_claims": [
                    {
                        "key_kind": "parent_leaf",
                        "mode": "exclusive",
                        "lease_id": "lease-1",
                        "parent_dir_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "100", "boot_id": "b1"},
                        "leaf_hex": "0123456789abcdef",
                        "created_root_key": "file_id:linux:2049:881234",
                    },
                    {
                        "key_kind": "file_id",
                        "mode": "shared",
                        "lease_id": "lease-2",
                        "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "881234", "boot_id": "b1"},
                    },
                ],
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-b48-claims-rekey-u128-max-admit",
        ),

        # --- 48D: run_trust_proof_gate ---
        _mk(
            "sec-d10-w5-b48-merkle-inclusion-zero-tree-size-refused",
            "Draft.10 Phase 3: merkle_inclusion refuses tree_size=0 with TICKET_PROOF_INVALID",
            "trust_proof_gate",
            {
                "op": "merkle_inclusion",
                "leaf_index": 0,
                "tree_size": 0,
                "leaf_payload_hex": "6162",
                "expected_root": "0" * 64,
                "audit_path": [],
            },
            "refuse",
            "TICKET_PROOF_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        _mk(
            "sec-d10-w5-b48-smt256-local-tombstones-null-admit",
            "Draft.10 Phase 3: smt256_verify admits explicit local_tombstones=null on empty absent proof",
            "trust_proof_gate",
            {
                "op": "smt256_verify",
                "denial_key": "target:" + ("a" * 64) + "|*",
                "state": "absent",
                "bitmap_hex": "00" * 32,
                "siblings": [],
                "expected_denials_root": "eb70f696a4410a79b11b5d39d4ed57f16bf79a5dda3a630a98afcfc3caccdd16",
                "local_tombstones": None,
            },
            "admit",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001"],
        ),
        *[
            _mk(
                f"sec-d10-w5-b48-gatekeeper-sigset-policy-{slug}-refused",
                f"Draft.10 Phase 3: gatekeeper_eval notary signature_set.policy guard ({slug}) refuses CRYPTO_KEY_INVALID",
                "trust_proof_gate",
                {
                    "op": "gatekeeper_eval",
                    "quorum": 1,
                    "trust_anchors": [{"key_id": "n1", "policy_sha256": pol_1_sha, "roles": ["notary"]}],
                    "notary_verdicts": [
                        {
                            "key_id": "n1",
                            "verdict": "pass",
                            "signature_set": {"policy": pol_obj, "sigs": [{"i": 0, "sig": m65_kat["sig"]}]},
                        }
                    ],
                },
                "refuse",
                "CRYPTO_KEY_INVALID",
                module="registry-service-v1",
                rule_ids=["PR-REGS-001", "CR-PLCY-006"],
            )
            for slug, pol_obj in (
                ("non-str-alg", {"alg": 123, "m": 1, "pks": [m65_kat["pubkey"]]}),
                ("zero-m", {"alg": "ml-dsa-65", "m": 0, "pks": [m65_kat["pubkey"]]}),
                ("m-gt-pks", {"alg": "ml-dsa-65", "m": 2, "pks": [m65_kat["pubkey"]]}),
            )
        ],
        _mk(
            "sec-d10-w5-b48-ticket-null-in-signed-checkpoint-refused",
            "Draft.10 Phase 3: verify_trust_ticket refuses JSON null inside signed checkpoint node with WIRE_MEMBER",
            "trust_proof_gate",
            {
                "op": "verify_trust_ticket",
                "ticket": b48_ticket_null,
                "trust_anchors": tt_anchors,
                "now_utc": tt_now,
            },
            "refuse",
            "WIRE_MEMBER",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001", "CR-WIRE-008"],
        ),

        # --- 48E: run_v1_translate ---
        _mk(
            "sec-d10-w5-b48-v1-skillfile-self-with-url-refused",
            "Draft.10 Phase 3: v1_translate skillfile v1 refuses source='self' combined with inline url with WIRE_MEMBER",
            "v1_translate",
            {
                "legacy_kind": "skillfile",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 1,
                    "skills": [
                        {"name": "s1", "source": "self", "url": "https://github.com/org/repo.git", "dir": "skills/s1"},
                    ],
                },
            },
            "refuse",
            "WIRE_MEMBER",
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-009"],
        ),
        _mk(
            "sec-d10-w5-b48-v1-context-mcp-inline-src-collision-refused",
            "Draft.10 Phase 3: v1_translate agent-context refuses requires.mcp inline source 8-hex hash collision with SCOPE_SOURCE_INVALID",
            "v1_translate",
            {
                "legacy_kind": "agent-context",
                "enabled_modules": ["core", "v1-compat-v1", "mcp-v1"],
                "raw_doc": {
                    "schema_version": 5,
                    "name": "demo-ctx",
                    "version": "1.0.0",
                    "modules": [{"id": "base", "path": "CONTEXT.md"}],
                    "requires": {
                        "mcp": [
                            {"name": "m1", "url": "https://github.com/org/r75677.git", "directory": "mcp/a", "version": "^1.2.0"},
                            {"name": "m2", "url": "https://github.com/org/r86437.git", "directory": "mcp/b", "version": "^1.2.0"},
                        ],
                    },
                },
            },
            "refuse",
            "SCOPE_SOURCE_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-009"],
            positive_control_id="sec-d10-w5-b47-v1-context-member-version-admit",
        ),
        _mk(
            "sec-d10-w5-b48-v1-skill-non-shell-runtime-python3-admit",
            "Draft.10 Phase 3: v1_translate agent-skill admits explicit script command with non-shell python3 runtime",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "script-worker-v1"],
                "raw_doc": {
                    "schema_version": 8,
                    "name": "demo-skill",
                    "description": "Demo",
                    "commands": {
                        "run": {"type": "script", "runtime": "python3", "entry": "scripts/run.py"},
                    },
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-009"],
        ),

        # --- 48F: _validate_threshold_policy_pks, _tokenize_semver_range ---
        *[
            _mk(
                f"sec-d10-w5-b48-crypto-sigset-pks-{slug}-refused",
                f"Draft.10 Phase 3: crypto_policy signature_set.policy.pks guard ({slug}) refuses CRYPTO_KEY_INVALID",
                "crypto_policy",
                {
                    "signature_set": {
                        "policy": {"alg": "ml-dsa-65", "m": 1, "pks": pks_val},
                        "sigs": [{"i": 0, "sig": m65_kat["sig"]}],
                    },
                    "digest_hex": m65_kat["digest_hex"],
                },
                "refuse",
                "CRYPTO_KEY_INVALID",
                rule_ids=["CR-PLCY-006"],
            )
            for slug, pks_val in (
                ("non-list", "not-a-list"),
                ("empty-list", []),
                ("empty-str-item", [""]),
            )
        ],
        _mk(
            "sec-d10-w5-b48-semver-range-non-space-ctrl-0x01-refused",
            "Draft.10 Phase 3: git_resolve_and_delta refuses non-whitespace C0 control 0x01 inside semver range with MANIFEST_INVALID",
            "git_resolve_and_delta",
            {
                "url": "https://git.example/org/skills.git",
                "repo_tags": {"v1.0.0": "a" * 40},
                "constraint": {"range": ">=1.0.0 \x01<=2.0.0"},
            },
            "refuse",
            "MANIFEST_INVALID",
            rule_ids=["CR-MNFT-007"],
        ),
    ]

    # =========================================================================
    # Batch 49 — Phase 3 Cross-95.5% Surgical Vector Closure (~24 kills)
    # =========================================================================
    cases += [
        # --- 49A: _go_path_match_segment + _go_embed_seg_matches_dotgit ---
        *[
            _mk(
                f"sec-d10-w5-b49-build-go-embed-{slug}-refused",
                f"Draft.10 Phase 3: build_go go_embeds bracket/dotgit guard ({slug}) refuses SCOPE_SOURCE_INVALID",
                "profile_gate",
                {
                    "op": "build_go",
                    "package_target": "./cmd/tool",
                    "build_env": {
                        "CGO_ENABLED": "0",
                        "GOENV": "off",
                        "GOFLAGS": "",
                        "GOPROXY": "off",
                        "GOSUMDB": "off",
                        "GOTOOLCHAIN": "local",
                        "GOWORK": "off",
                    },
                    "go_embeds": [emb_pat],
                    "scan_files": [
                        {"path": "go.mod", "sha256": "a" * 64, "size": 32},
                        {"path": "main.go", "sha256": "b" * 64, "size": 32},
                    ],
                },
                "refuse",
                "SCOPE_SOURCE_INVALID",
                module="build-go-v1",
                rule_ids=["PR-BLDG-001"],
            )
            for slug, emb_pat in (
                ("empty-close-bracket", "[]a]"),
                ("unterminated-range-hi", "[a-z"),
                ("unterminated-class-lit", "[a"),
                ("dotless-i-dotgit", ".g\u0131t"),
            )
        ],

        # --- 49B: _validate_semantic_schema_nodes (ArtifactIdentity) + _is_valid_artifact_identity ---
        _mk(
            "sec-d10-w5-b49-artifact-target-fsverity-bool-version-refused",
            "Draft.10 Phase 3: artifact_target_id refuses fsverity-sha256 fixed_params version=true (bool vs int 1) with WIRE_MEMBER",
            "artifact_target_id",
            {
                "artifact_identity": {
                    "scheme": "fsverity-sha256",
                    "digest": h_a,
                    "params": {"version": True, "hash_alg": "sha256", "block_size": 4096, "salt_hex": ""},
                }
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-b49-wire-lock-artifact-identity-bad-digest-refused",
            "Draft.10 Phase 3: curator-lock/2 entry with ArtifactIdentity failing scheme digest_pattern refuses WIRE_MEMBER",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-lock/2",
                    "spec_version": "2.0.0",
                    "scope": "project",
                    "lock_digest": d_a,
                    "protected_commands_pin": {"version": "2.0.0", "digest": d_a},
                    "entries": [
                        {
                            "manifest_mode": "manifest",
                            "resource_id": {
                                "scope": "project",
                                "kind": "mcp",
                                "source_id": "endpoint:" + ("a" * 32),
                                "dir": "",
                                "name": "docs-mcp",
                            },
                            "artifact_identity": {
                                "scheme": "sha384",
                                "digest": h_a,
                            },
                            "mcp_pin": {
                                "server_kind": "endpoint",
                                "endpoint_url": "https://api.example/mcp",
                                "exposure_class": "read_only",
                                "auth_mode": "none",
                                "definition_digest": d_a,
                            },
                        }
                    ],
                },
                "enabled_modules": ["core", "mcp-v1"],
            },
            "refuse",
            "WIRE_MEMBER",
            module="mcp-v1",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d7-wire-lock-mcp-endpoint-omits-tree-digest-admit",
        ),

        # --- 49C: _u151_decomp_cp Hangul SBASE boundary + _es6_format_float 1e20 (n == 21) ---
        _mk(
            "sec-d10-w5-b49-dir-tree-hangul-sbase-non-nfc-refused",
            "Draft.10 Phase 3: dir_tree_digest refuses Hangul U+AC00 (SBASE) + trailing jongseong U+11A8 non-NFC path with TREE_UNSAFE",
            "dir_tree_digest",
            {
                "entries": [
                    {"kind": "file", "path": "\uac00\u11a8.txt", "content": "a"},
                ]
            },
            "refuse",
            "TREE_UNSAFE",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-b49-toml-ast-es6-float-1e20-exact-21-digits-admit",
            "Draft.10 Phase 3: digest_compute entry_value admits ES6 float 1e20 formatted as exact 21-digit decimal string",
            "digest_compute",
            {
                "kind": "entry_value",
                "syntax": "toml",
                "toml_ast": {"toml_type": "float", "value": "100000000000000000000"},
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),

        # --- 49D: _matches_comparator prerelease opt-in + _parse_strict_semver max len ---
        _mk(
            "sec-d10-w5-b49-git-semver-prerelease-same-tuple-admit",
            "Draft.10 Phase 3: git_resolve_and_delta admits prerelease tag sharing comparator major.minor.patch tuple",
            "git_resolve_and_delta",
            {
                "url": "https://git.example/org/skills.git",
                "repo_tags": {"v1.2.3-alpha.1": "a" * 40},
                "constraint": {"range": ">=1.2.3-alpha.0"},
            },
            "admit",
            rule_ids=["CR-MNFT-007"],
        ),
        _mk(
            "sec-d10-w5-b49-git-semver-prerelease-diff-tuple-refused",
            "Draft.10 Phase 3: git_resolve_and_delta refuses prerelease tag on higher major.minor.patch tuple than prerelease comparator with SCOPE_RESOLUTION_CONFLICT",
            "git_resolve_and_delta",
            {
                "url": "https://git.example/org/skills.git",
                "repo_tags": {"v1.2.4-alpha.1": "a" * 40},
                "constraint": {"range": ">=1.2.3-alpha.0"},
            },
            "refuse",
            "SCOPE_RESOLUTION_CONFLICT",
            rule_ids=["CR-MNFT-007"],
            positive_control_id="sec-d10-w5-b49-git-semver-prerelease-same-tuple-admit",
        ),
        _mk(
            "sec-d10-w5-b49-git-semver-range-over-max-len-refused",
            "Draft.10 Phase 3: git_resolve_and_delta refuses comparator semver exceeding SEMVER_MAX_LEN with MANIFEST_INVALID",
            "git_resolve_and_delta",
            {
                "url": "https://git.example/org/skills.git",
                "repo_tags": {"v1.0.0": "a" * 40},
                "constraint": {"range": ">=1.0.0-" + ("a" * 260)},
            },
            "refuse",
            "MANIFEST_INVALID",
            rule_ids=["CR-MNFT-007"],
            positive_control_id="sec-d10-w5-b49-git-semver-prerelease-same-tuple-admit",
        ),

        # --- 49E: _validate_ascii_a_label_host + _validate_ascii_host_and_port + run_no_proxy_match ---
        *[
            _mk(
                f"sec-d10-w5-b49-repo-host-{slug}-refused",
                f"Draft.10 Phase 3: repo_cache_key host/port guard ({slug}) refuses SCOPE_SOURCE_INVALID",
                "repo_cache_key",
                {"endpoint": ep_u},
                "refuse",
                "SCOPE_SOURCE_INVALID",
                rule_ids=["CR-MNFT-009"],
            )
            for slug, ep_u in (
                ("hex-and-dec-labels", "https://0x7f.1/org/repo.git"),
                ("punycode-pure-ascii", "https://xn--abc-/org/repo.git"),
                ("leading-hyphen-host", "https://-bad.example/org/repo.git"),
                ("stray-rbracket-host", "https://bad].example/org/repo.git"),
                ("empty-host-with-port", "https://:443/org/repo.git"),
            )
        ],
        *[
            _mk(
                f"sec-d10-w5-b49-no-proxy-{slug}-refused",
                f"Draft.10 Phase 3: no_proxy_match syntax guard ({slug}) refuses CONFIG_KNOB_UNKNOWN",
                "no_proxy_match",
                {"no_proxy": np_val, "target_host": "example.com", "target_port": 443},
                "refuse",
                "CONFIG_KNOB_UNKNOWN",
                rule_ids=["CR-PLCY-001"],
                positive_control_id="sec-d6-no-proxy-exact-apex-match-admit",
            )
            for slug, np_val in (
                ("wildcard-star", "a*b.example"),
                ("double-leading-dot", "..example.com"),
            )
        ],

        # --- 49F: run_home_launch_gate (MAX_UINT53) + run_v1_translate (skill_command) ---
        _mk(
            "sec-d10-w5-b49-lease-exec-consumed-max-uint53-admit",
            "Draft.10 Phase 3: home_launch_gate lease_and_exec admits consumed_entries with issued_at_unix at exact MAX_UINT53",
            "home_launch_gate",
            {
                "op": "lease_and_exec",
                "consumed_capacity": 4,
                "pruned_before_unix": 0,
                "consumed_entries": [
                    {"launch_id": "a" * 32, "issued_at_unix": cv.MAX_UINT53},
                ],
                "launch_id": "b" * 32,
                "fencing_token": 2,
                "issued_at_unix": 1765000108,
                "expires_at_unix": 1765000300,
                "now_utc": 1765000110,
            },
            "admit",
            rule_ids=["CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-b49-v1-skill-command-omits-skill-key-admit",
            "Draft.10 Phase 3: v1_translate agent-skill admits type='skill' command entry omitting optional skill field with V1_TRANSLATION_IGNORED_FIELD",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 8,
                    "name": "demo-skill",
                    "description": "Demo",
                    "commands": {
                        "delegate": {"type": "skill", "command": "delegate", "required": False},
                    },
                },
            },
            "admit",
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-009"],
        ),
        _mk(
            "sec-d10-w5-b49-v1-skill-command-empty-skill-refused",
            "Draft.10 Phase 3: v1_translate agent-skill refuses type='skill' command entry with empty skill string as MANIFEST_INVALID",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1"],
                "raw_doc": {
                    "schema_version": 8,
                    "name": "demo-skill",
                    "description": "Demo",
                    "commands": {
                        "delegate": {"type": "skill", "command": "delegate", "skill": ""},
                    },
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-009"],
            positive_control_id="sec-d10-w5-b49-v1-skill-command-omits-skill-key-admit",
        ),
    ]

    # =========================================================================
    # Batch 50 — Phase 3 Proven Mutant Kills (>= 95.5% honest vector kill rate)
    # =========================================================================
    b50_p256 = "@" + ("a" * 60) + "/" + ("b" * 66) + "@" + ("c" * 127)
    assert len(b50_p256) == 256
    b50_pol_m0 = {"alg": "ml-dsa-65", "m": 0, "pks": [m65_kat["pubkey"]]}
    b50_pol_m0_sha = hashlib.sha256(cv.jcs_encode(b50_pol_m0).encode("utf-8")).hexdigest()
    b50_pol_mt = {"alg": "ml-dsa-65", "m": True, "pks": [m65_kat["pubkey"]]}
    b50_pol_mt_sha = hashlib.sha256(cv.jcs_encode(b50_pol_mt).encode("utf-8")).hexdigest()

    cases += [
        _mk(
            "sec-d10-w5-b50-wire-build-env-bidi-u202e-refused",
            "Draft.10 Phase 3: build-driver/1 request carrying Bidi override U+202E in build_env refuses ARTIFACT_POLICY_DENIED",
            "wire_validate",
            {
                "doc": _b47_build_req(
                    provider_id="custom-builder",
                    profile="custom-build-v1",
                    build_env={"TMPDIR": "/var/curator/tmp\u202e"},
                ),
                "enabled_modules": ["core"],
            },
            "refuse",
            "ARTIFACT_POLICY_DENIED",
            rule_ids=["CR-PROV-001"],
            positive_control_id="sec-d10-w5-b47-wire-build-generic-env-admit",
        ),
        _mk(
            "sec-d10-w5-b50-wire-skillfile-mcp-pkg-exact-256-admit",
            "Draft.10 Phase 3: curator-skillfile/2 MCP package server admits valid package_ref at exact 256-character boundary",
            "wire_validate",
            {
                "doc": {
                    "type": "curator-skillfile/2",
                    "sources": {},
                    "skills": [],
                    "mcp": [
                        {
                            "name": "m1",
                            "exposure_class": "read_only",
                            "auth": {"mode": "none"},
                            "server": {
                                "kind": "package",
                                "package_ref": b50_p256,
                                "runtime_pin": "binary",
                            },
                        }
                    ],
                },
                "enabled_modules": ["core", "mcp-v1"],
            },
            "admit",
            module="mcp-v1",
            rule_ids=["PR-MCPV-001", "CR-WIRE-008"],
        ),
        _mk(
            "sec-d10-w5-b50-crypto-git-alg-missing-anchor-pubkey-refused",
            "Draft.10 Phase 3: crypto_policy Git SSHSIG with explicit alg and omitted anchor_pubkey refuses CRYPTO_KEY_INVALID",
            "crypto_policy",
            {
                "git_object_b64": "YWJj",
                "git_object_kind": "commit",
                "alg": "ssh-mldsa44-ed25519",
            },
            "refuse",
            "CRYPTO_KEY_INVALID",
            rule_ids=["CR-WIRE-007", "CR-PLCY-006"],
        ),
        _mk(
            "sec-d10-w5-b50-launcher-win-gen-wheel-pycache-empty-refused",
            "Draft.10 Phase 3: Windows generation_wheel launcher_render refuses empty pythonpycacheprefix with WIRE_MEMBER",
            "profile_gate",
            {
                "op": "launcher_render",
                "kind": "generation_wheel",
                "platform": "windows",
                "tool": "mytool",
                "pythonpycacheprefix": "",
            },
            "refuse",
            "WIRE_MEMBER",
            module="tool-provisioning-v1",
            rule_ids=["PR-TOOL-001"],
            positive_control_id="sec-d7-launcher-generation-wheel-and-entrypoint-golden",
        ),
        _mk(
            "sec-d10-w5-b50-claims-conflict-existing-file-before-parent-refused",
            "Draft.10 Phase 3: claims_check check_conflict refuses existing file_id(shared) followed by parent_leaf(exclusive) created-root collision with WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "check_conflict",
                "existing_claims": [
                    {
                        "key_kind": "file_id",
                        "mode": "shared",
                        "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "881234", "boot_id": "b1"},
                    },
                    {
                        "key_kind": "parent_leaf",
                        "mode": "exclusive",
                        "parent_dir_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "100", "boot_id": "b1"},
                        "leaf_hex": "0123456789abcdef",
                        "created_root_key": "file_id:linux:2049:881234",
                    },
                ],
                "incoming": {
                    "key_kind": "file_id",
                    "mode": "shared",
                    "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "999999", "boot_id": "b1"},
                },
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-b48-claims-conflict-omitted-lease-ids-admit",
        ),
        _mk(
            "sec-d10-w5-b50-claims-rekey-existing-file-before-parent-refused",
            "Draft.10 Phase 3: claims_check rekey_parent_leaf refuses existing file_id(shared) followed by parent_leaf(exclusive) created-root collision with WIRE_MEMBER",
            "cli_contract_gate",
            {
                "op": "claims_check",
                "action": "rekey_parent_leaf",
                "lease_id": "lease-1",
                "parent_leaf_key": "parent_leaf:linux:2049:100:0123456789abcdef",
                "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "200", "boot_id": "b1"},
                "existing_claims": [
                    {
                        "key_kind": "file_id",
                        "mode": "shared",
                        "lease_id": "lease-2",
                        "workspace_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "881234", "boot_id": "b1"},
                    },
                    {
                        "key_kind": "parent_leaf",
                        "mode": "exclusive",
                        "lease_id": "lease-1",
                        "parent_dir_file_id": {"platform": "linux", "volume_id": "2049", "file_id": "100", "boot_id": "b1"},
                        "leaf_hex": "0123456789abcdef",
                        "created_root_key": "file_id:linux:2049:881234",
                    },
                ],
            },
            "refuse",
            "WIRE_MEMBER",
            rule_ids=["CR-WIRE-008"],
            positive_control_id="sec-d10-w5-b48-claims-rekey-u128-max-admit",
        ),
        _mk(
            "sec-d10-w5-b50-v1-skill-unsupported-ruby-runtime-refused",
            "Draft.10 Phase 3: v1_translate agent-skill refuses non-shell unsupported interpreter runtime 'ruby' with MANIFEST_INVALID (v1_script_interpreter_unsupported)",
            "v1_translate",
            {
                "legacy_kind": "agent-skill",
                "enabled_modules": ["core", "v1-compat-v1", "script-worker-v1"],
                "raw_doc": {
                    "schema_version": 8,
                    "name": "demo-skill",
                    "description": "Demo",
                    "commands": {
                        "run": {"type": "script", "entry": "scripts/a.py", "runtime": "ruby"},
                    },
                },
            },
            "refuse",
            "MANIFEST_INVALID",
            module="v1-compat-v1",
            rule_ids=["CR-MNFT-009"],
            positive_control_id="sec-d10-w5-b48-v1-skill-non-shell-runtime-python3-admit",
        ),
        _mk(
            "sec-d10-w5-b50-crypto-sigset-pks-dict-entry-refused",
            "Draft.10 Phase 3: crypto_policy refuses ThresholdPolicy.pks entry containing non-empty object with CRYPTO_KEY_INVALID",
            "crypto_policy",
            {
                "signature_set": {
                    "policy": {"alg": "ml-dsa-65", "m": 1, "pks": [{"a": 1}]},
                    "sigs": [{"i": 0, "sig": m65_kat["sig"]}],
                },
                "digest_hex": m65_kat["digest_hex"],
            },
            "refuse",
            "CRYPTO_KEY_INVALID",
            rule_ids=["CR-PLCY-006"],
        ),
        _mk(
            "sec-d10-w5-b50-git-semver-u64-overflow-major-tag-refused",
            "Draft.10 Phase 3: git_resolve_and_delta ignores tag with uint64-overflow major component (2^64.0.0) and refuses SCOPE_RESOLUTION_CONFLICT",
            "git_resolve_and_delta",
            {
                "url": "https://git.example/org/skills.git",
                "repo_tags": {"v18446744073709551616.0.0": "a" * 40},
                "constraint": {"range": ">=1.0.0"},
            },
            "refuse",
            "SCOPE_RESOLUTION_CONFLICT",
            rule_ids=["CR-MNFT-007"],
        ),
        _mk(
            "sec-d10-w5-b50-gatekeeper-sigset-pks-int-refused",
            "Draft.10 Phase 3: gatekeeper_eval refuses ThresholdPolicy.pks non-list integer with CRYPTO_KEY_INVALID",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 1,
                "trust_anchors": [{"key_id": "n1", "policy_sha256": "a" * 64, "roles": ["notary"]}],
                "notary_verdicts": [
                    {
                        "key_id": "n1",
                        "verdict": "pass",
                        "signature_set": {
                            "policy": {"alg": "ml-dsa-65", "m": 1, "pks": 123},
                            "sigs": [{"i": 0, "sig": m65_kat["sig"]}],
                        },
                    }
                ],
            },
            "refuse",
            "CRYPTO_KEY_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001", "CR-PLCY-006"],
        ),
        _mk(
            "sec-d10-w5-b50-gatekeeper-sigset-zero-m-matched-pin-refused",
            "Draft.10 Phase 3: gatekeeper_eval refuses ThresholdPolicy with m=0 even when policy_sha256 matches pin as CRYPTO_KEY_INVALID",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 1,
                "trust_anchors": [{"key_id": "n1", "policy_sha256": b50_pol_m0_sha, "roles": ["notary"]}],
                "notary_verdicts": [
                    {
                        "key_id": "n1",
                        "verdict": "pass",
                        "signature_set": {"policy": b50_pol_m0, "sigs": []},
                    }
                ],
            },
            "refuse",
            "CRYPTO_KEY_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001", "CR-PLCY-006"],
        ),
        _mk(
            "sec-d10-w5-b50-gatekeeper-sigset-bool-m-matched-pin-refused",
            "Draft.10 Phase 3: gatekeeper_eval refuses ThresholdPolicy with boolean m=true even when policy_sha256 matches pin as CRYPTO_KEY_INVALID",
            "trust_proof_gate",
            {
                "op": "gatekeeper_eval",
                "quorum": 1,
                "trust_anchors": [{"key_id": "n1", "policy_sha256": b50_pol_mt_sha, "roles": ["notary"]}],
                "notary_verdicts": [
                    {
                        "key_id": "n1",
                        "verdict": "pass",
                        "signature_set": {"policy": b50_pol_mt, "sigs": [{"i": 0, "sig": m65_kat["sig"]}]},
                    }
                ],
            },
            "refuse",
            "CRYPTO_KEY_INVALID",
            module="registry-service-v1",
            rule_ids=["PR-REGS-001", "CR-PLCY-006"],
        ),
    ]
    return cases
