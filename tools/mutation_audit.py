#!/usr/bin/env python3
"""Curator v2 Honest Five-Mode AST Mutation Audit (CONFORMANCE.md §4, HIGH-3, B-T01, D9-N1, XC-02).

Mutates pure-function runners (`run_*`) and ALL security helpers in
`tools/curator_verifier.py` across 5 deterministic AST mutation classes:
  1. refusal-return: replace `return _refuse(...)`, literal registered refusal-code string returns,
                     and `>=2`-tuple refusal returns (including inside nested `def`s) with admit/`None`
  2. wrong-code:     swap literal registered refusal code across `_refuse(...)`, string returns,
                     and `>=2`-tuple refusal returns (including inside nested `def`s)
  3. boundary:       flip `<`/`<=` and `>`/`>=` on ALL boundary comparisons inside `if`-tests
                     (incl. nested BoolOp/UnaryOp & chained `a <= b <= c`)
  4. logic:          flip `==`/`!=` and `in`/`not in` on ALL non-dispatcher comparisons inside `if`-tests
                     (narrowed `_DISP_NAMES`, never skipping compound security guards)
  5. boolop:         flip `and` <-> `or` on ALL `ast.BoolOp` nodes inside `if`-tests (incl. nested and
                     multi-line `if` bodies; excluding ONLY strict 2-operand plain-Name `(err, val)` pairs)

All pure-spec runners and pure-spec helpers are audited STRICTLY against public conformance
vectors (`vectors/*.json`, including `vectors/refusal-coverage-matrix.json`). The `__delegation__`
harness is strictly restricted to the four OS/IPC boundary helpers (`_open_and_verify_trust_verifier_bin`,
`_run_bounded_subprocess`, `_delegate_verify_signature`, `_serve_trust_verifier_stdio`). Alarm/timeout hits are NEVER counted as
vector kills and are reported separately (`D9-N1`). Enforces unrounded vector-only, overall and per-mode floors.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import multiprocessing as mp
import os
import signal
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import curator_pqc as pqc  # noqa: E402
import curator_verifier as cv  # noqa: E402


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON object key (XC-02): {k!r}")
        out[k] = v
    return out


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant forbidden (XC-02): {token!r}")


def _loads_strict_json(raw: str | bytes) -> Any:
    """Parse strict UTF-8 JSON rejecting duplicate keys and NaN/Infinity constants (XC-02)."""
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
    )


def _load_registered_refusal_codes() -> frozenset[str]:
    doc = _loads_strict_json((ROOT / "registry" / "refusal-codes.json").read_text(encoding="utf-8"))
    return frozenset(c["code"] for c in doc["codes"])


# All pure-spec helpers map STRICTLY to public conformance vector runners (zero __delegation__!).
# ONLY the four OS/IPC boundary helpers map to __delegation__.
HELPER_TO_RUNNERS: dict[str, tuple[str, ...]] = {
    "h_tag": ("artifact_target_id", "digest_compute", "trust_proof_gate"),
    "jcs_encode": ("jcs_canonical", "jcs_pretty", "digest_compute", "artifact_target_id", "v1_translate", "wire_validate"),
    "jcs_pretty_encode": ("jcs_pretty", "v1_translate", "wire_validate"),
    "_es6_format_float": ("digest_compute",),
    "_jcs_encode_rfc8785": ("digest_compute",),
    "_has_surrogate": ("digest_compute",),
    "_check_toml_frac": ("digest_compute",),
    "_valid_ymd": ("digest_compute",),
    "_valid_hms": ("digest_compute",),
    "_py_toml_to_ast": ("digest_compute",),
    "_validate_toml_ast": ("digest_compute",),
    "_parse_raw_toml_to_ast": ("digest_compute",),
    "_prescan_toml_1_0": ("digest_compute",),
    "_iter_toml_bare_value_tokens": ("digest_compute",),
    "_check_string_hygiene": ("jcs_canonical", "digest_compute", "v1_translate", "profile_gate", "wire_validate"),
    "_decode_hex_exact": ("digest_compute", "provider_gate", "profile_gate", "crypto_policy", "trust_proof_gate", "wire_validate"),
    "_lexical_prepass": ("v1_translate", "profile_gate", "wire_validate"),
    "_has_lone_surrogate_escape": ("v1_translate", "profile_gate", "wire_validate"),
    "_check_depth_and_values": ("v1_translate", "profile_gate", "wire_validate"),
    "_has_bad_number_tokens": ("v1_translate", "profile_gate", "wire_validate"),
    "_parse_strict_json": ("wire_validate", "v1_translate", "profile_gate"),
    "_signed_null_error": ("wire_validate", "trust_proof_gate"),
    "_extract_object_type": ("v1_translate", "wire_validate"),
    "_module_closure_satisfied": ("provider_gate", "profile_gate", "v1_translate", "wire_validate"),
    "_allowed_lf_tab_signed_specs": ("digest_compute", "v1_translate", "wire_validate"),
    "_check_typed_lf_tab_and_signed": ("digest_compute", "v1_translate", "wire_validate"),
    "_is_valid_artifact_identity": ("artifact_target_id", "digest_compute", "v1_translate", "wire_validate"),
    "_validate_semantic_schema_nodes": ("digest_compute", "v1_translate", "wire_validate"),
    "_validate_endpoint": ("repo_cache_key", "git_resolve_and_delta", "digest_compute", "v1_translate", "wire_validate"),
    "_canonical_endpoint": ("repo_cache_key", "digest_compute"),
    "_has_bad_url_path_segments": ("repo_cache_key", "git_resolve_and_delta", "http_redirects", "digest_compute", "profile_gate", "v1_translate", "wire_validate"),
    "_is_v1_forbidden_mcp": ("v1_translate",),
    "_validate_rel_path_segments": ("dir_tree_digest", "dependency_resolve", "ownership_and_commands", "git_resolve_and_delta", "v1_translate", "profile_gate", "wire_validate"),
    "_is_ignorable_os_file": ("dir_tree_digest", "ownership_and_commands", "digest_compute", "profile_gate"),
    "_path_fold_keys": ("dir_tree_digest", "ownership_and_commands", "digest_compute", "profile_gate", "v1_translate", "wire_validate"),
    "_validate_tree_paths_cr_lock_005": ("dir_tree_digest", "digest_compute", "profile_gate", "wire_validate"),
    "_validate_ascii_a_label_host": ("repo_cache_key", "git_resolve_and_delta", "http_redirects", "no_proxy_match", "v1_translate", "profile_gate", "wire_validate"),
    "_validate_ascii_host_and_port": ("repo_cache_key", "git_resolve_and_delta", "http_redirects", "no_proxy_match", "v1_translate", "profile_gate", "wire_validate"),
    "_resolve_anchor_lineages": ("trust_proof_gate", "crypto_policy", "v1_translate", "wire_validate"),
    "_validate_trust_anchors_wire": ("v1_translate", "wire_validate"),
    "_check_anchor_constraints": ("crypto_policy", "trust_proof_gate"),
    "_origin": ("http_redirects", "no_proxy_match", "v1_translate", "profile_gate", "wire_validate"),
    "_is_ssrf_blocked_ip": ("http_redirects", "git_resolve_and_delta", "profile_gate", "v1_translate", "wire_validate"),
    "_ssrf_blocked_for_target": ("http_redirects", "git_resolve_and_delta", "profile_gate", "v1_translate", "wire_validate"),
    "_endpoint_in_allowlist": ("http_redirects", "v1_translate", "wire_validate"),
    "_parse_strict_semver": ("git_resolve_and_delta", "dependency_resolve", "policy_eval", "v1_translate", "wire_validate"),
    "_compare_prerelease": ("git_resolve_and_delta", "dependency_resolve"),
    "_matches_comparator": ("git_resolve_and_delta", "dependency_resolve"),
    "_matches_range": ("git_resolve_and_delta", "dependency_resolve"),
    "_norm_cmd": ("ownership_and_commands",),
    "_parse_strict_bool": ("policy_eval",),
    "_check_launch_spec_w3": ("v1_translate", "wire_validate"),
    "_check_url_ssrf_w3": ("profile_gate", "v1_translate", "wire_validate"),
    "_validate_w3_wire_semantics": ("v1_translate", "wire_validate"),
    "_matches_denied_selector": ("home_launch_gate", "wire_validate"),
    "_check_sig_alg_policy": ("crypto_policy", "trust_proof_gate"),
    "_compare_semver": ("policy_eval", "wire_validate"),
    "_parse_semver_for_compare": ("policy_eval", "wire_validate"),
    "_compare_semver_tuple": ("policy_eval", "git_resolve_and_delta", "dependency_resolve", "wire_validate"),
    "_extract_seallink_verified_materials": ("crypto_policy", "trust_proof_gate"),
    "_extract_sub_verified_materials": ("crypto_policy", "trust_proof_gate"),
    "_strip_transport_proxy_env": ("http_redirects", "git_resolve_and_delta"),
    "_has_leaked_transport_proxy_env": ("http_redirects", "git_resolve_and_delta"),
    "_expected_ssh_host_key_alias": ("git_resolve_and_delta",),
    "_ascii_star_glob_match": ("provider_gate", "home_launch_gate", "policy_eval", "v1_translate", "wire_validate"),
    "_decode_canonical_padded_b64": ("crypto_policy", "profile_gate", "v1_translate", "wire_validate"),
    "_is_shared_tmp_path": ("profile_gate", "policy_eval", "wire_validate"),
    "_v1_extract_ref_pin": ("v1_translate",),
    "_get_refusal_codes": ("verdict_compose", "v1_translate", "wire_validate"),
    "_get_warning_codes": ("v1_translate", "wire_validate"),
    # Wave 1-3 hardening helpers (draft.8)
    "_u151_is_idna2008_valid": ("repo_cache_key", "git_resolve_and_delta", "http_redirects", "no_proxy_match", "v1_translate", "profile_gate", "wire_validate"),
    "_u151_nfc": (
        "dir_tree_digest",
        "ownership_and_commands",
        "git_resolve_and_delta",
        "dependency_resolve",
        "repo_cache_key",
        "http_redirects",
        "no_proxy_match",
        "v1_translate",
        "profile_gate",
        "wire_validate",
    ),
    "_u151_decomp_cp": ("dir_tree_digest", "ownership_and_commands", "v1_translate", "profile_gate", "wire_validate"),
    "_u151_bidi_class": ("repo_cache_key", "git_resolve_and_delta", "http_redirects", "no_proxy_match", "wire_validate"),
    "_u151_is_forbidden_format": ("dir_tree_digest", "profile_gate", "wire_validate"),
    "_parse_semver_200": ("policy_eval", "git_resolve_and_delta", "dependency_resolve", "v1_translate", "wire_validate"),
    "_compare_prerelease_safe": ("policy_eval", "git_resolve_and_delta", "dependency_resolve", "v1_translate", "wire_validate"),
    "_compare_semver_safe": ("policy_eval", "v1_translate", "wire_validate"),
    "_cmp_dec_str": ("dependency_resolve", "git_resolve_and_delta", "policy_eval", "v1_translate", "wire_validate"),
    "_parse_v1_strict": ("v1_translate",),
    "_has_proto_pollution_keys": ("v1_translate", "digest_compute", "wire_validate"),
    "_is_valid_git_tag_name": ("git_resolve_and_delta", "dependency_resolve", "v1_translate", "wire_validate"),
    "_is_valid_mcp_package_ref": ("v1_translate", "profile_gate", "wire_validate"),
    "_is_shell_script_path": ("v1_translate",),
    "_validate_git_endpoint_and_ssrf": ("v1_translate", "digest_compute", "wire_validate"),
    "_v1_validate_mcp_decl": ("v1_translate",),
    "_v1_validate_tool_dep": ("v1_translate",),
    "_v1_parse_source_def": ("v1_translate",),
    "_v1_validate_cap_obj": ("v1_translate",),
    "_v1_derive_module_id": ("v1_translate",),
    "_v1_req": ("v1_translate",),
    "_v1_check_str_keys": ("v1_translate",),
    "_canonical_pk_materials": ("crypto_policy", "trust_proof_gate", "v1_translate", "wire_validate"),
    "_parse_ver_tuple": ("crypto_policy", "trust_proof_gate"),
    "_parse_comparator": ("git_resolve_and_delta", "dependency_resolve", "v1_translate", "wire_validate"),
    "_is_valid_range_syntax": ("v1_translate", "git_resolve_and_delta", "dependency_resolve", "wire_validate"),
    "_validate_passthrough_env_name": ("provider_gate", "home_launch_gate", "policy_eval", "wire_validate"),
    "_is_structurally_unsafe_tmp_path": ("profile_gate", "policy_eval", "wire_validate"),
    "_is_blocked_scratch_dir": ("profile_gate",),
    "_go_embed_seg_matches_dotgit": ("profile_gate",),
    # Draft.9 security helpers newly covered in Wave 5A (HIGH-3 / B-T01)
    "_path_matches_pattern": ("v1_translate", "digest_compute", "wire_validate"),
    "_path_has_prefix": ("v1_translate", "digest_compute", "wire_validate"),
    "_is_valid_tagged_digest": ("digest_compute", "profile_gate", "v1_translate", "wire_validate", "crypto_policy", "trust_proof_gate"),
    "_dreq": ("digest_compute",),
    "_build_source_dir_overlaps_runtime_roots": ("v1_translate", "digest_compute", "wire_validate"),
    "_check_strict_bools": ("cli_contract_gate", "home_launch_gate", "provider_gate", "policy_eval", "profile_gate", "git_resolve_and_delta", "http_redirects", "ownership_and_commands", "crypto_policy", "trust_proof_gate"),
    "_semver_to_str": ("dependency_resolve",),
    "_cmp_candidate": ("dependency_resolve",),
    "_classify_hidden_unicode": ("profile_gate", "v1_translate", "digest_compute", "wire_validate"),
    "_scan_xml_escaped_span": ("v1_translate", "digest_compute", "wire_validate"),
    "_validate_projection_xml_escaping": ("v1_translate", "digest_compute", "wire_validate"),
    "_check_projection_plan_xml_w2": ("v1_translate", "digest_compute", "wire_validate"),
    "_ascii_star_globs_overlap": ("policy_eval",),
    "_validate_integration_env_pattern": ("policy_eval",),
    "_split_flag_key": ("home_launch_gate",),
    "_go_path_match_segment": ("profile_gate",),
    # Draft.10 Waves 1-4A security helpers (Phase 3 unified mutation audit)
    "h_tag512": ("digest_compute", "crypto_policy", "trust_proof_gate"),
    "_is_valid_semver_u64_dec": ("policy_eval", "git_resolve_and_delta", "dependency_resolve", "v1_translate", "wire_validate"),
    "_is_valid_safe_name": ("v1_translate", "digest_compute", "wire_validate", "profile_gate", "ownership_and_commands"),
    "_is_valid_git_tag_prefix": ("git_resolve_and_delta", "dependency_resolve", "v1_translate", "wire_validate"),
    "_has_build_env_control_chars": ("v1_translate", "wire_validate", "profile_gate"),
    "_v1_extract_locked_commit": ("v1_translate",),
    "_v1_norm_dir": ("v1_translate",),
    "_validate_threshold_policy_pks": ("crypto_policy", "trust_proof_gate", "wire_validate"),
    "_tokenize_semver_range": ("git_resolve_and_delta", "dependency_resolve", "v1_translate", "wire_validate"),
    "_check_entry_value_xml": ("v1_translate", "digest_compute", "wire_validate"),
    # Draft.10 Wave 4B security helpers (network-gateway/1 & model-fetcher/1)
    "_is_valid_psl_host_rule": ("policy_eval", "home_launch_gate", "profile_gate", "wire_validate"),
    "_psl_host_subsumed": ("policy_eval", "home_launch_gate", "profile_gate", "wire_validate"),
    "_psl_host_rules_overlap": ("home_launch_gate", "wire_validate"),
    "_has_dot_path_segment": ("wire_validate",),
    "_is_valid_https_origin": ("policy_eval",),
    "_validate_local_model_endpoint": ("profile_gate", "wire_validate"),
    "_check_gateway_headers": ("wire_validate",),
    "_compute_model_bundle_digest": ("digest_compute", "profile_gate", "wire_validate"),
    "_reject_duplicate_keys": ("digest_compute",),
    "_reject_non_finite": ("digest_compute",),
    "_in_ranges": ("wire_validate", "profile_gate", "dir_tree_digest", "digest_compute", "repo_cache_key"),
    "_u151_is_assigned": ("dir_tree_digest", "profile_gate", "wire_validate"),
    "_u151_is_default_ignorable": ("dir_tree_digest", "profile_gate", "wire_validate"),
    "_u151_is_nfkc_changed": ("repo_cache_key", "wire_validate"),
    "_u151_is_combining_mark": ("repo_cache_key", "wire_validate"),
    "_u151_is_idna_cat_disallowed": ("repo_cache_key", "wire_validate"),
    "_u151_is_bidi_rtl": ("repo_cache_key", "wire_validate"),
    "_u151_is_bidi_ltr": ("repo_cache_key", "wire_validate"),
    "_u151_full_casefold": ("dir_tree_digest", "profile_gate", "wire_validate"),
    "_u151_simple_upper": ("dir_tree_digest", "profile_gate", "wire_validate"),
    "_ascii_lower": ("repo_cache_key", "wire_validate", "profile_gate", "v1_translate"),
    "_ascii_upper": ("provider_gate", "home_launch_gate", "policy_eval", "wire_validate"),
    "_absolutize_schema_refs": ("wire_validate", "v1_translate", "trust_proof_gate"),
    "_resolve_schema_ref": ("wire_validate", "v1_translate", "trust_proof_gate"),
    "_is_default_ignorable": ("dir_tree_digest", "profile_gate", "wire_validate"),
    "_nist_collision": ("crypto_policy", "trust_proof_gate"),
    "_quorum_materials": ("trust_proof_gate",),
    "_has_ctrl_or_bidi": ("profile_gate", "wire_validate"),
    "_validate_win_path_hygiene": ("profile_gate", "wire_validate"),
    "_descriptor_paths_valid": ("wire_validate",),
    "_valid_tuning_args": ("profile_gate", "wire_validate"),
    "_loopback_origin": ("profile_gate", "wire_validate"),
    "_model_url_error": ("profile_gate", "wire_validate"),
    "_model_path": ("profile_gate", "wire_validate", "policy_eval"),
    "_under_model_root": ("profile_gate", "wire_validate", "policy_eval"),
    "_model_source_error": ("wire_validate",),
    "_wire_signature_sets": ("wire_validate",),
    # OS/subprocess trust-verifier delegation custody helpers ONLY (genuine OS boundary)
    "_open_and_verify_trust_verifier_bin": ("__delegation__",),
    "_run_bounded_subprocess": ("__delegation__",),
    "_delegate_verify_signature": ("__delegation__",),
    "_serve_trust_verifier_stdio": ("__delegation__",),
}

# Only the CLI/suite harness, result constructors, file loader and constant
# table initializer have no callable path from a public runner.
_INFRASTRUCTURE = frozenset({
    "main", "execute_suites", "_case_matches_class", "_run_self_test_delegation",
    "_ok", "_refuse", "load_json", "_build_smt_empty_table",
})
_IPC = frozenset({
    "_open_and_verify_trust_verifier_bin", "_run_bounded_subprocess",
    "_delegate_verify_signature", "_serve_trust_verifier_stdio",
})
_MODE_MIN = {"refusal-return": 97, "wrong-code": 95, "boundary": 88, "logic": 98, "boolop": 94}


def _mapping_errors(tree: ast.Module) -> list[str]:
    functions = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    runners = {"run_" + key for key in cv.RUNNERS}
    unmapped = functions - runners - HELPER_TO_RUNNERS.keys() - _INFRASTRUCTURE
    stale = (runners | HELPER_TO_RUNNERS.keys()) - functions
    errors = []
    if unmapped:
        errors.append(f"unmapped security functions: {sorted(unmapped)}")
    if stale:
        errors.append(f"missing mapped functions: {sorted(stale)}")
    for name, keys in HELPER_TO_RUNNERS.items():
        if name in _IPC:
            if keys != ("__delegation__",):
                errors.append(f"invalid IPC mapping for {name}")
        elif not keys or any(k not in cv.RUNNERS for k in keys):
            errors.append(f"invalid public-vector mapping for {name}: {keys}")
    return errors


# Narrowed strictly to top-level pure sub-runner dispatch selectors (never skipping security guards
# like `host_op == "reconcile" and host_admin_verified`, `phase`, `direction`, `role`, `operation`,
# `obj_type`, `sp`, etc.).
_DISP_NAMES = frozenset({
    "op",
    "action",
    "kind",
    "legacy_kind",
})


def _plain_var_operand(v: ast.expr) -> tuple[bool, str, str]:
    """Match ONLY plain `ast.Name` checks: `x`, `not x`, `x is None`, `x is not None`."""
    if isinstance(v, ast.Name):
        return (True, v.id, "truthy")
    if isinstance(v, ast.UnaryOp) and isinstance(v.op, ast.Not) and isinstance(v.operand, ast.Name):
        return (True, v.operand.id, "not")
    if (
        isinstance(v, ast.Compare)
        and isinstance(v.left, ast.Name)
        and len(v.ops) == 1
        and isinstance(v.ops[0], (ast.Is, ast.IsNot))
        and len(v.comparators) == 1
        and isinstance(v.comparators[0], ast.Constant)
        and v.comparators[0].value is None
    ):
        return (True, v.left.id, "is_none" if isinstance(v.ops[0], ast.Is) else "is_not_none")
    return (False, "", "")


def _is_err_pair(test: ast.BoolOp) -> bool:
    """Strictly match ONLY 2-operand `ast.Or` over plain `ast.Name` `(err, val)` error-tuple pairs."""
    if not isinstance(test.op, ast.Or) or len(test.values) != 2:
        return False
    ok0, name0, kind0 = _plain_var_operand(test.values[0])
    ok1, name1, kind1 = _plain_var_operand(test.values[1])
    if not (ok0 and ok1) or name0 == name1:
        return False

    def _is_err_check(name: str, kind: str) -> bool:
        return "err" in name and kind in ("truthy", "is_not_none")

    def _is_missing_val_check(name: str, kind: str) -> bool:
        return "err" not in name and kind in ("is_none", "not")

    return (
        (_is_err_check(name0, kind0) and _is_missing_val_check(name1, kind1))
        or (_is_err_check(name1, kind1) and _is_missing_val_check(name0, kind0))
    )


def _iter_mutants(
    tree: ast.Module,
    filename: str,
    valid_refusal_codes: frozenset[str],
    filter_func: str | None = None,
):
    """Yield (mode, runner_keys, desc, func_name, code_obj, is_helper) for all run_* and security helpers.

    Applies each single-node AST mutation in-place, compiles the mutated FunctionDef,
    and restores the original AST node immediately (avoiding O(N^2) copy.deepcopy overhead).
    """
    flip_map = {
        ast.Lt: ast.LtE,
        ast.LtE: ast.Lt,
        ast.Gt: ast.GtE,
        ast.GtE: ast.Gt,
    }
    logic_map = {
        ast.Eq: ast.NotEq,
        ast.NotEq: ast.Eq,
        ast.In: ast.NotIn,
        ast.NotIn: ast.In,
    }

    def _compile_func(fn_node: ast.FunctionDef) -> Any:
        ast.fix_missing_locations(fn_node)
        return compile(ast.Module(body=[fn_node], type_ignores=[]), filename, "exec")

    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        func_name = node.name
        if filter_func is not None and func_name != filter_func:
            continue
        is_helper = False
        if func_name.startswith("run_"):
            rk = func_name[len("run_"):]
            if rk not in cv.RUNNERS:
                continue
            runner_keys: tuple[str, ...] = (rk,)
        elif func_name in HELPER_TO_RUNNERS:
            is_helper = True
            runner_keys = HELPER_TO_RUNNERS[func_name]
        else:
            continue

        for sub in list(ast.walk(node)):
            # Mode 1 & 2 across BOTH runners and helpers AND nested `def`s:
            # (a) return _refuse("CODE", ...)
            # (b) return "REGISTERED_REFUSAL_CODE"
            # (c) return (..., "REGISTERED_REFUSAL_CODE", ...) for any >=2-tuple
            if isinstance(sub, ast.Return) and sub.value is not None:
                if (
                    isinstance(sub.value, ast.Call)
                    and isinstance(sub.value.func, ast.Name)
                    and sub.value.func.id == "_refuse"
                    and sub.value.args
                    and isinstance(sub.value.args[0], ast.Constant)
                    and isinstance(sub.value.args[0].value, str)
                ):
                    orig_code = sub.value.args[0].value
                    if orig_code == "WIRE_MEMBER" and sub is node.body[-1]:
                        continue

                    orig_val = sub.value
                    sub.value = ast.Call(func=ast.Name(id="_ok", ctx=ast.Load()), args=[], keywords=[])
                    co1 = _compile_func(node)
                    sub.value = orig_val
                    yield ("refusal-return", runner_keys, f"{func_name}:L{sub.lineno} _refuse({orig_code!r})->_ok()", func_name, co1, is_helper)

                    alt = "WIRE_TYPE" if orig_code == "WIRE_JSON" else "WIRE_JSON"
                    orig_arg0 = orig_val.args[0]
                    orig_val.args[0] = ast.Constant(value=alt)
                    co2 = _compile_func(node)
                    orig_val.args[0] = orig_arg0
                    yield ("wrong-code", runner_keys, f"{func_name}:L{sub.lineno} {orig_code}->{alt}", func_name, co2, is_helper)

                elif (
                    isinstance(sub.value, ast.Constant)
                    and isinstance(sub.value.value, str)
                    and sub.value.value in valid_refusal_codes
                ):
                    orig_code = sub.value.value
                    orig_val = sub.value
                    sub.value = ast.Constant(value=None)
                    co1 = _compile_func(node)
                    sub.value = orig_val
                    yield ("refusal-return", runner_keys, f"{func_name}:L{sub.lineno} {orig_code!r}->None", func_name, co1, is_helper)

                    alt = "WIRE_TYPE" if orig_code == "WIRE_JSON" else "WIRE_JSON"
                    sub.value = ast.Constant(value=alt)
                    co2 = _compile_func(node)
                    sub.value = orig_val
                    yield ("wrong-code", runner_keys, f"{func_name}:L{sub.lineno} {orig_code}->{alt}", func_name, co2, is_helper)

                elif isinstance(sub.value, ast.Tuple) and len(sub.value.elts) >= 2:
                    n_elts = len(sub.value.elts)
                    for elt_idx in range(n_elts):
                        elt = sub.value.elts[elt_idx]
                        if (
                            isinstance(elt, ast.Constant)
                            and isinstance(elt.value, str)
                            and elt.value in valid_refusal_codes
                        ):
                            orig_code = elt.value
                            orig_e0 = sub.value.elts[0]
                            is_false_err_tuple = (
                                n_elts == 2
                                and elt_idx == 1
                                and isinstance(orig_e0, ast.Constant)
                                and orig_e0.value is False
                            )
                            if is_false_err_tuple:
                                sub.value.elts[0] = ast.Constant(value=True)
                                sub.value.elts[1] = ast.Constant(value=None)
                                co1 = _compile_func(node)
                                sub.value.elts[0] = orig_e0
                                sub.value.elts[1] = elt
                                desc_r = f"{func_name}:L{sub.lineno} (False,{orig_code!r})->(True,None)"
                            else:
                                orig_elts = list(sub.value.elts)
                                for k_idx in range(n_elts):
                                    if k_idx == elt_idx:
                                        sub.value.elts[k_idx] = ast.Constant(value=None)
                                    elif isinstance(orig_elts[k_idx], ast.Constant) and orig_elts[k_idx].value is None:
                                        sub.value.elts[k_idx] = ast.Dict(
                                            keys=[ast.Constant(value="__mut__")],
                                            values=[ast.Constant(value=1)],
                                        )
                                co1 = _compile_func(node)
                                sub.value.elts[:] = orig_elts
                                desc_r = f"{func_name}:L{sub.lineno} tuple[{elt_idx}/{n_elts}]({orig_code!r})->admit"
                            yield ("refusal-return", runner_keys, desc_r, func_name, co1, is_helper)

                            alt = "WIRE_TYPE" if orig_code == "WIRE_JSON" else "WIRE_JSON"
                            sub.value.elts[elt_idx] = ast.Constant(value=alt)
                            co2 = _compile_func(node)
                            sub.value.elts[elt_idx] = elt
                            yield ("wrong-code", runner_keys, f"{func_name}:L{sub.lineno} tuple[{elt_idx}/{n_elts}] {orig_code}->{alt}", func_name, co2, is_helper)

            # Modes 3 & 4: walk ALL ast.Compare nodes inside ast.If.test (including nested BoolOp, UnaryOp, and chained a <= b <= c)
            if isinstance(sub, ast.If):
                for cmp_node in ast.walk(sub.test):
                    if not isinstance(cmp_node, ast.Compare):
                        continue
                    for op_idx, op in enumerate(cmp_node.ops):
                        lhs = cmp_node.left if op_idx == 0 else cmp_node.comparators[op_idx - 1]
                        loc_suffix = f"[{op_idx}]" if len(cmp_node.ops) > 1 else ""
                        for src_cls, dst_cls in flip_map.items():
                            if isinstance(op, src_cls):
                                cmp_node.ops[op_idx] = dst_cls()
                                co3 = _compile_func(node)
                                cmp_node.ops[op_idx] = op
                                yield (
                                    "boundary",
                                    runner_keys,
                                    f"{func_name}:L{cmp_node.lineno}{loc_suffix} {src_cls.__name__}->{dst_cls.__name__}",
                                    func_name,
                                    co3,
                                    is_helper,
                                )
                                break

                        # Skip ONLY standalone pure equality sub-runner dispatch statements (`if op == "foo": <multi-stmt>`)
                        is_pure_dispatch = (
                            sub.test is cmp_node
                            and len(cmp_node.ops) == 1
                            and isinstance(op, ast.Eq)
                            and isinstance(lhs, ast.Name)
                            and lhs.id in _DISP_NAMES
                            and isinstance(cmp_node.comparators[0], ast.Constant)
                            and not (len(sub.body) == 1 and isinstance(sub.body[0], (ast.Return, ast.Raise)))
                        )
                        if not is_pure_dispatch:
                            for src_cls, dst_cls in logic_map.items():
                                if isinstance(op, src_cls):
                                    cmp_node.ops[op_idx] = dst_cls()
                                    co4 = _compile_func(node)
                                    cmp_node.ops[op_idx] = op
                                    yield (
                                        "logic",
                                        runner_keys,
                                        f"{func_name}:L{cmp_node.lineno}{loc_suffix} {src_cls.__name__}->{dst_cls.__name__}",
                                        func_name,
                                        co4,
                                        is_helper,
                                    )
                                    break

            # Mode 5 (T-2, HIGH-3, B-T01): walk ALL ast.BoolOp nodes (top-level AND nested) inside EVERY ast.If.test
            # including multi-line `if` bodies (e.g. `if host_op == "reconcile" and host_admin_verified:`),
            # skipping ONLY strict 2-operand plain-Name `(err, val)` error-tuple pairs.
            if isinstance(sub, ast.If):
                bops = [b for b in ast.walk(sub.test) if isinstance(b, ast.BoolOp) and not _is_err_pair(b)]
                for b_idx, bop in enumerate(bops):
                    orig_bop = bop.op
                    new_bop = ast.Or() if isinstance(orig_bop, ast.And) else ast.And()
                    bname = "And->Or" if isinstance(orig_bop, ast.And) else "Or->And"
                    bsuffix = f"[b{b_idx}]" if len(bops) > 1 else ""
                    bop.op = new_bop
                    co5 = _compile_func(node)
                    bop.op = orig_bop
                    yield ("boolop", runner_keys, f"{func_name}:L{bop.lineno}{bsuffix} {bname}", func_name, co5, is_helper)


class _MutantTimeout(BaseException):
    """Alarm timeout exception (BaseException so verifier `except Exception:` cannot swallow it, D9-N1)."""


def _alarm_handler(_signum: int, _frame: Any) -> None:
    raise _MutantTimeout()


def _is_killed(
    fn: Any,
    ctx: cv.SpecContext,
    cases: list[dict[str, Any]],
    hot: list[int] | None = None,
) -> bool:
    """Return True iff any case in `cases` detects a verdict/refusal/output mismatch or non-timeout exception.

    When `hot` is provided, tests recently-killing case indices first before scanning all remaining
    indices (100% semantically identical: a survivor still executes every single case).
    """
    seen: set[int] = set()
    if hot:
        for i in hot:
            if i in seen:
                continue
            seen.add(i)
            case = cases[i]
            try:
                got = fn(ctx, case["inputs"])
            except _MutantTimeout:
                raise
            except Exception:
                return True
            exp = case["expected"]
            if (
                got.get("verdict") != exp["verdict"]
                or got.get("refusal_code") != exp["refusal_code"]
                or (got.get("outputs") or {}) != (exp.get("outputs") or {})
            ):
                return True
    for i, case in enumerate(cases):
        if i in seen:
            continue
        try:
            got = fn(ctx, case["inputs"])
        except _MutantTimeout:
            raise
        except Exception:
            if hot is not None:
                hot.insert(0, i)
                del hot[16:]
            return True
        exp = case["expected"]
        if (
            got.get("verdict") != exp["verdict"]
            or got.get("refusal_code") != exp["refusal_code"]
            or (got.get("outputs") or {}) != (exp.get("outputs") or {})
        ):
            if hot is not None:
                hot.insert(0, i)
                del hot[16:]
            return True
    return False


def _write_exec_shim(path: Path, body: str, mode: int = 0o700) -> str:
    path.write_text(body, encoding="utf-8")
    os.chmod(path, mode)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _build_delegation_harness(td: Path) -> list[dict[str, Any]]:
    """Build OS/subprocess custody & delegation checks STRICTLY for the four delegation helpers.

    Pure-spec helpers are NEVER tested here; their negative tests live strictly in public vectors/*.json.
    """
    from _pqc_kats import GIT_SSHSIG_KATS, PQC_KATS  # noqa: E402

    os.chmod(td, 0o700)
    kat = PQC_KATS["ml-dsa-65"]
    sample_kat_inp: dict[str, Any] = {
        "alg": "ml-dsa-65",
        "pubkey": kat["pubkey"],
        "sig": kat["sig"],
        "digest_hex": kat["digest_hex"],
        "domain_prefix": kat["domain_prefix"],
        "min_suite": "pqc-or-hybrid",
        "key_id": "kat-ephemeral-key",
        "anchor_roles": ["notary"],
        "required_role": "notary",
        "clock_skew_seconds": 0,
        "now_utc": 1765000000,
        "not_before_unix": 1764000000,
        "not_after_unix": 1766000000,
    }
    gkat = GIT_SSHSIG_KATS["commit_mldsa44_ed25519"]
    sample_git_inp: dict[str, Any] = {
        "alg": gkat["alg"],
        "pubkey": gkat["pubkey"],
        "git_object_kind": gkat["git_object_kind"],
        "git_object_utf8": gkat["git_object_utf8"],
        "min_suite": "pqc-or-hybrid",
        "client_version": "10.6p1",
    }

    py = json.dumps(sys.executable)

    # Fast lightweight mock verifier echoing canonical JCS + binding.request_digest (zero heavy imports!)
    ok_shim = td / "ok-tv"
    ok_sha = _write_exec_shim(
        ok_shim,
        f"#!/bin/sh\nexec {py} -B -S -c '"
        "import json,os,sys;"
        "req=json.loads(sys.stdin.read());"
        "assert \"CURATOR_MUT_SECRET\" not in os.environ;"
        "p=req[\"payload\"];"
        "alg=p[\"signature\"][\"alg\"] if \"signature\" in p else p[\"signature_set\"][\"policy\"][\"alg\"];"
        "kid=p[\"anchor\"][\"key_id\"];"
        "assert p[\"domain_tag\"] in (\"seallink-kat/1\",\"curator-kat/2\",\"curator-git-sshsig/2\"), p[\"domain_tag\"];"
        "assert p[\"domain_prefix\"]!=\"git\" or p[\"domain_tag\"]==\"curator-git-sshsig/2\";"
        "assert kid!=\"zero-bounds\" or (p[\"anchor\"].get(\"not_before_unix\")==0 and p[\"anchor\"].get(\"not_after_unix\")==0 and p[\"anchor\"].get(\"revoked_at_unix\")==0 and p.get(\"now_utc\")==0 and p[\"crypto_policy\"].get(\"clock_skew_seconds\")==0);"
        "assert kid!=\"skew-max\" or p[\"crypto_policy\"].get(\"clock_skew_seconds\")==3600;"
        "assert kid!=\"with-pin\" or p.get(\"pinned_policy_sha256\")==p[\"anchor\"].get(\"policy_sha256\");"
        "assert kid!=\"no-pin\" or \"pinned_policy_sha256\" not in p;"
        "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
        "\"direction\":\"response\",\"operation\":\"verify-signature\","
        "\"operation_id\":req[\"operation_id\"],"
        "\"payload\":{\"alg\":alg,\"key_id\":kid,\"valid\":True},"
        "\"provider_id\":\"mut-tv\",\"role\":\"trust-verifier/1\","
        "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
        "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
    )

    refuse_valid_false_shim = td / "valid-false-tv"
    refuse_valid_false_sha = _write_exec_shim(
        refuse_valid_false_shim,
        f"#!/bin/sh\nexec {py} -B -S -c '"
        "import json,sys; req=json.loads(sys.stdin.read()); p=req[\"payload\"];"
        "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
        "\"direction\":\"response\",\"operation\":\"verify-signature\","
        "\"operation_id\":req[\"operation_id\"],"
        "\"payload\":{\"alg\":p[\"signature\"][\"alg\"],\"key_id\":p[\"anchor\"][\"key_id\"],\"refusal_code\":\"CRYPTO_SIGNATURE_INVALID\",\"valid\":False},"
        "\"provider_id\":\"mut-tv\",\"role\":\"trust-verifier/1\","
        "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
        "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
    )

    env_refuse_shim = td / "env-refuse-tv"
    env_refuse_sha = _write_exec_shim(
        env_refuse_shim,
        f"#!/bin/sh\nexec {py} -B -S -c '"
        "import json,sys; req=json.loads(sys.stdin.read());"
        "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
        "\"direction\":\"response\",\"operation\":\"verify-signature\","
        "\"operation_id\":req[\"operation_id\"],"
        "\"payload\":{\"details\":\"key rejected\"},"
        "\"provider_id\":\"mut-tv\",\"refusal_code\":\"CRYPTO_KEY_INVALID\","
        "\"role\":\"trust-verifier/1\",\"type\":\"curator-provider-envelope/2\",\"verdict\":\"refuse\"};"
        "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
    )

    # Custody failure fixtures (zero subprocess spawn on failure!)
    sym_bin = td / "sym-tv"
    sym_bin.symlink_to(ok_shim)

    hl_src = td / "hl-src-tv"
    hl_sha = _write_exec_shim(hl_src, "#!/bin/sh\nexit 0\n", mode=0o700)
    hardlink_bin = td / "hl-tv"
    os.link(hl_src, hardlink_bin)

    gw_bin = td / "gw-tv"
    gw_sha = _write_exec_shim(gw_bin, "#!/bin/sh\nexit 0\n", mode=0o770)

    noexec_bin = td / "noexec-tv"
    noexec_sha = _write_exec_shim(noexec_bin, "#!/bin/sh\nexit 0\n", mode=0o600)

    wdir = td / "wdir"
    wdir.mkdir(mode=0o755)
    os.chmod(wdir, 0o777)
    wdir_bin = wdir / "tv"
    wdir_sha = _write_exec_shim(wdir_bin, "#!/bin/sh\nexit 0\n", mode=0o700)

    sub_dir = td / "sub"
    sub_dir.mkdir(mode=0o700)
    sub_tv = sub_dir / "sub-tv"
    sub_sha = _write_exec_shim(sub_tv, "#!/bin/sh\nexit 0\n", mode=0o700)
    sym_dir = td / "sym-dir"
    sym_dir.symlink_to(sub_dir)

    sticky_dir = td / "sticky-dir"
    sticky_dir.mkdir(mode=0o755)
    os.chmod(sticky_dir, 0o1777)
    sticky_tv = sticky_dir / "tv"
    sticky_sha = _write_exec_shim(sticky_tv, "#!/bin/sh\nexit 0\n", mode=0o700)

    # Rogue shims for _delegate_verify_signature & _run_bounded_subprocess
    rogue_specs: list[tuple[str, str, str]] = [
        ("nonzero", "#!/bin/sh\nexit 2\n", "PROVIDER_PROTOCOL_ERROR"),
        ("nonzero_with_out", "#!/bin/sh\nprintf '{\"a\":1}\\n'\nexit 2\n", "PROVIDER_PROTOCOL_ERROR"),
        (
            "nonzero_with_valid_resp",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read()); p=req[\"payload\"];"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"alg\":p[\"signature\"][\"alg\"],\"key_id\":p[\"anchor\"][\"key_id\"],\"valid\":True},"
            "\"provider_id\":\"mut-tv\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\"); sys.exit(2)'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        ("resp_escaped_lf", "#!/bin/sh\nprintf '{\"a\":\"x\\\\ny\"}\\n'\n", "WIRE_NOT_CANONICAL"),
        ("non_dict_json", "#!/bin/sh\nprintf '[1,2]\\n'\n", "PROVIDER_PROTOCOL_ERROR"),
        ("empty_out", "#!/bin/sh\nexit 0\n", "PROVIDER_PROTOCOL_ERROR"),
        ("bare_lf", "#!/bin/sh\nprintf '\\n'\n", "PROVIDER_PROTOCOL_ERROR"),
        ("bad_json", "#!/bin/sh\nprintf 'not-json\\n'\n", "PROVIDER_PROTOCOL_ERROR"),
        ("multiline", "#!/bin/sh\nprintf '{\"a\":1}\\n{\"b\":2}\\n'\n", "WIRE_NOT_CANONICAL"),
        (
            "non_canon_spaces",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "sys.stdout.write(json.dumps({\"type\":\"curator-provider-envelope/2\",\"direction\":\"response\","
            "\"role\":\"trust-verifier/1\",\"provider_id\":\"b\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"verdict\":\"admit\",\"payload\":{\"valid\":True,\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\"}}, sort_keys=True)+\"\\n\")'\n",
            "WIRE_NOT_CANONICAL",
        ),
        (
            "bad_digest",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":\"sha256:\"+(\"0\"*64)},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"valid\":True},"
            "\"provider_id\":\"b\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "bad_opid",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":\"0\"*32,"
            "\"payload\":{\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"valid\":True},"
            "\"provider_id\":\"b\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "bad_alg",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"alg\":\"ml-dsa-44\",\"key_id\":\"kat-ephemeral-key\",\"valid\":True},"
            "\"provider_id\":\"b\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "admit_refcode",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"valid\":True},"
            "\"provider_id\":\"b\",\"refusal_code\":\"CRYPTO_KEY_INVALID\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "verdict_close",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"details\":\"unexpected close\"},"
            "\"provider_id\":\"b\",\"refusal_code\":\"TRUST_LOG_COMPROMISED\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"close\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "bad_env_schema",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"extra_key\":1,\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"valid\":True},"
            "\"provider_id\":\"b\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "bad_payload_schema",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"alg\":\"ml-dsa-65\",\"extra\":1,\"key_id\":\"kat-ephemeral-key\",\"valid\":True},"
            "\"provider_id\":\"b\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "refuse_bad_payload",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"bogus\":1},\"provider_id\":\"b\",\"refusal_code\":\"CRYPTO_KEY_INVALID\","
            "\"role\":\"trust-verifier/1\",\"type\":\"curator-provider-envelope/2\",\"verdict\":\"refuse\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "refuse_bad_code",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"details\":\"x\"},\"provider_id\":\"b\",\"refusal_code\":\"UNREG_CODE\","
            "\"role\":\"trust-verifier/1\",\"type\":\"curator-provider-envelope/2\",\"verdict\":\"refuse\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "bad_verdict_close",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"details\":\"x\"},\"provider_id\":\"b\",\"refusal_code\":\"TRUST_LOG_COMPROMISED\","
            "\"role\":\"trust-verifier/1\",\"type\":\"curator-provider-envelope/2\",\"verdict\":\"close\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "bad_refcode",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"refusal_code\":\"NOT_A_CODE\",\"valid\":False},"
            "\"provider_id\":\"b\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "refuse_closing_code",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"details\":\"x\"},\"provider_id\":\"b\",\"refusal_code\":\"TRUST_LOG_COMPROMISED\","
            "\"role\":\"trust-verifier/1\",\"type\":\"curator-provider-envelope/2\",\"verdict\":\"refuse\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "WIRE_MEMBER",
        ),
        (
            "valid_false_closing_code",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"refusal_code\":\"TRUST_REVOKED_PERMANENT\",\"valid\":False},"
            "\"provider_id\":\"b\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "WIRE_MEMBER",
        ),
        (
            "unregistered_warning_code",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{\"alg\":\"ml-dsa-65\",\"key_id\":\"kat-ephemeral-key\",\"valid\":True,\"warning_code\":\"NOT_A_REGISTERED_WARNING\"},"
            "\"provider_id\":\"b\",\"role\":\"trust-verifier/1\","
            "\"type\":\"curator-provider-envelope/2\",\"verdict\":\"admit\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "non_dict_json_array",
            f"#!/bin/sh\nexec {py} -B -S -c 'import sys; sys.stdout.write(\"[]\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "closing_verdict",
            f"#!/bin/sh\nexec {py} -B -S -c '"
            "import json,sys; req=json.loads(sys.stdin.read());"
            "out={\"binding\":{\"request_digest\":req[\"binding\"][\"request_digest\"]},"
            "\"direction\":\"response\",\"operation\":\"verify-signature\","
            "\"operation_id\":req[\"operation_id\"],"
            "\"payload\":{},\"provider_id\":\"b\",\"refusal_code\":\"TRUST_REVOKED_PERMANENT\","
            "\"role\":\"trust-verifier/1\",\"type\":\"curator-provider-envelope/2\",\"verdict\":\"close\"};"
            "sys.stdout.write(json.dumps(out,separators=(\",\",\":\"),sort_keys=True)+\"\\n\")'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "overflow",
            f"#!/bin/sh\nexec {py} -B -S -c 'import sys; sys.stdout.buffer.write(b\"x\"*(4*1024*1024+512))'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
        (
            "bad_exec",
            "#!/nonexistent/curator-missing-interp-for-custody-test\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
    ]

    import base64
    sample_dig_b = bytes.fromhex(kat["digest_hex"])
    sample_pk_b = base64.urlsafe_b64decode(kat["pubkey"] + "=" * ((-len(kat["pubkey"])) % 4))
    sample_sig_b = base64.urlsafe_b64decode(kat["sig"] + "=" * ((-len(kat["sig"])) % 4))

    cases: list[dict[str, Any]] = [
        # Direct _open_and_verify_trust_verifier_bin OS custody checks (verifies exact (fd, err) return tuple)
        {"kind": "open_bin", "bin": 123, "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": "", "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": "/tmp/a\x00b", "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": "relative-tv", "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": f"{sub_dir}/../ok-tv", "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(sym_dir / "sub-tv"), "sha": sub_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(sticky_tv), "sha": sticky_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(ok_shim), "sha": None, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(ok_shim), "sha": "0" * 64, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(sym_bin), "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(hardlink_bin), "sha": hl_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(td), "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(gw_bin), "sha": gw_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(noexec_bin), "sha": noexec_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(wdir_bin), "sha": wdir_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(td / "nonexistent-tv"), "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(ok_shim) + "/sub", "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin_toctou", "dir": str(td), "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(ok_shim), "sha": ok_sha, "exp_ok": True, "exp_err": None},
        # Direct _delegate_verify_signature precondition & boundary checks (kills pre-spawn & boundary mutants)
        {"kind": "deleg_direct", "bin": None, "sha": ok_sha, "inp": sample_kat_inp,
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "PROVIDER_PROTOCOL_ERROR"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha, "inp": sample_kat_inp,
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "bogus", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "CRYPTO_SIGNATURE_INVALID"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha, "inp": sample_kat_inp,
         "kw": {"alg": "ssh-mldsa44-ed25519", "digest_b": None, "domain_prefix": "git", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b, "raw_payload_sha512_b": b"\x00" * 32},
         "exp_ok": False, "exp_err": "CRYPTO_DIGEST_MISMATCH"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha, "inp": sample_kat_inp,
         "kw": {"alg": "ml-dsa-65", "digest_b": b"\x00" * 16, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "CRYPTO_DIGEST_MISMATCH"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha, "inp": {**sample_kat_inp, "clock_skew_seconds": 3601},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "CONFIG_KNOB_UNKNOWN"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha, "inp": sample_kat_inp,
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": [kat["pubkey"]]}, "sigs": [{"i": 0, "sig": kat["sig"]}]}, "policy_sha256": None},
         "exp_ok": False, "exp_err": "CRYPTO_KEY_INVALID"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha, "inp": sample_kat_inp,
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": None, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "CRYPTO_KEY_INVALID"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "key_id": "zero-bounds", "not_before_unix": 0, "not_after_unix": 0, "revoked_at_unix": 0, "now_utc": 0, "clock_skew_seconds": 0},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": True, "exp_err": None},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "key_id": "skew-max", "clock_skew_seconds": 3600},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": True, "exp_err": None},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "anchor_roles": []},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": True, "exp_err": None},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "min_suite": "bogus-suite"},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "CONFIG_KNOB_UNKNOWN"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "enabled_modules": [123]},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "CONFIG_KNOB_UNKNOWN"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "min_pq_category": 0, "min_suite": "pqc-only"},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "CONFIG_KNOB_UNKNOWN"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "denied_algorithms": [123]},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "CONFIG_KNOB_UNKNOWN"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "allowed_crypto_families": ["bogus"]},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "CONFIG_KNOB_UNKNOWN"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "allowed_crypto_families": ["lattice"]},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": True, "exp_err": None},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "anchor_pubkey": "A" * 2603},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "CRYPTO_KEY_INVALID"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "key_id": "with-pin", "pinned_policy_sha256": "a" * 64},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": [kat["pubkey"]]}, "sigs": [{"i": 0, "sig": kat["sig"]}]}, "policy_sha256": "a" * 64},
         "exp_ok": True, "exp_err": None},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "key_id": "no-pin"},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "signature_set": {"policy": {"alg": "ml-dsa-65", "m": 1, "pks": [kat["pubkey"]]}, "sigs": [{"i": 0, "sig": kat["sig"]}]}, "policy_sha256": "a" * 64},
         "exp_ok": True, "exp_err": None},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "required_role": "notary\x01"},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "PROVIDER_PROTOCOL_ERROR"},
        {"kind": "deleg_direct", "bin": str(ok_shim), "sha": ok_sha,
         "inp": {**sample_kat_inp, "required_role": "not_a_valid_role"},
         "kw": {"alg": "ml-dsa-65", "digest_b": sample_dig_b, "domain_prefix": "seallink-v1", "pk_raw": sample_pk_b, "sig_raw": sample_sig_b},
         "exp_ok": False, "exp_err": "PROVIDER_PROTOCOL_ERROR"},
        # Fast in-process custody checks via run_crypto_policy (kills custody mutants in <1ms)
        {"kind": "crypto", "bin": "relative-tv", "sha": ok_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "crypto", "bin": f"{sub_dir}/../ok-tv", "sha": ok_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "crypto", "bin": str(ok_shim), "sha": None, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "crypto", "bin": str(ok_shim), "sha": "0" * 64, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "crypto", "bin": str(sym_bin), "sha": ok_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "crypto", "bin": str(hardlink_bin), "sha": hl_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "crypto", "bin": str(td), "sha": ok_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "crypto", "bin": str(gw_bin), "sha": gw_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "crypto", "bin": str(noexec_bin), "sha": noexec_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "crypto", "bin": str(wdir_bin), "sha": wdir_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "crypto", "bin": str(td / "nonexistent-tv"), "sha": ok_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "PROVIDER_BINARY_UNTRUSTED"},
        # Boundary clock_skew_seconds before subprocess spawn
        {"kind": "crypto", "bin": str(ok_shim), "sha": ok_sha, "inp": {**sample_kat_inp, "clock_skew_seconds": 3601}, "verdict": "refuse", "code": "CONFIG_KNOB_UNKNOWN"},
        {"kind": "crypto", "bin": str(ok_shim), "sha": ok_sha, "inp": {**sample_kat_inp, "clock_skew_seconds": -1}, "verdict": "refuse", "code": "CONFIG_KNOB_UNKNOWN"},
        {"kind": "crypto", "bin": str(ok_shim), "sha": ok_sha, "inp": {**sample_kat_inp, "clock_skew_seconds": 0}, "verdict": "admit", "code": None},
        {"kind": "crypto", "bin": str(ok_shim), "sha": ok_sha, "inp": {**sample_kat_inp, "clock_skew_seconds": 3600}, "verdict": "admit", "code": None},
        # Direct subprocess runner checks (timeout, exact max_stdout_bytes boundary, stderr drain)
        {"kind": "subproc_ok", "argv": [sys.executable, "-B", "-S", "-c", "import sys; d=sys.stdin.buffer.read(); sys.stderr.buffer.write(b'e'*1024); sys.stdout.buffer.write(d)"], "stdin": b"abcd", "max_out": 4, "timeout_s": 2.0, "exp_rc": 0, "exp_out": b"abcd", "exp_to": False, "exp_ov": False},
        {"kind": "subproc_ov", "argv": [sys.executable, "-B", "-S", "-c", "import sys; sys.stdout.buffer.write(b'abcde')"], "stdin": b"", "max_out": 4, "timeout_s": 2.0, "exp_ov": True},
        {"kind": "subproc_to", "argv": [sys.executable, "-B", "-S", "-c", "import time; time.sleep(5)"], "stdin": b"", "max_out": 64, "timeout_s": 0.15, "exp_to": True},
        # Positive delegation (PQC + Git SSHSIG + env={} secret isolation)
        {"kind": "crypto", "bin": str(ok_shim), "sha": ok_sha, "inp": sample_kat_inp, "verdict": "admit", "code": None, "set_secret_env": True},
        {"kind": "crypto", "bin": str(ok_shim), "sha": ok_sha, "inp": sample_git_inp, "verdict": "admit", "code": None},
        {"kind": "crypto", "bin": str(refuse_valid_false_shim), "sha": refuse_valid_false_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "CRYPTO_SIGNATURE_INVALID"},
        {"kind": "crypto", "bin": str(env_refuse_shim), "sha": env_refuse_sha, "inp": sample_kat_inp, "verdict": "refuse", "code": "CRYPTO_KEY_INVALID"},
    ]

    for lbl, src, exp_code in rogue_specs:
        rpath = td / f"rogue-{lbl}"
        rsha = _write_exec_shim(rpath, src)
        cases.append({
            "kind": "crypto",
            "bin": str(rpath),
            "sha": rsha,
            "inp": sample_kat_inp,
            "verdict": "refuse",
            "code": exp_code,
        })

    # Exercise the server entry point in-process so its mutated function
    # actually owns the stdin/stdout exchange. No pure helper is routed here.
    anchor = {"key_id": "kat-ephemeral-key", "pubkey": kat["pubkey"], "roles": ["notary"], "alg": "ml-dsa-65"}
    pay = {"domain_tag": "seallink-kat/1", "domain_prefix": kat["domain_prefix"],
           "message_bytes_b64": pqc.b64url_encode(bytes.fromhex(kat["digest_hex"])),
           "crypto_policy": {"min_suite": "pqc-or-hybrid"}, "anchor": anchor,
           "signature": {"key_id": anchor["key_id"], "alg": "ml-dsa-65", "sig": kat["sig"]}}
    for variant, error in (("valid", None), ("unknown", "CRYPTO_ALG_UNSUPPORTED"),
                           ("denied", "CRYPTO_ALG_DENIED"), ("key_id", "CRYPTO_KEY_INVALID"),
                           ("binding", "WIRE_MEMBER"), ("noncanonical", "WIRE_NOT_CANONICAL"),
                           ("wrong_digest", "WIRE_MEMBER"), ("bad_digest_type", "WIRE_MEMBER"),
                           ("bad_direction", "WIRE_MEMBER"), ("bad_role", "WIRE_MEMBER"),
                           ("bad_operation", "WIRE_MEMBER"), ("sigset_pol_pin", None),
                           ("sigset_pk_anchor", None), ("git_valid", None)):
        payload = dict(pay)
        if variant in ("unknown", "denied"):
            payload["signature"] = dict(pay["signature"], alg="unknown-pq")
            if variant == "denied":
                payload["crypto_policy"] = dict(pay["crypto_policy"], denied_algorithms=["unknown-pq"])
        elif variant == "key_id":
            payload["signature"] = dict(pay["signature"], key_id="other")
        elif variant in ("sigset_pol_pin", "sigset_pk_anchor"):
            pol = {"alg": "ml-dsa-65", "m": 1, "pks": [kat["pubkey"]]}
            pol_sha = hashlib.sha256(cv.jcs_encode(pol).encode()).hexdigest()
            payload.pop("signature")
            payload["signature_set"] = {"policy": pol, "sigs": [{"i": 0, "sig": kat["sig"]}]}
            if variant == "sigset_pol_pin":
                payload["anchor"] = {"key_id": anchor["key_id"], "policy_sha256": pol_sha, "roles": ["notary"]}
                payload["pinned_policy_sha256"] = pol_sha
        elif variant == "git_valid":
            extracted = pqc.extract_git_armored_sshsig(gkat["git_object_utf8"].encode("utf-8"), "commit")
            assert extracted is not None
            m_git, armor_text = extracted
            parsed_git = pqc.parse_sshsig_armor(armor_text)
            assert parsed_git is not None
            payload = {
                "domain_tag": "curator-git-sshsig/2",
                "domain_prefix": "git",
                "raw_payload_sha512_hex": hashlib.sha512(m_git).hexdigest(),
                "client_version": "10.6p1",
                "crypto_policy": {"min_suite": "pqc-or-hybrid"},
                "anchor": {"key_id": "git-k1", "alg": gkat["alg"], "pubkey": gkat["pubkey"], "roles": ["git_commit_signer"]},
                "signature": {"key_id": "git-k1", "alg": gkat["alg"], "sig": pqc.b64url_encode(parsed_git["sig_raw"])},
            }
        framed = {"operation": "verify-signature", "payload": payload}
        rd = "sha256:" + hashlib.sha256(cv.jcs_encode(framed).encode()).hexdigest()
        req = {**framed, "type": "curator-provider-envelope/2", "direction": "request",
               "role": "trust-verifier/1", "provider_id": "audit", "operation_id": "a" * 32,
               "deadline_ms": 10000, "binding": {"request_digest": rd}}
        if variant == "binding":
            del req["binding"]
        elif variant == "wrong_digest":
            req["binding"] = {"request_digest": "sha256:" + "0" * 64}
        elif variant == "bad_digest_type":
            req["binding"] = {"request_digest": 123}
        elif variant == "bad_direction":
            req["direction"] = "response"
            req["verdict"] = "admit"
            del req["deadline_ms"]
        elif variant == "bad_role":
            req["role"] = "tool-provider/1"
        elif variant == "bad_operation":
            req["operation"] = "describe"
            rd = "sha256:" + hashlib.sha256(cv.jcs_encode({"operation": req["operation"], "payload": req["payload"]}).encode()).hexdigest()
            req["binding"] = {"request_digest": rd}
        raw = cv.jcs_encode(req).encode()
        cases.append({"kind": "stdio", "input": (b" " if variant == "noncanonical" else b"") + raw + b"\n",
                      "digest": rd, "error": error, "expect_suite": error is None})
    for malformed in (b"", b"{}\n", b"[]", b"{\n}", b"{}\r", b"null", b"x" * 4194305, b'{"operation_id":"a"}\n'):
        cases.append({"kind": "stdio", "input": malformed, "invalid": True})
    return cases


def _eval_delegation_case(base_ctx: cv.SpecContext, case: dict[str, Any]) -> bool:
    """Return True if case PASSES (i.e. mutant NOT killed on this case), False if mismatch (killed)."""
    kind = case["kind"]
    if kind == "stdio":
        stdin, stdout = sys.stdin, sys.stdout
        try:
            sys.stdin = io.TextIOWrapper(io.BytesIO(case["input"]))
            sys.stdout = io.TextIOWrapper(io.BytesIO())
            rc = cv._serve_trust_verifier_stdio(base_ctx)
            reply = sys.stdout.buffer.getvalue()
        finally:
            sys.stdin, sys.stdout = stdin, stdout
        if case.get("invalid"):
            return rc == 1 and not reply
        if rc or not reply.endswith(b"\n") or reply.count(b"\n") != 1:
            return False
        doc = _loads_strict_json(reply)
        if (doc.get("binding") != {"request_digest": case["digest"]}
                or doc.get("operation_id") != "a" * 32 or cv.run_wire_validate(base_ctx, {"doc": doc})["verdict"] != "admit"):
            return False
        error = case["error"]
        if error in ("WIRE_MEMBER", "WIRE_NOT_CANONICAL"):
            return doc.get("verdict") == "refuse" and doc.get("refusal_code") == error
        if case.get("expect_suite") and "suite_tier" not in doc.get("payload", {}):
            return False
        if error in ("CRYPTO_ALG_UNSUPPORTED", "CRYPTO_ALG_DENIED") and "suite_tier" in doc.get("payload", {}):
            return False
        return (doc.get("verdict") == "admit" and doc["payload"]["valid"] is (error is None)
                and doc["payload"].get("refusal_code") == error)
    if kind == "open_bin":
        fd, err = cv._open_and_verify_trust_verifier_bin(case["bin"], case["sha"])
        try:
            if case["exp_ok"]:
                return fd is not None and err is None
            return fd is None and err == case["exp_err"]
        finally:
            if isinstance(fd, int):
                try:
                    os.close(fd)
                except OSError:
                    pass
    if kind == "open_bin_toctou":
        # Real filesystem TOCTOU swap: replace regular target with a distinct inode between open()/fstat() and post-hash lstat()
        td_p = Path(case["dir"])
        t_bin = td_p / "toctou-target-tv"
        alt_bin = td_p / "toctou-alt-tv"
        t_sha = _write_exec_shim(t_bin, "#!/bin/sh\nexit 0\n", mode=0o700)
        _write_exec_shim(alt_bin, "#!/bin/sh\nexit 1\n", mode=0o700)
        orig_read = os.read
        swapped = False

        def _swap_on_read(fd_arg: int, n_arg: int) -> bytes:
            nonlocal swapped
            data = orig_read(fd_arg, n_arg)
            if not swapped:
                swapped = True
                os.replace(alt_bin, t_bin)
            return data

        os.read = _swap_on_read  # type: ignore[assignment]
        fd = None
        err = None
        try:
            fd, err = cv._open_and_verify_trust_verifier_bin(str(t_bin), t_sha)
        finally:
            os.read = orig_read  # type: ignore[assignment]
            if isinstance(fd, int):
                try:
                    os.close(fd)
                except OSError:
                    pass
            for p_rm in (t_bin, alt_bin):
                try:
                    p_rm.unlink()
                except OSError:
                    pass
        return fd is None and err == case["exp_err"]
    if kind == "deleg_direct":
        ctx_d = object.__new__(cv.SpecContext)
        ctx_d.__dict__.update(base_ctx.__dict__)
        setattr(ctx_d, "trust_verifier_bin", case["bin"])
        setattr(ctx_d, "trust_verifier_sha256", case["sha"])
        setattr(ctx_d, "delegated_calls", 0)
        ok, err = cv._delegate_verify_signature(ctx_d, case["inp"], **case["kw"])
        return ok is case["exp_ok"] and err == case["exp_err"]
    if kind == "crypto":
        # Lightweight clone sharing compiled schema caches
        ctx_d = object.__new__(cv.SpecContext)
        ctx_d.__dict__.update(base_ctx.__dict__)
        setattr(ctx_d, "trust_verifier_bin", case["bin"])
        setattr(ctx_d, "trust_verifier_sha256", case["sha"])
        setattr(ctx_d, "delegated_calls", 0)
        set_sec = bool(case.get("set_secret_env"))
        if set_sec:
            os.environ["CURATOR_MUT_SECRET"] = "must-not-leak"
        try:
            got = cv.run_crypto_policy(ctx_d, case["inp"])
        finally:
            if set_sec:
                os.environ.pop("CURATOR_MUT_SECRET", None)
        if got.get("verdict") != case["verdict"] or got.get("refusal_code") != case["code"]:
            return False
        if case["verdict"] == "admit" and getattr(ctx_d, "delegated_calls", 0) != 1:
            return False
        return True
    if kind == "subproc_ok":
        rc, out, to, ov = cv._run_bounded_subprocess(
            case["argv"],
            case["stdin"],
            timeout_s=case["timeout_s"],
            max_stdout_bytes=case["max_out"],
        )
        return rc == case["exp_rc"] and out == case["exp_out"] and to is case["exp_to"] and ov is case["exp_ov"]
    if kind == "subproc_ov":
        _, _, _, ov = cv._run_bounded_subprocess(
            case["argv"],
            case["stdin"],
            timeout_s=case["timeout_s"],
            max_stdout_bytes=case["max_out"],
        )
        return ov is True
    if kind == "subproc_to":
        rc, _, to, _ = cv._run_bounded_subprocess(
            case["argv"],
            case["stdin"],
            timeout_s=case["timeout_s"],
            max_stdout_bytes=case["max_out"],
        )
        return to is True and rc is None
    return False


def _is_killed_delegation(ctx: cv.SpecContext, deleg_cases: list[dict[str, Any]], func_name: str | None = None) -> bool:
    _KIND_FNS: dict[str, tuple[str, ...]] = {
        "stdio": ("_serve_trust_verifier_stdio",),
        "open_bin": ("_open_and_verify_trust_verifier_bin",),
        "open_bin_toctou": ("_open_and_verify_trust_verifier_bin",),
        "deleg_direct": ("_delegate_verify_signature", "_open_and_verify_trust_verifier_bin", "_run_bounded_subprocess"),
        "crypto": ("_delegate_verify_signature", "_open_and_verify_trust_verifier_bin", "_run_bounded_subprocess"),
        "subproc_ok": ("_run_bounded_subprocess",),
        "subproc_ov": ("_run_bounded_subprocess",),
        "subproc_to": ("_run_bounded_subprocess",),
    }
    for case in deleg_cases:
        if func_name is not None:
            allowed_fns = case.get("fns") or _KIND_FNS.get(case["kind"])
            if allowed_fns is not None and func_name not in allowed_fns:
                continue
        try:
            if not _eval_delegation_case(ctx, case):
                return True
        except _MutantTimeout:
            raise
        except Exception:
            return True
    return False


# Shared read-only fork state populated right before spawning POSIX worker pool
_FORK_MUTANTS: list[tuple[str, tuple[str, ...], str, str, Any, bool]] = []
_FORK_BASE_NS: dict[str, Any] = {}
_FORK_CTX: Any = None
_FORK_CASES: dict[str, list[dict[str, Any]]] = {}
_FORK_DELEG_CASES: list[dict[str, Any]] = []


_WORKER_HOT_CASES: dict[tuple[str, str], list[int]] = {}


def _eval_mutant_chunk(indices: list[int]) -> list[tuple[int, str, str, bool, str]]:
    """Evaluate a chunk of mutants and return (idx, mode, desc, is_deleg, outcome) with outcome in {killed, timeout, survived}."""
    use_alarm = hasattr(signal, "SIGALRM") and hasattr(signal, "setitimer")
    if use_alarm:
        signal.signal(signal.SIGALRM, _alarm_handler)
    results: list[tuple[int, str, str, bool, str]] = []
    for idx in indices:
        mode, runner_keys, desc, func_name, code_obj, is_helper = _FORK_MUTANTS[idx]
        ns = dict(_FORK_BASE_NS)
        is_deleg = "__delegation__" in runner_keys
        if use_alarm:
            signal.setitimer(signal.ITIMER_REAL, 10.0)
        outcome = "survived"
        try:
            exec(code_obj, ns)
            mfn = ns[func_name]
            if is_helper:
                orig_helper = getattr(cv, func_name)
                setattr(cv, func_name, mfn)
                try:
                    for rk in runner_keys:
                        if rk == "__delegation__":
                            if _is_killed_delegation(_FORK_CTX, _FORK_DELEG_CASES, func_name):
                                outcome = "killed"
                                break
                        else:
                            hot = _WORKER_HOT_CASES.setdefault((func_name, rk), [])
                            if _is_killed(cv.RUNNERS[rk], _FORK_CTX, _FORK_CASES[rk], hot):
                                outcome = "killed"
                                break
                finally:
                    setattr(cv, func_name, orig_helper)
            else:
                rk0 = runner_keys[0]
                hot = _WORKER_HOT_CASES.setdefault((func_name, rk0), [])
                if _is_killed(mfn, _FORK_CTX, _FORK_CASES[rk0], hot):
                    outcome = "killed"
        except _MutantTimeout:
            outcome = "timeout"
        except Exception:
            outcome = "killed"
        finally:
            if use_alarm:
                signal.setitimer(signal.ITIMER_REAL, 0)
        results.append((idx, mode, desc, is_deleg, outcome))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Honest 5-mode AST mutation audit (HIGH-3, B-T01, D9-N1)")
    parser.add_argument("--show-survivors", action="store_true", help="Print surviving and timed-out mutants for test tightening")
    parser.add_argument("--filter-func", default=None, help="Optional single function name to audit (debugging)")
    parser.add_argument(
        "--jobs",
        type=int,
        default=min(8, os.cpu_count() or 1),
        help="Parallel worker count on POSIX fork platforms (1 for sequential)",
    )
    args = parser.parse_args()

    verifier_path = ROOT / "tools" / "curator_verifier.py"
    source = verifier_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(verifier_path))
    errors = _mapping_errors(tree)
    if errors:
        for error in errors:
            print(f"mutation_audit FAILED: {error}", file=sys.stderr)
        return 1
    valid_refusal_codes = _load_registered_refusal_codes()

    ctx = cv.SpecContext(ROOT)
    cases_by_runner: dict[str, list[dict[str, Any]]] = {k: [] for k in cv.RUNNERS}
    # Include ALL vector suites under vectors/, including refusal-coverage-matrix.json (D8-T07), parsed strictly (XC-02)
    for p in sorted((ROOT / "vectors").glob("*.json")):
        suite_doc = _loads_strict_json(p.read_text(encoding="utf-8"))
        for c in suite_doc["cases"]:
            cases_by_runner[c["runner"]].append(c)

    # Memoize pure mathematical PQC signature verification across unchanged curator_pqc module
    orig_verify_sig = pqc.verify_signature_bytes
    orig_verify_git = pqc.verify_git_sshsig_sha512_bytes
    sig_cache: dict[tuple[Any, ...], tuple[bool, str | None]] = {}
    git_sig_cache: dict[tuple[Any, ...], tuple[bool, str | None]] = {}

    def _cached_verify_sig(
        alg: str,
        pk_raw: bytes,
        sig_raw: bytes,
        digest_32b: bytes,
        domain_prefix: str = "seallink-v1",
    ) -> tuple[bool, str | None]:
        key = (alg, bytes(pk_raw) if isinstance(pk_raw, (bytes, bytearray)) else pk_raw,
               bytes(sig_raw) if isinstance(sig_raw, (bytes, bytearray)) else sig_raw,
               bytes(digest_32b) if isinstance(digest_32b, (bytes, bytearray)) else digest_32b,
               domain_prefix)
        res = sig_cache.get(key)
        if res is None:
            res = orig_verify_sig(alg, pk_raw, sig_raw, digest_32b, domain_prefix)
            sig_cache[key] = res
        return res

    def _cached_verify_git(
        alg: str,
        pk_raw: bytes,
        sig_raw: bytes,
        sha512_64b: bytes,
        namespace: str = "git",
    ) -> tuple[bool, str | None]:
        key = (alg, bytes(pk_raw) if isinstance(pk_raw, (bytes, bytearray)) else pk_raw,
               bytes(sig_raw) if isinstance(sig_raw, (bytes, bytearray)) else sig_raw,
               bytes(sha512_64b) if isinstance(sha512_64b, (bytes, bytearray)) else sha512_64b,
               namespace)
        res = git_sig_cache.get(key)
        if res is None:
            res = orig_verify_git(alg, pk_raw, sig_raw, sha512_64b, namespace)
            git_sig_cache[key] = res
        return res

    pqc.verify_signature_bytes = _cached_verify_sig
    pqc.verify_git_sshsig_sha512_bytes = _cached_verify_git
    try:
        with tempfile.TemporaryDirectory(prefix="curator-mut-deleg-") as td_str:
            deleg_cases = _build_delegation_harness(Path(td_str))
            for idx_dc, dc in enumerate(deleg_cases):
                if not _eval_delegation_case(ctx, dc):
                    print(f"ERROR: baseline unmutated delegation harness failed case #{idx_dc} ({dc.get('kind')})!", file=sys.stderr)
                    return 1

            base_ns: dict[str, Any] = dict(vars(cv))
            # Sanity check + warm validator/PQC caches + sort cases fastest-first per runner
            for rk, fn in cv.RUNNERS.items():
                timed_cases: list[tuple[float, dict[str, Any]]] = []
                for case in cases_by_runner[rk]:
                    ts = time.perf_counter()
                    got = fn(ctx, case["inputs"])
                    dt = time.perf_counter() - ts
                    exp = case["expected"]
                    if (
                        got.get("verdict") != exp["verdict"]
                        or got.get("refusal_code") != exp["refusal_code"]
                        or (got.get("outputs") or {}) != (exp.get("outputs") or {})
                    ):
                        print(f"ERROR: baseline unmutated runner {rk} failed case {case['case_id']}!", file=sys.stderr)
                        return 1
                    timed_cases.append((dt, case))
                timed_cases.sort(key=lambda pair: pair[0])
                cases_by_runner[rk] = [c for _, c in timed_cases]

            # Per-mode [killed, timeouts, total]
            stats: dict[str, list[int]] = {
                "refusal-return": [0, 0, 0],
                "wrong-code": [0, 0, 0],
                "boundary": [0, 0, 0],
                "logic": [0, 0, 0],
                "boolop": [0, 0, 0],
            }
            vector_modes = {mode: [0, 0, 0] for mode in stats}
            vec_killed = 0
            vec_timeouts = 0
            vec_total = 0
            deleg_killed = 0
            deleg_timeouts = 0
            deleg_total = 0
            survivors: list[tuple[str, str]] = []
            timed_out: list[tuple[str, str]] = []

            mutants = list(_iter_mutants(tree, str(verifier_path), valid_refusal_codes, filter_func=args.filter_func))
            global _FORK_MUTANTS, _FORK_BASE_NS, _FORK_CTX, _FORK_CASES, _FORK_DELEG_CASES
            _FORK_MUTANTS = mutants
            _FORK_BASE_NS = base_ns
            _FORK_CTX = ctx
            _FORK_CASES = cases_by_runner
            _FORK_DELEG_CASES = deleg_cases

            njobs = max(1, int(args.jobs))
            can_fork = njobs > 1 and hasattr(os, "fork") and "fork" in mp.get_all_start_methods()
            if can_fork and len(mutants) >= njobs * 4:
                # Contiguous small chunks keep per-function killer-case caches warm while load-balancing dynamically
                chunk_size = 24
                chunks = [list(range(start, min(start + chunk_size, len(mutants)))) for start in range(0, len(mutants), chunk_size)]
                with mp.get_context("fork").Pool(processes=njobs) as pool:
                    flat = [item for chunk_res in pool.imap_unordered(_eval_mutant_chunk, chunks) for item in chunk_res]
                flat.sort(key=lambda item: item[0])
            else:
                flat = _eval_mutant_chunk(list(range(len(mutants))))

            for _, mode, desc, is_deleg, outcome in flat:
                stats[mode][2] += 1
                if is_deleg:
                    deleg_total += 1
                else:
                    vec_total += 1
                    vector_modes[mode][2] += 1
                    if outcome in ("killed", "timeout"):
                        vector_modes[mode][int(outcome == "timeout")] += 1
                if outcome == "killed":
                    stats[mode][0] += 1
                    if is_deleg:
                        deleg_killed += 1
                    else:
                        vec_killed += 1
                elif outcome == "timeout":
                    stats[mode][1] += 1
                    if is_deleg:
                        deleg_timeouts += 1
                    else:
                        vec_timeouts += 1
                    timed_out.append((mode, desc))
                else:
                    survivors.append((mode, desc))
    finally:
        pqc.verify_signature_bytes = orig_verify_sig
        pqc.verify_git_sshsig_sha512_bytes = orig_verify_git

    total_killed = sum(v[0] for v in stats.values())
    total_timeouts = sum(v[1] for v in stats.values())
    total_mutants = sum(v[2] for v in stats.values())
    kill_pct = round((100.0 * total_killed / total_mutants) if total_mutants else 0.0, 2)
    vector_only_kill_pct = round((100.0 * vec_killed / vec_total) if vec_total else 0.0, 2)

    floor_doc = _loads_strict_json((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))
    floors = floor_doc["floors"]
    min_kill = floors["min_mutation_kill_pct"]
    per_mode = floors["min_mutation_kill_pct_by_mode"]
    if (type(min_kill) not in (int, float) or not 95.5 <= min_kill <= 100
            or set(per_mode) != set(_MODE_MIN)
            or any(type(per_mode[m]) not in (int, float) or not minimum <= per_mode[m] <= 100
                   for m, minimum in _MODE_MIN.items())):
        print("mutation_audit FAILED: missing or weakened mutation floors", file=sys.stderr)
        return 1

    failed = not total_mutants
    for mode, (k, to, t) in stats.items():
        vk, vto, vt = vector_modes[mode]
        floor = per_mode[mode]
        passed = bool(vt and t and vk * 100 >= floor * vt and k * 100 >= floor * t)
        if not passed and not args.filter_func:
            failed = True
        label = "PASS" if passed else "FAIL"
        print(f"{mode}: vectors={vk}/{vt} ({100*vk/(vt or 1):.3f}%, to={vto}), "
              f"overall={k}/{t} ({100*k/(t or 1):.3f}%, to={to}), "
              f"delegation={k-vk}/{t-vt} (to={to-vto}), floor={floor}% {label}")
    print(f"mapping: unmapped=0, delegation={len(_IPC)}, public_helpers={len(HELPER_TO_RUNNERS)-len(_IPC)}")
    if args.show_survivors:
        if survivors:
            print(f"Surviving mutants ({len(survivors)}):", file=sys.stderr)
            for m, d in survivors:
                print(f"  [{m}] {d}", file=sys.stderr)
        if timed_out:
            print(f"Timed-out mutants (NOT counted as kills, {len(timed_out)}):", file=sys.stderr)
            for m, d in timed_out:
                print(f"  [{m}] {d}", file=sys.stderr)

    if not args.filter_func and (not vec_total or vec_killed * 100 < min_kill * vec_total
                                  or total_killed * 100 < min_kill * total_mutants):
        failed = True
    if args.filter_func:
        print("Filtered diagnostic only. A complete audit is required to certify floors.")
        return 0 if total_mutants else 1
    if failed:
        print(
            f"mutation_audit FAILED: vector_only_kill_pct={vector_only_kill_pct}% ({vec_killed}/{vec_total}, to={vec_timeouts}), "
            f"overall_kill_pct={kill_pct}% ({total_killed}/{total_mutants}, to={total_timeouts}), "
            f"delegation={deleg_killed}/{deleg_total} (to={deleg_timeouts}), floor={min_kill}%",
            file=sys.stderr,
        )
        return 1

    print(
        f"mutation_audit OK: vector_only_kill_pct={vector_only_kill_pct}% ({vec_killed}/{vec_total}, to={vec_timeouts}), "
        f"overall_kill_pct={kill_pct}% ({total_killed}/{total_mutants}, to={total_timeouts}), "
        f"delegation={deleg_killed}/{deleg_total} (to={deleg_timeouts}), floor={min_kill}%"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
