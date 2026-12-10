#!/usr/bin/env python3
"""Curator v2 Honest Five-Mode AST Mutation Audit (CONFORMANCE.md §4).

Mutates pure-function runners (`run_*`) and security helpers in
`tools/curator_verifier.py` across 5 deterministic AST mutation classes:
  1. refusal-return: replace `return _refuse(...)` with `return _ok()` (and helper refusal/2-tuple returns)
  2. wrong-code:     swap literal refusal code in `return _refuse("CODE", ...)` (and helper refusal/2-tuple returns)
  3. boundary:       flip `<`/`<=` and `>`/`>=` on ALL boundary comparisons inside `if`-tests (incl. nested BoolOp/UnaryOp & chained `a <= b <= c`)
  4. logic:          flip `==`/`!=` and `in`/`not in` on ALL non-dispatcher comparisons inside `if`-tests
  5. boolop:         flip `and` <-> `or` on boolean guard expressions (`ast.BoolOp`, T-2; excluding ONLY strict 2-operand plain-Name `(err, val)` pairs)

Compiles each mutated `FunctionDef` into a shallow copy of the loaded verifier
module namespace and runs all cases targeting that runner across `vectors/*.json`
(including `vectors/refusal-coverage-matrix.json`, plus a targeted custody &
delegation harness for `--trust-verifier-bin` helpers), enforcing
`min_mutation_kill_pct` from `conformance/floor.json`.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import multiprocessing as mp
import os
import signal
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import curator_pqc as pqc  # noqa: E402
import curator_verifier as cv  # noqa: E402


HELPER_TO_RUNNERS: dict[str, tuple[str, ...]] = {
    "h_tag": ("artifact_target_id", "trust_proof_gate"),
    "jcs_encode": ("jcs_canonical", "wire_validate", "artifact_target_id"),
    "_es6_format_float": ("digest_compute", "__delegation__"),
    "_jcs_encode_rfc8785": ("digest_compute", "__delegation__"),
    "_check_toml_frac": ("digest_compute",),
    "_validate_toml_ast": ("digest_compute", "__delegation__"),
    "_parse_raw_toml_to_ast": ("digest_compute", "__delegation__"),
    "_check_string_hygiene": ("wire_validate", "profile_gate", "__delegation__"),
    "_decode_hex_exact": ("crypto_policy", "trust_proof_gate"),
    "_lexical_prepass": ("wire_validate",),
    "_has_lone_surrogate_escape": ("wire_validate", "__delegation__"),
    "_check_depth_and_values": ("wire_validate", "v1_translate", "__delegation__"),
    "_has_bad_number_tokens": ("wire_validate",),
    "_module_closure_satisfied": ("wire_validate", "profile_gate"),
    "_check_typed_lf_tab_and_signed": ("wire_validate",),
    "_is_valid_artifact_identity": ("wire_validate", "artifact_target_id"),
    "_validate_semantic_schema_nodes": ("wire_validate",),
    "_validate_endpoint": ("repo_cache_key", "git_resolve_and_delta", "digest_compute"),
    "_canonical_endpoint": ("repo_cache_key", "digest_compute"),
    "_has_bad_url_path_segments": ("repo_cache_key", "git_resolve_and_delta", "http_redirects"),
    "_is_v1_forbidden_mcp": ("v1_translate",),
    "_validate_rel_path_segments": ("dir_tree_digest", "dependency_resolve", "profile_gate", "__delegation__"),
    "_is_ignorable_os_file": ("dir_tree_digest",),
    "_path_fold_keys": ("dir_tree_digest", "ownership_and_commands"),
    "_validate_tree_paths_cr_lock_005": ("dir_tree_digest", "profile_gate", "__delegation__"),
    "_validate_ascii_a_label_host": ("repo_cache_key", "git_resolve_and_delta", "http_redirects", "__delegation__"),
    "_validate_ascii_host_and_port": ("repo_cache_key", "git_resolve_and_delta", "http_redirects"),
    "_resolve_anchor_lineages": ("trust_proof_gate", "wire_validate", "crypto_policy"),
    "_validate_trust_anchors_wire": ("wire_validate",),
    "_check_anchor_constraints": ("crypto_policy", "trust_proof_gate"),
    "_origin": ("http_redirects", "wire_validate"),
    "_is_ssrf_blocked_ip": ("http_redirects", "wire_validate"),
    "_ssrf_blocked_for_target": ("http_redirects",),
    "_endpoint_in_allowlist": ("http_redirects",),
    "_parse_strict_semver": ("git_resolve_and_delta", "dependency_resolve", "policy_eval"),
    "_compare_prerelease": ("git_resolve_and_delta", "dependency_resolve"),
    "_matches_comparator": ("git_resolve_and_delta", "dependency_resolve"),
    "_matches_range": ("git_resolve_and_delta", "dependency_resolve"),
    "_norm_cmd": ("ownership_and_commands",),
    "_parse_strict_bool": ("policy_eval",),
    "_check_launch_spec_w3": ("wire_validate",),
    "_check_url_ssrf_w3": ("wire_validate", "profile_gate", "__delegation__"),
    "_validate_w3_wire_semantics": ("wire_validate", "__delegation__"),
    "_matches_denied_selector": ("home_launch_gate", "__delegation__"),
    "_check_sig_alg_policy": ("crypto_policy",),
    "_compare_semver": ("policy_eval", "wire_validate"),
    "_parse_semver_for_compare": ("policy_eval", "wire_validate"),
    "_compare_semver_tuple": ("policy_eval", "wire_validate", "git_resolve_and_delta", "dependency_resolve"),
    "_iter_toml_bare_value_tokens": ("digest_compute", "__delegation__"),
    "_extract_seallink_verified_materials": ("crypto_policy", "trust_proof_gate"),
    "_extract_sub_verified_materials": ("crypto_policy", "trust_proof_gate"),
    "_strip_transport_proxy_env": ("http_redirects", "git_resolve_and_delta"),
    "_has_leaked_transport_proxy_env": ("http_redirects", "git_resolve_and_delta"),
    "_expected_ssh_host_key_alias": ("git_resolve_and_delta",),
    "_ascii_star_glob_match": ("provider_gate", "home_launch_gate"),
    "_decode_canonical_padded_b64": ("wire_validate", "profile_gate"),
    "_is_shared_tmp_path": ("profile_gate",),
    "_v1_extract_ref_pin": ("v1_translate",),
    "_get_refusal_codes": ("verdict_compose",),
    # Wave 1-3 hardening helpers (draft.8)
    "_u151_is_idna2008_valid": ("repo_cache_key", "git_resolve_and_delta", "http_redirects"),
    "_parse_semver_200": ("policy_eval", "wire_validate", "git_resolve_and_delta", "dependency_resolve"),
    "_compare_prerelease_safe": ("policy_eval", "wire_validate", "git_resolve_and_delta", "dependency_resolve"),
    "_compare_semver_safe": ("policy_eval", "wire_validate"),
    "_parse_v1_strict": ("v1_translate",),
    "_has_proto_pollution_keys": ("v1_translate",),
    "_is_valid_git_tag_name": ("v1_translate", "wire_validate", "git_resolve_and_delta", "__delegation__"),
    "_is_valid_mcp_package_ref": ("v1_translate", "wire_validate"),
    "_is_shell_script_path": ("v1_translate",),
    "_validate_git_endpoint_and_ssrf": ("v1_translate", "wire_validate"),
    "_v1_validate_mcp_decl": ("v1_translate",),
    "_v1_validate_tool_dep": ("v1_translate",),
    "_v1_parse_source_def": ("v1_translate", "__delegation__"),
    "_v1_validate_cap_obj": ("v1_translate",),
    "_canonical_pk_materials": ("crypto_policy", "trust_proof_gate", "wire_validate"),
    "_extract_seallink_policy_all_materials": ("crypto_policy", "trust_proof_gate"),
    "_parse_ver_tuple": ("crypto_policy",),
    "_parse_comparator": ("git_resolve_and_delta", "dependency_resolve"),
    "_is_valid_range_syntax": ("v1_translate", "git_resolve_and_delta", "dependency_resolve"),
    "_validate_passthrough_env_name": ("provider_gate", "home_launch_gate", "policy_eval"),
    "_is_structurally_unsafe_tmp_path": ("profile_gate",),
    "_is_blocked_scratch_dir": ("profile_gate",),
    "_go_embed_seg_matches_dotgit": ("profile_gate",),
    # Wave 4 honest 5-mode additions (NEW-MUT-1, D8-T07)
    "_prescan_toml_1_0": ("digest_compute", "__delegation__"),
    "_parse_strict_json": ("wire_validate", "profile_gate", "__delegation__"),
    "_allowed_lf_tab_signed_specs": ("wire_validate",),
    "_u151_nfc": (
        "wire_validate",
        "dir_tree_digest",
        "ownership_and_commands",
        "v1_translate",
        "git_resolve_and_delta",
        "dependency_resolve",
        "profile_gate",
        "__delegation__",
    ),
    "_open_and_verify_trust_verifier_bin": ("__delegation__",),
    "_run_bounded_subprocess": ("__delegation__",),
    "_delegate_verify_signature": ("__delegation__",),
}

_DISP_NAMES = frozenset({
    "op",
    "action",
    "phase",
    "sp",
    "obj_type",
    "kind",
    "role",
    "operation",
    "direction",
    "host_op",
    "legacy_kind",
    "scope_kind",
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


def _iter_mutants(tree: ast.Module, filename: str):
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
            # Mode 1 & 2: return _refuse("CODE", ...) in runners
            if (
                not is_helper
                and isinstance(sub, ast.Return)
                and isinstance(sub.value, ast.Call)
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
                yield ("refusal-return", runner_keys, f"{func_name}:L{sub.lineno} _refuse({orig_code!r})->_ok()", func_name, co1, False)

                alt = "WIRE_TYPE" if orig_code == "WIRE_JSON" else "WIRE_JSON"
                orig_arg0 = orig_val.args[0]
                orig_val.args[0] = ast.Constant(value=alt)
                co2 = _compile_func(node)
                orig_val.args[0] = orig_arg0
                yield ("wrong-code", runner_keys, f"{func_name}:L{sub.lineno} {orig_code}->{alt}", func_name, co2, False)

            # Mode 1 & 2 for helper functions returning refusal code strings or 2-tuples ("CODE", None) / (None, "CODE") / (False, "CODE")
            if is_helper and isinstance(sub, ast.Return):
                if isinstance(sub.value, ast.Constant) and isinstance(sub.value.value, str) and sub.value.value.isupper():
                    orig_code = sub.value.value
                    orig_val = sub.value
                    sub.value = ast.Constant(value=None)
                    co1 = _compile_func(node)
                    sub.value = orig_val
                    yield ("refusal-return", runner_keys, f"{func_name}:L{sub.lineno} {orig_code!r}->None", func_name, co1, True)

                    alt = "WIRE_TYPE" if orig_code == "WIRE_JSON" else "WIRE_JSON"
                    sub.value = ast.Constant(value=alt)
                    co2 = _compile_func(node)
                    sub.value = orig_val
                    yield ("wrong-code", runner_keys, f"{func_name}:L{sub.lineno} {orig_code}->{alt}", func_name, co2, True)
                elif isinstance(sub.value, ast.Tuple) and len(sub.value.elts) == 2:
                    for elt_idx in (0, 1):
                        elt = sub.value.elts[elt_idx]
                        if (
                            isinstance(elt, ast.Constant)
                            and isinstance(elt.value, str)
                            and elt.value.isupper()
                        ):
                            orig_code = elt.value
                            orig_e0 = sub.value.elts[0]
                            is_false_err_tuple = (
                                elt_idx == 1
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
                                sub.value.elts[elt_idx] = ast.Constant(value=None)
                                co1 = _compile_func(node)
                                sub.value.elts[elt_idx] = elt
                                desc_r = (
                                    f"{func_name}:L{sub.lineno} ({orig_code!r},...)->(None,...)"
                                    if elt_idx == 0
                                    else f"{func_name}:L{sub.lineno} (...,{orig_code!r})->(...,None)"
                                )
                            yield ("refusal-return", runner_keys, desc_r, func_name, co1, True)

                            alt = "WIRE_TYPE" if orig_code == "WIRE_JSON" else "WIRE_JSON"
                            sub.value.elts[elt_idx] = ast.Constant(value=alt)
                            co2 = _compile_func(node)
                            sub.value.elts[elt_idx] = elt
                            yield ("wrong-code", runner_keys, f"{func_name}:L{sub.lineno} {orig_code}->{alt}", func_name, co2, True)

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

                        is_op_dispatch = isinstance(lhs, ast.Name) and lhs.id in _DISP_NAMES
                        if not is_op_dispatch:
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

            # Mode 5 (T-2): BoolOp (and <-> or) on security-guard If boolean expressions
            if isinstance(sub, ast.If) and isinstance(sub.test, ast.BoolOp):
                is_disp_boolop = any(
                    isinstance(v, ast.Compare)
                    and isinstance(v.left, ast.Name)
                    and v.left.id in _DISP_NAMES
                    for v in sub.test.values
                )
                # Restrict BoolOp mutation to direct refusal/boolean/error decision guards
                is_decision_guard = len(sub.body) == 1 and isinstance(
                    sub.body[0], (ast.Return, ast.Raise)
                )
                if is_decision_guard and not is_disp_boolop and not _is_err_pair(sub.test):
                    orig_bop = sub.test.op
                    new_bop = ast.Or() if isinstance(orig_bop, ast.And) else ast.And()
                    bname = "And->Or" if isinstance(orig_bop, ast.And) else "Or->And"
                    sub.test.op = new_bop
                    co5 = _compile_func(node)
                    sub.test.op = orig_bop
                    yield ("boolop", runner_keys, f"{func_name}:L{sub.lineno} {bname}", func_name, co5, is_helper)


def _is_killed(fn: Any, ctx: cv.SpecContext, cases: list[dict[str, Any]]) -> bool:
    for case in cases:
        try:
            got = fn(ctx, case["inputs"])
        except Exception:
            return True
        exp = case["expected"]
        if (
            got.get("verdict") != exp["verdict"]
            or got.get("refusal_code") != exp["refusal_code"]
            or (got.get("outputs") or {}) != (exp.get("outputs") or {})
        ):
            return True
    return False


def _write_exec_shim(path: Path, body: str, mode: int = 0o700) -> str:
    path.write_text(body, encoding="utf-8")
    os.chmod(path, mode)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _build_delegation_harness(td: Path) -> list[dict[str, Any]]:
    """Build fast, self-contained custody & delegation checks compatible across baseline and W1.3."""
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

    # Rogue shims for _delegate_verify_signature & _run_bounded_subprocess
    rogue_specs: list[tuple[str, str, str]] = [
        ("nonzero", "#!/bin/sh\nexit 2\n", "PROVIDER_PROTOCOL_ERROR"),
        ("nonzero_with_out", "#!/bin/sh\nprintf '{\"a\":1}\\n'\nexit 2\n", "PROVIDER_PROTOCOL_ERROR"),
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
            "overflow",
            f"#!/bin/sh\nexec {py} -B -S -c 'import sys; sys.stdout.buffer.write(b\"x\"*(4*1024*1024+512))'\n",
            "PROVIDER_PROTOCOL_ERROR",
        ),
    ]

    import base64
    sample_dig_b = bytes.fromhex(kat["digest_hex"])
    sample_pk_b = base64.urlsafe_b64decode(kat["pubkey"] + "=" * ((-len(kat["pubkey"])) % 4))
    sample_sig_b = base64.urlsafe_b64decode(kat["sig"] + "=" * ((-len(kat["sig"])) % 4))

    cases: list[dict[str, Any]] = [
        # Direct _parse_strict_json unit-level verification (kills exact error-code & refusal-return mutants)
        {"kind": "parse_json", "raw": b'{"a":1}', "kw": {"max_bytes": 7}, "exp_err": None, "exp_obj": {"a": 1}},
        {"kind": "parse_json", "raw": b'{"a":1}', "kw": {"max_bytes": 6}, "exp_err": "WIRE_SIZE"},
        {"kind": "parse_json", "raw": 123, "kw": {}, "exp_err": "WIRE_SIZE"},
        {"kind": "parse_json", "raw": b'\xef\xbb\xbf{"a":1}', "kw": {}, "exp_err": "WIRE_JSON"},
        {"kind": "parse_json", "raw": b'\xff{"a":1}', "kw": {}, "exp_err": "WIRE_JSON"},
        {"kind": "parse_json", "raw": b'{bad}', "kw": {}, "exp_err": "WIRE_JSON"},
        {"kind": "parse_json", "raw": b'[1,2]', "kw": {}, "exp_err": "WIRE_JSON"},
        {"kind": "parse_json", "raw": b'{"a":"\\uD800"}', "kw": {}, "exp_err": "WIRE_STRING"},
        {"kind": "parse_json", "raw": b'{"a":1,"a":2}', "kw": {}, "exp_err": "WIRE_DUPLICATE"},
        {"kind": "parse_json", "raw": b'{"a":1.5}', "kw": {}, "exp_err": "WIRE_NUMBER"},
        {"kind": "parse_json", "raw": b'{"a":123456789012345678901}', "kw": {}, "exp_err": "WIRE_NUMBER"},
        {"kind": "parse_json", "raw": b'{"a":null}', "kw": {"forbid_null": True}, "exp_err": "WIRE_MEMBER"},
        {"kind": "parse_json", "raw": b'{"a":null}', "kw": {"forbid_null": False}, "exp_err": None, "exp_obj": {"a": None}},
        {"kind": "parse_json", "raw": b'{"a":"x\\ny"}', "kw": {"forbid_lf_tab": True}, "exp_err": "WIRE_STRING"},
        # Direct DEC-18 _prescan_toml_1_0 / _iter_toml_bare_value_tokens / _parse_raw_toml_to_ast checks
        # (verified directly so Python 3.14 tomllib cannot mask bugs in the Python 3.15+ TOML 1.0 pre-scanner)
        {"kind": "prescan_toml", "raw": 'a = "\ud800"', "exp_err": "WIRE_STRING"},
        {"kind": "prescan_toml", "raw": 'a = "\udfff"', "exp_err": "WIRE_STRING"},
        {"kind": "prescan_toml", "raw": 'a = "\\', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = "\\e" "', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = "\\x41"', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = "\\q" "', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = "\\u123" "', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = "\\u123g"', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = "\\uD800"', "exp_err": "WIRE_STRING"},
        {"kind": "prescan_toml", "raw": 'a = "\\uDFFF"', "exp_err": "WIRE_STRING"},
        {"kind": "prescan_toml", "raw": 'a = "\\uD7FF\\uE000\\U0010FFFF"', "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = "\\U00110000" "', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = """x\\ \ny"""', "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = """x\\ ', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = """x\\ y"""', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = """hi"""""', "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = """hi', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = "hi\n""', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = "hi', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": "a = '''hi'''''", "exp_err": None},
        {"kind": "prescan_toml", "raw": "a = '''hi", "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": "a = 'hi\n''", "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": "a = 'hi", "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = { b = 1 # c\n}', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = [ 1 # c\n]', "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = { b = 1\n}', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = { b = 1, }', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = { b = 1,', "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = { , }', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = {', "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = [ { b = 1, c = [2, 3] }, {} ]', "exp_err": None, "exp_bare": 'a = [ { b = 1, c = [2, 3] }, {} ]'},
        {"kind": "prescan_toml", "raw": 'a = [ { b = 1 }, { c = 2\n} ]', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = [ [ 1 ], { c = 2, } ]', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = { b = 1 } # ok\n', "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = {} # ok\n', "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = { b = [1\n, 2] }', "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = { b = [1] # c\n}', "exp_err": "WIRE_MEMBER"},
        {"kind": "prescan_toml", "raw": 'a = ' + '{k=' * 63 + '1' + '}' * 63, "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = ' + '{k=' * 64 + '1' + '}' * 64, "exp_err": "WIRE_SIZE"},
        {"kind": "prescan_toml", "raw": 'a = ' + '[' * 63 + '1' + ']' * 63, "exp_err": None},
        {"kind": "prescan_toml", "raw": 'a = ' + '[' * 64 + '1' + ']' * 64, "exp_err": "WIRE_SIZE"},
        {"kind": "toml_bare_tokens", "bare": 'a = [ { b = 1, c = [2, 3] }, {}, 4 ]\n[hdr]\nd = 5\n', "exp_tokens": ["1", "2", "3", "4", "5"]},
        {"kind": "toml_bare_tokens", "bare": 'a = [ { b = 1 }, 4 ]', "exp_tokens": ["1", "4"]},
        {"kind": "parse_toml", "raw": 123, "exp_err": "WIRE_MEMBER"},
        {"kind": "parse_toml", "raw": 't = 12:30', "exp_err": "WIRE_MEMBER"},
        {"kind": "parse_toml", "raw": 't = 12:30:60', "exp_err": "WIRE_MEMBER"},
        {"kind": "parse_toml", "raw": 't = 12:30:00.1234567', "exp_err": "WIRE_MEMBER"},
        {"kind": "parse_toml", "raw": 'n = 123456789012345678901', "exp_err": "WIRE_NUMBER"},
        {"kind": "parse_toml", "raw": 'f = 1e400', "exp_err": "WIRE_NUMBER"},
        {"kind": "parse_toml", "raw": 'a = [', "exp_err": "WIRE_MEMBER"},
        # Direct pure-Python helper contract checks (raw lone surrogates & fallback-masked return tuples)
        {"kind": "validate_toml_ast", "fns": ("_validate_toml_ast",), "node": {"toml_type": "string", "value": "a\ud800"}, "exp_err": "WIRE_STRING"},
        {"kind": "validate_toml_ast", "fns": ("_validate_toml_ast",), "node": {"toml_type": "string", "value": "a\udfff"}, "exp_err": "WIRE_STRING"},
        {"kind": "validate_toml_ast", "fns": ("_validate_toml_ast",), "node": {"toml_type": "string", "value": "a\ud7ff\ue000"}, "exp_err": None},
        {"kind": "validate_toml_ast", "fns": ("_validate_toml_ast",), "node": {"toml_type": "table", "value": {1: {"toml_type": "string", "value": "x"}}}, "exp_err": "WIRE_MEMBER"},
        {"kind": "validate_toml_ast", "fns": ("_validate_toml_ast",), "node": {"toml_type": "table", "value": {"k\ud800": {"toml_type": "string", "value": "x"}}}, "exp_err": "WIRE_STRING"},
        {"kind": "validate_toml_ast", "fns": ("_validate_toml_ast",), "node": {"toml_type": "table", "value": {"k\udfff": {"toml_type": "string", "value": "x"}}}, "exp_err": "WIRE_STRING"},
        {"kind": "validate_toml_ast", "fns": ("_validate_toml_ast",), "node": {"toml_type": "float", "value": "+1"}, "exp_err": "WIRE_NUMBER"},
        {"kind": "validate_toml_ast", "fns": ("_validate_toml_ast",), "node": {"toml_type": "float", "value": "-0"}, "exp_err": "WIRE_NUMBER"},
        {"kind": "validate_toml_ast", "fns": ("_validate_toml_ast",), "node": {"toml_type": "float", "value": " 1"}, "exp_err": "WIRE_NUMBER"},
        {"kind": "jcs_rfc8785", "fns": ("_jcs_encode_rfc8785",), "val": "a\ud800", "exp_err": "WIRE_STRING"},
        {"kind": "jcs_rfc8785", "fns": ("_jcs_encode_rfc8785",), "val": "a\udfff", "exp_err": "WIRE_STRING"},
        {"kind": "jcs_rfc8785", "fns": ("_jcs_encode_rfc8785",), "val": "a\ud7ff\ue000", "exp_err": None},
        {"kind": "jcs_rfc8785", "fns": ("_jcs_encode_rfc8785",), "val": {"k\ud800": 1}, "exp_err": "WIRE_STRING"},
        {"kind": "jcs_rfc8785", "fns": ("_jcs_encode_rfc8785",), "val": {"k\udfff": 1}, "exp_err": "WIRE_STRING"},
        {"kind": "jcs_rfc8785", "fns": ("_jcs_encode_rfc8785",), "val": {1: "v"}, "exp_err": "WIRE_STRING"},
        {"kind": "es6_float", "fns": ("_es6_format_float",), "val": float("nan"), "exp_err": "WIRE_NUMBER"},
        {"kind": "es6_float", "fns": ("_es6_format_float",), "val": float("inf"), "exp_err": "WIRE_NUMBER"},
        {"kind": "es6_float", "fns": ("_es6_format_float",), "val": -0.0, "exp_str": "0"},
        {"kind": "es6_float", "fns": ("_es6_format_float",), "val": 0.0, "exp_str": "0"},
        {"kind": "es6_float", "fns": ("_es6_format_float",), "val": -1.5, "exp_str": "-1.5"},
        {"kind": "es6_float", "fns": ("_es6_format_float",), "val": 1.23e20, "exp_str": "123000000000000000000"},
        {"kind": "es6_float", "fns": ("_es6_format_float",), "val": 1.23e21, "exp_str": "1.23e+21"},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"\\uD800"', "exp": True},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"\\uDBFF"', "exp": True},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"\\uDC00"', "exp": True},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"\\uDFFF"', "exp": True},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"\\uD800\\uDC00"', "exp": False},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"\\uDBFF\\uDFFF"', "exp": False},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"\\u123g"', "exp": False},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"\\u12"', "exp": False},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"\\uD800\\u12"', "exp": True},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"x\\"\\uD800"', "exp": True},
        {"kind": "lone_surr", "fns": ("_has_lone_surrogate_escape",), "text": '"a\\\\" "\\uD800"', "exp": True},
        {"kind": "u151_nfc", "fns": ("_u151_nfc",), "s": "\ud7a4\u11a8", "exp": "\ud7a4\u11a8"},
        {"kind": "u151_nfc", "fns": ("_u151_nfc",), "s": "a\u0301\u0300", "exp": "\u00e1\u0300"},
        {"kind": "u151_nfc", "fns": ("_u151_nfc",), "s": "a\u0300\u0300", "exp": "\u00e0\u0300"},
        {"kind": "u151_nfc", "fns": ("_u151_nfc",), "s": "a\u0302\u0301", "exp": "\u1ea5"},
        {"kind": "u151_nfc", "fns": ("_u151_nfc",), "s": "a\u0301\u0301", "exp": "\u00e1\u0301"},
        {"kind": "depth_vals", "fns": ("_check_depth_and_values",), "node": [True, None, 0, cv.MAX_UINT53], "kw": {"allow_negative": False}, "exp_err": None},
        {"kind": "depth_vals", "fns": ("_check_depth_and_values",), "node": [-1], "kw": {"allow_negative": False}, "exp_err": "WIRE_NUMBER"},
        {"kind": "depth_vals", "fns": ("_check_depth_and_values",), "node": [1.5], "kw": {"allow_negative": False}, "exp_err": "WIRE_NUMBER"},
        {"kind": "depth_vals", "fns": ("_check_depth_and_values",), "node": [cv.MAX_UINT53 + 1], "kw": {"allow_negative": False}, "exp_err": "WIRE_NUMBER"},
        {"kind": "depth_vals", "fns": ("_check_depth_and_values",), "node": eval("[" * cv.MAX_JSON_DEPTH + "1" + "]" * cv.MAX_JSON_DEPTH), "kw": {}, "exp_err": None},
        {"kind": "depth_vals", "fns": ("_check_depth_and_values",), "node": eval("[" * (cv.MAX_JSON_DEPTH + 1) + "1" + "]" * (cv.MAX_JSON_DEPTH + 1)), "kw": {}, "exp_err": "WIRE_SIZE"},
        {"kind": "depth_vals", "fns": ("_check_depth_and_values",), "node": eval("{'a':" * cv.MAX_JSON_DEPTH + "1" + "}" * cv.MAX_JSON_DEPTH), "kw": {}, "exp_err": None},
        {"kind": "depth_vals", "fns": ("_check_depth_and_values",), "node": eval("{'a':" * (cv.MAX_JSON_DEPTH + 1) + "1" + "}" * (cv.MAX_JSON_DEPTH + 1)), "kw": {}, "exp_err": "WIRE_SIZE"},
        {"kind": "v1_src", "fns": ("_v1_parse_source_def",), "sdef": {}, "allow_local": True, "exp_err": "SCOPE_SOURCE_INVALID"},
        {"kind": "v1_src", "fns": ("_v1_parse_source_def",), "sdef": {"kind": "local", "url": "https://example.com/a.git"}, "allow_local": True, "exp_err": "SCOPE_SOURCE_INVALID"},
        {"kind": "v1_src", "fns": ("_v1_parse_source_def",), "sdef": {"url": ""}, "allow_local": True, "exp_err": "SCOPE_SOURCE_INVALID"},
        {"kind": "v1_src", "fns": ("_v1_parse_source_def",), "sdef": {"url": 123}, "allow_local": True, "exp_err": "SCOPE_SOURCE_INVALID"},
        {"kind": "v1_src", "fns": ("_v1_parse_source_def",), "sdef": {"kind": "git", "path": "sub"}, "allow_local": True, "exp_err": "SCOPE_SOURCE_INVALID"},
        {"kind": "v1_src", "fns": ("_v1_parse_source_def",), "sdef": {"path": "../x"}, "allow_local": True, "exp_err": "SCOPE_SOURCE_INVALID"},
        {"kind": "v1_src", "fns": ("_v1_parse_source_def",), "sdef": {"kind": "git"}, "allow_local": True, "exp_err": "SCOPE_SOURCE_INVALID"},
        {"kind": "v1_src", "fns": ("_v1_parse_source_def",), "sdef": {"url": "https://example.com/a.git"}, "allow_local": True, "exp_err": None},
        # Direct defense-in-depth unit checks for pure helpers whose callers/schemas also pre-validate
        {"kind": "str_hygiene", "fns": ("_check_string_hygiene",), "s": "a\ud800", "exp": False},
        {"kind": "str_hygiene", "fns": ("_check_string_hygiene",), "s": "a\udfff", "exp": False},
        {"kind": "str_hygiene", "fns": ("_check_string_hygiene",), "s": "a\ud7ff\ue000", "exp": True},
        {"kind": "tree_paths", "fns": ("_validate_tree_paths_cr_lock_005",), "items": [("a", "dir"), ("a", "file")], "exp_err": "TREE_UNSAFE"},
        {"kind": "tree_paths", "fns": ("_validate_tree_paths_cr_lock_005",), "items": [("a/b.txt", "file"), ("a", "file")], "exp_err": "TREE_UNSAFE"},
        {"kind": "tree_paths", "fns": ("_validate_tree_paths_cr_lock_005",), "items": [("a", "file"), ("a", "dir")], "exp_err": "TREE_UNSAFE"},
        {"kind": "tree_paths", "fns": ("_validate_tree_paths_cr_lock_005",), "items": [("A/b.txt", "file"), ("a", "dir")], "exp_err": "TREE_UNSAFE"},
        {"kind": "tree_paths", "fns": ("_validate_tree_paths_cr_lock_005",), "items": [("a/b.txt", "file"), ("a", "dir")], "exp_err": None},
        {"kind": "tree_paths", "fns": ("_validate_tree_paths_cr_lock_005",), "items": [("a/b.txt", "file"), ("a/c.txt", "file")], "exp_err": None},
        {"kind": "url_ssrf_w3", "fns": ("_check_url_ssrf_w3",), "url": "https://example.com/a b", "exp_err": "WIRE_MEMBER"},
        {"kind": "url_ssrf_w3", "fns": ("_check_url_ssrf_w3",), "url": "https://example.com/a\u0080", "exp_err": "WIRE_MEMBER"},
        {"kind": "url_ssrf_w3", "fns": ("_check_url_ssrf_w3",), "url": "https://example.com/a\u009f", "exp_err": "WIRE_MEMBER"},
        {"kind": "url_ssrf_w3", "fns": ("_check_url_ssrf_w3",), "url": "https:///a", "exp_err": "WIRE_MEMBER"},
        {"kind": "url_ssrf_w3", "fns": ("_check_url_ssrf_w3",), "url": "https://u@example.com/a", "exp_err": "WIRE_MEMBER"},
        {"kind": "url_ssrf_w3", "fns": ("_check_url_ssrf_w3",), "url": "https://a_b.example.com/a", "exp_err": "WIRE_MEMBER"},
        {"kind": "url_ssrf_w3", "fns": ("_check_url_ssrf_w3",), "url": "https://example.com/a!", "exp_err": None},
        {"kind": "denied_sel", "fns": ("_matches_denied_selector",), "arg": "--danger=1", "denied": {"--danger"}, "exp": True},
        {"kind": "denied_sel", "fns": ("_matches_denied_selector",), "arg": "-/", "denied": {"-z"}, "exp": True},
        {"kind": "denied_sel", "fns": ("_matches_denied_selector",), "arg": "-a", "denied": {"--a"}, "exp": False},
        {"kind": "denied_sel", "fns": ("_matches_denied_selector",), "arg": "-ab", "denied": {"--abcd"}, "exp": True},
        {"kind": "denied_sel", "fns": ("_matches_denied_selector",), "arg": "--a_b_c", "denied": {"--abcdef"}, "exp": True},
        {"kind": "denied_sel", "fns": ("_matches_denied_selector",), "arg": "--ok", "denied": {"--danger"}, "exp": False},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": 123, "exp": False},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "", "exp": False},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "v" * 129, "exp": False},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "v" * 128, "exp": True},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "v", "exp": True},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "a..b", "exp": False},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "a@{b", "exp": False},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "a//b", "exp": False},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "a/.b", "exp": False},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "a./b", "exp": False},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "v\u0080", "exp": False},
        {"kind": "git_tag", "fns": ("_is_valid_git_tag_name",), "tag": "v\u009f", "exp": False},
        {"kind": "rel_path", "fns": ("_validate_rel_path_segments",), "path": "", "exp_err": "TREE_UNSAFE"},
        {"kind": "rel_path", "fns": ("_validate_rel_path_segments",), "path": "/a", "exp_err": "TREE_UNSAFE"},
        {"kind": "rel_path", "fns": ("_validate_rel_path_segments",), "path": "a/", "exp_err": "TREE_UNSAFE"},
        {"kind": "rel_path", "fns": ("_validate_rel_path_segments",), "path": "a b", "exp_err": None},
        {"kind": "rel_path", "fns": ("_validate_rel_path_segments",), "path": "a\x7fb", "exp_err": "TREE_UNSAFE"},
        {"kind": "rel_path", "fns": ("_validate_rel_path_segments",), "path": "a\u009fb", "exp_err": "TREE_UNSAFE"},
        {"kind": "rel_path", "fns": ("_validate_rel_path_segments",), "path": "a\u00a1b", "exp_err": None},
        {"kind": "alabel_host", "fns": ("_validate_ascii_a_label_host",), "host": "", "exp": None},
        {"kind": "alabel_host", "fns": ("_validate_ascii_a_label_host",), "host": "caf\u00e9.com", "exp": None},
        {"kind": "alabel_host", "fns": ("_validate_ascii_a_label_host",), "host": "xn--abc-.com", "exp": None},
        {"kind": "alabel_host", "fns": ("_validate_ascii_a_label_host",), "host": "xn--11b5f.com", "exp": None},
        {"kind": "alabel_host", "fns": ("_validate_ascii_a_label_host",), "host": "example.com", "exp": "example.com"},
        {"kind": "w3_sem", "fns": ("_validate_w3_wire_semantics",), "obj_type": "curator-skillfile/2",
         "doc": {"sources": {"__proto__": {"kind": "git", "url": "https://github.com/org/repo.git"}}}, "exp_err": "WIRE_MEMBER"},
        {"kind": "w3_sem", "fns": ("_validate_w3_wire_semantics",), "obj_type": "curator-skillfile/2",
         "doc": {"mcp": [{"name": "m1", "server": {"kind": "package", "package_ref": "bad/../pkg"}}]}, "exp_err": "WIRE_MEMBER"},
        {"kind": "w3_sem", "fns": ("_validate_w3_wire_semantics",), "obj_type": "curator-lock/2",
         "doc": {"scope": "project", "entries": [{"resource_id": {"scope": "project", "kind": "mcp", "source_id": "git:s", "dir": "", "name": "m1"}, "mcp_pin": {"server_kind": "package", "package_ref": "bad/../pkg"}}]}, "exp_err": "WIRE_MEMBER"},
        {"kind": "w3_sem", "fns": ("_validate_w3_wire_semantics",), "obj_type": "curator-journal/2",
         "doc": {"lock_keys": ["con.lock"], "steps": [{"op": "create"}]}, "exp_err": "WIRE_MEMBER"},
        {"kind": "w3_sem", "fns": ("_validate_w3_wire_semantics",), "obj_type": "curator-journal/2",
         "doc": {"lock_keys": ["scope-profile-con.lock"], "steps": [{"op": "create"}]}, "exp_err": "WIRE_MEMBER"},
        {"kind": "w3_sem", "fns": ("_validate_w3_wire_semantics",), "obj_type": "curator-journal/2",
         "doc": {"lock_keys": ["claims.lock", "claims.lock"], "steps": [{"op": "create"}]}, "exp_err": "WIRE_MEMBER"},
        # Direct _open_and_verify_trust_verifier_bin custody checks (verifies exact (fd, err) return tuple)
        {"kind": "open_bin", "bin": "", "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": "/tmp/a\x00b", "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": "relative-tv", "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": f"{sub_dir}/../ok-tv", "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(ok_shim), "sha": None, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(ok_shim), "sha": "0" * 64, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(sym_bin), "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(hardlink_bin), "sha": hl_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(td), "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(gw_bin), "sha": gw_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(noexec_bin), "sha": noexec_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(wdir_bin), "sha": wdir_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
        {"kind": "open_bin", "bin": str(td / "nonexistent-tv"), "sha": ok_sha, "exp_ok": False, "exp_err": "PROVIDER_BINARY_UNTRUSTED"},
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
        # Fast in-process custody checks first (kills custody mutants in <1ms)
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

    return cases


def _eval_delegation_case(base_ctx: cv.SpecContext, case: dict[str, Any]) -> bool:
    """Return True if case PASSES (i.e. mutant NOT killed on this case), False if mismatch (killed)."""
    kind = case["kind"]
    if kind == "parse_json":
        obj, err = cv._parse_strict_json(case["raw"], **case["kw"])
        if err != case["exp_err"]:
            return False
        if "exp_obj" in case and obj != case["exp_obj"]:
            return False
        return True
    if kind == "prescan_toml":
        bare, err = cv._prescan_toml_1_0(case["raw"])
        if err != case["exp_err"]:
            return False
        if "exp_bare" in case and bare != case["exp_bare"]:
            return False
        return True
    if kind == "toml_bare_tokens":
        return cv._iter_toml_bare_value_tokens(case["bare"]) == case["exp_tokens"]
    if kind == "parse_toml":
        ast_obj, err = cv._parse_raw_toml_to_ast(case["raw"])
        return err == case["exp_err"] and (ast_obj is None if case["exp_err"] is not None else ast_obj is not None)
    if kind == "validate_toml_ast":
        return cv._validate_toml_ast(case["node"]) == case["exp_err"]
    if kind == "jcs_rfc8785":
        try:
            cv._jcs_encode_rfc8785(case["val"])
            return case["exp_err"] is None
        except ValueError as exc:
            return str(exc) == case["exp_err"]
    if kind == "es6_float":
        try:
            got_s = cv._es6_format_float(case["val"])
            return "exp_err" not in case and got_s == case["exp_str"]
        except ValueError as exc:
            return case.get("exp_err") == str(exc)
    if kind == "lone_surr":
        return cv._has_lone_surrogate_escape(case["text"]) is case["exp"]
    if kind == "u151_nfc":
        return cv._u151_nfc(case["s"]) == case["exp"]
    if kind == "depth_vals":
        return cv._check_depth_and_values(case["node"], **case["kw"]) == case["exp_err"]
    if kind == "v1_src":
        res, err = cv._v1_parse_source_def(case["sdef"], allow_local=case["allow_local"])
        return err == case["exp_err"] and (res is None if case["exp_err"] is not None else res is not None)
    if kind == "str_hygiene":
        return cv._check_string_hygiene(case["s"]) is case["exp"]
    if kind == "tree_paths":
        return cv._validate_tree_paths_cr_lock_005(base_ctx, case["items"]) == case["exp_err"]
    if kind == "url_ssrf_w3":
        return cv._check_url_ssrf_w3(case["url"]) == case["exp_err"]
    if kind == "denied_sel":
        return cv._matches_denied_selector(case["arg"], case["denied"]) is case["exp"]
    if kind == "git_tag":
        return cv._is_valid_git_tag_name(case["tag"]) is case["exp"]
    if kind == "rel_path":
        return cv._validate_rel_path_segments(case["path"]) == case["exp_err"]
    if kind == "alabel_host":
        return cv._validate_ascii_a_label_host(case["host"]) == case["exp"]
    if kind == "w3_sem":
        return cv._validate_w3_wire_semantics(base_ctx, case["doc"], case["obj_type"]) == case["exp_err"]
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
        "parse_json": ("_parse_strict_json", "_delegate_verify_signature"),
        "prescan_toml": ("_prescan_toml_1_0", "_parse_raw_toml_to_ast"),
        "toml_bare_tokens": ("_iter_toml_bare_value_tokens",),
        "parse_toml": ("_parse_raw_toml_to_ast", "_prescan_toml_1_0", "_iter_toml_bare_value_tokens"),
        "open_bin": ("_open_and_verify_trust_verifier_bin",),
        "deleg_direct": ("_delegate_verify_signature", "_open_and_verify_trust_verifier_bin", "_run_bounded_subprocess", "_parse_strict_json"),
        "crypto": ("_delegate_verify_signature", "_open_and_verify_trust_verifier_bin", "_run_bounded_subprocess", "_parse_strict_json"),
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
        except Exception:
            return True
    return False


class _MutantTimeout(Exception):
    pass


def _alarm_handler(_signum: int, _frame: Any) -> None:
    raise _MutantTimeout()


# Shared read-only fork state populated right before spawning POSIX worker pool
_FORK_MUTANTS: list[tuple[str, tuple[str, ...], str, str, Any, bool]] = []
_FORK_BASE_NS: dict[str, Any] = {}
_FORK_CTX: Any = None
_FORK_CASES: dict[str, list[dict[str, Any]]] = {}
_FORK_DELEG_CASES: list[dict[str, Any]] = []


def _eval_mutant_chunk(indices: list[int]) -> list[tuple[int, str, str, bool]]:
    use_alarm = hasattr(signal, "SIGALRM") and hasattr(signal, "setitimer")
    if use_alarm:
        signal.signal(signal.SIGALRM, _alarm_handler)
    results: list[tuple[int, str, str, bool]] = []
    for idx in indices:
        mode, runner_keys, desc, func_name, code_obj, is_helper = _FORK_MUTANTS[idx]
        ns = dict(_FORK_BASE_NS)
        is_deleg = "__delegation__" in runner_keys
        if use_alarm:
            signal.setitimer(signal.ITIMER_REAL, 5.0 if is_deleg else 2.5)
        try:
            exec(code_obj, ns)
            mfn = ns[func_name]
            if is_helper:
                orig_helper = getattr(cv, func_name)
                setattr(cv, func_name, mfn)
                try:
                    killed = False
                    for rk in runner_keys:
                        if rk == "__delegation__":
                            if _is_killed_delegation(_FORK_CTX, _FORK_DELEG_CASES, func_name):
                                killed = True
                                break
                        elif _is_killed(cv.RUNNERS[rk], _FORK_CTX, _FORK_CASES[rk]):
                            killed = True
                            break
                finally:
                    setattr(cv, func_name, orig_helper)
            else:
                killed = _is_killed(mfn, _FORK_CTX, _FORK_CASES[runner_keys[0]])
        except Exception:
            killed = True
        finally:
            if use_alarm:
                signal.setitimer(signal.ITIMER_REAL, 0)
        results.append((idx, mode, desc, killed))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Honest 5-mode AST mutation audit (incl. BoolOp & RCM)")
    parser.add_argument("--show-survivors", action="store_true", help="Print surviving mutants for test tightening")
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

    ctx = cv.SpecContext(ROOT)
    cases_by_runner: dict[str, list[dict[str, Any]]] = {k: [] for k in cv.RUNNERS}
    # Include ALL vector suites under vectors/, including refusal-coverage-matrix.json (D8-T07)
    for p in sorted((ROOT / "vectors").glob("*.json")):
        for c in cv.load_json(p)["cases"]:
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

            stats: dict[str, list[int]] = {
                "refusal-return": [0, 0],
                "wrong-code": [0, 0],
                "boundary": [0, 0],
                "logic": [0, 0],
                "boolop": [0, 0],
            }
            survivors: list[tuple[str, str]] = []

            mutants = list(_iter_mutants(tree, str(verifier_path)))
            global _FORK_MUTANTS, _FORK_BASE_NS, _FORK_CTX, _FORK_CASES, _FORK_DELEG_CASES
            _FORK_MUTANTS = mutants
            _FORK_BASE_NS = base_ns
            _FORK_CTX = ctx
            _FORK_CASES = cases_by_runner
            _FORK_DELEG_CASES = deleg_cases

            njobs = max(1, int(args.jobs))
            can_fork = njobs > 1 and hasattr(os, "fork") and "fork" in mp.get_all_start_methods()
            if can_fork and len(mutants) >= njobs * 4:
                chunks = [list(range(w, len(mutants), njobs)) for w in range(njobs)]
                with mp.get_context("fork").Pool(processes=njobs) as pool:
                    flat = [item for chunk_res in pool.map(_eval_mutant_chunk, chunks) for item in chunk_res]
                flat.sort(key=lambda item: item[0])
            else:
                flat = _eval_mutant_chunk(list(range(len(mutants))))

            for _, mode, desc, killed in flat:
                stats[mode][1] += 1
                if killed:
                    stats[mode][0] += 1
                else:
                    survivors.append((mode, desc))
    finally:
        pqc.verify_signature_bytes = orig_verify_sig
        pqc.verify_git_sshsig_sha512_bytes = orig_verify_git

    total_killed = sum(v[0] for v in stats.values())
    total_mutants = sum(v[1] for v in stats.values())
    kill_pct = round((100.0 * total_killed / total_mutants) if total_mutants else 0.0, 2)

    floor_doc = json.loads((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))
    min_kill = float(floor_doc.get("floors", {}).get("min_mutation_kill_pct", 0.0))

    mode_summary = ", ".join(
        f"{m}={k}/{t} ({(100.0 * k / t if t else 100.0):.1f}%)"
        for m, (k, t) in stats.items()
    )
    if args.show_survivors and survivors:
        print(f"Surviving mutants ({len(survivors)}):", file=sys.stderr)
        for m, d in survivors:
            print(f"  [{m}] {d}", file=sys.stderr)

    if kill_pct < min_kill:
        print(
            f"mutation_audit FAILED: kill_pct={kill_pct}% < floor {min_kill}% "
            f"(killed={total_killed}/{total_mutants}; {mode_summary})",
            file=sys.stderr,
        )
        return 1

    print(
        f"mutation_audit OK: kill_pct={kill_pct}% (floor={min_kill}%), "
        f"killed={total_killed}/{total_mutants} [{mode_summary}]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
