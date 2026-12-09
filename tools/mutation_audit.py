#!/usr/bin/env python3
"""Curator v2 Five-Mode AST Mutation Audit (CONFORMANCE.md §4).

Mutates pure-function runners (`run_*`) and security helpers in
`tools/curator_verifier.py` across 5 deterministic AST mutation classes:
  1. refusal-return: replace `return _refuse(...)` with `return _ok()`
  2. wrong-code:     swap literal refusal code in `return _refuse("CODE", ...)`
  3. boundary:       flip `<`/`<=` and `>`/`>=` on boundary comparisons
  4. logic:          flip `==`/`!=` and `in`/`not in` on guard conditions
  5. boolop:         flip `and` <-> `or` on boolean guard expressions (`ast.BoolOp`, T-2)

Compiles each mutated `FunctionDef` into a shallow copy of the loaded verifier
module namespace and runs all cases targeting that runner across `vectors/*.json`,
enforcing `min_mutation_kill_pct` from `conformance/floor.json`.
"""

from __future__ import annotations

import argparse
import ast
import json
import multiprocessing as mp
import os
import signal
import sys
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
    "_es6_format_float": ("digest_compute",),
    "_jcs_encode_rfc8785": ("digest_compute",),
    "_check_toml_frac": ("digest_compute",),
    "_validate_toml_ast": ("digest_compute",),
    "_parse_raw_toml_to_ast": ("digest_compute",),
    "_check_string_hygiene": ("wire_validate", "profile_gate"),
    "_decode_hex_exact": ("crypto_policy", "trust_proof_gate"),
    "_lexical_prepass": ("wire_validate",),
    "_has_lone_surrogate_escape": ("wire_validate",),
    "_check_depth_and_values": ("wire_validate", "v1_translate"),
    "_has_bad_number_tokens": ("wire_validate",),
    "_module_closure_satisfied": ("wire_validate", "profile_gate"),
    "_check_typed_lf_tab_and_signed": ("wire_validate",),
    "_is_valid_artifact_identity": ("wire_validate", "artifact_target_id"),
    "_validate_semantic_schema_nodes": ("wire_validate",),
    "_validate_endpoint": ("repo_cache_key", "git_resolve_and_delta", "digest_compute"),
    "_canonical_endpoint": ("repo_cache_key", "digest_compute"),
    "_has_bad_url_path_segments": ("repo_cache_key", "git_resolve_and_delta", "http_redirects"),
    "_is_v1_forbidden_mcp": ("v1_translate",),
    "_validate_rel_path_segments": ("dir_tree_digest", "dependency_resolve", "profile_gate"),
    "_is_ignorable_os_file": ("dir_tree_digest",),
    "_path_fold_keys": ("dir_tree_digest", "ownership_and_commands"),
    "_validate_tree_paths_cr_lock_005": ("dir_tree_digest", "profile_gate"),
    "_validate_ascii_a_label_host": ("repo_cache_key", "git_resolve_and_delta", "http_redirects"),
    "_validate_ascii_host_and_port": ("repo_cache_key", "git_resolve_and_delta", "http_redirects"),
    "_resolve_anchor_lineages": ("trust_proof_gate", "wire_validate"),
    "_validate_trust_anchors_wire": ("wire_validate",),
    "_check_anchor_constraints": ("crypto_policy", "trust_proof_gate"),
    "_origin": ("http_redirects",),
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
    "_check_url_ssrf_w3": ("wire_validate", "profile_gate"),
    "_validate_w3_wire_semantics": ("wire_validate",),
    "_matches_denied_selector": ("home_launch_gate",),
    "_check_sig_alg_policy": ("crypto_policy",),
    "_compare_semver": ("policy_eval", "wire_validate"),
    "_parse_semver_for_compare": ("policy_eval", "wire_validate"),
    "_compare_semver_tuple": ("policy_eval", "wire_validate", "git_resolve_and_delta", "dependency_resolve"),
    "_iter_toml_bare_value_tokens": ("digest_compute",),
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
    # Wave 1-3 hardening helpers (draft.8; _prescan_toml_1_0 is shadowed by Py3.11 strict TOML 1.0 tomllib and verified on Py3.15)
    "_u151_is_idna2008_valid": ("repo_cache_key", "git_resolve_and_delta", "http_redirects"),
    "_parse_semver_200": ("policy_eval", "wire_validate", "git_resolve_and_delta", "dependency_resolve"),
    "_compare_prerelease_safe": ("policy_eval", "wire_validate", "git_resolve_and_delta", "dependency_resolve"),
    "_compare_semver_safe": ("policy_eval", "wire_validate"),
    "_parse_v1_strict": ("v1_translate",),
    "_has_proto_pollution_keys": ("v1_translate",),
    "_is_valid_git_tag_name": ("v1_translate", "wire_validate", "git_resolve_and_delta"),
    "_is_valid_mcp_package_ref": ("v1_translate", "wire_validate"),
    "_is_shell_script_path": ("v1_translate",),
    "_validate_git_endpoint_and_ssrf": ("v1_translate", "wire_validate"),
    "_v1_validate_mcp_decl": ("v1_translate",),
    "_v1_validate_tool_dep": ("v1_translate",),
    "_v1_parse_source_def": ("v1_translate",),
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
}


def _iter_mutants(tree: ast.Module, filename: str):
    """Yield (mode, runner_keys, desc, func_name, code_obj, is_helper) for all run_* and security helpers.

    Applies each single-node AST mutation in-place, compiles the mutated FunctionDef,
    and restores the original AST node immediately (avoiding O(N^2) copy.deepcopy overhead).
    """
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

            # Mode 1 & 2 for helper functions returning refusal code strings or ("CODE", None) tuples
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
                elif (
                    isinstance(sub.value, ast.Tuple)
                    and len(sub.value.elts) == 2
                    and isinstance(sub.value.elts[0], ast.Constant)
                    and isinstance(sub.value.elts[0].value, str)
                    and sub.value.elts[0].value.isupper()
                ):
                    orig_code = sub.value.elts[0].value
                    orig_elt0 = sub.value.elts[0]
                    sub.value.elts[0] = ast.Constant(value=None)
                    co1 = _compile_func(node)
                    sub.value.elts[0] = orig_elt0
                    yield ("refusal-return", runner_keys, f"{func_name}:L{sub.lineno} ({orig_code!r},None)->(None,None)", func_name, co1, True)

            # Mode 3: boundary (< <-> <=, > <-> >=) inside if-tests
            if isinstance(sub, ast.If) and isinstance(sub.test, ast.Compare) and len(sub.test.ops) == 1:
                op = sub.test.ops[0]
                flip_map = {
                    ast.Lt: ast.LtE,
                    ast.LtE: ast.Lt,
                    ast.Gt: ast.GtE,
                    ast.GtE: ast.Gt,
                }
                for src_cls, dst_cls in flip_map.items():
                    if isinstance(op, src_cls):
                        sub.test.ops[0] = dst_cls()
                        co3 = _compile_func(node)
                        sub.test.ops[0] = op
                        yield ("boundary", runner_keys, f"{func_name}:L{sub.lineno} {src_cls.__name__}->{dst_cls.__name__}", func_name, co3, is_helper)
                        break

                # Mode 4: logic (== <-> !=, in <-> not in) on non-dispatcher guards
                logic_map = {
                    ast.Eq: ast.NotEq,
                    ast.NotEq: ast.Eq,
                    ast.In: ast.NotIn,
                    ast.NotIn: ast.In,
                }
                disp_names = {
                    "op", "action", "phase", "sp", "obj_type", "kind",
                    "role", "operation", "direction", "host_op", "legacy_kind", "scope_kind",
                }
                is_op_dispatch = (
                    isinstance(sub.test.left, ast.Name)
                    and sub.test.left.id in disp_names
                )
                if not is_op_dispatch:
                    for src_cls, dst_cls in logic_map.items():
                        if isinstance(op, src_cls):
                            sub.test.ops[0] = dst_cls()
                            co4 = _compile_func(node)
                            sub.test.ops[0] = op
                            yield ("logic", runner_keys, f"{func_name}:L{sub.lineno} {src_cls.__name__}->{dst_cls.__name__}", func_name, co4, is_helper)
                            break

            # Mode 5 (T-2): BoolOp (and <-> or) on security-guard If boolean expressions
            if isinstance(sub, ast.If) and isinstance(sub.test, ast.BoolOp):
                disp_names = {
                    "op", "action", "phase", "sp", "obj_type", "kind",
                    "role", "operation", "direction", "host_op", "legacy_kind", "scope_kind",
                }
                is_disp_boolop = any(
                    isinstance(v, ast.Compare)
                    and isinstance(v.left, ast.Name)
                    and v.left.id in disp_names
                    for v in sub.test.values
                )
                # Restrict BoolOp mutation to direct refusal/boolean/error decision guards
                # (excludes non-refusal structural traversal wrappers like `if isinstance(x, dict) and "k" in x: ...`)
                is_decision_guard = len(sub.body) == 1 and isinstance(
                    sub.body[0], (ast.Return, ast.Raise)
                )
                # Exclude mathematically equivalent `(err is not None or val is None)` paired error-tuple checks
                val_names = [
                    v.id if isinstance(v, ast.Name)
                    else (v.left.id if isinstance(v, ast.Compare) and isinstance(v.left, ast.Name) else "")
                    for v in sub.test.values
                ]
                is_err_pair = (
                    isinstance(sub.test.op, ast.Or)
                    and any("err" in vn for vn in val_names)
                    and any(
                        isinstance(v, ast.Compare)
                        and any(isinstance(c, ast.Constant) and c.value is None for c in v.comparators)
                        or isinstance(v, ast.UnaryOp) and isinstance(v.op, ast.Not)
                        for v in sub.test.values
                    )
                )
                if is_decision_guard and not is_disp_boolop and not is_err_pair:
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


class _MutantTimeout(Exception):
    pass


def _alarm_handler(_signum: int, _frame: Any) -> None:
    raise _MutantTimeout()


# Shared read-only fork state populated right before spawning POSIX worker pool
_FORK_MUTANTS: list[tuple[str, tuple[str, ...], str, str, Any, bool]] = []
_FORK_BASE_NS: dict[str, Any] = {}
_FORK_CTX: Any = None
_FORK_CASES: dict[str, list[dict[str, Any]]] = {}


def _eval_mutant_chunk(indices: list[int]) -> list[tuple[int, str, str, bool]]:
    use_alarm = hasattr(signal, "SIGALRM") and hasattr(signal, "setitimer")
    if use_alarm:
        signal.signal(signal.SIGALRM, _alarm_handler)
    results: list[tuple[int, str, str, bool]] = []
    for idx in indices:
        mode, runner_keys, desc, func_name, code_obj, is_helper = _FORK_MUTANTS[idx]
        ns = dict(_FORK_BASE_NS)
        if use_alarm:
            signal.setitimer(signal.ITIMER_REAL, 2.5)
        try:
            exec(code_obj, ns)
            mfn = ns[func_name]
            if is_helper:
                orig_helper = getattr(cv, func_name)
                setattr(cv, func_name, mfn)
                try:
                    killed = any(
                        _is_killed(cv.RUNNERS[rk], _FORK_CTX, _FORK_CASES[rk])
                        for rk in runner_keys
                    )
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
    parser = argparse.ArgumentParser(description="Curator v2 5-mode AST mutation audit (incl. BoolOp)")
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
    for p in sorted((ROOT / "vectors").glob("*.json")):
        if p.name == "refusal-coverage-matrix.json":
            continue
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
        global _FORK_MUTANTS, _FORK_BASE_NS, _FORK_CTX, _FORK_CASES
        _FORK_MUTANTS = mutants
        _FORK_BASE_NS = base_ns
        _FORK_CTX = ctx
        _FORK_CASES = cases_by_runner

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
