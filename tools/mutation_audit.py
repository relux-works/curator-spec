#!/usr/bin/env python3
"""Curator v2 Four-Mode AST Mutation Audit (CONFORMANCE.md §4).

Mutates pure-function runners (`run_*`) in `tools/curator_verifier.py` across 4
deterministic AST mutation classes:
  1. refusal-return: replace `return _refuse(...)` with `return _ok()`
  2. wrong-code:     swap literal refusal code in `return _refuse("CODE", ...)`
  3. boundary:       flip `<`/`<=` and `>`/`>=` on boundary comparisons
  4. logic:          flip `==`/`!=` and `in`/`not in` on guard conditions

Compiles each mutated `FunctionDef` into a shallow copy of the loaded verifier
module namespace and runs all cases targeting that runner across `vectors/*.json`,
enforcing `min_mutation_kill_pct` from `conformance/floor.json`.
"""

from __future__ import annotations

import argparse
import ast
import copy
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import curator_verifier as cv  # noqa: E402


HELPER_TO_RUNNERS: dict[str, tuple[str, ...]] = {
    "h_tag": ("artifact_target_id", "trust_proof_gate"),
    "jcs_encode": ("jcs_canonical", "wire_validate", "artifact_target_id"),
    "_check_string_hygiene": ("wire_validate", "profile_gate"),
    "_decode_hex_exact": ("crypto_policy", "trust_proof_gate"),
    "_lexical_prepass": ("wire_validate",),
    "_has_lone_surrogate_escape": ("wire_validate",),
    "_check_depth_and_values": ("wire_validate",),
    "_has_bad_number_tokens": ("wire_validate",),
    "_validate_endpoint": ("repo_cache_key", "git_resolve_and_delta", "digest_compute"),
    "_canonical_endpoint": ("repo_cache_key", "digest_compute"),
    "_validate_rel_path_segments": ("dir_tree_digest",),
    "_validate_ascii_a_label_host": ("repo_cache_key", "git_resolve_and_delta", "http_redirects"),
    "_validate_ascii_host_and_port": ("repo_cache_key", "git_resolve_and_delta", "http_redirects"),
    "_origin": ("http_redirects",),
    "_is_ssrf_blocked_ip": ("http_redirects",),
    "_compare_prerelease": ("git_resolve_and_delta",),
    "_matches_range": ("git_resolve_and_delta",),
    "_norm_cmd": ("ownership_and_commands",),
    "_parse_strict_bool": ("policy_eval",),
    "_matches_denied_selector": ("home_launch_gate",),
    "_check_sig_alg_policy": ("crypto_policy",),
}


def _collect_mutants(tree: ast.Module) -> list[tuple[str, tuple[str, ...], str, ast.FunctionDef, bool]]:
    """Return list of (mode, runner_keys, desc, mutated_func_ast, is_helper) for all run_* and security helpers (HIGH-09)."""
    mutants: list[tuple[str, tuple[str, ...], str, ast.FunctionDef, bool]] = []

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

        orig_nodes = list(ast.walk(node))
        for n_i, sub in enumerate(orig_nodes):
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

                f1 = copy.deepcopy(node)
                t1 = list(ast.walk(f1))[n_i]
                assert isinstance(t1, ast.Return)
                t1.value = ast.Call(func=ast.Name(id="_ok", ctx=ast.Load()), args=[], keywords=[])
                ast.fix_missing_locations(f1)
                mutants.append(("refusal-return", runner_keys, f"{func_name}:L{sub.lineno} _refuse({orig_code!r})->_ok()", f1, False))

                alt = "WIRE_TYPE" if orig_code == "WIRE_JSON" else "WIRE_JSON"
                f2 = copy.deepcopy(node)
                t2 = list(ast.walk(f2))[n_i]
                assert isinstance(t2, ast.Return) and isinstance(t2.value, ast.Call)
                t2.value.args[0] = ast.Constant(value=alt)
                ast.fix_missing_locations(f2)
                mutants.append(("wrong-code", runner_keys, f"{func_name}:L{sub.lineno} {orig_code}->{alt}", f2, False))

            # Mode 1 & 2 for helper functions returning refusal code strings or ("CODE", None) tuples
            if is_helper and isinstance(sub, ast.Return):
                if isinstance(sub.value, ast.Constant) and isinstance(sub.value.value, str) and sub.value.value.isupper():
                    orig_code = sub.value.value
                    f1 = copy.deepcopy(node)
                    t1 = list(ast.walk(f1))[n_i]
                    assert isinstance(t1, ast.Return)
                    t1.value = ast.Constant(value=None)
                    ast.fix_missing_locations(f1)
                    mutants.append(("refusal-return", runner_keys, f"{func_name}:L{sub.lineno} {orig_code!r}->None", f1, True))

                    alt = "WIRE_TYPE" if orig_code == "WIRE_JSON" else "WIRE_JSON"
                    f2 = copy.deepcopy(node)
                    t2 = list(ast.walk(f2))[n_i]
                    assert isinstance(t2, ast.Return)
                    t2.value = ast.Constant(value=alt)
                    ast.fix_missing_locations(f2)
                    mutants.append(("wrong-code", runner_keys, f"{func_name}:L{sub.lineno} {orig_code}->{alt}", f2, True))
                elif (
                    isinstance(sub.value, ast.Tuple)
                    and len(sub.value.elts) == 2
                    and isinstance(sub.value.elts[0], ast.Constant)
                    and isinstance(sub.value.elts[0].value, str)
                    and sub.value.elts[0].value.isupper()
                ):
                    orig_code = sub.value.elts[0].value
                    f1 = copy.deepcopy(node)
                    t1 = list(ast.walk(f1))[n_i]
                    assert isinstance(t1, ast.Return) and isinstance(t1.value, ast.Tuple)
                    t1.value.elts[0] = ast.Constant(value=None)
                    ast.fix_missing_locations(f1)
                    mutants.append(("refusal-return", runner_keys, f"{func_name}:L{sub.lineno} ({orig_code!r},None)->(None,None)", f1, True))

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
                        f3 = copy.deepcopy(node)
                        t3 = list(ast.walk(f3))[n_i]
                        assert isinstance(t3, ast.If) and isinstance(t3.test, ast.Compare)
                        t3.test.ops[0] = dst_cls()
                        ast.fix_missing_locations(f3)
                        mutants.append(("boundary", runner_keys, f"{func_name}:L{sub.lineno} {src_cls.__name__}->{dst_cls.__name__}", f3, is_helper))
                        break

                # Mode 4: logic (== <-> !=, in <-> not in) on non-dispatcher guards
                logic_map = {
                    ast.Eq: ast.NotEq,
                    ast.NotEq: ast.Eq,
                    ast.In: ast.NotIn,
                    ast.NotIn: ast.In,
                }
                is_op_dispatch = (
                    isinstance(sub.test.left, ast.Name)
                    and sub.test.left.id in {"op", "action", "phase", "sp", "obj_type", "kind"}
                )
                if not is_op_dispatch:
                    for src_cls, dst_cls in logic_map.items():
                        if isinstance(op, src_cls):
                            f4 = copy.deepcopy(node)
                            t4 = list(ast.walk(f4))[n_i]
                            assert isinstance(t4, ast.If) and isinstance(t4.test, ast.Compare)
                            t4.test.ops[0] = dst_cls()
                            ast.fix_missing_locations(f4)
                            mutants.append(("logic", runner_keys, f"{func_name}:L{sub.lineno} {src_cls.__name__}->{dst_cls.__name__}", f4, is_helper))
                            break

    return mutants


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


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 4-mode AST mutation audit")
    parser.add_argument("--show-survivors", action="store_true", help="Print surviving mutants for test tightening")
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

    base_ns: dict[str, Any] = dict(vars(cv))
    # Sanity check: unmutated runners pass 100%
    for rk, fn in cv.RUNNERS.items():
        if _is_killed(fn, ctx, cases_by_runner[rk]):
            print(f"ERROR: baseline unmutated runner {rk} failed vectors!", file=sys.stderr)
            return 1

    mutants = _collect_mutants(tree)
    stats: dict[str, list[int]] = {
        "refusal-return": [0, 0],
        "wrong-code": [0, 0],
        "boundary": [0, 0],
        "logic": [0, 0],
    }
    survivors: list[tuple[str, str]] = []

    for mode, runner_keys, desc, mfunc, is_helper in mutants:
        stats[mode][1] += 1
        mod_ast = ast.Module(body=[mfunc], type_ignores=[])
        ns = dict(base_ns)
        try:
            exec(compile(mod_ast, str(verifier_path), "exec"), ns)
            mfn = ns[mfunc.name]
            if is_helper:
                orig_helper = getattr(cv, mfunc.name)
                setattr(cv, mfunc.name, mfn)
                try:
                    killed = any(
                        _is_killed(cv.RUNNERS[rk], ctx, cases_by_runner[rk])
                        for rk in runner_keys
                    )
                finally:
                    setattr(cv, mfunc.name, orig_helper)
            else:
                killed = _is_killed(mfn, ctx, cases_by_runner[runner_keys[0]])
        except Exception:
            killed = True
        if killed:
            stats[mode][0] += 1
        else:
            survivors.append((mode, desc))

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
