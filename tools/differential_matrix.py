"""Live differential qualification under CONFORMANCE §4 and GOVERNANCE §4.2.

The catalog is trusted release input. Only the declarations, observations and
detached attestations come from candidates. No runner or signature shortcuts.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LIVE_CLASSES = ("core-store", "core-launch")
PLATFORMS = ("linux", "macos", "windows")
PAIR_ORDER = ("pair_id", "impl_a", "impl_b", "platform")
PAIR_KEYS = {*PAIR_ORDER, "applicable_variants", "executed_variants",
             "skipped_variants", "status", "pair_digest_sha256"}
SKIPS = ("class_mismatch", "platform_mismatch", "module_mismatch")
NAME = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9_-])?")


def _unique(items: list[tuple[str, Any]]) -> dict:
    doc = dict(items)
    if len(items) != len(doc):
        raise ValueError("duplicate catalog key")
    return doc


def _read(path: str) -> dict:
    return json.loads((ROOT / path).read_text(encoding="utf-8"), object_pairs_hook=_unique)


def _names(value: Any, allowed: set[str]) -> bool:
    return (isinstance(value, list) and all(isinstance(v, str) and v in allowed for v in value)
            and len(set(value)) == len(value))


def _name(value: Any) -> bool:
    return (isinstance(value, str) and NAME.fullmatch(value) is not None
            and not re.fullmatch(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", value.split(".")[0]))


def catalog_variants(catalog: dict, modules: set[str]) -> dict[tuple[str, str], dict]:
    """Reject contradictory, incomplete or open predicates before evaluating any pair."""
    spec = catalog["pair_digest_spec"]
    if spec != {"domain": "curator-differential-pair/2", "platforms": list(PLATFORMS),
                "platform_predicates": sorted((*PLATFORMS, "posix")), "posix": ["linux", "macos"],
                "skip_reasons": list(SKIPS)}:
        raise ValueError("invalid pair digest specification")
    variants = {}
    scenarios = catalog["scenarios"]
    if [s["id"][:8] for s in scenarios] != [f"diff-{i:02}-" for i in range(1, 19)]:
        raise ValueError("expected 18 ordered base scenarios")
    for s in scenarios:
        sid = s["id"]
        if not _name(sid) or not s["variants"]:
            raise ValueError(f"{sid}: missing variants")
        for v in s["variants"]:
            key = sid, v["variant_id"]
            if (set(v) != {"variant_id", "side_a", "side_b", "expect", "mandatory_for_release"}
                    or not _name(key[1]) or key in variants or type(v["mandatory_for_release"]) is not bool
                    or not isinstance(v["expect"], dict) or not v["expect"]):
                raise ValueError(f"{key}: invalid or repeated variant")
            for side in (v["side_a"], v["side_b"]):
                if (set(side) != {"class", "required_modules", "absent_modules", "platform_predicates"}
                        or side["class"] not in LIVE_CLASSES
                        or not _names(side["required_modules"], modules)
                        or not _names(side["absent_modules"], modules)
                        or set(side["required_modules"]).intersection(side["absent_modules"])
                        or not _names(side["platform_predicates"], {*PLATFORMS, "posix"})):
                    raise ValueError(f"{key}: invalid class, module or platform predicate")
            variants[key] = v
        by_id = {v["variant_id"]: v for v in s["variants"]}
        enabled, absence = by_id.get("enabled"), by_id.get("module_absent")
        if enabled or absence:
            if (not enabled or not absence or not enabled["mandatory_for_release"]
                    or absence["mandatory_for_release"] or absence["expect"] != {
                        "verdict": "refuse", "refusal_code": "MODULE_UNSUPPORTED",
                        "reason_in": ["module_disabled", "module_unimplemented"], "zero_side_effects": True}):
                raise ValueError(f"{sid}: enabled and Safe Absence contracts must be separate")
            for key in ("side_a", "side_b"):
                on, off = enabled[key], absence[key]
                if (not on["required_modules"] or on["required_modules"] != off["absent_modules"]
                        or on["absent_modules"] or off["required_modules"] or on["class"] != off["class"]
                        or on["platform_predicates"] != off["platform_predicates"]):
                    raise ValueError(f"{sid}: inconsistent feature predicates")
        if not any(v["mandatory_for_release"] for v in s["variants"]):
            raise ValueError(f"{sid}: missing mandatory capability")
    return variants


def _reason(v: dict, a: dict, b: dict, platform: str) -> str | None:
    # A relay fixes the acting class, including launch -> store in diff-03.
    # A pair record can therefore cover both directions without double credit.
    sides = (v["side_a"], v["side_b"])
    if (a["conformance_class"], b["conformance_class"]) != tuple(s["class"] for s in sides):
        a, b = b, a
        if (a["conformance_class"], b["conformance_class"]) != tuple(s["class"] for s in sides):
            return "class_mismatch"
    capabilities = {platform}
    if platform in ("linux", "macos"):
        capabilities.add("posix")
    for impl, side in zip((a, b), sides):
        predicates = side["platform_predicates"]
        if platform not in impl["platforms"] or (predicates and capabilities.isdisjoint(predicates)):
            return "platform_mismatch"
    for impl, side in zip((a, b), sides):
        active = set(impl["declared_modules"])
        if not active.issuperset(side["required_modules"]) or not active.isdisjoint(side["absent_modules"]):
            return "module_mismatch"
    return None


def _catalog() -> dict:
    ids = {m["id"] for m in _read("registry/modules.json")["modules"] if m["kind"] == "optional"}
    return catalog_variants(_read("conformance/differential-scenarios.json"), ids)


def expected_applicable_variants(impl_a: dict, impl_b: dict, platform: str,
                                 *, variants: dict | None = None) -> list[dict]:
    if variants is None:
        variants = _catalog()
    return [{"scenario_id": sid, "variant_id": vid} for (sid, vid), v in sorted(variants.items())
            if _reason(v, impl_a, impl_b, platform) is None]


def pair_digest_sha256(pair: dict) -> str:
    # Every key and value in this closed record is ASCII. The ordering of its
    # keys under sort_keys is exactly Restricted RFC 8785 UTF-16BE ordering.
    body = {k: v for k, v in pair.items() if k != "pair_digest_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return "sha256:" + hashlib.sha256(b"curator-differential-pair/2\x00" + raw).hexdigest()


def check_matrix(impls: dict, pairs: list, minimum: int) -> list[str]:
    """Check every declared slice and count only exact, fully executed variants."""
    modules = {m["id"]: set(m["requires"]) for m in _read("registry/modules.json")["modules"]
               if m["kind"] == "optional"}
    variants = catalog_variants(_read("conformance/differential-scenarios.json"), set(modules))
    if not isinstance(impls, dict) or not 2 <= len(impls) <= 16:
        return ["invalid live implementation count"]
    participants = set()
    for name, decl in impls.items():
        if (not _name(name) or not isinstance(decl, dict) or decl.get("conformance_class") not in LIVE_CLASSES
                or decl.get("status") != "pass" or decl.get("crossover_relay_status") != "pass"
                or not isinstance(decl.get("revision"), str)
                or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", decl["revision"])
                or not decl.get("platforms") or not _names(decl["platforms"], set(PLATFORMS))
                or not _names(decl.get("declared_modules"), set(modules))):
            return [f"{name}: invalid live implementation declaration"]
        active = set(decl["declared_modules"])
        if any(not modules[m].issubset(active) for m in active):
            return [f"{name}: unsatisfied module requirements"]
        participants.update((name, p) for p in decl["platforms"])
    if not isinstance(pairs, list) or not pairs:
        return ["missing differential_pair_runs"]
    seen_ids, slices, covered = set(), set(), set()
    previous = ()
    for pair in pairs:
        if not isinstance(pair, dict) or set(pair) != PAIR_KEYS or pair["status"] != "pass":
            return ["malformed or failing pair record"]
        order = tuple(pair[k] for k in PAIR_ORDER)
        if not all(map(_name, order)) or order <= previous:
            return ["invalid or non-canonical pair order"]
        previous = order
        pid, a, b, platform = order
        if a == b or a not in impls or b not in impls or platform not in PLATFORMS:
            return [f"{pid}: unknown or non-independent pair"]
        key = (frozenset((a, b)), platform)
        if pid in seen_ids or key in slices:
            return [f"{pid}: repeated pair id or slice"]
        seen_ids.add(pid)
        slices.add(key)
        expected = expected_applicable_variants(impls[a], impls[b], platform, variants=variants)
        if not expected:
            return [f"{pid}: empty applicability is unqualified"]
        if pair["applicable_variants"] != expected or pair["executed_variants"] != expected:
            return [f"{pid}: applicable/executed variant mismatch"]
        skipped = pair["skipped_variants"]
        if not isinstance(skipped, list):
            return [f"{pid}: malformed skipped_variants"]
        prior = ()
        for skip in skipped:
            if not isinstance(skip, dict) or set(skip) != {"scenario_id", "variant_id", "skip_reason"}:
                return [f"{pid}: malformed skip"]
            sk = skip["scenario_id"], skip["variant_id"]
            if (not all(map(_name, sk)) or sk <= prior or sk not in variants or skip["skip_reason"] not in SKIPS
                    or skip["skip_reason"] != _reason(variants[sk], impls[a], impls[b], platform)):
                return [f"{pid}: invalid skip or applicable variant skipped"]
            prior = sk
        if pair["pair_digest_sha256"] != pair_digest_sha256(pair):
            return [f"{pid}: pair_digest_sha256 mismatch"]
        participants.difference_update(((a, platform), (b, platform)))
        covered.update((r["scenario_id"], r["variant_id"]) for r in expected)
    errors = []
    if participants:
        errors.append(f"unpaired implementation/platform declarations: {sorted(participants)}")
    if len({sid for sid, _ in covered}) < minimum:
        errors.append("distinct base scenario floor not met")
    missing = {key for key, v in variants.items() if v["mandatory_for_release"]} - covered
    if missing:
        errors.append(f"missing mandatory release variants: {sorted(missing)}")
    return errors


def exercise_matrix(minimum: int) -> str:
    """Run both gate entry points against fixed independently authored signed pair lists."""
    from _pqc_kats import DRAFT14_EVIDENCE

    baseline = DRAFT14_EVIDENCE["implementations"]
    runs = DRAFT14_EVIDENCE["differential_pair_runs"]
    failures = check_matrix(baseline, runs, minimum)
    if failures:
        raise ValueError(f"honest mixed matrix refused: {failures}")
    variants = _catalog()
    mcp = next(key for key in variants if key[0].startswith("diff-07-") and key[1] == "enabled")
    if (variants[mcp]["expect"].get("refusal_code") != "OWNERSHIP_CONFLICT"
            or variants[mcp[0], "module_absent"]["expect"].get("refusal_code") != "MODULE_UNSUPPORTED"):
        raise ValueError("MCP collision and Safe Absence have different contracts")

    # Disabled imports and hosts select absence guards. Platform eligibility
    # is evaluated per participant and can remove the POSIX signal scenario.
    bare = dict(baseline["minimal-launch"], platforms=["macos", "windows"])
    mac = expected_applicable_variants(bare, bare, "macos")
    win = expected_applicable_variants(bare, bare, "windows")
    for prefix in ("diff-10-", "diff-11-", "diff-12-", "diff-13-"):
        if [r["variant_id"] for r in mac if r["scenario_id"].startswith(prefix)] != ["module_absent"]:
            raise ValueError(f"absence variant selection failed for {prefix}")
    if not any(x["scenario_id"].startswith("diff-14-") for x in mac) or any(
            x["scenario_id"].startswith("diff-14-") for x in win):
        raise ValueError("POSIX platform qualification failed")
    mixed = expected_applicable_variants(baseline["minimal-launch"], baseline["curator-py"], "linux")
    if any(x["scenario_id"].startswith("diff-07-") for x in mixed):
        raise ValueError("mixed MCP declarations do not satisfy either symmetric predicate")
    nonapplicable = copy.deepcopy(runs)
    pair = nonapplicable[0]
    pair["skipped_variants"] = [{"scenario_id": mcp[0], "variant_id": "module_absent", "skip_reason": "module_mismatch"}]
    pair["pair_digest_sha256"] = pair_digest_sha256(pair)
    if check_matrix(baseline, nonapplicable, minimum):
        raise ValueError("correctly explained non-applicable skip was rejected")

    # Recompute record hashes after each plant. A stale signature or digest
    # must never be the reason a semantic rejection appears to work.
    def refuses(reason: str, pairs: list, impls: dict = baseline, floor: int = minimum) -> None:
        for pair in pairs:
            if reason != "pair_digest_sha256":
                pair["pair_digest_sha256"] = pair_digest_sha256(pair)
        errors = check_matrix(impls, pairs, floor)
        if not any(reason in error for error in errors):
            raise ValueError(f"missing {reason!r} rejection: {errors!r}")

    # A shorter candidate list and a repeated pass both fail exact equality.
    altered = copy.deepcopy(runs)
    altered[0]["executed_variants"].pop()
    altered[0]["applicable_variants"].pop()
    refuses("variant mismatch", altered)
    altered[0]["executed_variants"].append(altered[0]["executed_variants"][0])
    refuses("variant mismatch", altered)
    altered = copy.deepcopy(runs)
    altered[0]["executed_variants"][-1] = altered[0]["executed_variants"][0]
    refuses("variant mismatch", altered)
    altered = copy.deepcopy(runs)
    altered[0]["skipped_variants"] = [dict(altered[0]["executed_variants"][0], skip_reason="module_mismatch")]
    refuses("applicable variant skipped", altered)

    # All pairs pass their applicable tests but MCP is disabled everywhere.
    disabled = copy.deepcopy(baseline)
    for decl in disabled.values():
        if "mcp-v1" in decl["declared_modules"]:
            decl["declared_modules"].remove("mcp-v1")
    altered = copy.deepcopy(runs)
    for key in ("applicable_variants", "executed_variants"):
        altered[0][key] = copy.deepcopy(altered[2][key])
    refuses(str(mcp), altered, disabled)

    # A store cannot claim host execution. Two stores have no matching slice.
    altered = copy.deepcopy(runs)
    host = next(x for x in altered[1]["executed_variants"] if x["scenario_id"].startswith("diff-11-"))
    for key in ("applicable_variants", "executed_variants"):
        altered[0][key].insert(-2, host)
    refuses("variant mismatch", altered)
    altered = copy.deepcopy(runs)
    altered[0]["impl_a"] = "minimal-store"
    refuses("empty applicability", altered)
    altered = copy.deepcopy(runs)
    altered[0]["platform"] = "windows"
    refuses("empty applicability", altered)
    altered = copy.deepcopy(runs)
    altered[0]["pair_digest_sha256"] = "sha256:" + "0" * 64
    refuses("pair_digest_sha256", altered)
    refuses("distinct base scenario floor", copy.deepcopy(runs), floor=len({s for s, _ in variants}) + 1)
    refuses("non-canonical pair order", copy.deepcopy(runs[::-1]))
    altered = copy.deepcopy(nonapplicable)
    altered[0]["skipped_variants"][0]["skip_reason"] = "class_mismatch"
    refuses("invalid skip", altered)
    altered = copy.deepcopy(runs)
    altered[0]["applicable_variants"].reverse()
    refuses("variant mismatch", altered)
    altered = copy.deepcopy(runs)
    altered[1]["status"] = "fail"
    refuses("malformed or failing", altered)
    altered = copy.deepcopy(runs)
    altered.append(dict(altered[0], pair_id="zeta"))
    refuses("repeated pair", altered)
    refuses("unpaired implementation", copy.deepcopy(runs[:-1]))
    for key, bad in (("platforms", []), ("declared_modules", ["unknown"]), ("revision", ""),
                     ("conformance_class", "all"), ("declared_modules", ["mcp-v1", "mcp-v1"])):
        invalid = copy.deepcopy(baseline)
        invalid["curator-py"][key] = bad
        refuses("invalid live implementation declaration", copy.deepcopy(runs), invalid)
    invalid = copy.deepcopy(baseline)
    invalid["curator-go"]["declared_modules"].remove("harness-qualification-v1")
    refuses("unsatisfied module requirements", copy.deepcopy(runs), invalid)
    altered = copy.deepcopy(runs)
    altered[0]["impl_a"] = altered[0]["impl_b"]
    refuses("non-independent pair", altered)
    return ("dynamic store/launch with and without MCP passed; omission, duplicate inflation, "
            "applicable skip, MCP-absent release, cross-class, empty slice and pair digest tampering refused")
