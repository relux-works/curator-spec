"""Audit the signed-parent inventory in RUNNERS Appendix A without requiring Git history."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter

# Previous CLI frames, objects and their enclosing digests are historical
# replay inputs. Only the suite header and live boundary witnesses advance.
HISTORICAL_INPUT_VERSION = "2.0.0-draft.14"
PARENT = "81f95903a291cfca0bc3a172db140df5f5dc2267"
ALL_IDS = "da40033bb67be69ad67d8a3b4a128f526bd5d3c0dc60706c7f94786089969e33"
MAPPED_IDS = "b1564a6ab1831ad89c6ffd15117757d4597771096d86e0804090e01bb23bdaa0"
VERDICTS = "19e6ca2b09d0dbb8e5077f8758b7988b945f3844ee6e35cf4672c5d383f02b69"
UNCHANGED = "d0798eeae87d7153d65e9fa5df0cebbafa4ee2c491a958168640f5118a94b8d9"
HEADING = "## Appendix A. Predecessor-to-Successor Fixture Migration Map"
# This second inventory binds the retired draft.14 selectors, their live
# successors and each successor's verdict/code, independently of Appendix A.
RESERVATION_HEADING = "### Draft.14 reservation migration"
RESERVATION_MAP = "738306279030a8014a931f83194c23695a091d7494883b26ae05911c7c068792"
DISPOSITIONS = {
    "retained-in-class", "reclassified-to-module", "split-delegated-plus-core-assertion",
    "renamed-resigned", "renamed-unsigned-rehashed", "moved-to-non-normative-drafts",
}


def _hash(items) -> str:
    return hashlib.sha256(json.dumps(items, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def _ids(items) -> str:
    return hashlib.sha256("".join(k + "\n" for k in sorted(items)).encode("ascii")).hexdigest()


def check_reservations(text, suite_cases):
    if text.count(RESERVATION_HEADING) != 1:
        raise ValueError("missing or duplicate draft.14 reservation migration")
    table = text.split(RESERVATION_HEADING)[1].split(HEADING)[0]
    registry = {c["case_id"]: c["expected"] for suite, c in suite_cases if suite == "security-conformance"}
    retired = []
    for line in table.splitlines():
        if not line.startswith("| `d14a-"):
            continue
        source, *successors = re.findall(r"`(d14[ab]-[a-z0-9-]+)`", line)
        if source in registry or not successors or any(k not in registry for k in successors):
            raise ValueError(f"{source}: invalid reservation replacement")
        retired.append((source, [(k, registry[k]["verdict"], registry[k]["refusal_code"]) for k in successors]))
    if _hash(sorted(retired)) != RESERVATION_MAP:
        raise ValueError("reservation migration or successor outcome changed")


def check(text, suite_cases, drafts):
    """Reject missing or duplicate predecessors, wrong locations, weakened verdicts and missing Core companions."""
    if text.count(HEADING) != 1:
        raise ValueError("missing or duplicate fixture migration appendix")
    appendix = text.split(HEADING)[1]
    if not all(pin in appendix for pin in (PARENT, ALL_IDS, MAPPED_IDS)):
        raise ValueError("missing migration inventory pin")
    registry = {row["case_id"]: ("vectors/" + suite + ".json", row) for suite, row in suite_cases}
    examples = {row["case_id"]: row for row in drafts["cases"]}
    if (drafts.get("normative") is not False or drafts.get("predecessor") != PARENT or
            len(examples) != len(drafts["cases"]) or set(examples).intersection(registry) or
            Counter(x["example_kind"] for x in examples.values()) != {"compute": 32, "wallet": 3}):
        raise ValueError("exploratory inventory drift")
    old, targets, archived, counts, kinds = {}, set(), set(), Counter(), Counter()
    for line in appendix.splitlines():
        if not line.startswith("| `"):
            continue
        fields = [x.strip().strip("`") for x in line.split("|")[1:-1]]
        if len(fields) != 7:
            raise ValueError("malformed migration row")
        prior, group, disposition, new, location, contract, companion = fields
        if prior in old or new in targets or disposition not in DISPOSITIONS:
            raise ValueError(f"{prior}: duplicate or invalid migration")
        targets.add(new)
        counts[disposition] += 1
        kinds[group.split()[0]] += 1
        if disposition == "moved-to-non-normative-drafts":
            if location != "profiles/drafts/seallink-examples.json" or new not in examples:
                raise ValueError(f"{prior}: missing non-normative example")
            row = examples[new]
            archived.add(new)
            prefix = "example "
        else:
            if new not in registry or registry[new][0] != location:
                raise ValueError(f"{prior}: missing or misplaced successor {new}")
            row = registry[new][1]
            owner = row["module"] if row["module"] != "core" else row["conformance_class"]
            op = row["inputs"].get("op", row["runner"])
            prefix = f"{owner} · {op} · "
        if disposition == "split-delegated-plus-core-assertion":
            if companion not in registry or registry[companion][1]["module"] != "core" or row["module"] == "core":
                raise ValueError(f"{prior}: missing delegated or Core contract")
        elif companion != "—":
            raise ValueError(f"{prior}: unexpected Core companion")
        verdict = row["expected"]["verdict"]
        code = row["expected"]["refusal_code"]
        if contract != prefix + verdict + ("/" + code if code else ""):
            raise ValueError(f"{prior}: successor expectation drift")
        old[prior] = (verdict, code)
    if _ids(old) != MAPPED_IDS or archived != set(examples) or set(counts) != DISPOSITIONS:
        raise ValueError("incomplete predecessor disposition table")
    if any(kinds[k] != n for k, n in {"session_host_op": 138, "gatekeeper_eval": 137, "witness_quorum": 74,
                                      "smt256_verify": 66, "merkle_inclusion": 33, "merkle_consistency": 21}.items()):
        raise ValueError("host or proof migration counts changed")
    # The signed-parent rows outside the table must still be byte-equivalent
    # as JSON values, including inputs, controls, class and complete outputs.
    unchanged = []
    for cid, (path, row) in sorted(registry.items()):
        if cid in targets or cid.startswith(("d14a-", "rcm-pos-d14a-", "d14b-", "rcm-pos-d14b-")):
            continue
        unchanged.append((cid, path.removeprefix("vectors/"), row))
        old[cid] = (row["expected"]["verdict"], row["expected"]["refusal_code"])
    if len(old) != 6360 or _ids(old) != ALL_IDS or _hash(unchanged) != UNCHANGED:
        raise ValueError("predecessor lost, added without disposition, or silently changed")
    if _hash([(k, *v) for k, v in sorted(old.items())]) != VERDICTS:
        raise ValueError("predecessor verdict or refusal code changed")
    return dict(sorted(counts.items()))
