"""Exact documentation projections and ingress checks for registry/commands.json."""

from __future__ import annotations

import re

FIELDS = {"verb", "canonical_verb", "min_class", "required_modules", "read_only_mode",
          "read_only_flags", "supports_json", "cli_data_schema", "mutates_state_roots", "cli_grammar_summary"}
ROOTS = {"manager-home", "workspace", "store", "managed-home", "credential-store"}
CLASSES = ("core-store", "core-launch", "meta")
START, END = "<!-- commands:begin -->", "<!-- commands:end -->"


def _list(row: dict, field: str) -> str:
    return ", ".join(f"`{item}`" for item in row[field]) or "—"


def table(commands: list[dict]) -> str:
    lines = [START, "| Grammar | Canonical verb | Class | Requires | Read-only | JSON data | Possible writes |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for c in commands:
        grammar = c["cli_grammar_summary"].replace("|", r"\|")
        mode = c["read_only_mode"]
        readonly = _list(c, "read_only_flags") if mode == "flag_controlled" else mode
        data = f'`{c["cli_data_schema"]}`' if c["supports_json"] else "—"
        lines.append(f'| `{grammar}` | `{c["canonical_verb"]}` | `{c["min_class"]}` | '
                     f'{_list(c, "required_modules")} | {readonly} | {data} | {_list(c, "mutates_state_roots")} |')
    return "\n".join(lines + [END])


def class_table(commands: list[dict]) -> str:
    groups = {}
    for c in commands:
        key = (c["min_class"], _list(c, "required_modules"), c["supports_json"])
        groups.setdefault(key, []).append(f'`{c["verb"]}`')
    lines = [START, "| Minimum class | Additional modules | JSON | Verb labels |", "| --- | --- | --- | --- |"]
    for (cls, modules, json_ok), verbs in sorted(groups.items()):
        lines.append(f'| `{cls}` | {modules} | {"yes" if json_ok else "no"} | {", ".join(verbs)} |')
    return "\n".join(lines + [END])


def _unique(items, allowed):
    return (isinstance(items, list) and all(isinstance(x, str) and x in allowed for x in items)
            and len(set(items)) == len(items))


def check(commands, modules, schema, root, cases, catalog):
    """Reject drift even for an unexercised alias, module, flag or non-JSON label."""
    if not isinstance(commands, list) or len(commands) != 101:
        raise ValueError("expected exactly 101 command labels")
    labels = {}
    defs = schema["$defs"]
    for c in commands:
        if not isinstance(c, dict) or set(c) != FIELDS:
            raise ValueError("malformed command entry")
        v = c["verb"]
        if not isinstance(v, str) or not re.fullmatch(r"__complete|[a-z0-9-]+(?: [a-z0-9-]+)*", v) or v in labels:
            raise ValueError("invalid or duplicate verb")
        labels[v] = c
        mode, flags = c["read_only_mode"], c["read_only_flags"]
        grammar = c["cli_grammar_summary"]
        if (not isinstance(grammar, str) or grammar != grammar.strip() or "`" in grammar
                or not (grammar + " ").startswith(v + " ") or c["min_class"] not in CLASSES
                or not _unique(c["required_modules"], modules.keys() - {"core"})
                or not _unique(c["mutates_state_roots"], ROOTS)
                or mode not in ("always", "never", "flag_controlled")
                or not _unique(flags, {"--dry-run"}) or bool(flags) != (mode == "flag_controlled")
                or bool(flags) != ("--dry-run" in grammar)
                or bool(c["mutates_state_roots"]) == (mode == "always")):
            raise ValueError(f"{v}: invalid grammar, owner, module or write contract")
        name = c["cli_data_schema"]
        if (type(c["supports_json"]) is not bool or c["supports_json"] != (name is not None)
                or name is not None and (not isinstance(name, str) or not name.startswith("CliData")
                                         or defs.get(name, {}).get("additionalProperties") is not False)):
            raise ValueError(f"{v}: invalid success contract")
    for v, row in labels.items():
        target = labels.get(row["canonical_verb"])
        if target is None or any(row[k] != target[k] for k in FIELDS - {"verb", "cli_grammar_summary"}):
            raise ValueError(f"{v}: alias chain or conflicting contract")
    if any(labels["profile " + op]["min_class"] != "core-launch" for op in ("fork", "slots", "prune-slots")):
        raise ValueError("managed slots belong to core-launch")
    install = labels["catalog install"]
    spelling = "--bind-gateway <slot>=<local_id>"
    gateway = (root / "profiles/PROFILE-network-gateway-v1.md").read_text(encoding="utf-8")
    if (spelling not in install["cli_grammar_summary"] or install["required_modules"] != ["network-gateway-v1"]
            or f"`catalog install {spelling}`" not in gateway):
        raise ValueError("catalog install gateway binding drift")
    if list(labels) != schema["properties"]["verb"]["enum"]:
        raise ValueError("verb enum differs from registry")
    bindings = {}
    for clause in schema["allOf"]:
        data = clause.get("then", {}).get("properties", {}).get("data", {})
        if "$ref" not in data:
            continue
        guard = clause["if"]
        if guard["properties"].get("verdict") != {"const": "admit"} or set(guard["required"]) != {"verb", "verdict"}:
            raise ValueError("conditional command data guard")
        spec = guard["properties"]["verb"]
        for label in spec.get("enum", [spec.get("const")]):
            if label in bindings:
                raise ValueError(f"{label}: duplicate data binding")
            bindings[label] = data["$ref"]
    expected = {v: "#/$defs/" + c["cli_data_schema"] for v, c in labels.items() if c["supports_json"]}
    excluded = [v for v in labels if v not in expected]
    if (bindings != expected or schema.get("not") != {"properties": {"verb": {"enum": excluded}}}
            or {k for k in defs if k.startswith("CliData")} != {labels[v]["cli_data_schema"] for v in expected}):
        raise ValueError("incomplete or mismatched JSON success bindings")
    for filename, view in (("CONFORMANCE.md", class_table), ("spec/SPEC-07-cli-contract.md", table)):
        text = (root / filename).read_text(encoding="utf-8")
        if text.count(START) != 1 or text.count(END) != 1 or view(commands) not in text:
            raise ValueError(f"{filename}: command table differs from commands.json")
    for line in catalog["scenarios"][0]["fixture"]["commands"]:
        tokens = line.split()
        verb = " ".join(tokens[:2]) if " ".join(tokens[:2]) in labels else tokens[0]
        cmd = labels[verb]
        if (cmd["min_class"] == "core-launch" or cmd["read_only_mode"] != "always"
                and not set(cmd["read_only_flags"]).intersection(tokens)):
            raise ValueError(f"diff-01 requires a store-safe read-only invocation: {line}")
    admits, unsupported = set(), set()
    for case in cases.values():
        if case["runner"] != "wire_validate" or case["expected"]["verdict"] != "admit":
            continue
        doc = case["inputs"].get("doc")
        if not isinstance(doc, dict) or doc.get("type") != "curator-cli-envelope/2":
            continue
        if doc["verdict"] == "admit":
            admits.add(doc["verb"])
        if doc["verdict"] == "refuse" and doc["refusal_code"] == "MODULE_UNSUPPORTED" and doc.get("reason") == "module_disabled":
            unsupported.add(doc["verb"])
    missing = (expected.keys() - admits) | ({v for v, c in labels.items() if c["required_modules"]} - unsupported)
    if missing:
        raise ValueError(f"missing JSON success or disabled-module examples: {sorted(missing)}")
