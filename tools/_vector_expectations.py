"""Independent expected values for conformance examples.

These formulas construct outputs from authored inputs and normative constants.
They never run the implementation under test or read generated vectors.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any


def jcs(value: Any) -> bytes:
    """Canonical UTF-8 for the integer-only fixture domain, with UTF-16BE key order."""
    def ordered(obj: Any) -> Any:
        if isinstance(obj, list):
            return [ordered(x) for x in obj]
        if isinstance(obj, dict):
            return {k: ordered(obj[k]) for k in sorted(obj, key=lambda k: k.encode("utf-16-be"))}
        return obj

    return json.dumps(ordered(value), ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(tag: str, payload: Any) -> str:
    return "sha256:" + sha(tag.encode() + b"\0" + jcs(payload))


def _artifact(data: bytes, **attributes: Any) -> dict:
    return {"content_hex": data.hex(), "sha256": sha(data), "byte_length": len(data), **attributes}


def _entrypoint(inp: dict) -> bytes:
    return ('import os, sys, importlib\n'
            'sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "site-packages"))\n'
            f'_m = importlib.import_module("{inp["module_name"]}")\n'
            f'raise SystemExit(getattr(_m, "{inp["attr_name"]}")())\n').encode()


def _quoted(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def launch_descriptor(inp: dict) -> dict:
    """DEC-27 six-variant grammar. The pin belongs to the executable, outside the descriptor."""
    kind = inp["kind"]
    gen = kind.startswith("generation_")
    wheel = kind.endswith("wheel")
    descriptor = {"type": "curator-launch-descriptor/1", "descriptor_version": 1, "kind": kind,
                  "exec_mode": "create_process_w", "fixed_argv": [], "required_env": []}
    if wheel:
        directory = (r"${GEN_DIR}" if gen else
                     "\\".join((inp["manager_home"], "projects", inp["project_id"], "roots", inp["root_hash32"])))
        entry = "\\".join((directory, "tool-libs", inp["tool"], "entrypoint.py"))
    else:
        relative = inp.get("entry_rel_posix") or inp["rel_posix_path"]
        store = "\\".join((inp["alg"], inp["hex"], relative.replace("/", "\\")))
        if kind == "generation_binary":
            return dict(descriptor, required_env=["CURATOR_STORE_ROOT"], store_env_var="CURATOR_STORE_ROOT",
                        store_rel_path=store)
        if kind == "project_bin":
            return dict(descriptor, target_path=inp["manager_home"] + "\\store\\" + store)
        entry = ("${CURATOR_STORE_ROOT}" if gen else inp["manager_home"] + "\\store") + "\\" + store
    if gen:
        descriptor["exe_env_var"] = "CURATOR_PYTHON3"
        descriptor["required_env"].append("CURATOR_PYTHON3")
        if not wheel:
            descriptor["required_env"].append("CURATOR_STORE_ROOT")
    else:
        descriptor["target_path"] = inp["qualified_python3"]
    descriptor["required_env"].append("PYTHONPYCACHEPREFIX")
    descriptor["fixed_argv"] = (["-I"] if wheel else ["-E", "-s"]) + [
        "-S", "-B", "-P", "-X", "utf8", "-X", "pycache_prefix=${PYTHONPYCACHEPREFIX}", "--", entry]
    return descriptor


def launcher(inp: dict) -> dict:
    kind = inp["kind"]
    if kind == "wheel_entrypoint":
        return _artifact(_entrypoint(inp), mode="0444", line_ending="lf", host_independent=True)
    if kind == "project_gitattributes":
        return _artifact(b"curator-lock.json -text\n", write_class="whole_file")
    if kind == "project_gitignore":
        canon = b"/bin/\n/skills/\n"
        observed = (bytes.fromhex(inp["observed_hex"]) if "observed_hex" in inp
                    else inp["observed_text"].encode() if "observed_text" in inp else canon)
        return _artifact(observed, bin_ignored=True, canonical_exact=observed == canon)
    gen = kind.startswith("generation_")
    wheel = kind.endswith("wheel")
    if inp.get("platform") == "windows":
        result = _artifact(jcs(launch_descriptor(inp)), mode="0444", line_ending="none", host_independent=gen,
                           launcher_format="pe_trampoline", exec_mode="create_process_w",
                           trampoline_binary_ext=".exe", descriptor_ext=".curator-launch.json")
        if "trampoline_sha256" in inp:
            result["trampoline_sha256"] = inp["trampoline_sha256"]
    else:
        lines = ["#!/bin/sh"]
        guards = []
        if wheel:
            if gen:
                lines.append('GEN_DIR=$(CDPATH= cd -P -- "$(dirname -- "$0")/.." && pwd -P)')
                target = '"$GEN_DIR/tool-libs/' + inp["tool"] + '/entrypoint.py"'
            else:
                target = _quoted("/".join((inp["manager_home"], "projects", inp["project_id"], "roots",
                                           inp["root_hash32"], "tool-libs", inp["tool"], "entrypoint.py")))
        else:
            rel = "/".join((inp["alg"], inp["hex"], inp.get("entry_rel_posix") or inp["rel_posix_path"]))
            if gen:
                guards.append("CURATOR_STORE_ROOT")
                target = '"${CURATOR_STORE_ROOT:?}/' + rel + '"'
            else:
                target = _quoted(inp["manager_home"] + "/store/" + rel)
        if wheel or kind.endswith("script_worker"):
            if gen:
                guards.append("CURATOR_PYTHON3")
            guards.append("PYTHONPYCACHEPREFIX")
            python = '"${CURATOR_PYTHON3:?}"' if gen else _quoted(inp["qualified_python3"])
            options = '-I' if wheel else '-E -s'
            target = f'{python} {options} -S -B -P -X utf8 -X "pycache_prefix=${{PYTHONPYCACHEPREFIX:?}}" -- {target}'
        lines.extend('case "${' + var + ':?}" in /*) ;; *) exit 1 ;; esac' for var in guards)
        lines.append(f'exec {target} "$@"')
        result = _artifact(("\n".join(lines) + "\n").encode(), mode="0755", line_ending="lf", host_independent=gen)
    if wheel and "module_name" in inp:
        ep = _entrypoint(inp)
        result.update(entrypoint_content_hex=ep.hex(), entrypoint_sha256=sha(ep))
    return result


MAX_UINT53 = (1 << 53) - 1


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate fixture member")
    return result


def _invalid_constant(value):
    raise ValueError("non-finite fixture number")


def parse(text):
    return json.loads(text, object_pairs_hook=_unique, parse_constant=_invalid_constant)


def load_json(path):
    return parse(path.read_bytes())


class FixtureContext:
    def __init__(self, root):
        self.cfg = load_json(root / "spec-config.json")


def jcs_encode(obj: Any) -> str:
    return jcs(obj).decode()


def jcs_pretty_encode(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)


def h_tag(tag: str, message: bytes) -> bytes:
    mask = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(mask * 2 + message).digest()


def _empty_smt():
    levels = [h_tag("seallink-smt-empty/1", b"")]
    for _ in range(256):
        levels.append(h_tag("seallink-smt-node/1", levels[-1] * 2))
    return tuple(reversed(levels))


SMT_EMPTY = _empty_smt()


def _decimal(value: float) -> str:
    """Expand the shortest round-tripping decimal only in the ES6 fixed-point interval."""
    from decimal import Decimal

    if not value:
        return "0"
    d = Decimal(str(value))
    if not d.is_finite():
        return str(value)
    if -6 <= d.adjusted() < 21:
        return format(d.normalize(), "f")
    significand, power = format(d.normalize(), "e").split("e")
    return significand + "e" + format(int(power), "+d")


def foreign_json(value: Any) -> str:
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(jcs_encode(k) + ":" + foreign_json(value[k]) for k in keys) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(foreign_json, value)) + "]"
    if type(value) in (float, int):
        return _decimal(float(value))
    return jcs_encode(value)


def _toml_value(value: Any) -> dict:
    import datetime as dt

    if isinstance(value, dict):
        kind, data = "table", {name: _toml_value(val) for name, val in value.items()}
    elif isinstance(value, list):
        kind, data = "array", [_toml_value(v) for v in value]
    elif isinstance(value, (dt.date, dt.time)):
        kind = "datetime" if isinstance(value, dt.datetime) else "local_date" if isinstance(value, dt.date) else "local_time"
        if kind == "datetime" and value.tzinfo is None:
            kind = "local_datetime"
        data = value.isoformat().replace("+00:00", "Z")
        data = re.sub(r"\.([0-9]+)", lambda m: "." + m[1].rstrip("0"), data)
    elif type(value) is float:
        kind, data = "float", _decimal(value)
    elif type(value) is int:
        kind, data = "int", str(value)
    else:
        kind, data = ("bool" if isinstance(value, bool) else "string"), value
    return {"toml_type": kind, "value": data}


def _subset(obj: dict, fields: str) -> dict:
    return {k: obj[k] for k in fields.split() if k in obj}


def _sorted_rows(items, key, fields=None):
    return sorted([_subset(item, fields) if fields else item for item in items], key=lambda x: x[key].encode())


def _endpoint(url: str) -> str:
    import ipaddress
    from urllib.parse import urlsplit

    if "://" not in url:
        host, path = url.rsplit(":", 1)
        url = f"ssh://{host}/{path}"
    parts = urlsplit(url)
    host = parts.hostname
    if ":" in host:
        host = "[" + str(ipaddress.IPv6Address(host)) + "]"
    if parts.username:
        host = parts.username + "@" + host
    if parts.port and parts.port != {"ssh": 22, "https": 443, "http": 80}[parts.scheme]:
        host += ":" + str(parts.port)
    return parts.scheme + "://" + host + parts.path.rstrip("/")


def cache_key(endpoint: str) -> dict:
    canonical = _endpoint(endpoint)
    return {"canonical_endpoint": canonical, "cache_key": sha(b"curator-repo-cache-key/2\0" + canonical.encode())}


def artifact(identity: dict) -> str:
    return h_tag("seallink-artifact-id/1", jcs(_subset(identity, "scheme digest"))).hex()


def tree(inp: dict) -> dict:
    """Materialize only terminal directories. A filtered child can leave an empty parent."""
    alg = inp.get("alg", "sha256")
    files, directories = {}, set()
    for entry in inp["entries"]:
        name = entry["path"]
        parent, _, leaf = name.rpartition("/")
        if parent:
            directories.add(parent)
        if entry.get("kind") == "dir":
            directories.add(name)
        elif leaf.lower() not in (".ds_store", "icon\r", "thumbs.db", "desktop.ini") and not leaf.startswith("._"):
            files[name] = entry
    names = set(files) | directories
    empty = {d for d in directories if not any(n.startswith(d + "/") for n in names)}
    data = bytearray(f"curator-dir-tree-{alg}/2\0".encode())
    for path in sorted(files.keys() | empty, key=str.encode):
        if path in empty:
            data.extend(b"D\0" + path.encode() + b"\x000755\0")
            continue
        f = files[path]
        content = bytes.fromhex(f["content_hex"]) if "content_hex" in f else f.get("content", "").encode()
        mode = "0755" if f.get("executable") else "0644"
        data.extend(f"F\0{path}\0{mode}\0".encode() + len(content).to_bytes(8, "big"))
        data.extend(hashlib.new(alg, content).digest())
    return {"tree_digest": alg + ":" + hashlib.new(alg, data).hexdigest(), "dir_count": len(empty), "file_count": len(files)}


def checkpoint_state(ck: dict) -> str:
    fields = "batch_root batch_size checkpoint_seq denials_root issued_at_unix log_id revocation_state_seq tree_size"
    return h_tag("curator-checkpoint-state-id/2", jcs(_subset(ck, fields))).hex()


def _framed(tag: str, *parts) -> str:
    return sha(b"\0".join([tag.encode(), *(p if isinstance(p, bytes) else p.encode() for p in parts)]))


def digest_output(i: dict) -> dict:
    """SPEC-01 §3.4.3 projections for authored examples. No validation verdicts are inferred."""
    k = i["kind"]
    tag = "curator-" + k.replace("_", "-") + "/2"
    tail = {}
    if k in ("plan_digest", "projection_digest", "gateway_template_digest", "route_witness_digest", "effective_context"):
        field, tag, skip = {
            "plan_digest": ("launch_spec", "curator-launch-digest/2", {"plan_digest"}),
            "projection_digest": ("projection_plan", tag, set()),
            "gateway_template_digest": ("template", "curator-gateway-template/2", set()),
            "route_witness_digest": ("witness", tag, {"witness_digest", "signatures"}),
            "effective_context": ("effective_context", "curator-context-digest/2", set()),
        }[k]
        body = {key: item for key, item in i[field].items() if key not in skip}
    elif k == "entry_value":
        syntax = i["syntax"]
        if syntax == "toml":
            import tomllib
            ast = i["toml_ast"] if "toml_ast" in i else _toml_value(tomllib.loads(i["toml_text"]))
            data = foreign_json(ast)
        elif syntax in ("json", "jsonc"):
            data = foreign_json(i["value"] if "value" in i else parse(i["json_text"]))
        else:
            data = i["raw_text"].replace("\r\n", "\n")
        return {"digest": "sha256:" + _framed(tag, syntax, data)}
    elif k == "protected_commands":
        body = {key: sorted(i[key]) for key in ("commands", "reserved_prefixes", "windows_executable_suffixes")}
        body["inventory_version"] = i["inventory_version"]
    elif k == "lock_digest":
        body = {key: v for key, v in i["lock"].items() if key != "lock_digest"}
    elif k == "l2_inventory":
        body = _sorted_rows([dict(e, kind="D", size=0, mode="0755") if e["kind"] == "D" else e
                             for e in i["entries"]], "path", "path kind size mode")
        tail["dir_count"] = sum(e["kind"] == "D" for e in body)
    elif k == "go_scan_surface":
        body = _sorted_rows(i["entries"], "path", "path kind mode sha256")
    elif k == "model_bundle_sha256":
        body = _sorted_rows(i["entries"], "rel_path", "rel_path bytes sha256")
    elif k == "mcp_approval":
        body = _sorted_rows(i["mcp_entries"], "name")
    elif k == "project_context_copy":
        body = _sorted_rows(i["modules"], "rel_path", "content_digest rel_path")
    elif k == "checkpoint_state_id":
        return {"digest": checkpoint_state(i["checkpoint"])}
    elif k == "anchor_set_digest":
        body = _sorted_rows([dict(a, roles=sorted(a["roles"])) for a in i["trust_anchors"]], "key_id")
    elif k == "cred_id":
        return {"digest": sha(jcs(i["policy"]))}
    elif k == "toolchain_digest":
        body = _subset(i, "compiler platform version binary_sha256")
    elif k == "op_id":
        op = i.get("cli_operation_id", i.get("operation_id"))
        if re.fullmatch(r"[0-9a-f]{32,64}", op):
            return {"digest": op, "derived": False}
        return {"digest": _framed(tag, op)[:32], "derived": True}
    elif k == "admission_key":
        return {"digest": _framed(tag, i["session_id"], i["launch_id"], i["operation"], i["operation_id"])[:32]}
    elif k == "run_op":
        return {"digest": "run-" + _framed(tag, i["owner"], i["operation_id"])[:32]}
    elif k == "test_id":
        return {"digest": i.get("prefix", "") + _framed(tag, i["seed_hex"], i["k"].to_bytes(8, "big"))[:32]}
    elif k == "test_cap":
        return {"digest": _framed(tag, i["seed_hex"], i["label"], str(i["seq"]))}
    elif k == "run_request_digest":
        body = _subset(i, "operation_id owner resolved_cwd policy_defaults_digest workspace_file_id")
        body["request"] = {k: v for k, v in i["run_request"].items() if k not in ("operation_id", "issued_at_unix", "expires_at_unix")}
    elif k == "request_digest":
        payload = dict(i["payload"])
        if i.get("idempotency_mode") and i["operation"] == "spawn":
            for field in ("env_secret_pipe_nonce", "env_secret_pipe_name"):
                payload.pop(field, None)
        return {"digest": "sha256:" + sha(jcs({"operation": i["operation"], "payload": payload}))}
    elif k == "scope_lock":
        token = _framed(tag, i["canonical_project_root"])[:32]
        return {"digest": token, "lock_key": f"scope-project-{token}.lock"}
    elif k == "home_id":
        body = _subset(i, "credential_domain profile runtime_id")
        if i.get("project_id"):
            body["project_id"] = i["project_id"]
        if i.get("slot_tag") is not None:
            body["slot_tag"] = i["slot_tag"]
        return {"digest": _framed(tag, jcs(body))[:32]}
    elif k == "consumer_id":
        return {"digest": _framed(tag, jcs(_subset(i, "scope profile_name project_id worktree_leaf")))[:32]}
    elif k == "consent_target":
        return {"digest": "sha256:" + _framed(tag, i["scope_kind"], jcs(i["subject_target"]))}
    elif k == "dependency_pin":
        target = i["target"]
        if i["pin_kind"] == "hook_inventory":
            target = _sorted_rows(target, "path")
        if i["pin_kind"] == "revocation_hwm":
            target = _subset(target, "log_id revocation_state_seq tree_size")
        data = target if isinstance(target, str) else jcs(target)
        return {"digest": "sha256:" + _framed(tag, i["pin_kind"], i["pin_id"], data)}
    elif k in ("capability_digest", "system_digest"):
        scope = k.split("_")[0]
        body = {"files": _sorted_rows([f for f in i.get("files", []) if f.get("resume_class", scope) == scope],
                                      "path", "digest mode path")}
        if scope == "system":
            body.update(effective_context_digest=i["effective_context_digest"], full_mode_skills=sorted(i.get("full_mode_skills", [])))
        else:
            for name, key, cols in (("mcp_pins", "name", "approval_digest name"),
                                    ("exported_commands", "command", "binary_digest command owner"),
                                    ("tool_receipts", "id", "artifact_digest id"),
                                    ("build_receipts", "id", "artifact_digest id")):
                body[name] = _sorted_rows(i.get(name, []), key, cols)
    elif k == "gateway_chain_digest":
        body = _subset(i, "chain_id connect_hop_index hops")
        return {"digest": _framed("curator-gateway-chain/2", jcs(body))}
    elif k == "vault_entry_aad":
        body = _subset(i, "service account_id version")
        aad = b"curator-vault-entry/2\0" + jcs(body)
        return {"aad_hex": aad.hex(), "digest": "sha256:" + sha(aad)}
    elif k == "acquire_idempotency_digest":
        body = _subset(
            i,
            "session_id launch_id fencing_token operation_id gateway_id driver phase runtime_id provider_key local_model_profile_id data_plane_mode",
        )
        if "upstream_override" in i and isinstance(i["upstream_override"], dict):
            uo = i["upstream_override"]
            body["upstream_override_stable"] = {
                "transport": uo["transport"],
                "endpoint": uo["endpoint"],
                "downstream_lease_id": uo["downstream_lease_id"],
                "host_header": uo["host_header"],
                "cap_header": uo["cap_header"],
                "cap_purpose": "gateway_hop_cap",
            }
        return {"digest": _framed("curator-acquire-idempotency/2", jcs(body))}
    else:
        raise ValueError(f"unrecognized digest fixture {k}")
    return {"digest": digest(tag, body), **tail}


def _named(items):
    if isinstance(items, dict):
        return [{"name": key, **items[key]} for key in sorted(items)]
    return items or []


def _pin(item):
    result = _subset(item, "range revision tag")
    if "version" in item:
        result["range"] = item["version"]
    if "ref" in item:
        ref = item["ref"]
        result.update({ref["kind"]: ref["value"]} if isinstance(ref, dict) else {"tag": ref})
    return result


def _module_id(path):
    name = re.sub("[^a-z0-9._-]", "-", path.lower()).strip("._-")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", name) or re.fullmatch(r"(con|aux|prn|nul|com[0-9]|lpt[0-9])(\..*)?", name):
        return "mod-" + sha(path.encode())[:8]
    return name


def _legacy(i: dict) -> dict:
    """Positive DEC-29 projections only. No schema or feature-gate implementation."""
    kind = i["legacy_kind"]
    raw = i.get("raw_text", "")
    src = i["raw_doc"] if "raw_doc" in i else parse(raw.lstrip("\ufeff"))
    dropped = set(src) & {"author", "homepage", "locale", "project", "ignore_mode", "agents", "build_roots",
                          "runtime_roots", "weights", "startup_verification", "codex_settings"}
    if raw.startswith("\ufeff"):
        dropped.add("bom")
    names = {"agent-skill": "curator-skill/2", "agent-context": "curator-context-manifest/2", "skillfile": "curator-skillfile/2"}
    out = dict(type=names[kind], **_subset(src, "min_spec_version extensions"))
    sources = {}
    for name, loc in src.get("sources", {}).items():
        if isinstance(loc, str):
            record = {"kind": "git", "url": loc}
        elif "path" in loc:
            record = {"kind": "local", **loc}
        else:
            record = {"kind": "git", **loc}
            if "git" in record:
                record["url"] = record.pop("git")
        sources[name] = record if kind == "skillfile" else record["url"]

    def reference(item: dict, category: str) -> dict:
        if category == "mcp" and "server" in item:
            return item
        locator = item.get("url", item.get("git"))
        src_id = item.get("source")
        if locator:
            if not src_id:
                src_id = "inline-" + sha(locator.encode())[:8]
            if src_id in sources and kind == "skillfile" and "source" in item:
                dropped.add("duplicate source")
            sources[src_id] = {"kind": "git", "url": locator} if kind == "skillfile" else locator
        if not src_id:
            src_id = "default" if kind == "skillfile" else "self"
        directory = item.get("dir", item.get("directory", ""))
        if directory == ".":
            directory = ""
        pin = _pin(item)
        if category == "mcp":
            dropped.add("package reference")
            suffix = sha(jcs({"dir": directory, "source": src_id, "pin": pin}))[:12]
            return {"name": item["name"], "exposure_class": "read_only", "auth": {"mode": "none"},
                    "server": {"kind": "package", "runtime_pin": "binary",
                               "package_ref": f"@{src_id}/{item['name']}@v1ref-{suffix}"}}
        ref = {"name": item["name"], "source": src_id, "dir": directory, **pin}
        if category == "skills":
            ref["mode"] = "runtime" if item.get("mode") == "runtime" else "full"
            dropped.update(set(item) & {"files", "capabilities", "commands"})
        else:
            ref.update(_subset(item, "weight tag_prefix"))
        return ref

    if kind == "skillfile":
        out["skills"] = sorted((reference(x, "skills") for x in _named(src.get("skills"))),
                               key=lambda v: (v["source"], v["dir"], v["name"]))
        if src.get("contexts"):
            out["contexts"] = [reference(x, "contexts") for x in src["contexts"]]
        for field in ("tools", "mcp"):
            values = _named(src.get(field, src.get("mcp_servers") if field == "mcp" else None))
            if values:
                out[field] = values
    else:
        out.update(name=src.get("name", i.get("default_name")), version=src.get("version", "0.0.0"))
    if kind == "agent-context":
        out.update(_subset(src, "weight tag_prefix"))
        modules = src.get("context", src).get("modules")
        if modules is None:
            modules = [{"path": "CONTEXT.md", "id": "context"}]
            dropped.add("implicit context")
        out["modules"] = []
        for m in modules:
            value = {"id": m.get("id", _module_id(m["path"])), **_subset(m, "path pinned boundary")}
            if "class" in m:
                value["boundary"] = m["class"] == "system"
            if "environments" in m:
                dropped.add("environments")
            out["modules"].append(value)
        req = {k: [reference(v, k) for v in _named(rows)] for k, rows in src.get("requires", {}).items() if rows}
        if req:
            out["requires"] = req
    if kind == "agent-skill":
        out.update(_subset(src, "description entrypoints"))
        if isinstance(src.get("capabilities"), list):
            out["capabilities"] = src["capabilities"]
        elif src.get("capabilities"):
            dropped.add("capabilities")
        container = {**src, **src.get("dependencies", {})}
        deps = {}
        if container.get("skills"):
            deps["skills"] = [reference(x, "skills") for x in _named(container["skills"])]
        if container.get("tools"):
            deps["tools"] = _named(container["tools"])
        for server in _named(container.get("mcp", container.get("mcp_servers"))):
            deps.setdefault("mcp", []).append(_subset(server, "name required"))
            dropped.update(set(server) - {"name", "required"})
        for cmd in _named(container.get("system_commands")):
            deps.setdefault("system_commands", []).append({"name": cmd} if isinstance(cmd, str) else cmd)
        repos = src.get("build_repositories", {})
        if any("locked_commit" in repo and ("range" in _pin(repo) or "tag" in _pin(repo)) for repo in repos.values()):
            dropped.add("locked commit")
        commands = (_named(container.get("builds", container.get("build_commands"))) + _named(container.get("scripts"))
                    + _named(src.get("commands")) + _named(src.get("dependencies", {}).get("commands")))
        for cmd in commands:
            name = cmd.get("command", cmd.get("name"))
            if cmd.get("type") == "skill":
                dropped.add("skill provenance")
            elif cmd.get("type") == "system":
                spec = {"name": name, **_subset(cmd, "hint search_policy")}
                if spec.get("hint") == "":
                    spec.pop("hint")
                    dropped.add("hint")
                deps.setdefault("system_commands", []).append(spec)
            elif "driver" in cmd:
                spec = _subset(cmd, "driver source_dir package_target repo_url tag range revision")
                if name:
                    spec["command"] = name
                if "modules" in cmd:
                    dropped.add("modules")
                if "repository" in cmd:
                    repo = repos[cmd["repository"]]
                    target = cmd.get("target", cmd.get("package_target"))
                    spec.update(package_target=target, repo_url=repo.get("url", repo.get("git")))
                    directory = repo.get("source_dir", repo.get("directory")) or (
                        target[2:] if target.startswith("./") else "repositories/" + cmd["repository"])
                    spec.setdefault("source_dir", directory)
                    pin = _pin(repo)
                    locked = repo.get("locked_commit")
                    if locked:
                        pin = {"revision": locked["hex"] if isinstance(locked, dict) else locked}
                    spec.update(_pin(cmd) or pin)
                deps.setdefault("builds", []).append(spec)
            else:
                path = next(cmd[k] for k in ("entry", "path", "script", "unix_path") if k in cmd)
                spec = {"command": name, "entry": path, "runtime": "python3-v1", **_subset(cmd, "timeout_ms capabilities")}
                if "win_path" in cmd:
                    dropped.add("win_path")
                if "execution_policy" in cmd:
                    policy = cmd["execution_policy"]
                    if isinstance(policy, dict):
                        spec.update(policy)
                    else:
                        dropped.add("policy")
                deps.setdefault("scripts", []).append(spec)
        if deps:
            out["dependencies"] = deps
    if sources or kind == "skillfile":
        out["sources"] = sources
    return {"translated_jcs": jcs_encode(out), "translated_sha256": "sha256:" + sha(jcs(out)),
            "warnings": ["V1_TRANSLATION_IGNORED_FIELD"] if dropped else []}


def _version(v: str):
    m = re.fullmatch(r"v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?", v)
    if not m or len(v.removeprefix("v")) > 256:
        return None
    core = tuple(int(x) for x in m.groups()[:3])
    if any(n >= 2**64 for n in core):
        return None
    pre = m[4]
    identifiers = tuple((0, int(x)) if x.isdigit() else (1, x) for x in pre.split(".")) if pre else ()
    return core, pre is None, identifiers


def _allows(v, expression: str):
    """Independent interval interpretation of the positive comparator fixtures."""
    opted_in = False
    for token in expression.split():
        if token in ("latest", "*"):
            continue
        op, text = re.fullmatch(r"(>=|<=|>|<|=|\^|~)?v?(.+)", token).groups()
        parts = text.split("-", 1)[0].count(".") + 1
        lower = _version(text + ".0" * (3 - parts))
        base, stable, _ = lower
        opted_in |= not stable and base == v[0]
        if op in (">", "<", ">=", "<="):
            if parts < 3 and op in (">", "<="):
                hits = v[0][:parts] > base[:parts] if op == ">" else v[0][:parts] <= base[:parts]
            else:
                hits = {">": v > lower, "<": v < lower, ">=": v >= lower, "<=": v <= lower}[op]
        elif op in ("^", "~"):
            width = min(parts, 2) if op == "~" else min(parts, next((n + 1 for n, x in enumerate(base) if x), 3))
            hits = v >= lower and v[0][:width] == base[:width]
        else:
            hits = v == lower if parts == 3 or op == "=" else v[0][:parts] == base[:parts]
        if not hits:
            return False
    return v[1] or opted_in


def _selection(tags, constraints):
    by_pin = []
    for rule in constraints:
        prefix = rule.get("tag_prefix", "")
        accepted = {}
        for tag, oid in tags.items():
            v = _version(tag.removeprefix(prefix))
            if "tag" in rule:
                if rule["tag"] != tag:
                    continue
            elif not tag.startswith(prefix) or v is None:
                continue
            elif "revision" in rule:
                if rule["revision"] != oid:
                    continue
            elif not _allows(v, rule["range"]):
                continue
            if oid not in accepted or (v or ()) > (accepted[oid] or ()):
                accepted[oid] = v
        if "revision" in rule:
            accepted.setdefault(rule["revision"], None)
        by_pin.append(accepted)
    intersection = set.intersection(*(set(values) for values in by_pin))
    ver, oid = max((max(m[k] or () for m in by_pin), k) for k in intersection)
    if not ver:
        return oid, None
    numeric, _, pre = ver
    version = ".".join(map(str, numeric))
    if pre:
        version += "-" + ".".join(str(x[1]) for x in pre)
    return oid, version


def _dependency(i: dict):
    """Solve admitted examples by synchronous fixed point, not a greedy work queue."""
    from collections import defaultdict

    edges = {}
    for _ in range(256):
        requirements = defaultdict(list)
        for root in i["roots"]:
            requirements[root["name"]].append((None, root))
        for parent, children in edges.items():
            for child in children:
                requirements[child["name"]].append((parent, child))
        entries, next_edges = [], {}
        for name, requests in requirements.items():
            spec = requests[0][1]
            sid = spec["source_id"]
            store = i["sources"][sid]
            path = spec.get("dir", "")
            commit, version = _selection(store.get("tags", {}), [r for _, r in requests])
            entries.append({"kind": spec.get("kind", "skill"), "source_id": sid, "dir": path, "name": name,
                            "commit": commit, "version": version,
                            "mode": "full" if any(r.get("mode", "full") == "full" for _, r in requests) else "runtime",
                            "requirers": sorted({p for p, _ in requests if p})})
            manifest = store.get("commits", {}).get(commit, {}).get(path) or {}
            children = []
            for child in manifest.get("dependencies", []):
                child = dict(child, source_id=child["source"])
                if child.get("source") == "self":
                    child.update(source_id=sid, revision=commit)
                children.append(child)
            if children:
                next_edges[name] = children
        # Drop stale requirements from a child disconnected by this iteration.
        live = {root["name"] for root in i["roots"]}
        queue = list(live)
        while queue:
            for child in next_edges.get(queue.pop(), ()):
                if child["name"] not in live:
                    live.add(child["name"])
                    queue.append(child["name"])
        next_edges = {k: v for k, v in next_edges.items() if k in live}
        if next_edges == edges:
            order = ("kind", "source_id", "dir", "name")
            return {"entries": sorted(entries, key=lambda e: tuple(e[k] for k in order))}
        edges = next_edges
    raise AssertionError("non-convergent admitted fixture")


def _crypto(i: dict) -> dict:
    if "multi_signatures" in i:
        # Rollover samples have one shared signing identity or distinct signers.
        voters = {s.get("key_id") or s.get("pubkey", s.get("pubkey_hex")) for s in i["multi_signatures"]}
        return {"verified_count": len(voters), "warnings": []}
    threshold = i.get("signature_set", i.get("threshold_policy"))
    extra = {}
    alg = i.get("alg")
    if threshold:
        policy = threshold.get("policy", threshold)
        alg = policy["alg"]
        extra = {"policy_sha256": sha(jcs(policy)), "verified_sigs": len(threshold.get("sigs", i.get("sigs", [])))}
    if "git_object_kind" in i:
        kind = i["git_object_kind"]
        obj = i["git_object_utf8"].encode() if "git_object_utf8" in i else base64.b64decode(i["git_object_b64"])
        if kind == "tag":
            unsigned = obj[:obj.index(b"-----BEGIN SSH SIGNATURE-----")]
        else:
            headers, message = obj.split(b"\n\n", 1)
            unsigned = headers[:headers.index(b"\ngpgsig")] + b"\n\n" + message
        extra.update(git_object_kind=kind, payload_sha512_hex=hashlib.sha512(unsigned).hexdigest())
    legacy = alg in {"ed25519", "ssh-ed25519", "p256", "p384", "rsa-pss-3072"}
    tier = "transitional" if legacy else "pqc-or-hybrid" if alg in ("p256+ml-dsa-65", "ssh-mldsa44-ed25519") else "pqc-only"
    return {"alg": alg, "suite_tier": tier, "warnings": ["CRYPTO_CLASSICAL_LEGACY_WARNING"] if legacy else [], **extra}


def _transport(runner: str, i: dict) -> dict:
    from urllib.parse import urlsplit

    if runner == "git_resolve_and_delta":
        rule = i.get("constraint") or {}
        oid = _selection(i["repo_tags"], [dict(rule, tag_prefix=i.get("tag_prefix", ""))])[0] if "range" in rule else (
            i["repo_tags"][rule["tag"]] if "tag" in rule else rule.get("revision"))
        old = i.get("old_lock_member")
        moved = old is not None and (old.get("dir", ""), old.get("commit"), old.get("version")) != (
            i.get("dir", ""), oid, i.get("new_version"))
        out = {"manifest_mode": "manifest" if i.get("manifest_name") is not None else "manifestless",
               "delta_status": "moved" if moved else "unchanged", "confirm_triggered": moved, "resolved_commit": oid}
    elif runner == "http_redirects":
        def origin(url):
            u = urlsplit(url)
            return u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80)
        active = i.get("initial_has_credentials", True)
        hops = []
        for h in i["hops"]:
            active = active and origin(h["location"]) == origin(i["initial_url"])
            hops.append(active)
        out = {"final_credentials_sent": active, "hop_credentials_sent": hops}
    else:
        host = i["target_host"]
        if "target_port" in i:
            host += ":" + str(i["target_port"])
        rule = next((r.strip() for r in i["no_proxy"].split(",") if r.strip() == host), None)
        return {"matched_rule": rule, "bypass_proxy": rule is not None}
    if "inherited_env" in i:
        out["sanitized_transport_env"] = {k: v for k, v in i["inherited_env"].items()
                                          if not re.fullmatch(r"(http|https|all|no|ftp|socks)_proxy", k.lower())}
    return out


def _trust(i: dict, out: dict) -> dict:
    op = i["op"]
    if op == "verify_trust_ticket":
        ticket = i["ticket"]
        ck = ticket["checkpoint"]
        eligible = [n["payload"] for n in ticket["notarizations"]
                    if all(item["verdict"] == "pass" for item in n["payload"]["claims"])]
        revoked = {r["payload"].get("denial_key") for r in ticket.get("state_records", [])}
        passes = len([act for act in eligible if "act:" + act["act_id"] + "|*" not in revoked])
        fields = {"checkpoint_seq": ck["checkpoint_seq"], "tree_size": ck["tree_size"], "log_id": ticket["log_id"] if "log_id" in ticket else ck["log_id"],
                  "checkpoint_state_id": checkpoint_state(ck), "denial_proofs_verified": len(ticket["denial_proofs"]),
                  "target_sha256": ticket["target_sha256"], "gatekeeper_admitted": True, "passes": passes,
                  "verified_witnesses": len(ck["witness_signatures"])}
        return {k: v for k, v in fields.items() if k not in out}
    if op == "gatekeeper_eval":
        voters = set()
        disqualified = 0
        for n, raw in enumerate(i["notary_verdicts"]):
            v = raw if isinstance(raw, dict) else {"verdict": raw}
            if v.get("revoked") or any(v.get(f"{x}_id") in i.get(f"revoked_{x}_ids", []) for x in ("key", "act", "cred")):
                disqualified += 1
            elif v["verdict"] == "pass":
                voters.add(v.get("key_id", n))
        values = {"gatekeeper_admitted": True, "passes": len(voters)}
        if disqualified:
            values["disqualified_notaries"] = disqualified
        return {k: v for k, v in values.items() if k not in out}
    if op == "smt256_verify":
        result = {"denials_root_verified": True, "state": i["state"]}
        if out.get("notary_disqualified"):
            result["notary_tombstone_scope"] = i["denial_key"].removesuffix("|*")
        return result
    if op == "witness_quorum" and not out:
        return {"verified_witnesses": len({w["key_id"] for w in i["witness_signatures"] if w.get("valid", True)}), "quorum_met": True}
    if op == "merkle_inclusion" and not out:
        return {"verified_root": i["expected_root"]}
    return {}


def _policy(i: dict, out: dict) -> dict:
    from fnmatch import fnmatchcase

    op = i["op"]
    if op == "system_policy_layer":
        perm_rank = {"bypass": 0, "sandboxed_bypass": 1, "prompt": 2}
        posture = i.get("system_posture", "standard")
        sys_perm = i.get("system_permissions_level")
        locked = (i.get("permissions_locked") is True) or posture == "hardened"
        sys_floor = sys_perm if sys_perm is not None else ("prompt" if posture == "hardened" else None)
        level = sys_floor or "prompt"
        origin = "system-locked" if (sys_perm is not None and locked) else ("system" if sys_perm is not None else "builtin")
        layers = []
        for layer_name, key in (
            ("machine", "machine_permissions_level"),
            ("profile", "profile_permissions_level"),
            ("project", "project_permissions_level"),
        ):
            if key in i:
                candidate = i[key]
                if sys_floor is not None and (
                    perm_rank.get(candidate, -1) < perm_rank.get(sys_floor, -1)
                    or (locked and candidate != sys_floor)
                ):
                    layers.append(layer_name)
                elif origin != "builtin" and perm_rank.get(candidate, -1) < perm_rank.get(level, -1):
                    layers.append(layer_name)
                else:
                    level, origin = candidate, layer_name
        if "cli_permissions_level" in i:
            level, origin = i["cli_permissions_level"], "cli"
        result = {"origin": origin, "effective_permissions_level": level, "overridden_layers": layers}
        harness = i.get("cli_harness") or i.get("project_default_harness") or i.get("machine_default_harness")
        if harness:
            result["effective_harness"] = harness
        return {k: v for k, v in result.items() if k not in out}
    if op == "revocation_rollback" and "new_checkpoint_seq" not in out:
        return {"new_checkpoint_seq": i.get("observed_checkpoint_seq", i.get("observed_seq"))}
    if out:
        return {}
    if op == "consent_check":
        return {"consent_verified": True}
    if op == "session_import_policy":
        return {"effective_policy": i.get("cli_cross_vendor") or i.get("machine_cross_vendor")
                or i.get("system_cross_vendor") or ("confirm" if i.get("posture") == "hardened" else "allow"),
                "cross_vendor_admitted": True}
    if op == "compose_knobs":
        upper, lower = i.get("higher"), i.get("lower")
        if upper is None or lower is None:
            return {"effective": upper if lower is None else lower, "overridden": False}
        def grants(pattern, value):
            if i["address"][1] == "local_file_allowed_roots":
                return value.startswith(pattern + "/") or value == pattern
            if pattern.startswith("."):
                return value.endswith(pattern)
            return fnmatchcase(value, pattern)
        admitted = sorted({x for x in lower if any(grants(p, x) for p in upper)})
        return {"effective": admitted, "overridden": set(admitted) != set(lower)}
    return {}


def _audit_text(i: dict) -> dict:
    # Category boundaries in CR-MNFT-004A are independent of the implementation.
    categories = {
        "variation_selector": [(0xfe00, 0xfe0f), (0xe0100, 0xe01ef)],
        "bidi_override": [(0x202a, 0x202e), (0x2066, 0x2069), (0x61c, 0x61c)],
        "zero_width_or_bom": [(0xfeff, 0xfeff), (0xad, 0xad), (0x2800, 0x2800), (0x200b, 0x200f), (0x2060, 0x2064)],
        "hangul_filler": [(k, k) for k in (0x115f, 0x1160, 0x3164, 0xffa0)],
        "unicode_tag": [(0xe0000, 0xe007f)],
        "control_char": [(0, 8), (11, 31), (127, 159), (0x2028, 0x2029)],
    }
    findings = []
    for file in _sorted_rows(i["files"], "path"):
        for offset, char in enumerate(file["content"]):
            cp = ord(char)
            for name, intervals in categories.items():
                if any(lo <= cp <= hi for lo, hi in intervals):
                    findings.append({"category": name, "code": "SKILL_HIDDEN_UNICODE", "path": file["path"],
                                     "codepoint": f"U+{cp:04X}", "offset": offset})
                    break
    result = {"findings": findings, "warnings": ["SKILL_HIDDEN_UNICODE"] if findings else []}
    if findings and i.get("mode", "audit") == "audit" and i.get("posture") == "hardened":
        result["reason"] = "skill_hidden_unicode"
    else:
        result["clean"] = not findings
    return result


def _profile(i: dict, out: dict) -> dict:
    op = i.get("op")
    if op == "build_go" and "scan_surface_digest" not in out:
        rows = []
        for f in i["scan_files"]:
            data = f.get("content", "").encode() if "content_hex" not in f else bytes.fromhex(f["content_hex"])
            rows.append({"kind": "F", "path": f["path"], "mode": f.get("mode", "0644"), "sha256": f.get("sha256", sha(data))})
        return {"build_admitted": True, "scan_surface_digest": digest("curator-go-scan-surface/2", _sorted_rows(rows, "path"))}
    if op == "osc_frame":
        kind = i.get("osc_kind", "7501")
        payload = i["frame"].split(";")[1 if kind == "7501" else 2]
        return {"osc_kind": kind, "decoded_bytes": len(base64.b64decode(payload.rstrip("\x1b\\\x07")))}
    if out:
        return {}
    if op == "skill_content_audit":
        return _audit_text(i)
    if op == "mcp_gate":
        if i["action"] == "compute_project_id":
            return {"project_id": "proj-" + _framed("curator-project-id/2", i["id_seed"])[:32]}
        return {"endpoint_admitted": True}
    if op == "network_gateway":
        action = i["action"]
        if action in ("data_plane", "local_model", "harness_route"):
            return {action + "_admitted": True}
        if action != "slot_resolve":
            return {}
        for name, origin in (("system_locked_gateway", "system_locked"), ("prior_slot_binding", "consumer_bound"),
                             ("template_digest", "template_admitted")):
            if i.get(name):
                return {"resolution": origin, "resolved_gateway": i["gateway_slot"] if name == "template_digest" else i[name]}
        return {"resolution": "optional_unbound", "resolved_gateway": None}
    if op == "model_fetcher":
        result = {"fetcher_admitted": True}
        if "expected_files" in i:
            result["bundle_sha256"] = digest("curator-model-bundle-sha256/2", _sorted_rows(i["expected_files"], "rel_path"))
        return result
    return {"harness_qual": {"qualified": True}, "gui_host": {"gui_admitted": True},
            "build_rust": {"build_admitted": True}, "build_swiftpm": {"build_admitted": True},
            "attended_ssh": {"attended_ssh_admitted": True}, "script_worker": {"isolated_flags": True, "script_admitted": True},
            "tool_provision": {"tool_admitted": True, "builtin_catalog": True}}.get(op, {})


def _cli(i: dict, admit: bool):
    op = i["op"]
    if op == "headless_and_confirm":
        result = {"headless": not i.get("tty_all_three") or bool(i.get("non_interactive_flag"))}
        if i.get("requires_confirm"):
            result["confirmed"] = admit
        return result
    if op == "enumeration_gate":
        return {"complete": i.get("complete", False), "admitted": admit}
    if op == "project_and_resume_parse" and "alias" in i:
        return {"alias_admitted": i["alias"]}
    if op != "claims_check":
        return {}
    if "action" not in i:
        return {"claim_admitted": i["claim"]}

    def claim(rec):
        kind = rec.get("key_kind", "file_id")
        if "key" in rec:
            key = rec["key"]
        elif kind == "opaque_claim":
            key = "opaque_claim"
        else:
            fid = rec["workspace_file_id" if kind == "file_id" else "parent_dir_file_id"]
            key = ":".join((kind, fid["platform"], fid["volume_id"], fid["file_id"]))
            if kind == "parent_leaf":
                key += ":" + rec["leaf_hex"]
        return kind, key, rec.get("lease_id", "")

    if i["action"] == "derive_key":
        kind, key, _ = claim(i)
        return {"key_kind": kind, "key": key}
    rows = [claim(x) for x in i.get("existing_claims", [])]
    if i["action"] == "rekey_parent_leaf":
        rows.remove(("parent_leaf", i["parent_leaf_key"], i["lease_id"]))
        new = claim(i)
        rows.append(new)
        out = {"rekeyed_key": new[1]}
    else:
        rows.append(claim(i["incoming"]))
        out = {"conflict": False}
        if all(r[2] for r in rows):
            out["sorted_lease_ids"] = [r[2] for r in sorted(rows)]
    out["sorted_keys"] = [r[1] for r in sorted(rows)]
    return out


def _home(i: dict) -> dict:
    op = i["op"]
    if op == "home_origin_check":
        po = i.get("provisioning_origin")
        if isinstance(po, dict) and "profile_name" in po:
            return {"profile_name": po["profile_name"]}
        return {}
    if op == "credential_domain_check":
        return {"domain": i.get("configured_domain", "none")}
    if op == "render_root_context":
        return {"rendered_sha256": sha(("# Curator Root Context v2\n\n" + "\n".join(i["modules"])).encode())}
    if op == "gateway_and_passthrough":
        fields = {"route_and_args_admitted": True}
        if i.get("core_synthesized_no_proxy"):
            suffixes = sorted(set(i.get("internal_no_proxy_suffixes", [])))
            fields["synthesized_no_proxy"] = ",".join(["127.0.0.1", "localhost", "::1", *suffixes])
        return fields
    if op == "lease_and_exec":
        fields = {"transition": "start_requested", "fencing_token": i.get("fencing_token", 1)}
        entries = i.get("consumed_entries", [])
        capacity = i.get("consumed_capacity", 4096)
        if len(entries) >= capacity or i.get("force_prune"):
            times = sorted(item["issued_at_unix"] for item in entries)
            limit = max([i.get("pruned_before_unix", 0)] + [t for t in times if t + 300 < i["now_utc"]])
            if len(times) >= capacity:
                limit = max(limit, times[-capacity])
            if i.get("force_prune"):
                limit = max(limit, times[0])
            count = sum(t <= limit for t in times)
            fields.update(pruned_before_unix=limit, evicted_count=count, remaining_count=len(times)-count)
        return fields
    return {}


def _recovery(i, out, admit):
    if not admit:
        if "action" in out:
            return {"journal_retained": False}
        if "steps" in i or i.get("operation") == "worktree_create":
            return {"action": "retain_journal", "journal_retained": True}
        return {"action": "operator_inspect", "journal_retained": True}
    if i.get("phase") == "committed":
        return {"action": "clean_committed", "journal_retained": False}
    if i.get("operation") == "worktree_create":
        present = bool(i.get("target_present") or i.get("worktree_admin_present"))
        return {"action": "rollback_staging", "journal_retained": False, "unlock_before_remove": present,
                "delete_session_ref": True, "delete_branch": False,
                "clear_claim_kind": "file_id" if i.get("rekeyed_to_file_id") else "parent_leaf"}
    return {"action": "rollback_all_staging", "journal_retained": False}


def _additional_fields(i, e, runner):
    """Compact positive fixtures and the refusal-time output exceptions in RUNNERS §2."""
    op = i.get("op")
    out = e.get("outputs", {})
    admit = e["verdict"] == "admit"
    code = e.get("refusal_code")
    if runner == "cli_contract_gate":
        if op == "headless_and_confirm" and code in (None, "INTERACTION_REQUIRED") and "headless" not in out:
            return _cli(i, admit)
        if op == "enumeration_gate" and code != "WIRE_MEMBER" and not out:
            return _cli(i, admit)
        if admit and not out:
            return _cli(i, admit)
    if runner == "profile_gate" and op == "skill_content_audit" and code == "ARTIFACT_POLICY_DENIED" and not out:
        return _audit_text(i)
    if (runner == "profile_gate" and op == "mcp_gate" and code == "OWNERSHIP_CONFLICT"
            and not i.get("inline_project_server") and i.get("action") in ("verify_owned_entry", "remove_owned_entry")):
        return {"entry_state": "drifted"}
    if runner == "verdict_compose" and code == "OUTCOME_UNKNOWN" and "secondary_refusal_code" not in out:
        return {"secondary_refusal_code": next(c["refusal_code"] for c in i["checks"] if c["verdict"] == "close")}
    if runner == "verdict_compose" and code not in ("WIRE_MEMBER", None) and not out:
        return {"obligations_count": sum(c["verdict"] in ("close", "pending_close") for c in i["checks"])}
    if runner == "dependency_resolve" and code == "SCOPE_RESOLUTION_CONFLICT" and not out:
        return {"reason": "no_matching_version", "resource": i["roots"][0]["name"], "requirers": ["root"]}
    if runner == "crash_recover" and (admit or code in ("LOCK_INTEGRITY_FAILED", "STORE_INTEGRITY_FAILED")):
        if not out or "journal_retained" not in out or "action" not in out or (
                admit and i.get("operation") == "worktree_create" and "clear_claim_kind" not in out):
            return _recovery(i, out, admit)
    if not admit:
        return {}
    if runner == "provider_gate":
        if op == "register_provider" and not out:
            return {"registered": i["provider_id"]}
        if op in ("session_host_op", "host_client_frame") and "state" not in out and "idempotent_replay" not in out:
            return {"argv_exact": True, "idempotent_replay": False}
        if op == "line_secret_encode":
            return {"encoding": "hex", "encoded_bytes": 7 + 2 * len(i["secret_value"].encode())}
    if runner == "ownership_and_commands" and not out:
        if op == "marker_check":
            return {"verified_count": len(i["owned_paths"])}
        if op == "command_check":
            return {"admitted_commands": sorted(x["command"] for x in i["exports"])}
    if runner == "home_launch_gate" and (not out or op == "home_origin_check"):
        return _home(i)
    return {}


def complete(case: dict) -> None:
    """Complete independently authored examples. Preserve explicit assertions."""
    i, e = case["inputs"], case["expected"]
    runner = case["runner"]
    out = e.get("outputs", {})
    fields = {}
    if e["verdict"] == "admit":
        if runner == "dependency_resolve" and not out:
            fields = _dependency(i)
        elif runner == "v1_translate" and "translated_sha256" not in out:
            fields = _legacy(i)
        elif runner == "profile_gate" and i.get("op") == "launcher_render":
            fields = launcher(i)
        elif runner == "digest_compute" and ("digest" not in out or i["kind"] == "l2_inventory"):
            fields = digest_output(i)
        elif runner == "artifact_target_id":
            fields = {"target_sha256": artifact(i["artifact_identity"])}
        elif runner == "dir_tree_digest":
            fields = tree(i)
        elif runner == "repo_cache_key":
            fields = cache_key(i["endpoint"])
        elif runner == "crypto_policy" and "verified_count" not in out:
            fields = _crypto(i)
        elif runner in ("git_resolve_and_delta", "http_redirects", "no_proxy_match") and i.get("resolution_mode") != "locked_install" and not (
                runner == "no_proxy_match" and out):
            fields = _transport(runner, i)
        elif runner == "policy_eval":
            fields = _policy(i, out)
        elif runner == "trust_proof_gate":
            fields = _trust(i, out)
        elif runner == "profile_gate":
            fields = _profile(i, out)
        elif runner == "wire_validate":
            doc = i.get("doc")
            if doc is None:
                doc = parse(i["raw_text"] if "raw_text" in i else bytes.fromhex(i["raw_hex"]))
            fields = {"type": doc.get("type") or doc["payload"]["type"]}
    if not fields:
        fields = _additional_fields(i, e, runner)
    if fields:
        for key in fields.keys() & out.keys():
            if fields[key] != out[key]:
                raise AssertionError(f"authored {key} disagrees with formula")
        e["outputs"] = {**fields, **out}
