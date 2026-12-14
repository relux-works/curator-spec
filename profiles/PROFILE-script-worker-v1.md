# PROFILE-script-worker-v1: White-Box Skill Script Execution (`python3-v1`)

- **Version:** `2.0.0-draft.14`
- **Status:** `decided`
- **Module ID:** `script-worker-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Related specifications:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies deterministic, read-only execution of white-box skill helper scripts (`python3-v1`) declared under `dependencies.scripts[]` in `curator-skill/2`.

- `PR-SCRP-001` (`decided`) **Fail-Closed Module & Resume Classification:** If `script-worker-v1` is disabled, any skill declaring `dependencies.scripts[]` MUST refuse `MODULE_UNSUPPORTED`. Any skill carrying `scripts/` automatically upgrades its `resume_class` from `reference` to `capability` (`registry/resource-kinds.json`), so changes to script digests invalidate `rebind_reference` resume until explicit `--rebind-generation`.
- **Explicit Non-Goals:** This profile does NOT execute opaque native binaries, does NOT grant implicit network or secret-store access, and does NOT substitute an OS sandbox for interpreter flag hygiene.

---

## 2. Honest Threat Model

- **Interpreter Poisoning & Bytecode Drift:** Unisolated Python invocations inherit `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONUSERBASE`, current working directory `sys.path[0]`, and write `__pycache__/*.pyc` back into read-only materialized skill directories (breaking strict L3 store/marker verification).
- **Containment Honesty:** On hosts without OS-level filesystem/network containment, `python -E -s -B -P [-S] -X utf8 -X pycache_prefix=<fresh-0700-dir> -- <verified-script-path>` prevents ambient `PYTHON*` injection, `~/.local` user-site hijacking, `sys.path[0]` script-dir / `cwd` stdlib shadowing (`-P` / `PYTHONSAFEPATH`), locale-dependent encoding drift, and bytecode pollution, NOT arbitrary syscalls from malicious script code. Consequently, in `hardened` posture, executing a script without OS containment MUST refuse `CONTAINMENT_UNAVAILABLE` unless explicitly qualified and approved by System Policy.

---

## 3. Canonical Data Model & Schema References

- **Manifest Slot:** `dependencies.scripts[]` in [`schemas/curator-skill.schema.json`](../schemas/curator-skill.schema.json) (`curator-skill/2`), constraining `entry` strictly underneath `scripts/` (`^scripts/` + `RelPosixPath`), `runtime` to `enum: ["python3-v1"]`, declared capabilities, and bounded timeout.
- **Store Immutability:** All script files are hashed inside the parent skill's `curator-dir-tree-sha256/2` / `sha512` digest and materialized read-only (`0444`/`0555`, `CR-LOCK-006`).

---

## 4. Deterministic Execution Algorithm

- `PR-SCRP-002` (`decided`) **Closed-Set Interpreter Isolation Flags (`B10`, `DEC-27`, `D9-N3`):** Core MUST resolve the pinned Python 3 interpreter from qualified fixed roots (NEVER ambient `PATH` and NEVER macOS `/usr/bin/python3` `xcrun` shim, `SPEC-06` `CR-HOME-003`), MUST verify that the interpreter's system `site-packages` directory passes privileged non-writable owner/ACL custody (`SPEC-01 CR-WIRE-004`, defaulting fail-closed `site_packages_user_writable == true` unless verified non-writable!), and **whenever `site-packages` is user-writable (in BOTH `standard` AND `hardened` postures!) MUST pass `-S`** so untrusted `.pth` files cannot execute at interpreter startup! Core MUST validate Python flags strictly through a **closed-set token parser** accepting ONLY single unbundled tokens in `{"-E", "-s", "-B", "-P", "-S"}`, `("-X", "utf8")` or `"-Xutf8"`, `("-X", "pycache_prefix=<abs_path>")` or `"-Xpycache_prefix=<abs_path>"`, and **MANDATORY terminal `"--"`** (requiring ALL of `-E`, `-s`, `-B`, **`-P`**, `-X utf8`, `-X pycache_prefix=<abs_path>`, and terminal `"--"`). Both `<abs_path>` in `pycache_prefix` AND `script_path` MUST be clean non-escaping absolute POSIX (`/abs/dir`, rejecting `/`, `//` UNC/multi-slash, `\`, `.`, `..`, C0/C1/`Cf`/unassigned, and hardened shared/unsafe temp paths (`EB-H1` — including ASCII-lowercased `/TMP`, `/Private/Tmp`, `/VAR/TMP`, `/DEV/SHM`, 8.3 `~1`, `%VAR%`, NUL, and NT `\??\`/`\\?\UNC\`) or Windows (`C:\abs\dir`, rejecting `\\` UNC, `/`, `.`, `..`, controls, trailing `.`/space segment spoofing, 8.3 `~1`, `%VAR%`, and case-insensitive Windows shared temp paths `<drive>:\Windows\Temp`, `C:Windows\Temp`, `Windows\Temp`, `\Windows\Temp`, `%WINDIR%`, `%TEMP%`, `%TMP%`, `%SYSTEMROOT%`, `AppData\Local\Temp`) paths. Zero duplicates, zero bundled short flags (`-Ec`, `-Bm` -> `PASSTHROUGH_ARG_DENIED`), zero `-c`/`-m` invocations or post-`"--"` arguments (`PASSTHROUGH_ARG_DENIED`), and zero unrecognized flags (`-i`, `-Xdev`, `--check-hash-based-pycs=never` -> `PROVIDER_PROTOCOL_ERROR`) are permitted; **flag-scan refusal precedence:** `PASSTHROUGH_ARG_DENIED` (`-c`, `-m`, bundled `-c`/`-m`, or any token after `"--"`) MUST return immediately during token scanning, taking strict precedence over deferred `PROVIDER_PROTOCOL_ERROR` (duplicate/unrecognized flags or missing required flags):
  ```text
  <qualified-python3> -E -s -B -P [-S] -X utf8 -X pycache_prefix=<fresh-empty-0700-dir> -- <verified-script-path> [args...]
  ```
  (`-E` ignores all `PYTHON*` env vars; `-s` disables `~/.local` user site; `-B` disables bytecode writes; `-P` enforces `PYTHONSAFEPATH`, closing `sys.path[0]` stdlib shadowing from sibling files inside `scripts/`!; `-X` MUST be immediately followed by its exact option token `utf8` or `pycache_prefix=<fresh-empty-0700-dir>` — NEVER unpaired or duplicated!; `-X utf8` enforces UTF-8 mode deterministically across platforms without relying on `PYTHONUTF8` which `-E` ignores; `-X pycache_prefix=<fresh-empty-0700-dir>` redirects any explicit bytecode writes out of the sealed store into an owner-only `0700` directory under `<manager-home>/tmp/` — NEVER shared `/tmp` or `/private/tmp`! `<verified-script-path>` MUST be an absolute path with zero `..`/`.`/UNC/shared-tmp escapes (`TREE_UNSAFE` otherwise) located strictly inside the sealed read-only `0555`/`0444` store entry (fail-closed `script_in_sealed_store == false` refuses `STORE_INTEGRITY_FAILED`!).) Additionally, Core MUST set `PYTHONPYCACHEPREFIX=<fresh-empty-0700-dir>`, start from a scrubbed empty environment + `registry/env-allowlist.json` (stripping ALL other `PYTHON*`, `LD_*`, `DYLD_*`, CA overrides), strip inherited `PATH` to the immutable generation `protected_tool_dir` + minimal OS fixed dirs, and close all non-standard inherited FDs (`FD_CLOEXEC`). Generated `script-worker-v1` launchers ([launcher portability](../spec/PORTABILITY-launchers.md)) validate leading-`/` `PYTHONPYCACHEPREFIX` on POSIX (`D9-N3`) and use the fixed immutable native Windows PE trampoline (`<name>.exe` verified by SHA-256 + sealed JCS sibling `<name>.curator-launch.json` calling `CreateProcessW` directly with verbatim `argv`; zero `.cmd` wrappers in ANY posture per `DEC-27`).
- `PR-SCRP-003` (`decided`) **Read-Only Skill Tree & Bytecode Verification Integrity:** The materialized skill tree containing the script MUST remain read-only during execution. If a stray `__pycache__` file is observed inside a materialized tree, strict `verify` MUST NEVER silently ignore it (`SPEC-03` `CR-LOCK-005`); transparent recovery is permitted ONLY via full store re-materialization when 100% of observed drift consists of pure `.pyc`/`__pycache__` files.
- `PR-SCRP-004` (`decided`) **Bounded Capabilities & Containment Gate:**
  1. Every script execution MUST enforce explicit wall-clock deadline (`timeouts.script_ms` > 0) and bounded stderr/stdout caps (`max_child_stderr_bytes`).
  2. When System Policy or `hardened` posture requires OS containment for foreign scripts and the host containment mechanism is unavailable or fails post-start verification, Core MUST refuse `CONTAINMENT_UNAVAILABLE` with zero fallback to unconfined execution.

---

## 5. Exact Refusal Precedence Order

1. `WIRE_MEMBER` — non-boolean values on strict boolean inputs (`script_in_sealed_store`, `site_packages_user_writable`, `containment_required`, `containment_available`).
2. `MODULE_UNSUPPORTED` — `script-worker-v1` disabled.
3. `TREE_UNSAFE` / `MANIFEST_INVALID` — script path escapes `scripts/`, is a symlink, fails `RelPosixPath`, or uses shared temp / escaping absolute `script_path`.
4. `PASSTHROUGH_ARG_DENIED` -> `PROVIDER_PROTOCOL_ERROR` — forbidden `-c`/`-m`/bundled/post-`--` interpreter args take strict precedence over deferred duplicate/unrecognized/missing required isolation flags (`-E`, `-s`, `-B`, `-P`, `-X utf8`, `-X pycache_prefix=<abs>`, `--`, and `-S` when `site-packages` is user-writable) or non-array `python_flags`.
5. `ENV_RESERVED_NAME` / `SECRET_CARRIER_FORBIDDEN` — forbidden env variable or secret passed to script.
6. `CONTAINMENT_UNAVAILABLE` — mandatory OS containment unavailable or failed post-start (`containment_required == true` or `posture == "hardened"` without `containment_available == true`).
7. `STORE_INTEGRITY_FAILED` — materialized script not in sealed read-only store (`script_in_sealed_store != true`) or digest disagrees with locked `curator-lock/2`.
8. `RESOURCE_LIMIT_EXCEEDED` / `TRANSPORT_TIMEOUT` — output cap or wall-clock deadline exceeded.

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-store` and `core-launch`.
- **Vectors:** `script-worker-admit-isolated-flags`, `script-worker-refuse-missing-isolation-flags`, and `script-worker-refuse-containment-unavailable-in-hardened` in `vectors/security-conformance.json`.
