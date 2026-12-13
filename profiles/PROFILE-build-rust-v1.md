# PROFILE-build-rust-v1: Offline Contained Cargo Source Builds (`rust-v1`)

- **Version:** `2.0.0-draft.11`
- **Status:** `decided`
- **Module ID:** `build-rust-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies reproducible, offline Rust (`cargo`) CLI tool builds over `build-driver/1`.

- `PR-BLDR-001` (`decided`) **Fail-Closed Module Gate:** If `build-rust-v1` is disabled, manifests declaring `driver: "rust-v1"` MUST refuse `MODULE_UNSUPPORTED`.
- **Explicit Non-Goals:** Never permits online `crates.io` fetches during `cargo build`; never claims static scanning neutralizes `build.rs` or procedural macros.

---

## 2. Honest Threat Model

- **`build.rs` & Proc-Macro Arbitrary Code Execution:** Cargo `build.rs` scripts and procedural macros compile and execute arbitrary native host code during `cargo build`. Static source scanning CANNOT safely neutralize them; therefore **OS-level containment** (zero network, read-only source & vendor mounts, ephemeral `0700` `CARGO_TARGET_DIR`, scrubbed empty child environment) is the mandatory security boundary.

---

## 3. Canonical Data Model & Schema References

- **Manifest Slot:** `dependencies.builds[]` in [`schemas/curator-skill.schema.json`](../schemas/curator-skill.schema.json) (`driver: "rust-v1"`).
- **Toolchain Floor:** Minimum `rustc`/`cargo` floor pinned in [`registry/toolchain-floors.json`](../registry/toolchain-floors.json).
- **Lock Receipt & Normative `toolchain_digest`:** `build_receipt.toolchain_digest` in `curator-lock/2` MUST be computed using domain tag `curator-toolchain-digest/2` per [`SPEC-01 §3.4.3`](../spec/SPEC-01-wire-and-crypto.md).

---

## 4. Deterministic Offline Cargo Pipeline

- `PR-BLDR-002` (`decided`) **Strict Locked Offline Invocation, `CR-LOCK-005` Pre-Validation, Isolated Root & `.cargo/config*` / `rust-toolchain*` / Manifest Escape Ban (`HIGH-06`):**
  1. Core MUST run full `SPEC-03 CR-LOCK-005` path validation (`NFC`, segment safety, zero backslashes/`.`, zero `Cf`/`Default_Ignorable_Code_Point`, casefold+`$UpCase`+prefix collision checks) across EVERY entry in `source_files` **BEFORE** filename checks (defeating `.cargo\config.toml`, `.cargo/./config.toml`, and `rust-toolchain.toml\u200b` -> `TREE_UNSAFE`). `build-driver/1` MUST require both `Cargo.toml` and `Cargo.lock` (fail-closed `has_cargo_lock == true`; omitting either refuses `MANIFEST_INVALID`) inside the verified source tree, MUST refuse **`TREE_UNSAFE`** (`reason: "cargo_config_in_source_forbidden"`) if ANY `.cargo/config`, `.cargo/config.toml`, `rust-toolchain`, or `rust-toolchain.toml` exists anywhere inside `source_dir` (preventing source-controlled `build.rustc-wrapper`, linker command injection, or `rustup` toolchain hijacking!), and MUST parse root AND ALL nested `Cargo.toml` manifests inside `source_dir` (requiring JSON lists on `cargo_path_deps`, `cargo_workspace_members`, `cargo_workspace_exclude`, `cargo_target_paths`, `cargo_workspace_deps`, `cargo_target_deps` -> `WIRE_MEMBER` if non-list) to refuse any `[patch.*]`/`[replace]` section OR any escaping/malformed path (leading/trailing whitespace, leading `/`, `\`, `:`, `..`, or control/format chars) in `[dependencies]`/`[dev-dependencies]`/`[build-dependencies]`/`[workspace.dependencies]`/`[target.*.{dependencies,build-dependencies,dev-dependencies}]`/`[workspace]` (`members`/`exclude`)/`[package] workspace`/`[lib]`/`[[bin]]`/`[[example]]`/`[[test]]`/`[[bench]]` `path`, or `build = ...` (`TREE_UNSAFE`).
  2. Core MUST materialize `source_dir` into an **isolated clean root directory** with zero ancestor `.cargo/config*`, `rust-toolchain*`, or `../Cargo.toml` manifests (preventing Cargo/rustup upward directory walks from picking up host files!), MUST validate `scratch_dir` (and `CARGO_HOME`/`CARGO_TARGET_DIR`/`RUSTUP_HOME`/`TMPDIR`/`TEMP`/`TMP` when `build_env` is supplied) via the hardened shared/unsafe-temp check (`EB-H1`): rejecting non-string, non-absolute, UNC, NT (`\??\`, `\\?\UNC\`), Windows 8.3 (`~1`), any literal `'%'`, and NUL paths unconditionally, collapsing leading repeated POSIX `/` slashes to a single `/` and ASCII-lowercasing POSIX paths (blocking `/TMP`, `/Private/Tmp`, `/VAR/TMP`, `//tmp/build`, `///private/tmp`, `/dev/shm`), stripping trailing `.` and spaces per Windows segment, and blocking Windows shared temp paths across absolute, drive-relative (`C:Windows\Temp`), and relative (`Windows\Temp`, `AppData\Local\Temp`) forms (`CONTAINMENT_UNAVAILABLE` unless `mount_namespace_isolated == true` on a clean absolute path!), MUST enforce a **closed hermetic `build_env` allowlist (`DEC-26`)** when supplied (enforced both in `wire_validate` Step 8 for `build-driver/1` `build` requests and in driver evaluation) — admitting ONLY exact string entries without control/format characters keyed in `{"CARGO_HOME", "CARGO_TARGET_DIR", "RUSTUP_HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TZ", "SOURCE_DATE_EPOCH"}` (requiring `SOURCE_DATE_EPOCH`, when present, to match `^[0-9]+$`) and refusing any non-object `build_env`, non-string or control-character value, malformed `SOURCE_DATE_EPOCH`, or non-allowlisted key (including `RUST*`, `CARGO_*` outside `CARGO_HOME`/`CARGO_TARGET_DIR`, `LD_*`, `DYLD_*`, `CC*`, `CXX*`, `AR`, `PKG_CONFIG*`, `BASH_ENV`, proxy vars) with **`ARTIFACT_POLICY_DENIED`**, clearing ALL other ambient variables via a clean child environment before pinning `CARGO_HOME` to a Core-owned offline vendor config and `CARGO_TARGET_DIR` inside that `0700` scratch (never reading host `~/.cargo/config.toml`), and MUST invoke `cargo build --release --locked --offline` using direct **non-proxy** qualified fixed-root `rustc`/`cargo` binaries (NEVER invoking `rustup` proxy shims!) meeting [`registry/toolchain-floors.json`](../registry/toolchain-floors.json).
- `PR-BLDR-003` (`decided`) **Mandatory Fail-Closed OS Containment & Signed-Source Gate:**
  1. Every Cargo build (especially when `build.rs` or proc-macro crates are present) MUST execute inside OS containment passing all four negative containment probes (outbound TCP/UDP, `AF_UNIX`, host-file read canary, write outside `rw_paths[]` per `PROFILE-build-go-v1 PR-BLDG-005`) with network disabled and read-only source mount; containment defaults fail-closed (`containment_available == false`), and unavailability or shared POSIX `/tmp` / `//tmp` / `/var/tmp` / `/private/tmp` / `///private/tmp` / `/private/var/tmp` / `/dev/shm` or Windows shared temp (`<drive>:\Windows\Temp`, `\Windows\Temp`, `%WINDIR%`, `%TEMP%`, `%TMP%`, `%SYSTEMROOT%`, `AppData\Local\Temp`) scratch without mount-namespace isolation refuses `CONTAINMENT_UNAVAILABLE`.
  2. In `hardened` posture, the source tree MUST satisfy `trust-verifier/1` before invoking `cargo` (`ARTIFACT_POLICY_DENIED` otherwise).

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `build-rust-v1` disabled.
2. `TREE_UNSAFE` / `RESOURCE_LIMIT_EXCEEDED` — malformed or unsafe source inventory, CR-LOCK-005 failure, Cargo configuration, toolchain overrides, patch or replace directives.
3. `WIRE_MEMBER` for non-array Cargo list fields, then `TREE_UNSAFE` for unsafe referenced paths, then `MANIFEST_INVALID` for missing Cargo.toml or Cargo.lock.
4. `ARTIFACT_POLICY_DENIED` — unapproved source in `hardened`, or non-object, non-string, or non-allowlisted `build_env` entries (`DEC-26`).
5. `BOUNDARY_VERSION_BELOW_FLOOR` — `rustc`/`cargo` below floor.
6. `CONTAINMENT_UNAVAILABLE` — OS containment unavailable or unsafe/shared temp path for Cargo / `build.rs`.
7. `PROVIDER_PROTOCOL_ERROR` / `PROTECTED_CMD_COLLISION` — build failure or command collision.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`build-rust-v1` module).
- **Vectors:** `build-rust-refuse-missing-cargo-lock` and `build-rust-refuse-containment-unavailable` in `vectors/security-conformance.json`.
