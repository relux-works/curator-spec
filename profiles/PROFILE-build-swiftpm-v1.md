# PROFILE-build-swiftpm-v1: Native macOS SwiftPM Source Builds (`swiftpm-v1`)

- **Version:** `2.0.0-draft.10`
- **Status:** `decided`
- **Module ID:** `build-swiftpm-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies opt-in native macOS Swift Package Manager (`swiftpm-v1`) CLI tool builds over `build-driver/1`.

- `PR-BLDS-001` (`decided`) **Platform & Opt-In Gate:** `build-swiftpm-v1` is supported strictly on `darwin`; invoking it on `linux` or `windows` MUST refuse `PLATFORM_UNSUPPORTED`. When the module is disabled, manifests declaring `driver: "swiftpm-v1"` MUST refuse `MODULE_UNSUPPORTED`.
- **Explicit Non-Goals:** Never evaluates `Package.swift` during read-only `plan`, `status`, `doctor`, or `--dry-run`; never downloads remote Swift packages during `swift build`.

---

## 2. Honest Threat Model

- **Manifest Execution Risk:** Unlike static JSON manifests, `Package.swift` IS executable Swift code evaluated by `swift-package` at manifest-load time, and SwiftPM build plugins can invoke arbitrary host commands. Therefore, `Package.swift` evaluation and compilation MUST NEVER run unconfined and MUST require explicit signed-source admission (`trust-verifier/1`) in `hardened` posture.

---

## 3. Canonical Data Model & Schema References

- **Manifest Slot:** `dependencies.builds[]` in [`schemas/curator-skill.schema.json`](../schemas/curator-skill.schema.json) (`driver: "swiftpm-v1"`).
- **Toolchain Floor:** Swift toolchain floor pinned in [`registry/toolchain-floors.json`](../registry/toolchain-floors.json).
- **Lock Receipt & Normative `toolchain_digest`:** `build_receipt.toolchain_digest` in `curator-lock/2` MUST be computed using domain tag `curator-toolchain-digest/2` per [`SPEC-01 §3.4.3`](../spec/SPEC-01-wire-and-crypto.md).

---

## 4. Deterministic Build & Containment Rules

- `PR-BLDS-002` (`decided`) **Zero Unconfined `Package.swift` Evaluation, Hermetic Env Allowlist (`DEC-26`) & Non-Shared Scratch (Fail-Closed Containment, `D7-HIGH-01`, `EB-H1`):** Core MUST NEVER invoke `swift package dump-package` or `swift build` outside an OS-contained, network-disabled sandbox (`sandbox-exec`/Seatbelt or isolated build container with read-only source mount and owner-only `0700` scratch under `<manager-home>/tmp/`, validating `scratch_dir` and any `SWIFTPM_CACHE_DIR`/`TMPDIR`/`TEMP`/`TMP` in `build_env` via the hardened shared/unsafe-temp check (`EB-H1`: rejecting non-string, non-absolute, UNC, NT `\??\`/`\\?\UNC\`, 8.3 `~1`, any literal `'%'`, and NUL paths unconditionally, collapsing leading repeated POSIX `/` slashes to a single `/` and ASCII-lowercasing POSIX paths — blocking `/TMP`, `/Private/Tmp`, `/VAR/TMP`, `//tmp/build`, `///private/tmp`, `/dev/shm` — stripping trailing `.`/space per Windows segment, and rejecting Windows shared temp paths across absolute, drive-relative `C:Windows\Temp`, and relative `Windows\Temp`/`AppData\Local\Temp` forms unless `mount_namespace_isolated == true` on a clean absolute path) passing all four live negative containment probes (outbound TCP/UDP, `AF_UNIX`, host-file read canary, write outside `rw_paths[]` per `PROFILE-build-go-v1 PR-BLDG-005`). Before spawning SwiftPM, Core MUST start from a clean child environment, enforce a **closed hermetic `build_env` allowlist (`DEC-26`)** when supplied (enforced both in `wire_validate` Step 8 for `build-driver/1` `build` requests and in driver evaluation) — admitting ONLY exact string entries without control/format characters keyed in `{"SWIFTPM_CACHE_DIR", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TZ", "SOURCE_DATE_EPOCH"}` (requiring `SOURCE_DATE_EPOCH`, when present, to match `^[0-9]+$`) and refusing any non-object `build_env`, non-string or control-character value, malformed `SOURCE_DATE_EPOCH`, or non-allowlisted key (including `SWIFT_EXEC`, `SWIFT_*`, `SWIFT_DRIVER_*`, `DEVELOPER_DIR`, `SDKROOT`, `TOOLCHAINS`, `DYLD_*`, `LD_*`, `CC*`, `CXX*`, `AR`, `CODESIGN_ALLOCATE`, proxy vars) with **`ARTIFACT_POLICY_DENIED`**, and resolve `swift` strictly from qualified fixed roots. Containment defaults fail-closed (`containment_available == false`); if containment is unavailable or unverified, refuse `CONTAINMENT_UNAVAILABLE`.
- `PR-BLDS-003` (`decided`) **Offline Pinned Dependencies, `CR-LOCK-005` Source Hygiene & Signed Source Policy:**
  1. Core MUST run full `SPEC-03 CR-LOCK-005` path validation across EVERY entry in `source_files` **BEFORE** manifest checks (defeating `sub\Package@swift-6.0.swift`, `.swiftpm/./configuration/*`, and `Cf`/collision paths -> `TREE_UNSAFE`). **ANY `.swiftpm/*` file anywhere in `source_files` (including `.swiftpm/configuration/*`, `.swiftpm/security/*`, and nested `**/.swiftpm/*`, matched ASCII case-insensitively, `EB-M3`) MUST refuse `TREE_UNSAFE`.** Both `Package.swift` AND `Package.resolved` (fail-closed default `has_package_resolved == false`; `has_package_resolved != true` refuses `MANIFEST_INVALID`) MUST be present and pre-fetched into offline read-only cache (`MANIFEST_INVALID` if either is absent); `--disable-automatic-resolution` and `--disable-sandbox` (nested) rules are enforced by the driver so zero network calls occur during build. Versioned alternative manifests (`Package@swift-*.swift`, case-insensitively) MUST be refused with **`MANIFEST_INVALID`**.
  2. SwiftPM command/build-tool plugins (`BuildToolPlugin`, `--allow-writing-to-package-directory`, `--allow-writing-to-directory`, `--allow-network-connections`), `.binaryTarget(...)` opaque binary targets, `unsafeFlags` compiler/linker overrides, and `.macro(...)` compiler macros are unconditionally forbidden (`ARTIFACT_POLICY_DENIED`).
  3. In `hardened` posture, the source commit/tree MUST satisfy `trust-verifier/1` PQC signature verification before any Swift compiler invocation (`ARTIFACT_POLICY_DENIED` otherwise).

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `build-swiftpm-v1` disabled.
2. `PLATFORM_UNSUPPORTED` — host OS is not `darwin`.
3. `TREE_UNSAFE` / `MANIFEST_INVALID` — unsafe path, symlink, any `.swiftpm/*` entry (`TREE_UNSAFE`), missing `Package.swift` / `Package.resolved`, or version-specific `Package@swift-*.swift` (`MANIFEST_INVALID`).
4. `ARTIFACT_POLICY_DENIED` — missing signed-source approval in `hardened`, non-object/non-string/non-allowlisted `build_env` (`DEC-26`), binary target, unsafe flags, Swift macro, or forbidden SwiftPM plugin requested.
5. `BOUNDARY_VERSION_BELOW_FLOOR` — Swift toolchain below [`registry/toolchain-floors.json`](../registry/toolchain-floors.json) floor.
6. `CONTAINMENT_UNAVAILABLE` — OS sandbox unavailable or unsafe/shared temp path for `Package.swift` evaluation or build.
7. `PROVIDER_PROTOCOL_ERROR` / `PROTECTED_CMD_COLLISION` — build failure or command collision.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`build-swiftpm-v1` module, `darwin` only).
- **Vectors:** `build-swiftpm-refuse-non-darwin-platform` and `build-swiftpm-refuse-unconfined-package-swift` in `vectors/security-conformance.json`.
