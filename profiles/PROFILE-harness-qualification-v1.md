# PROFILE-harness-qualification-v1: Harness Qualification Registry, Capability Drift & `D-RESUME`

- **Status:** `decided`
- **Module ID:** `harness-qualification-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies the signed, exact-build harness qualification registry (`curator-qualification-record/2`), throwaway-`HOME` live `capability_drift_probe` checks, native selector deny lists, and the `D-RESUME` harness upgrade compatibility rule.

- `PR-QUAL-001` (`decided`) **Fail-Closed Qualification Scope:** When `harness-qualification-v1` is enabled (mandatory in `standard-manager` and in `hardened` posture), Core MUST require a valid `curator-qualification-record/2` matching `(runtime_id, binary_sha256, platform)` before admitting qualified modes (`permissions.level = "bypass"`, Gateway Contract A `proxy`/`gateway`, exclusive root-context suppression, `official_import`, or hosted launches). Missing qualification refuses `HARNESS_UNQUALIFIED`.
- **Explicit Non-Goals:** Live capability probing is STRICTLY a fail-closed alarm; a passing `--help` probe NEVER substitutes for a signed qualification record and NEVER admits an unqualified binary.

---

## 2. Honest Threat Model

- **Silent Upstream Harness CLI Drift:** Agent CLIs frequently rename or alter permission flags (`--permission-mode`, `--approval-policy`, `--dangerously-skip-permissions`), change proxy env precedence, or alter native session storage schemas (e.g., JSONL -> SQLite). Keying qualification strictly by exact `(binary_sha256, platform)` prevents stale flag assumptions from silently widening permissions or leaking traffic after a binary auto-update.
- **Read-Only Probe Pollution:** Invoking `<harness> --version` or `--help` against a real user `HOME` can create telemetry files or mutate caches. All capability probes MUST execute inside an ephemeral throwaway `0700` `HOME`/`XDG_*`/`TMPDIR` with `env_clear()` and `FD_CLOEXEC`.

---

## 3. Canonical Data Model & Schema References

- **Qualification Record:** `curator-qualification-record/2` in [`schemas/curator-qualification.schema.json`](../schemas/curator-qualification.schema.json) (`#/$defs/HarnessQualificationRecord`), binding:
  - `runtime_id`, `binary_sha256`, `platform`, `harness_semver`,
  - `permissions_mapping` (`prompt`, `bypass` exact argv tokens + `bypass_verified`),
  - `denied_permission_selectors[]`, `denied_passthrough_selectors[]` (covering session selectors, workspace selectors, relocation flags),
  - `root_context_canary_passed`, `worktree_writable_roots_supported`, `official_import_supported`,
  - PQC `signatures[]` verified under `crypto.min_suite`.

---

## 4. Deterministic Qualification, Probe & `D-RESUME` Algorithms

- `PR-QUAL-002` (`decided`) **Exact Build Digest & Signature Verification:** Core hashes the resolved harness binary (`binary_sha256`) before spawn, locates the matching `curator-qualification-record/2`, and verifies its PQC signature(s) under `SPEC-01` `CR-WIRE-007`. If no matching record exists, refuse `HARNESS_UNQUALIFIED`. If `permissions.level == "bypass"` is requested and `bypass_verified != true`, refuse `PERMISSION_MAPPING_UNVERIFIED`.
- `PR-QUAL-003` (`decided`) **Fail-Closed `capability_drift_probe` (Alarm Only):** When live probing is enabled, Core runs the provider's read-only capability probe inside an ephemeral throwaway `HOME` (`<= 5000 ms` timeout, zero writes to user/manager home). If the live probe contradicts ANY flag, mode, or capability declared in `LaunchSpec` or the qualification record, Core MUST refuse `CAPABILITY_DRIFT_DETECTED` (`reason: "live_probe_mismatch"`). A clean probe NEVER upgrades an unqualified binary to qualified.
- `PR-QUAL-004` (`decided`) **`D-RESUME` Harness Build Upgrade Policy:** When resuming a `curator-session-record/2` whose recorded `harness_build_digest` differs from the currently installed harness binary:
  1. Same major & minor SemVer (`X.Y.*` patch bump) where both builds are qualified and share identical `resume_format_version` admits cleanly and logs the build transition.
  2. Minor or major version bump (`X.Y` changed) OR changed `resume_format_version` refuses `SESSION_GENERATION_MISMATCH` unless the target build's qualification record explicitly certifies backward resume compatibility for the source `resume_format_version` OR the operator passes `--rebind-generation`.
  3. Unqualified target binary always refuses `HARNESS_UNQUALIFIED`.
- `PR-QUAL-005` (`decided`) **Native Selector & Worktree Root Enforcement:** Every qualified runtime record MUST enumerate its native session selectors (`--resume`, `--continue`, `resume`), workspace selectors (`--cd`, `-C`), and execution relocators (`--bg`, `--cloud`, `--remote`) in `denied_passthrough_selectors[]` so Core (`SPEC-06` `CR-HOME-007`) rejects them uniformly with `PASSTHROUGH_ARG_DENIED`.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `harness-qualification-v1` disabled.
2. `CRYPTO_ALG_DENIED` / `CRYPTO_SUITE_POLICY_DENIED` / `CRYPTO_SIGNATURE_INVALID` — invalid qualification signature.
3. `HARNESS_UNQUALIFIED` — missing `(runtime_id, binary_sha256, platform)` qualification record.
4. `PERMISSION_MAPPING_UNVERIFIED` — requested `permissions.level` unverified on this build.
5. `CAPABILITY_DRIFT_DETECTED` — throwaway-`HOME` live probe disagrees with LaunchSpec/qualification.
6. `SESSION_GENERATION_MISMATCH` — `D-RESUME` upgrade incompatibility.

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-manager`.
- **Vectors:** `qual-refuse-unqualified-binary-digest`, `qual-refuse-capability-drift-probe-mismatch`, `qual-d-resume-refuse-incompatible-format-bump`, and `qual-admit-qualified-patch-bump` in `vectors/security-conformance.json`.
