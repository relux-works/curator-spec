# PROFILE-harness-qualification-v1: Harness Qualification Registry, Capability Drift & `D-RESUME`

- **Version:** `2.0.0-draft.14`
- **Status:** `decided`
- **Module ID:** `harness-qualification-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Related specifications:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies the signed, exact-build harness qualification registry (`curator-qualification-record/2`), throwaway-`HOME` live `capability_drift_probe` checks, native selector deny lists, and the `D-RESUME` harness upgrade compatibility rule.

- `PR-QUAL-001` (`decided`) **Fail-Closed Qualification Scope:** When `harness-qualification-v1` is enabled (mandatory in `standard-manager` and in `hardened` posture), Core MUST require a valid signed `curator-qualification-record/2` matching `(subject_kind, subject_id, binary_sha256, platform)` before admitting qualified modes (`permissions.level = "bypass"`, Gateway Contract A `proxy`/`gateway`, exclusive root-context suppression, MCP suppression, GUI bundle launch, attended SSH FIDO client, `official_import`, or hosted launches). Missing qualification refuses **`QUALIFICATION_REQUIRED`** (`reason: "binary_digest_unqualified"`).
- **Explicit Non-Goals:** Live capability probing is STRICTLY a fail-closed alarm; a passing `--help` probe NEVER substitutes for a signed qualification record and NEVER admits an unqualified binary.

---

## 2. Honest Threat Model

- **Silent Upstream Harness CLI Drift:** Agent CLIs frequently rename or alter permission flags (`--permission-mode`, `--approval-policy`, `--dangerously-skip-permissions`), change proxy env precedence, or alter native session storage schemas (e.g., JSONL -> SQLite). Keying qualification strictly by exact `(binary_sha256, platform)` prevents stale flag assumptions from silently widening permissions or leaking traffic after a binary auto-update.
- **Read-Only Probe Pollution:** Invoking `<harness> --version` or `--help` against a real user `HOME` can create telemetry files or mutate caches. All capability probes MUST execute inside an ephemeral throwaway `0700` `HOME`/`XDG_*`/`TMPDIR` with a scrubbed empty environment and `FD_CLOEXEC`.

---

## 3. Canonical Data Model & Schema References

- **Unified Signed Qualification Record (`S-03`):** `curator-qualification-record/2` in [`schemas/curator-qualification.schema.json`](../schemas/curator-qualification.schema.json) (`signed: true`, zero `null` members, stored at `<manager-home>/trust/qualifications/<subject_kind>-<subject_id>-<platform>-<binary_sha256>.json`), unifying harness builds, network routes, GUI bundles, and attended SSH clients under `subject_kind ∈ {"harness", "gui_bundle", "ssh_client"}` and binding:
  - `subject_id` (e.g. `runtime_id`), `binary_sha256`, `platform`, `subject_semver`, `parser_family` (`posix_getopt | gnu_getopt | getopt_bundled | clap | yargs | commander | cobra | go_flag | argparse_abbrev | custom`),
  - `permissions_mapping` (`prompt`, `bypass` exact argv tokens + `bypass_verified`, including the env-only bypass qualification branch for harnesses such as `opencode` with `len(cmd) == 1` and empty `bypass[]` via Core-synthesized `OPENCODE_CONFIG_CONTENT`),
  - `denied_permission_selectors[]`, `denied_passthrough_selectors[]`, `allowlisted_native_tail[]` (required for `subject_kind == "harness"`; each item is a zero-arity flag string or `{flag, arity: 0 | 1, value_pattern?}`, mandatory in `hardened` / `gateway`),
  - `network_routes[]` (`route`, `witness_digest`, `required_env_pairs[]`, `forbidden_env_vars[]`, `forbidden_args[]`),
  - `root_context_canary_passed`, `mcp_suppression_qualified`, `repo_hook_suppression_qualified`, `mcp_child_env_scrubbing_qualified`, `worktree_writable_roots_supported`, `official_import_supported`, `placeholder_oauth_qualified`, `supported_slot_auth_modes[]` (`brokered_placeholder`, `none`, `copy_api_token`, `symlink_subscription`), `resume_format_version`, `backward_compat_formats[]`,
  - `class_a_watchdog_rules[]` (gated on `phase: "pre_first_turn_startup"`), `gui_bundle`, `ssh_fido`,
  - PQC `signatures[]` verified against `trust_anchors[]` with `role == "qualification_signer"` under `crypto.min_suite`.

---

## 4. Deterministic Qualification, Probe & `D-RESUME` Algorithms

- `PR-QUAL-002` (`decided`) **Exact Build Digest & Signature Verification (`A-07`):** Core hashes the resolved harness binary (`binary_sha256`) before spawn, locates the matching `curator-qualification-record/2`, and verifies its PQC signature(s) under `SPEC-01` `CR-WIRE-007` against `trust_anchors[]` carrying `role == "qualification_signer"` (in `standard` posture, Machine Config MAY register a local operator qualification anchor; in `hardened` posture, qualification anchors come strictly from privileged System Policy). If no matching record exists, refuse **`QUALIFICATION_REQUIRED`** (`reason: "binary_digest_unqualified"`). If `permissions.level == "bypass"` is requested and `bypass_verified != true`, refuse **`QUALIFICATION_REQUIRED`** (`reason: "bypass_mapping_unverified"`).
- `PR-QUAL-003` (`decided`) **Fail-Closed `capability_drift_probe` (Alarm Only):** When live probing is enabled, Core runs the provider's read-only capability probe inside an ephemeral throwaway `HOME` (`<= 5000 ms` timeout, zero writes to user/manager home). If the live probe contradicts ANY flag, mode, or capability declared in `LaunchSpec` or the qualification record, Core MUST refuse **`QUALIFICATION_REQUIRED`** (`reason: "live_capability_drift_detected"`). A clean probe NEVER upgrades an unqualified binary to qualified.
- `PR-QUAL-004` (`decided`) **`D-RESUME` Harness Build Upgrade Policy (`A-06`):** When resuming a `curator-session-record/2` whose recorded `harness_build_digest` differs from the currently installed harness binary:
  1. When BOTH builds are qualified and carry identical `resume_format_version` (OR the target build's qualification record explicitly lists the recorded format in `backward_compat_formats[]`), resume admits cleanly and logs the build transition — decoupling resume continuity from noisy `0.x` or build-stamped harness SemVer increments.
  2. When `resume_format_version` changes without backward certification in `backward_compat_formats[]`, resume refuses `SESSION_GENERATION_MISMATCH` (`reason: "d_resume_format_incompatible"`) until the operator explicitly passes `--rebind-generation`.
  3. Unqualified target binary always refuses `QUALIFICATION_REQUIRED`.
- `PR-QUAL-005` (`decided`) **Native Selector, Parser-Family & Worktree Root Enforcement:** Every qualified runtime record MUST enumerate its `parser_family`, native session selectors (`--resume`, `--continue`, `resume`), workspace selectors (`--cd`, `-C`), and execution relocators (`--bg`, `--cloud`, `--remote`) in `denied_passthrough_selectors[]` plus its `allowlisted_native_tail[]` so Core (`SPEC-06` `CR-HOME-007`) rejects denied, bundled, abbreviated, or unallowlisted args uniformly with `PASSTHROUGH_ARG_DENIED`.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `harness-qualification-v1` disabled.
2. `CRYPTO_ALG_DENIED` / `CRYPTO_SUITE_POLICY_DENIED` / `CRYPTO_KEY_INVALID` / `CRYPTO_SIGNATURE_INVALID` — invalid qualification signature or unauthorized signer role.
3. `QUALIFICATION_REQUIRED` — missing `(subject_kind, subject_id, binary_sha256, platform)` record, unverified `bypass`, unqualified route/root-context/MCP-suppression/repo-hook-suppression (`repo_hook_suppression_unqualified`)/GUI/SSH, or throwaway-`HOME` live probe drift.
4. `PASSTHROUGH_ARG_DENIED` — caller passthrough or native selector collides with a denied selector or falls outside `allowlisted_native_tail` (`PR-QUAL-005`).
5. `SESSION_GENERATION_MISMATCH` — `D-RESUME` upgrade incompatibility.

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-launch`.
- **Vectors:** `qual-refuse-unqualified-binary-digest`, `qual-refuse-capability-drift-probe-mismatch`, `qual-d-resume-refuse-incompatible-format-bump`, and `qual-admit-qualified-patch-bump` in `vectors/security-conformance.json`.
