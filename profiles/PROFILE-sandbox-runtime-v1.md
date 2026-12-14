# PROFILE-sandbox-runtime-v1: Orthogonal Tier 2 OS Sandbox, Containment Policy & Autonomous Sandboxed Bypass

- **Version:** `2.0.0-draft.14`
- **Status:** `decided`
- **Module ID:** `sandbox-runtime-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Provider Role:** `sandbox-runtime/1` (10th registered role in [`registry/provider-roles.json`](../registry/provider-roles.json))
- **Related specifications:** [`SPEC-00`](../spec/SPEC-00-architecture.md), [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md), [`PROFILE-harness-qualification-v1`](PROFILE-harness-qualification-v1.md), [`PROFILE-network-gateway-v1`](PROFILE-network-gateway-v1.md), [`PROFILE-service-broker-v1`](PROFILE-service-broker-v1.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies Curator v2's orthogonal Tier 2 OS process sandbox (`sandbox-runtime/1`), plan-time symbolic `ContainmentSpec.sandbox_policy` validation, platform containment backends (macOS `sandbox-exec`, Linux `bwrap` with persistent `PR_SET_DUMPABLE=0` init-shim, and fail-closed Windows refusal), dedicated read-only `SESSION_PROJECTION_RO` isolation, and the fail-closed `permissions.level == "sandboxed_bypass"` autonomous execution contract.

- `PR-SBOX-001` (`decided`) **Fail-Closed Module Gate, Three Orthogonal Assurance Axes & Post-Launch Qualification:**
  1. If `sandbox-runtime-v1` is disabled, `sandbox-runtime/1` provider envelopes and `sandbox_policy` Tier 2 activation requests MUST refuse `MODULE_UNSUPPORTED` with zero contained child processes spawned. Under Safe Absence (`sandbox-runtime-v1` disabled or inactive), native `permissions.level == "bypass"` in `standard` posture retains exact backwards-compatible admission (`SPEC-04`), whereas `permissions.level == "sandboxed_bypass"` ALWAYS mandates verified Tier 2 containment unconditionally.
  2. Curator models execution assurance across **three strictly orthogonal axes**:
     - **Containment tier (`containment_tier`):** `tier0_uncontained < tier1_cooperative < tier2_os_sandbox < tier3_microvm`;
     - **Custody tier (`custody_tier`):** `tier0_ephemeral_memory < tier1_same_uid_scripting < tier1_5_vault_proxy_no_export < tier2_app_bound_keychain < tier3_hardware_non_exportable` (`PROFILE-custody-signer-v1`);
     - **Gateway principal assurance:** same-UID cooperative routing vs. out-of-principal/isolated egress mediation (`PROFILE-network-gateway-v1 §2`).
  3. **Post-Launch Qualification:** Core and `sandbox-runtime/1` MUST verify and report the *actually realized* containment guarantees after child launch (and expose realized `containment_tier` and `custody_tier` in CLI JSON diagnostics per `SPEC-07`), never merely echoing requested policy. If post-launch verification detects that a mandatory control failed to engage, Core MUST terminate the child and refuse **`CONTAINMENT_UNAVAILABLE`** (`reason: "post_start_containment_failed"`).
- **Explicit Non-Goals:** Does NOT own key custody or cryptographic signing (`PROFILE-custody-signer-v1` / `custody-signer/1`), outbound API/tool credential brokering (`PROFILE-service-broker-v1` / `service-broker/1`), or LLM inference gateway chains (`PROFILE-network-gateway-v1` / `network-gateway/1`). macOS `sandbox-exec` is a qualified best-available Tier 2 OS sandbox gated by per-release macOS CI checks and does NOT claim hardware-virtualized guest kernel isolation (`tier3_microvm` is the long-term hardware-isolated path).

---

## 2. Honest Threat Model

| Tier / Backend | Environment | Realized Guarantees | Explicit Non-Guarantees |
| --- | --- | --- | --- |
| **`tier0_uncontained`** | Direct uncontained spawn | Process environment scrubbing and `FD_CLOEXEC` only (`SPEC-06`). | Zero filesystem, network, or sibling-process containment. |
| **`tier1_cooperative`** | Cooperative proxy/harness flags without OS sandbox | Harness-level route and path discipline. | Compromised agent or child shell can bypass flags, read host files, or dial arbitrary external networks. |
| **`tier2_os_sandbox` (macOS `sandbox-exec`)** | Qualified best-available macOS Seatbelt profile gated per macOS release in CI | Default-deny network except explicit `allowed_endpoints[]`; blocks sibling `process-info*` and `KERN_PROCARGS2` (`[1, 49, pid]`) via `(deny sysctl-read)` + closed safe allowlist; narrows `/opt/homebrew`; enforces post-RW last-match-wins `(deny file-write*)` on nested managed RO paths and `.git` metadata/hooks/config; confines RO harness projections strictly to `SESSION_PROJECTION_RO`. | Shares host kernel and OS UID; Apple Seatbelt profile syntax is platform-private and requires per-release CI re-qualification; does not defend against macOS kernel exploits or hardware side channels (`tier3_microvm` is the long-term path). |
| **`tier2_os_sandbox` (Linux `bwrap`)** | Unprivileged Linux user/mount/PID/net namespaces (`--unshare-all --die-with-parent --new-session --cap-drop ALL --proc /proc --dev /dev`) | Kernel-enforced mount/PID/network namespace isolation; zero ambient capabilities; `.git` mountpoint pin before `.git/hooks`/`.git/config` `--ro-bind`; post-RW `--ro-bind` of nested managed RO files; persistent `PR_SET_DUMPABLE=0` init-shim bridging in-netns `127.0.0.1:<p>` strictly to `0700` host UDS dir `/run/curator/endpoints/*.sock`; host `SO_PEERPIDFD`/`SO_PEERCRED` peer verification. | Shares host Linux kernel; does not defend against host kernel privilege-escalation vulnerabilities (`tier3_microvm` long-term path). |
| **`tier2_os_sandbox` (Windows)** | Windows host (`2.0.0-draft.14`) | Fails closed before launch (`CONTAINMENT_UNAVAILABLE`, `reason: "sandbox_platform_unsupported"`). | No Tier 2 Windows backend is admitted in `2.0.0-draft.14`. |
| **`tier3_microvm`** | Hardware-virtualized microVM (long-term path) | Separate guest kernel, virtual memory boundary, and `vsock`-mediated broker channels. | Host hypervisor or custody-host root compromise. |

---

## 3. Canonical Data Model & Schema References

- **Containment Policy Extension:** `ContainmentSpec.sandbox_policy` in [`schemas/curator-common.schema.json`](../schemas/curator-common.schema.json) (`#/$defs/ContainmentSpec`), closed object (`additionalProperties: false`) requiring `containment_tier` (`tier0_uncontained | tier1_cooperative | tier2_os_sandbox | tier3_microvm`), `workspace_isolation` (`ro_git_hooks | clone_or_cow`), and `network_policy` (`default_egress ∈ {"deny", "allow"}` + `allowed_endpoints[]`, max 32 entries of `{channel_id, kind, transport, endpoint_ref}` where `kind ∈ {"model_gateway", "tool_auth_gateway", "seallink_invocation_broker", "signing_broker", "mcp_bridge", "external_broker"}`, `transport ∈ {"uds", "loopback_http", "vsock"}`, and `endpoint_ref` matches `^\$\{ENDPOINT:[a-z][a-z0-9_-]{0,47}\}$`), with optional `symbolic_ro_mounts[]` (max 32, rooted at `${STORE_RO}`, `${SESSION_PROJECTION_RO}`, `${HOME_SLOT_ROOT}`, or `${WORKSPACE_ROOT}`) and `symbolic_rw_mounts[]` (max 16, rooted at `${WORKSPACE_ROOT}`, `${HOME_SLOT_ROOT}`, or `${TEMP_ROOT}`).
- **Launch & Placeholder Endpoint References:** `LaunchSpec.gateway_route_bindings[].placeholder_url` in [`schemas/curator-launch-spec.schema.json`](../schemas/curator-launch-spec.schema.json) accepts `${GATEWAY_LOOPBACK_URL}` OR `${ENDPOINT:<channel_id>}`, preserving `placeholder_settings_file` and plan-time late binding.
- **Provider Role & Operation Schemas:** `sandbox-runtime/1` (`transports: ["stdio-json", "uds-ndjson"]`, `default_timeout_ms: 30000`) in [`registry/provider-roles.json`](../registry/provider-roles.json) and [`schemas/curator-provider-ops.schema.json`](../schemas/curator-provider-ops.schema.json):
  - `describe` (`#/$defs/ProviderDescribeRequest`, `#/$defs/ProviderDescribeResponse`),
  - `probe` (`#/$defs/SandboxRuntimeProbeRequest`, `#/$defs/SandboxRuntimeProbeResponse`),
  - `plan-sandbox` (`#/$defs/SandboxRuntimePlanSandboxRequest`, `#/$defs/SandboxRuntimePlanSandboxResponse`),
  - `wrap-exec` (`#/$defs/SandboxRuntimeWrapExecRequest`, `#/$defs/SandboxRuntimeWrapExecResponse`),
  - `health` (`#/$defs/ProviderHealthRequest`, `#/$defs/ProviderHealthResponse`),
  wrapped in [`schemas/curator-provider-envelope.schema.json`](../schemas/curator-provider-envelope.schema.json).
- **Policy Knobs & Qualification:** `sandbox.enabled` (`true_wins`, default `false`, hardened `false`), `sandbox.required_for_bypass` (`true_wins`, default `false`, hardened `true`), `permissions.level` (`bypass < sandboxed_bypass < prompt`, `ascending`, `core`, default `"prompt"`, hardened `"prompt"`), and `permissions.allow_destructive_bypass_in_sandbox` (`false_wins`, default `false`, hardened `false`) in [`registry/knobs.json`](../registry/knobs.json), [`schemas/curator-config-system.schema.json`](../schemas/curator-config-system.schema.json), and [`schemas/curator-config-machine.schema.json`](../schemas/curator-config-machine.schema.json); env-only bypass qualification branch (`opencode`, `len(cmd) == 1` with empty `bypass[]`) in [`schemas/curator-qualification.schema.json`](../schemas/curator-qualification.schema.json).

---

## 4. Deterministic Containment, Platform Realization & `sandboxed_bypass` Rules

- `PR-SBOX-002` (`decided`) **`ContainmentSpec.sandbox_policy` Cross-Field Invariants, Traversal/Symlink Containment & Dedicated `SESSION_PROJECTION_RO`:**
  1. **Mandatory Required Flag:** Whenever `sandbox_policy.containment_tier ∈ {"tier2_os_sandbox", "tier3_microvm"}`, `ContainmentSpec.required` MUST be `true`; violating this invariant refuses **`SANDBOX_PROFILE_INVALID`** (`reason: "containment_field_mismatch"`).
  2. **Network Isolation Equivalence:** Whenever `sandbox_policy` is present, `ContainmentSpec.network_isolated == true` MUST hold if and only if `sandbox_policy.network_policy.default_egress == "deny"` (refuse **`SANDBOX_PROFILE_INVALID`**, `reason: "containment_field_mismatch"`).
  3. **Plan-Time Symbolic Path Purity, Dot-Segment Rejection & Post-Realpath Symlink Containment:** When `sandbox_policy` is present during `plan`, legacy `ContainmentSpec.ro_paths` and `ContainmentSpec.rw_paths` MUST be omitted/empty OR contain exclusively valid symbolic plan-time tokens (NEVER concrete `/tmp/...` or host filesystem paths -> refuse **`SANDBOX_PROFILE_INVALID`**, `reason: "concrete_path_in_plan"`; concrete paths remain permitted strictly when `sandbox_policy` is absent for build, converter, or fetch invocations). In addition to Go-RE2 schema regex validation, Core and verifiers MUST semantically reject ANY `.` or `..` path segment across `symbolic_ro_mounts`, `symbolic_rw_mounts`, `ro_paths`, and `rw_paths` (`SANDBOX_PROFILE_INVALID`), AND at `exec` time after realpath resolution of each symbolic token root MUST enforce strict canonical containment (`resolved == root` or `resolved` strictly inside `root/`, refusing any symlink escape with **`SANDBOX_PROFILE_INVALID`**).
  4. **Endpoint Channel Uniqueness & Complete Resolution:** Every entry in `sandbox_policy.network_policy.allowed_endpoints[]` MUST carry a unique `channel_id` (duplicates refuse **`SANDBOX_PROFILE_INVALID`**, `reason: "duplicate_endpoint_channel_id"`). At `exec` time, Core MUST resolve every `${ENDPOINT:<channel_id>}` token to its bound broker/gateway endpoint and verify zero unresolved `${...}` placeholders remain post-realization (otherwise refuse **`SANDBOX_PROFILE_INVALID`**, `reason: "unresolved_endpoint_placeholder"`).
  5. **Dedicated `SESSION_PROJECTION_RO` Isolation:** Tier 2 sandboxes MUST mount ONLY a dedicated read-only **`SESSION_PROJECTION_RO`** directory containing strictly harness-intended read-only projection files (`claude-settings-*.json`, `ca-bundle-*.pem`, read-only `models.json`, and `gateway_placeholders.file_projections[]` targets). Core and `sandbox-runtime/1` MUST **NEVER** mount `sessions/`, `sessions/<session_id>.caps.json`, or any private Curator state directory — not even read-only — inside Tier 2; any mount policy exposing Curator session state or private manager state inside Tier 2 MUST refuse **`SANDBOX_PROFILE_INVALID`** (`reason: "session_state_exposed_in_sandbox"`).

- `PR-SBOX-003` (`decided`) **Platform Tier 2 Implementations (macOS `sandbox-exec`, Linux `bwrap` + Init-Shim, Windows Fail-Closed):**
  1. **macOS (`sandbox-exec`, qualified best-available Tier 2, per-release CI gate, `tier3_microvm` long-term path):**
     - **Process & Sysctl Isolation:** Emit `(deny process-info*)`, `(allow process-info* (target self))`, and `(deny sysctl-read)` paired strictly with a closed safe sysctl allowlist that unconditionally blocks `KERN_PROCARGS2` (`[1, 49, pid]`) so sandboxed children cannot inspect sibling command lines or environments.
     - **Filesystem Narrowing & Post-RW Last-Match-Wins Denies:** Narrow `/opt/homebrew` strictly to required read-only runtime paths rather than granting broad Homebrew tree read/write access. Emit post-RW **last-match-wins** `(deny file-write*)` rules covering every nested managed read-only directory and file so outer RW mounts (`WORKSPACE_ROOT`, `HOME_SLOT_ROOT`, `TEMP_ROOT`) can NEVER re-enable writes to nested read-only files.
     - **Workspace `.git` Lockout & Toolchain Environment:** Emit `(deny file-write* (literal WORKSPACE_GIT_DIR) (subpath WORKSPACE_GIT_HOOKS) (literal WORKSPACE_GIT_CONFIG))`; inject Core-owned non-secret environment variables `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1`; and place non-`xcrun` Command Line Tools / Homebrew `git` strictly ahead of `/usr/bin` shims in sandbox `PATH` precedence.
     - **Network Egress:** Emit default-deny network policy allowing strictly the endpoints enumerated in `sandbox_policy.network_policy.allowed_endpoints[]`.
  2. **Linux (`bwrap`):**
     - **Namespace & Capability Drop:** Spawn `bwrap` with `--unshare-all --die-with-parent --new-session --cap-drop ALL --proc /proc --dev /dev`.
     - **Mountpoint Pinning & Post-RW RO Binds:** Bind `<ws>/.git` via `--bind <ws>/.git <ws>/.git` strictly BEFORE applying `--ro-bind` to `<ws>/.git/hooks` and `<ws>/.git/config` (preventing rename/mount-shadow bypasses on `.git`), apply post-RW `--ro-bind` overlays on all nested managed read-only files/directories, and bind-mount the host `0700` endpoint UDS directory at `/run/curator/endpoints`.
     - **Persistent `PR_SET_DUMPABLE=0` Init-Shim:** When a sandboxed harness requires in-netns loopback HTTP on `127.0.0.1:<p>`, `bwrap` launches a **persistent init-shim process** inside the isolated network namespace that sets `PR_SET_DUMPABLE=0` (**NEVER** calling `execve(2)` on itself), binds `127.0.0.1:<p>` forwarding traffic strictly to `/run/curator/endpoints/*.sock`, signals readiness to the supervisor by closing a dedicated ready pipe, and `fork()` + `execve()`s the sandboxed agent child. Host listeners receiving connections from `/run/curator/endpoints/*.sock` MUST verify peer identity via `SO_PEERPIDFD` / `SO_PEERCRED`.
  3. **Windows:** Requesting Tier 2 containment on Windows MUST fail closed before spawn with **`CONTAINMENT_UNAVAILABLE`** (`reason: "sandbox_platform_unsupported"`).

- `PR-SBOX-004` (`decided`) **Outside-Sandbox Lease, Workspace Guard, Zero-Secret Invariant & `sandbox-runtime/1` 5-Operation Contract:**
  1. **Outside-Sandbox `home_lease` & Disabled Host Symlinks:** Core MUST hold the `O_RDWR` `home_lease` file descriptor strictly outside Tier 2 (`FD_CLOEXEC` mandatory; NEVER passed via `pass_fds` or descriptor inheritance into Tier 2). Host XDG and shared-state symlinks inside the slot home MUST be disabled under Tier 2.
  2. **Workspace Guard:** Core MUST verify `workspace_root` is NOT `/`, `$HOME`, or any Curator root directory, and under `workspace_isolation == "ro_git_hooks"` MUST NEVER mount a parent repository's shared `.git` directory writable inside a linked worktree (`SANDBOX_REQUIRED_FOR_BYPASS`, `reason: "workspace_hygiene_failed"`).
  3. **Zero-Secret Invariant:** Real upstream gateway tokens, vendor API keys, subscription refresh tokens, and private signing keys MUST NEVER enter Tier 2. Mode C `curator-mcp-exec`, `slot_auth_mode == "copy_api_token"`, and `slot_auth_mode == "symlink_subscription"` are **unconditionally incompatible** with `sandboxed_bypass` (`SANDBOX_REQUIRED_FOR_BYPASS`, `reason: "real_secret_in_sandbox"`).
  4. **Five Provider Operations (`sandbox-runtime/1`):**
     - `describe` (plan-safe): declares supported `containment_tier` values, platform backend identity, and protocol version without disk writes or process spawns.
     - `probe` (read-only): checks host sandbox primitives (`sandbox-exec` per-release qualification on macOS, `bwrap` + unprivileged user/net/mount namespaces on Linux, fail-closed unsupported on Windows).
     - `plan-sandbox` (plan-safe): validates `ContainmentSpec.sandbox_policy` invariants symbolically during `plan()` with zero concrete paths, zero socket binds, and zero secret reads.
     - `wrap-exec` (fenced by `session_id`, `launch_id`, `fencing_token`, `request_digest`): resolves symbolic roots with post-realpath containment verification, resolves every `${ENDPOINT:<id>}`, builds the platform wrapper (`sandbox-exec` profile or `bwrap` + init-shim), verifies post-launch containment, and returns realized containment evidence.
     - `health`: reports provider liveness and backend readiness.

- `PR-SBOX-005` (`decided`) **Monotone Precedence Before Runtime Checks, Five Mandatory `sandboxed_bypass` Preconditions, Per-Harness Autonomous Mappings & `allow_destructive_bypass_in_sandbox`:**
  1. **Monotone Policy Precedence Strictly BEFORE Runtime Checks (`SPEC-04`):** Core MUST evaluate monotone `["permissions", "level"]` (`bypass < sandboxed_bypass < prompt`, `ascending`) FIRST: any CLI flag attempting to widen past System Policy floor `"prompt"` MUST immediately refuse **`POLICY_WIDENING_FORBIDDEN`** (`reason: "cli_flag_widens_system_policy"`), while weaker file-layer configurations (`machine`, `profile`, `project`) clamp monotonically to System Policy floor `"prompt"`. Runtime `sandboxed_bypass` precondition checks execute **ONLY AFTER** effective policy resolves to `"sandboxed_bypass"`. When `sandbox-runtime-v1` is enabled and `sandbox.required_for_bypass == true` (`hardened` default `true`, `standard` default `false`), requesting unsandboxed native `"bypass"` refuses **`SANDBOX_REQUIRED_FOR_BYPASS`** (`reason: "tier2_sandbox_inactive"`).
  2. **Five Mandatory Preconditions of `sandboxed_bypass` (fail-closed `SANDBOX_REQUIRED_FOR_BYPASS`, exit `3`):**
     1. `containment_tier >= tier2_os_sandbox` verified active (`reason: "tier2_sandbox_inactive"`);
     2. `network_policy.default_egress == "deny"` confining all egress strictly to `allowed_endpoints[]` (`reason: "network_egress_not_denied"`);
     3. `workspace_root` passes workspace hygiene (`ro_git_hooks` or `clone_or_cow`, never mounting parent repo shared `.git` writable in a worktree, and NOT `/`, `$HOME`, or any Curator root; `reason: "workspace_hygiene_failed"`);
     4. All real gateway, vendor, and signing secrets remain strictly outside the sandbox (zero real secrets inside Tier 2; unconditionally incompatible with Mode C `curator-mcp-exec`, `copy_api_token`, and `symlink_subscription`; `reason: "real_secret_in_sandbox"`);
     5. System Policy does not lock `["permissions", "level"]` to `"prompt"` (enforced at Step 1 via monotone precedence).
  3. **Exact Per-Harness Autonomous Bypass Mappings (`sandboxed_bypass`):**
     - `claude_code`: `--dangerously-skip-permissions`;
     - `codex_cli`: `--dangerously-bypass-approvals-and-sandbox` (safely contained inside Curator's Tier 2 OS sandbox);
     - `opencode`: env-only via Core-synthesized `OPENCODE_CONFIG_CONTENT` (preserving `len(cmd) == 1` with zero added `argv` flags, authorized by the env-only bypass qualification branch in `curator-qualification-record/2`);
     - `pi`: `--no-approve` (or the build-qualified autonomous flag declared in `curator-qualification-record/2`).
  4. **Destructive Bypass Double Opt-In (`permissions.allow_destructive_bypass_in_sandbox`):** Unconditionally forbidden in `hardened` posture (`SANDBOX_REQUIRED_FOR_BYPASS`, `reason: "destructive_bypass_forbidden_in_hardened"`). In `standard` posture, admitting destructive autonomous bypass inside Tier 2 requires explicit `true` in **BOTH** Machine Config AND Profile policy (not bare `false_wins` defaulting; missing double opt-in refuses **`SANDBOX_REQUIRED_FOR_BYPASS`**, `reason: "destructive_bypass_double_opt_in_missing"`) PLUS verified Tier 2 containment, `sandboxed_bypass`, isolated workspace, and signed build qualification.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `sandbox-runtime-v1` disabled.
2. `WIRE_MEMBER` / `WIRE_SIZE` — malformed `sandbox_policy`, invalid symbolic mount/endpoint syntax, or malformed `sandbox-runtime/1` envelope.
3. `POLICY_WIDENING_FORBIDDEN` — monotone `permissions.level` CLI widening past System Policy floor `"prompt"` (evaluated strictly BEFORE runtime `sandboxed_bypass` preconditions).
4. `SLOT_AUTH_MODE_UNSUPPORTED` — harness qualification refusal on `slot_auth_mode` (evaluated strictly BEFORE `AUTH_SCOPED_ENV_REFUSED` and `SANDBOX_REQUIRED_FOR_BYPASS`).
5. `AUTH_SCOPED_ENV_REFUSED` — Mode C `curator-mcp-exec` refused in Tier 2 `hardened` without per-server waiver.
6. `SANDBOX_PROFILE_INVALID` — `concrete_path_in_plan`, `duplicate_endpoint_channel_id`, `unresolved_endpoint_placeholder`, `session_state_exposed_in_sandbox`, `containment_field_mismatch`, dot-segment traversal, or post-realpath symlink escape.
7. `CONTAINMENT_UNAVAILABLE` — `sandbox_platform_unsupported` (Windows), `mandatory_control_unavailable`, or `post_start_containment_failed`.
8. `SANDBOX_REQUIRED_FOR_BYPASS` — `tier2_sandbox_inactive`, `network_egress_not_denied`, `workspace_hygiene_failed`, `real_secret_in_sandbox`, `destructive_bypass_forbidden_in_hardened`, or `destructive_bypass_double_opt_in_missing`.
9. `QUALIFICATION_REQUIRED` — unqualified harness binary or missing env-only bypass qualification.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`sandbox-runtime-v1` module).
- **Vectors:** `d13-sbox-*` and `d13-wire-sandbox-runtime-*` cases in `vectors/security-conformance.json` and `vectors/providers-and-envelopes.json`, covering all 5 `sandbox-runtime/1` ops, `sandbox_policy` cross-field/dot-segment/symlink/projection checks, Windows fail-closed refusal, monotone precedence before runtime checks, all 5 `sandboxed_bypass` preconditions, env-only `opencode` bypass qualification, and `allow_destructive_bypass_in_sandbox` double opt-in.
