# SPEC-05: Uniform Out-of-Process Providers, Authority Boundaries, and Six Core Roles

- **Version:** `2.0.0-draft.1`
- **Status:** `draft` (all normative rules tagged `decided`)
- **Evidence / Maturity:** `prose`
- **Normative Language:** RFC 2119 and RFC 8174
- **Registries:** [`registry/provider-roles.json`](../registry/provider-roles.json), [`registry/capabilities.json`](../registry/capabilities.json), [`registry/credential-channels.json`](../registry/credential-channels.json), [`registry/env-allowlist.json`](../registry/env-allowlist.json), [`registry/limits.json`](../registry/limits.json), [`registry/refusal-codes.json`](../registry/refusal-codes.json)
- **Schemas:** [`schemas/curator-provider-envelope.schema.json`](../schemas/curator-provider-envelope.schema.json), [`schemas/curator-projection-plan.schema.json`](../schemas/curator-projection-plan.schema.json), [`schemas/curator-launch-spec.schema.json`](../schemas/curator-launch-spec.schema.json)

---

## 1. Scope and Explicit Non-Goals

`SPEC-05` defines Curator v2's implementation-neutral, harness-agnostic provider contract: bundled vs. external custody, anti-shadowing rules, the uniform `curator-provider-envelope/2` wire framing, deterministic child-process lifecycle and timeout termination, the Core ↔ Provider authority matrix, and the exact request/response semantics of all six Core provider roles (`runtime-provider/1`, `build-driver/1`, `tool-provider/1`, `trust-verifier/1`, `session-host/1`, `credential-broker/1`).

### 1.1 Explicit Non-Goals
- Does NOT embed vendor-specific harness flags, filenames, or transcript parsers in Core; every harness connects strictly via `runtime-provider/1` capabilities and qualification records.
- Does NOT define long-lived agent station addresses, mailboxes, or `a2a` delivery queues (owned by the sibling `agent-stations` specification).
- Does NOT claim OS sandboxing of same-UID external provider processes beyond binary custody, `env_clear()`, and independent Core verification (see §2).

---

## 2. Honest Threat Model

- **Providers Are Inside the TCB (`SPEC-00 §2`):** An external provider running under the same OS user account has OS-level access to that user's filesystem regardless of `env_clear()`. Therefore Core (a) pins external binaries by `executable_sha256` and non-writable ancestry (`PROVIDER_BINARY_UNTRUSTED`), (b) independently verifies every declarative output (`ProjectionPlan`, `LaunchSpec`, build output digest, fetched artifact digest, trust proof), and (c) keeps all state writes inside Core (`CR-ARCH-005`).
- **Socket UID Alone Does Not Isolate Two Sessions:** On Unix (`SO_PEERCRED` / `LOCAL_PEERCRED`) and Windows (`GetNamedPipeClientProcessId`), peer UID confirms the OS user but does NOT distinguish two concurrent agent sessions running as that user. `credential-broker/1` and `session-host/1` MUST therefore bind requests to an explicit per-session capability token / `session_id` in addition to OS peer credentials (`Review #6`).
- **PTY Output Is Untrusted Data, Never Authority:** Terminal output from a running harness (`session-host/1 attach` / `events` / OSC frames) is untrusted data. Read/attach access MUST NEVER grant `send`, `keys`, or `restart` authority, and an error classifier MUST NEVER inject confirmations or auto-approve trust prompts.

---

## 3. Provider Custody, Uniform Envelope, and Authority Matrix

### 3.1 Bundled vs. External Custody & Anti-Shadowing (`CR-PROV-001`, `decided`)
1. **Bundled Providers:** Shipped as part of the Core manager release (`kind: "bundled"`), sharing Core's release trust and enabling zero-config first run without manual provider configuration.
2. **External Providers (`kind: "external"`):** Registered in System or Machine configuration with an explicit `executable_path` (NEVER resolved via ambient `PATH`) passing the full ancestor owner/ACL walk (`SPEC-01 CR-WIRE-004`).
   - Whenever `providers.require_sha256 == true` (mandatory in `hardened`), every external provider MUST carry an `executable_sha256` pin verified before execution; missing pin, digest mismatch, or writable directory refuses **`PROVIDER_BINARY_UNTRUSTED`**.
3. **Anti-Shadowing (`PROVIDER_REGISTRY_SHADOWED`):** A lower configuration layer (Machine Config or Profile) MUST NEVER register a `provider_id` that collides with a System-pinned or bundled `provider_id` (`PROVIDER_REGISTRY_SHADOWED`).
4. **No Package Selection (`D-28`):** Skill manifests, `Skillfile.json`, and remote repositories MUST NEVER select a provider binary path, arbitrary provider arguments, or provider environment variables (`POLICY_WIDENING_FORBIDDEN` / `PROVIDER_UNREGISTERED`).

### 3.2 Uniform `curator-provider-envelope/2` & Child Process Lifecycle (`CR-PROV-002`, `decided`)
1. **Framing & Bounds:** Every provider call sends one canonical JSON `curator-provider-envelope/2` (`direction: "request"`) on stdin and reads one JSON `curator-provider-envelope/2` (`direction: "response"`) on stdout, subject to `max_provider_payload_bytes = 4 MiB` (`max_session_host_payload_bytes = 64 KiB` for `session-host/1`; oversized payloads refuse `PROVIDER_PROTOCOL_ERROR` / `WIRE_SIZE` without truncation).
2. **Environment & FD Hygiene:** Core spawns every external provider with `env_clear()`, `FD_CLOEXEC`, `allowlist_common` + OS allowlist (`registry/env-allowlist.json`), synthesized `HOME`/`TMPDIR` (and empty private `PROGRAMDATA` on Windows), stripping all `SSH_AUTH_SOCK`, `GIT_*`, `*_ASKPASS`, `HERDR_*` (unless explicitly permitted), and `reserved_model_credential_vars`.
3. **Child Process Lifecycle & Complete Tree Termination (`M17`, `M22`, `XP-10`):**
   - Core MUST drain child stdout and stderr concurrently while the child runs (bounded at `max_child_stderr_bytes = 64 KiB`; raw stderr is NEVER surfaced verbatim to users, `SEC-4`).
   - **First Terminal Cause Wins:** If a deadline expires and cancellation follows, the reported cause MUST remain timeout. Any bytes produced by a child after its `deadline_ms` expires MUST be discarded and refused (`PROVIDER_PROTOCOL_ERROR`).
   - **Whole-Tree Kill:** On timeout, cancel, or parent exit, Core MUST terminate the entire child process tree: POSIX process group (`-pgid`) plus cgroup or child subreaper (`PR_SET_CHILD_SUBREAPER`) where supported; Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
   - **Spawn Failure Never Becomes a Policy Verdict (`M22`):** Failure to start, connect to, or receive a valid response from a provider/helper is ALWAYS `PROVIDER_PROTOCOL_ERROR` / `Unavailable` — NEVER an `admit`, `absent`, or "not ignored" policy answer.
4. **Honest Read-Only Planning Contract (`Review #4`):** During `curator plan` and `--dry-run`, Core MAY invoke strictly read-only planning operations (`describe`, `plan-projection`, `plan-launch`) under a zero-mutation contract: **zero disk writes, zero network egress, zero leases, zero secret/broker calls, and zero harness launches**. If a required cached input (e.g., qualification record or materialized generation) is absent, Core MUST return an explicit structured refusal (`HARNESS_UNQUALIFIED` / `HOME_STALE_REPAIR_REQUIRED`) rather than silently launching probes or mutating disk.

### 3.3 Core ↔ Provider Authority & Independent Verification Matrix (`CR-PROV-003`, `decided`)

| Role | Facts Allowed to Report | Actions Allowed to Initiate | Independent Core Verification | Peer / Session / Binary Binding |
| --- | --- | --- | --- | --- |
| **`runtime-provider/1`** | Capabilities, `reserved_credential_vars[]`, `discovery_roots[]`, `native_surface_interactions[]`, `ProjectionPlan`, `LaunchSpec`, metadata-only readiness, drift probe result | **None** (strictly read-only; Core performs ALL disk writes & execs) | Closed schema check, `write_class` guard (`seed_once` never overwritten), `argv` passthrough/permission guard, `reserved_credential_vars` union check, qualification digest recheck | Bundled trust OR `executable_sha256` + non-writable ancestry |
| **`build-driver/1`** | Containment probe status, build plan, output binary path + receipt | Hermetic build strictly inside Core-assigned scratch dir under mandatory OS containment | Pre-build live containment probe, absolute scratch paths, decoy-SDK immutability, Core recomputes output digest & verifies no overlap with runtime roots | Opt-in module + `executable_sha256` + mandatory OS containment |
| **`tool-provider/1`** | Catalog candidate versions & availability download staging path | Availability-only download into private staging dir from registry-listed redirect targets | Core strips staging temp artifacts (e.g., `uv .lock`), enforces tree limits & recomputes digest, then gates through `trust-verifier/1` / Gatekeeper | Availability-only (ZERO trust authority!); `executable_sha256` if external |
| **`trust-verifier/1`** | Separated `observation`, `admission`, `obligations[]`, `revocation_state_seq`, anchor type, checkpoint age | Fetch/verify checkpoints & proofs (read-only on Core state) | Core enforces `crypto.min_suite`, `crypto.denied_algorithms`, `pin_set` membership, monotonic rollback HWM per canonical endpoint, and commits `durable_close` obligations | Bundled or `executable_sha256` + pinned anchor keys (never self-bootstrapped) |
| **`session-host/1`** | Incarnation status, kernel liveness tuple `{boot_id, pid, start_time, uid}`, fd-4 typed refusals, OSC 7501/7577 frames | Spawn/attach/stop verbatim `LaunchSpec` inside persistent PTY/host under `operation_id` | Core verifies `launch-exact` argv equality, `plan_digest` & `dependency_pins[]` at spawn, `64 KiB` cap, OSC 4096 B + Base64 + MAC, authoritative liveness before lease release | OS peer cred + `executable_sha256` + `operation_id` / `launch_id` / `fencing_token` |
| **`credential-broker/1`** | Opaque `credential_ref`, channel readiness (`present\|absent\|unknown`), revocation tombstone state | Deliver scoped runtime/Git/HTTP credentials over inherited FD, `0600` channel, or local IPC; never returns raw secrets to `LaunchSpec`/logs | Core verifies `0600`/owner ACL + no-follow + pre/post `KernelFileID` on file channels, line-encoder safety (`SEC-3`), and tombstone denial even when store is unreadable | OS peer cred (`SO_PEERCRED`/`LOCAL_PEERCRED`/Named Pipe PID) **+** per-session capability token |

---

## 4. Normative Contracts for the Six Core Provider Roles

### 4.1 Role 1: `runtime-provider/1` (`CR-PROV-004`, `decided`)
Operations: **`describe`**, **`detect`**, **`inspect`**, **`resolve`**, **`plan-projection`**, **`plan-launch`**, **`plan-import`**, **`probe-readiness`**, **`probe-capabilities`**.
1. **`describe`:** Declares supported `capabilities[]` from [`registry/capabilities.json`](../registry/capabilities.json), `reserved_credential_vars[]` (which Core MUST union with [`registry/env-allowlist.json`](../registry/env-allowlist.json) across `LaunchSpec`, MCP, `env materialize`, and `session-host/1`, `X13`/`L31`), `discovery_roots[]` (for native-context canary exclusion testing, `M25`), `native_surface_interactions[]` (`none | shadows | merges`, `G13-C20`), `third_party_hook_paths[]` (`D-64`), `harness_owned_paths[]`, and subshell `PATH` / shell-snapshot semantics (`SPEC-00 §2`).
2. **`inspect` & `plan-import`:** `inspect` performs metadata-only verification that a target `native_session_id` exists in a managed home before `resume` (`SESSION_UNAVAILABLE` if deleted natively, never starting a blank session!) and reports observed native session IDs after launch. `plan-import` (`PROFILE-session-import-v1`, capability `official_import`) emits an admitted `LaunchSpec` for a database-backed harness's official import command, executed by Core under target home exclusive lease.
2. **`plan-projection`:** Consumes Core's deterministic `EffectiveContext` (`SPEC-02 CR-MNFT-006`) and returns a closed `curator-projection-plan/2`. Every planned write MUST specify `write_class ∈ {"whole_file", "entry_owned", "seed_once"}`: Core MUST refuse any projection attempting to rewrite a `seed_once` file (`G07-C45`) or claiming to materialize content the harness cannot represent.
3. **`plan-launch`:** Returns a strictly secret-free `curator-launch-spec/2` containing exact verbatim `argv` ordered strictly as **`[plan_args..., context_channel_args..., native_passthrough_after_--...]`** (`D-50`), effective settings checked against monotone policy (`D-41`, `G07-C52`), Gateway Contract A env pairs when `network.route != "direct"`, and opaque `credential_ref`. Any raw secret detected in `LaunchSpec` refuses **`SECRET_CARRIER_FORBIDDEN`**.
4. **`probe-readiness`:** Metadata-only, evaluated **per calling session** (NEVER cached machine-wide, `D-59`), returning `present | absent | unknown` + `session_kind`. Ambient unconfigured participants MUST report `unknown`; aggregate readiness is strict over all participants and drops zero `unknown` rows; NO token bytes, account identifiers, or token digests may appear in the response.
5. **`probe-capabilities`:** Optional live harness binary probe (`harness-qualification-v1`) executed in a throwaway `HOME` under active network route guard strictly as a **fail-closed drift alarm** (`CAPABILITY_DRIFT_DETECTED`; a passing probe NEVER substitutes for a missing qualification record).

### 4.2 Role 2: `build-driver/1` (`CR-PROV-005`, `decided`)
Operations: **`describe`**, **`plan-build`**, **`build`**.
1. **Opt-In & Live Containment Gate (`D-23`):** Only invoked when the corresponding build module (`build-go-v1`, `build-swiftpm-v1`, `build-rust-v1`) is enabled AND operator consent is bound to the source digest. Mandatory OS containment availability is decided by a **live probe** (never a static platform table); missing mandatory containment refuses **`CONTAINMENT_UNAVAILABLE`** before starting any worker, and post-start containment failure aborts publication with `CONTAINMENT_UNAVAILABLE` (`reason = "post_start_containment_failed"`).
2. **Hermeticity & Cache Keys (`D-24`, `ENV-5`):** Build environments MUST use absolute paths strictly inside Core's private build scratch for `HOME`, caches, and temp dirs (`GOTOOLCHAIN=local`, `GOENV=off`, telemetry disabled; relative `HOME` refuses before spawn). Build cache and receipt keys MUST bind `(source_tree_digest, policy_identity, toolchain_identity, target_os, target_arch)` and MUST exclude per-operation nonces, timestamps, and host capability inventories.

### 4.3 Role 3: `tool-provider/1` (`CR-PROV-006`, `decided`)
Operations: **`describe`**, **`resolve`**, **`fetch`**.
1. **Availability-Only Boundary:** Tool providers resolve `name@version` packages from curated catalogs (`Aqua`, curated PyPI/`uv`, etc.) and fetch archives into private staging. They carry ZERO cryptographic trust authority: Core enforces HTTP redirect targets against registry-listed hosts (`XP-6`), enforces `registry/limits.json` archive bounds, removes staging-only temp files (such as `uv .lock`) prior to tree inspection, verifies exact digests (`CRYPTO_DIGEST_MISMATCH`), and gates admission through `SPEC-04`.

### 4.4 Role 4: `trust-verifier/1` (`CR-PROV-007`, `decided`)
Operations: **`describe`**, **`verify-artifact`**, **`verify-bundle`**, **`sync-state`**.
1. **Unified SealLink-Typed Contract:** Both centralized `PROFILE-registry-service-v1` (`https-witness`) and decentralized `PROFILE-seallink-trust-v1` (`seallink-ledger`) implement `trust-verifier/1` over the exact same canonical types (`seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1`) and `target_sha256`.
2. **Output Requirements:** Every verification response returns separated `observation`, `admission`, `obligations[]`, `anchor_type`, `revocation_state_seq`, `checkpoint_digest`, and `checkpoint_age_seconds`. Core persists `max(persisted, observed)` for `revocation_state_seq` keyed by canonical endpoint across key rotations (`D-03`).

### 4.5 Role 5: `session-host/1` (`CR-PROV-008`, `decided`)
Operations: **`describe`**, **`spawn`**, **`status`**, **`attach`**, **`deliver`**, **`send`**, **`keys`**, **`stop`**, **`reconcile`**, **`events`**, **`read-tail`**.
1. **Payload Cap & Typed Refusal Channel (`H2`):** Envelope messages MUST NOT exceed `max_session_host_payload_bytes = 64 KiB` (`WIRE_SIZE`). Terminal/attach operations deliver typed host refusals strictly via an **fd-4 length-prefixed JSON record (`<= 64 KiB`)**; absent an fd-4 refusal record, the process exit code is the child session's own exit code and MUST NEVER be reclassified as a Curator policy refusal.
2. **Exact Launch & Frozen Capabilities (`D-50`, `d5 rev1.6`):** `spawn` MUST execute the verified `LaunchSpec` `argv` element-for-element with zero reordering, deduplication, or flag synthesis (`launch-exact`; mutation refuses `PROVIDER_PROTOCOL_ERROR`). The host's advertised capability set (`status/1`, `process-observation/1`, `admission/1`, `deliver/1`, `events/1`, `turn-observation/1`, `pty_persistent`, `tmux_attach`, `osc_7501`, `osc_7577`, `rex_attach`) is **frozen at admission** (`SESSION_CAPABILITY_MISSING` if a required capability is absent).
3. **Idempotency, Pre-Known `operation_id` Lookup, Fencing & Event Cursors (`R11`, `Q5`):** Every mutating host call carries a caller-supplied `operation_id` (known BEFORE `spawn`!), `launch_id`, `fencing_token`, and the canonical JCS request digest. Replaying the same `operation_id` with identical digest returns the byte-identical stored result; different digest refuses **`SESSION_OPERATION_CONFLICT`**; expired/tombstoned IDs refuse **`SESSION_OPERATION_EXPIRED`**. After a lost reply on `spawn`, `status`/`reconcile` indexed by `operation_id` returns `not_started | running(incarnation, fence) | exited(code|signal) | unknown` (`SESSION_LIVENESS_UNKNOWN` keeps the lease held). Every mutating control operation (`deliver` with `next_turn | steer | interrupt`, `send`, `keys`, `stop`) MUST verify `(session_id, launch_id, fencing_token)` at use time (`SESSION_INCARNATION_UNAVAILABLE`, `reason = "fenced"` on stale token); `fencing_token` is returned ONLY to the caller of `spawn` and NEVER exported into any child environment. `events` (`events/1`) emits monotonic cursor records (`incarnation_started`, `incarnation_ended`, `turn_completed`, and explicit `gap_resync` when retention expires).

### 4.6 Role 6: `credential-broker/1` (`CR-PROV-009`, `decided`)
Operations: **`describe`**, **`prepare-lease`**, **`revoke-lease`**, **`health`**.
1. **Scoped Secret Custody:** Secrets NEVER enter manifests, locks, markers, `LaunchSpec` JSON, CLI argv, or diagnostics (`SECRET_CARRIER_FORBIDDEN`). Credentials reach children strictly via registered channels in [`registry/credential-channels.json`](../registry/credential-channels.json) (`native_per_home`, `inherited_fd`, `file_0600`, `credential_broker_ipc`) authenticated by OS peer credentials PLUS a per-session capability token.
2. **Secret File & Line-Channel Safety (`SEC-2`, `SEC-3`):** Any file-backed secret channel MUST be opened no-follow, verified regular, `0600` (POSIX) or owner-only DACL (Windows), `<= 64 KiB`, with pre-open and post-open `KernelFileID` equality; an explicitly named unusable file refuses **`CREDENTIAL_CHANNEL_UNAVAILABLE`** without falling back to another source. Any line-oriented secret channel MUST use a specified encoder that refuses `CR`, `LF`, and `NUL`, enforces the maximum encoded line length BEFORE spawn, and confirms success via explicit outcome or readback (never exit code 0 alone).
3. **Revocation Tombstones (`D-61`):** `revoke-lease` MUST durably write a revocation tombstone BEFORE deleting underlying secret material; any subsequent start against a tombstoned home/channel refuses **`CREDENTIAL_CHANNEL_UNAVAILABLE`** (`reason = "revocation_tombstone_active"`) even if the backing secret store is unreadable.

*(Note: The optional 7th provider role **`session-converter/1`** — operations `describe`, `probe`, `plan`, `stage`, `validate`, strictly offline & staging-only with ZERO access to source or target managed homes — is defined normatively in `PROFILE-session-import-v1` when module `session-import-v1` is enabled.)*

---

## 5. Exact Refusal Precedence Order (`CR-PROV-010`, `decided`)

1. `SPEC-01` wire & envelope ingress (`WIRE_SIZE`, `WIRE_JSON`, `WIRE_TYPE`, `WIRE_MEMBER`, `MODULE_UNSUPPORTED`)
2. Provider registry anti-shadowing & registration (`PROVIDER_REGISTRY_SHADOWED` -> `PROVIDER_UNREGISTERED`)
3. External binary custody & `executable_sha256` (`PROVIDER_BINARY_UNTRUSTED`)
4. Containment & host capability admission (`CONTAINMENT_UNAVAILABLE` -> `SESSION_CAPABILITY_MISSING`)
5. Secret-carrier & reserved-env hygiene (`SECRET_CARRIER_FORBIDDEN` -> `ENV_RESERVED_NAME`)
6. Child lifecycle, deadline, framing & argv fidelity (`PROVIDER_PROTOCOL_ERROR` -> `SESSION_OPERATION_CONFLICT` / `SESSION_OPERATION_EXPIRED`)
7. Role-specific verification (`CRYPTO_DIGEST_MISMATCH`, `CAPABILITY_DRIFT_DETECTED`, `CREDENTIAL_CHANNEL_UNAVAILABLE`, `SESSION_UNAVAILABLE`)

---

## 6. Conformance Mapping

- **Schemas:** [`schemas/curator-provider-envelope.schema.json`](../schemas/curator-provider-envelope.schema.json), [`schemas/curator-projection-plan.schema.json`](../schemas/curator-projection-plan.schema.json), [`schemas/curator-launch-spec.schema.json`](../schemas/curator-launch-spec.schema.json).
- **Vectors:** `vectors/providers-and-envelopes.json`.
