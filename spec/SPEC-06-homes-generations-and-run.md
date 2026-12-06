# SPEC-06: Managed Homes, Immutable Generations, Leases, Worktrees, and `plan` / `exec` / `run`

- **Version:** `2.0.0-draft.1`
- **Status:** `draft` (all normative rules tagged `decided`)
- **Evidence / Maturity:** `prose`
- **Normative Language:** RFC 2119 and RFC 8174
- **Registries:** [`registry/capabilities.json`](../registry/capabilities.json), [`registry/credential-channels.json`](../registry/credential-channels.json), [`registry/env-allowlist.json`](../registry/env-allowlist.json), [`registry/knobs.json`](../registry/knobs.json), [`registry/limits.json`](../registry/limits.json), [`registry/refusal-codes.json`](../registry/refusal-codes.json)
- **Schemas:** [`schemas/curator-generation-manifest.schema.json`](../schemas/curator-generation-manifest.schema.json), [`schemas/curator-home-marker.schema.json`](../schemas/curator-home-marker.schema.json), [`schemas/curator-home-lease.schema.json`](../schemas/curator-home-lease.schema.json), [`schemas/curator-launch-spec.schema.json`](../schemas/curator-launch-spec.schema.json), [`schemas/curator-session.schema.json`](../schemas/curator-session.schema.json), [`schemas/curator-qualification.schema.json`](../schemas/curator-qualification.schema.json)

---

## 1. Scope and Explicit Non-Goals

`SPEC-06` specifies Curator v2's runtime state and execution layer: the three-zone managed-home layout, the single unified `curator-home-marker/2` writer with `provisioning_origin`, immutable lock-digest generations and Core `env materialize --into`, deterministic `D-PATH` and harness executable resolution, Copy-on-Write (CoW) managed Git worktrees, the three-decision credential and readiness lifecycle, Gateway Contract A and root-context exclusion, passthrough argument/env guards, two-phase durable leases reconciling `leased-live` runtime state with immutable generations, the end-to-end `plan` / `exec --plan-fd` / `run` / `resume` pipeline (including GUI hosts via `PROFILE-gui-host-v1`), safe module absence, and v1/v2 coexistence migration.

### 1.1 Explicit Non-Goals
- Does NOT claim OS-user isolation or filesystem sandboxing for same-user managed homes (`D-56`: same-user `isolated` means **credential stores are not shared**, NEVER OS isolation).
- Does NOT define persistent PTY/OSC framing (`PROFILE-session-host-v1`), desktop bundle codesign/CAP_ORDER (`PROFILE-gui-host-v1`), or long-lived `a2a` station mailboxes/delivery queues (sibling `agent-stations` / `a2a` specification).

---

## 2. Honest Threat Model

- **Check-to-Use TOCTOU Window (`Review #3`, `H6`):** On macOS (no `fexecve`), pathname verification prior to `execve` retains a narrow same-UID filesystem race (`SPEC-00 §2`). To eliminate every preventable manager-level TOCTOU race, Core acquires the home/session lease fence **BEFORE** final generation and `dependency_pins[]` digest verification inside `exec --plan-fd`.
- **Same-User Home Separation (`D-56`):** Separate managed homes prevent credential-store sharing and configuration cross-talk between profiles; they are NOT a kernel sandbox between two processes running under the same OS user.
- **Interactive Shell Snapshots (`SPEC-00 §2`):** `D-PATH` governs the launched harness process; if a vendor harness's Bash subshell reloads an interactive shell snapshot overwriting `PATH`, Core does NOT claim `D-PATH` inside that subshell unless the exact build is qualified to suppress shell snapshots.

---

## 3. Managed Homes, Generations, `D-PATH`, and CoW Worktrees

### 3.1 Three-Zone Managed Home, Unified Marker & `provisioning_origin` (`CR-HOME-001`, `decided`)
Closes legacy P1s **`G03-C67`**, **`G09-C01`**, and **`G09-C02`**:
1. **Single Canonical Marker Writer (`G03-C67`):** Every managed home MUST be governed by ONE canonical marker schema, **`curator-home-marker/2`** ([`schemas/curator-home-marker.schema.json`](../schemas/curator-home-marker.schema.json)). Competing writer versions are FORBIDDEN; legacy v1 markers refuse `LEGACY_STATE_MIGRATION_REQUIRED`.
2. **Strict Three-Zone Partition:**
   - **`curator_owned_paths[]`:** Managed instruction projections, skill links/copies, and entry-owned settings keys written strictly by Core under `SPEC-03` ownership.
   - **`third_party_hook_paths[]` (`D-64`, `Q5-4`, `a2a`/station seam):** Integration hooks are admitted **at managed-home scope ONLY** (never relying on untracked `<cwd>/.claude/settings.local.json`, which vanishes in worktrees!). Admission checks the file AND every ancestor up to a root-owned directory (`StrictModes`: root or operator owned, no group/other write, `nlink == 1`, no symlinks, bounded size), binding `KernelFileID` and digest; unexpected, writable-ancestor, or linked entries refuse **`HOOK_SETUP_FAILED`** (redacting all file contents). Hook commands read identity strictly from Core's launch environment, never hardcoded inside project files.
   - **`harness_owned_paths[]` (`D-48`):** Vendor login tokens, conversation transcripts, SQLite DBs, and mutable runtime caches. Materialization, generation switches, updates, and GC MUST NEVER modify or delete `harness_owned_paths[]`.
3. **`provisioning_origin` Sole Authority (`G09-C01`, `G09-C02`, `D-60`):**
   - Core MUST capture `provisioning_origin = {profile_name, initial_lock_digest, credential_domain, created_at_unix}` BEFORE the first home mutation and persist it inside `curator-home-marker/2`.
   - `provisioning_origin` is the **sole authority** for credential and adoption decisions; current `$HOME`, CLI selectors, or symlinks are observations only.
   - A marker-bearing home lacking `provisioning_origin` (or whose recorded origin conflicts with observed state) MUST refuse **`HOME_STALE_REPAIR_REQUIRED`** until an explicit operator adoption or `env repair` completes.

### 3.2 Immutable Lock-Digest Generations, Atomic Pointer & Core `env materialize --into` (`CR-HOME-002`, `decided`)
1. **Immutable Generations:** Materialized profile trees live at `<manager-home>/generations/<lock_digest>/` described by `curator-generation-manifest/2` ([`schemas/curator-generation-manifest.schema.json`](../schemas/curator-generation-manifest.schema.json)), referencing sealed read-only store objects and an immutable `protected_tool_dir`.
   - Active generation pointers inside a managed home MUST be small canonical files replaced atomically (`SPEC-01 CR-WIRE-004`, `X4`) — NEVER directory symlinks and NEVER directory swaps.
   - A `lock_digest` alone does NOT prove exported platform binaries exist; every exported command in `exported_commands[]` MUST be verified present on disk with matching `binary_digest` before a generation is launchable (`D-66` -> `HOME_STALE_REPAIR_REQUIRED`).
2. **Deterministic Root Context Rendering (`D-43`, `D-44`):**
   - Rendered root context modules MUST be valid UTF-8 with LF endings (`\n`) and exact single final LF (CRLF, BOM, or extra trailing newlines refuse `MANIFEST_INVALID` — NEVER silently normalized). Output equals fixed header plus ordered `EffectiveContext` modules (`0. machine base -> 1. package profile -> 2. process overlay -> 3. operator overlay`) separated by one blank line, containing zero timestamps, host paths, or operator identities (byte-identical across macOS, Linux, and Windows).
   - System-class content MUST NEVER land in a native in-place home or secondary target; it activates ONLY via explicit managed-launch opt-in with a structured warning (`D-44`).
3. **Core `env materialize --into <dir>`:** Exports a complete, standalone copy of a lock-pinned generation into `<dir>` (`materialization_mode ∈ {"copy_plain", "copy_cow"}` using native CoW when available) paired with `curator-generation-manifest/2`. It MUST NEVER copy credentials or `harness_owned_paths[]` (`SECRET_CARRIER_FORBIDDEN`), and MUST preserve safe absence when optional modules are disabled.

### 3.3 Deterministic `D-PATH`, Executable Resolution & Shell Activation (`CR-HOME-003`, `decided`)
1. **Exact `D-PATH` Precedence (`ENV-3`, `HK-4`):** Every launched harness receives a synthesized `PATH` (`LaunchSpec.d_path`) in exact order:
   1. **Generation immutable `protected_tool_dir`** (verified profile/tool/build exports for the pinned generation);
   2. **Verified base OS `PATH`** (excluding project command dirs and shim dirs);
   3. **Project command dispatcher** (appended **AFTER** caller `PATH` so project skills NEVER shadow OS tools like `git` or `jq`!).
2. **Executable Custody (`ENV-2`, `CSK-5`):**
   - `git`, `ssh`, and build toolchains (`go`, `rustc`, `swift`) MUST resolve strictly from explicit configuration or qualified fixed OS roots passing `SPEC-01 CR-WIRE-004` owner/ACL checks — NEVER `PATH` and NEVER inside a project repository.
   - **Harness Binaries (Harness-Agnostic):**
     - In **`hardened`** and all unattended/station launches: harnesses MUST resolve ONLY from explicit config (`runtimes.<id>.binary_path`) or qualified fixed OS roots + `binary_sha256` / qualification record (ZERO `PATH` lookup).
     - In interactive **`standard`** (zero-config first run): resolve in order **(1) explicit config -> (2) qualified fixed OS roots (`/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`, `%LOCALAPPDATA%\Programs`) -> (3) filtered `PATH`** that enforces `CR-WIRE-004` owner/ACL checks on both link and resolved target, excludes any path inside a project repository or shim directory, and records `binary_origin = "path_fallback"` in `LaunchSpec` and `doctor`.
   - Whenever a preferred command directory (`~/.local/bin`, `~/bin`) is skipped for a fallback, Core MUST warn naming the exact path and reason (`ENV-7`).
3. **Shell Activation Hygiene (`PY-3`, `PY-4`, `HK-2..4`):** No-source shell activation; idempotent hook registration (`PROMPT_COMMAND`/`chpwd` never duplicated); cached hooks reference stable launcher paths (NEVER versioned Homebrew keg paths); manager self-invocations run Python with `-I`; hook diagnostics print at most once per shell session; path lists use the host OS separator.

### 3.4 Project-First Resolution & Copy-on-Write (CoW) Managed Worktrees (`CR-HOME-004`, `decided`)
1. **Project-Bound vs. Projectless Launch & Interactive-Only Defaults (`Q1-5`, `O5`, `W2`):**
   - **Project-bound (`curator run <project_id | path>`):** Resolves canonical project identity (`KernelFileID` mismatch -> `PROJECT_IDENTITY_CHANGED`) and machine-config defaults (`default_profile`, `default_harness`, `default_host`, `default_workspace`). Running `.` walks up from `cwd` by `KernelFileID` to the nearest registered project root (stopping at volume boundaries; inside a worktree resolves to that workspace without nesting a new worktree; unregistered paths refuse `PROJECT_NOT_REGISTERED` — never auto-register!).
   - **Projectless (`curator run --profile <p> --harness <h>`):** Targets `cwd` (or `--cwd <dir>`) with ZERO Core-injected project skills/MCP. Core promises "zero effective project input" ONLY when the exact harness build is qualified for `root_context_exclusive` / `surface_isolation`; otherwise Core emits an honest disclosure warning (and refuses strict projectless isolation requests).
   - **Interactive-Only Defaults:** `defaults.*` and `projects.<id>.default_*` apply ONLY on an interactive TTY! In headless/station launches (or with `--no-defaults`), defaults are ignored and missing selectors refuse `CLI_USAGE_ERROR` (`reason = "missing_required_selector"`). Every resolved selector records its source (`flag | project_default | machine_default | core_default | session_record`) in `LaunchSpec.selector_sources`.
2. **Managed Git Worktrees (`--worktree` + optional `--branch <name>` / `--in-place`, `R6`, `Q2-7`, `2A`):**
   - Global default is `in-place`; operators/projects MAY opt into `default_workspace = "worktree"` or pass `--worktree` (plus `--branch <name>`; never an ambiguous optional positional value).
   - **Separate Worktree Root Outside `<manager-home>` (`Q2-7`):** Managed worktrees MUST live under `workspace.worktree_root` (default sibling `~/.curator-v2-worktrees/<project_hex>/<session_hex>/`, strictly outside `<manager-home>` and outside registered projects; in-tree `--worktree-dir` is omitted). Leaf names MUST be fold-stable lowercase hex so harnesses that fold `/` and `.` to `-` never suffer `WORKSPACE_KEY_COLLISION`. Worktrees of one `project × profile` **share its managed home** (`2A`), protected by fold-stable paths and exclusive workspace claims (`WORKSPACE_HELD`).
   - **Command-Scope Git Hardening & Locking (`R6`):** Core creates worktrees with `git -c core.hooksPath=<empty-Core-dir> -c core.fsmonitor=false -c protocol.allow=never worktree add --no-checkout --end-of-options <wt_path> -b <branch> <base_commit>` (preventing parent `post-checkout` hook execution; refusing already-checked-out branches with `WORKSPACE_BRANCH_IN_USE`), immediately locks them (`git worktree lock --reason "curator:<session_id>"`), pins `refs/curator/sessions/<session_id>`, and materializes the project scope in the same journaled transaction.
   - **CoW by Default (`defaults.worktree_cow = "auto"`, opt-out `--full-copy`):** Populates clean tracked files matching parent `HEAD` via native CoW (`clonefile(2)` APFS, `ioctl(FICLONE)` Linux Btrfs/XFS/bcachefs/OpenZFS, `FSCTL_DUPLICATE_EXTENTS_TO_FILE` Windows ReFS Dev Drive; transparent copy fallback), checks out differing blobs from Git object DB, and optionally CoW-clones explicitly configured `worktree_cow_seed_dirs[]` (default empty; symlinks & secrets stripped). Harness runs with `cwd = workspace_path`.
   - **Explicit `session close` Removal (`R6`, `Q2-10`):** GC NEVER removes a managed worktree, and Core NEVER calls `git worktree remove --force`. Removal occurs ONLY via explicit `curator session close` (distinct from `stop`), verifying zero modified/untracked files, zero ignored files outside `workspace.disposable_patterns` (protecting `local.env`!), and zero unmerged commits (never deleting user branches!).

---

## 4. Credentials, Network Routes, Passthrough Guards, and Two-Phase Leases

### 4.1 Three-Decision Credential Model & Revocation Lifecycle (`CR-HOME-005`, `decided`)
Closes legacy P1 **`G03-C03`** and carries `D-57..D-61`:
1. **Mutual Exclusion of Credential Domains:** A managed home binds strictly to ONE domain (`native_per_home`, `credential_broker_ipc`, or `none`) recorded in `curator-home-marker/2.credential_binding`. Presence of BOTH native and broker credentials simultaneously MUST refuse **`CREDENTIAL_CHANNEL_UNAVAILABLE`** (`reason = "dual_credential_domains_present"`). Unattended launches MUST NEVER pick a credential source by availability (`D-61`).
2. **Per-Session Metadata-Only Readiness (`D-59`):** Readiness (`present | absent | unknown` + `session_kind`) is evaluated per calling session (NEVER cached machine-wide). Ambient unconfigured participants report `unknown`; aggregate readiness is strict over all participants (dropping zero `unknown` rows); zero token bytes, account IDs, or token digests appear in output.
3. **Repair, Migration & Backup (`D-57`, `D-58`):**
   - `env repair` unlinks ONLY a recorded credential symlink still pointing to `declared_link_target`. A regular file or unexpected symlink target refuses (`HOME_STALE_REPAIR_REQUIRED`) and is NEVER deleted; a dangling/wrong-target link reports `state = "detached"`.
   - Changing credential domain requires an explicit inspect -> plan -> apply `curator env migrate-credentials` workflow (never performed implicitly by `repair` or upgrade).
   - Backup and discovery use `lstat`, NEVER follow credential links, and NEVER archive credential bytes (`SECRET_CARRIER_FORBIDDEN`).
4. **Human-Only Bootstrap & Durable Tombstones (`D-61`):** Interactive login bootstrap is human-only (headless refuses `INTERACTION_REQUIRED`; locks are released before browser/TTY I/O; runtime auth failure parks with no fallback). Revocation writes `state = "revoked"` + broker tombstone BEFORE cleanup and denies all starts even if the backing store is unreadable.

### 4.2 Gateway Contract A, Route Qualification & Root-Context Exclusion (`CR-HOME-006`, `decided`)
1. **Non-Direct Route Qualification (`curator-network-qualified/2`):** Any launch with `network.route ∈ {"proxy", "gateway"}` under `network.policy == "strict"` requires a valid `curator-network-qualified/2` record matching `(runtime_id, binary_sha256, platform, route)` AND a verified `witness_digest` (`NETWORK_ROUTE_UNQUALIFIED` otherwise).
2. **Gateway Contract A:** Core injects the qualification record's `required_env_pairs[]` (proxy + provider base-URL pairs), strips `forbidden_env_vars[]`, admits ONLY `allowlisted_native_tail[]` route args, and refuses **`NETWORK_ROUTE_ENV_OVERRIDDEN`** if any operator argument or profile attempts to override a required pair or reintroduce a forbidden variable/flag. An unreachable gateway/proxy refuses **`NETWORK_ROUTE_UNAVAILABLE`** and NEVER falls back to direct egress.
3. **Root-Context Exclusion & Native Surface Interaction (`M25`, `G13-C20`):** Exclusive root-context isolation requires a `curator-qualification-record/2` with `root_context_canary_passed == true` (`ROOT_CONTEXT_EXCLUSION_UNQUALIFIED` otherwise). Seeds strip native MCP server definitions explicitly. When a runtime provider declares `native_surface_interactions` with `shadows` or `merges` and a native file is present without matching `acknowledged_native_surfaces[]`, `status` reports non-current naming that surface.

### 4.3 Passthrough Argument & Environment Guard (`CR-HOME-007`, `decided`)
1. **Passthrough Arg Guard (`D-35`, `B1`, `Q1-6`):** Every raw native argument after `--` is scanned (across ALL positions, not only option positions, covering `=`, separated, alias, and subcommand forms) against the build's `denied_passthrough_selectors[]`. Contradicting permission selectors refuse **`PERMISSION_ARG_FORBIDDEN`**. Args widening MCP exposure, network route, home boundaries, **OR selecting native sessions** (`selects_native_session`: e.g. `-c`/`--continue`/`-r`/`--resume`/`--from-pr`/`--fork-session`/`--session-id`, `resume`, `fork`, `queue`), **selecting workspaces** (`selects_workspace`: `-w`/`--worktree`, `--cd`/`-C`, `--add-dir`), **or relocating execution** (`relocates_execution`: `--bg`, `--cloud`, `--tmux`, `--remote`, `--ephemeral`) MUST refuse **`PASSTHROUGH_ARG_DENIED`** on EVERY route!
2. **Environment Composition & Explicit-Input Integration Provenance (`D-45`, `D-62`, `Q5-3`, `Q5-8`, `ENV-1`, `PY-2`):**
   - Core builds child env strictly from `env_clear()` + `registry/env-allowlist.json` + Core-synthesized `HOME`, `TMPDIR`, Windows `PROGRAMDATA`, `PYTHONPYCACHEPREFIX=<lease-private empty dir>` (stripping all other `PYTHON*`!), `CURATOR_SESSION_ID`, and `CURATOR_LAUNCH_ID` (**`fencing_token` is NEVER exported into any child environment!**).
   - Values for `env.integration_allowlist` (`A2A_AGENT`, `A2A_SESSION_ID`, `A2A_CONFIG_DIR`) MUST arrive as explicit typed launch inputs (or station session bindings), are recorded in `curator-session-record/2`, and replayed on resume — **NEVER re-inherited from the invoking shell!** Nested launches inside `CURATOR_SESSION_ID` drop ambient `A2A_*`; forks and conversions drop them (`I4`). Unknown names or out-of-range values refuse **`ENV_RESERVED_NAME`** without echoing the rejected value. Any variable in the union of Core + provider `reserved_credential_vars[]` refuses **`ENV_RESERVED_NAME`**.
   - **Typed Turn Input Channel (`Q5-5`):** Station prompt/message bodies travel via declared stdin/FD (`LaunchSpec.turn_input_channel`), NEVER inside `LaunchSpec.argv`.

### 4.4 Two-Phase Durable Leases, Workspace Claims, Exclusive Claims & Attested Native Identity (`CR-HOME-008`, `decided`)
Closes legacy P1s **`G01-C22`** and **`G04-C01`**:
1. **Reconciling `leased-live` With Immutable Generations (`G04-C01`):** Managed homes operate in `leased-live` mode over `harness_owned_paths[]` while pointing to an **immutable lock-digest generation** for all Curator-owned skills/context/commands. `curator update` writes a new generation directory without touching active leased homes; running sessions keep their pinned generation until their leases release.
2. **One-File-Per-Session Record & Three Concurrent Fences (`G01-C22`, `B2`, `Q5-7`, `X-1`, `X-6`):**
   - Each logical session lives in its own private (`0600`) **`curator-session-record/2`** file keyed by Core-minted cross-runtime `session_id` (`owner ∈ {"operator", "station:<id>"}`; `curator resume <project>` NEVER selects a station-owned session!).
   - Every active launch holds three atomic fences under `prepared -> start_requested -> bound(KernelProcessIdentity, native_session_id_observed) -> releasing -> released`:
     1. **Home lease** (`shared | exclusive`);
     2. **Exclusive workspace claim** keyed by workspace root `KernelFileID` (`WORKSPACE_HELD` prevents two live writers in one checkout/worktree!);
     3. **Logical `session_id` + opaque cross-runtime `LaunchSpec.exclusive_claims[]`** (e.g., `["a2a:dev8"]`, refusing `LEASE_CONFLICT` across different harnesses!).
   - **Mandatory `start_requested` Phase & Attested `bound` (`G01-C22`, `R4`):** Core MUST durably flush `start_requested` (`launch_id`, `plan_digest`, monotonic `fencing_token`) BEFORE spawning. Reaching `bound` requires BOTH `KernelProcessIdentity` AND `native_session_id_observed` (pre-minted via `--session-id` where supported; if a resumed harness unexpectedly forks a different native ID, Core stops the unexpected fork and records `forked_from_session_id`!).
3. **Authoritative Kernel Liveness (`D-55`, `Q5-2`):** Stopping or breaking a lease requires authoritative `curator-session-liveness/2` evidence matching `{boot_id, pid, start_time, uid}` (NEVER bare PID or TTL!). Unknown liveness (`SESSION_LIVENESS_UNKNOWN`, exit `6`) **keeps the lease held** (`LEASE_RECONCILE_REQUIRED`). Core states explicitly per host whether it supervises the child (recording `exited`, `last_active_at`, native ID) or replaces itself (deriving liveness via inherited FD lock + kernel tuple, never guessing unobserved fields).

---

## 5. End-to-End `plan` / `exec --plan-fd` / `run` / `resume` Pipeline (`CR-HOME-009`, `decided`)

1. **Zero-Write Validation Barrier (`D-49`):** Every policy, trust, qualification, network, passthrough, and env check MUST complete and refuse BEFORE any session record, lease file, worktree, terminal entry, or process is created.
2. **`curator plan` (Read-Only):** Takes typed selectors (`--project`, `--profile`, `--harness`, `--host`, `--workspace`), computes `EffectiveContext`, validates all gates, embeds every gating approval/qualification digest into `LaunchSpec.dependency_pins[]` (`G08-C22`), and emits canonical `curator-launch-spec/2` with ZERO disk writes, ZERO leases, ZERO secret reads, and ZERO harness launches.
3. **`curator exec --plan-fd <fd>` (Pure Verbatim Executor, `D-53`, `Q1-4`, `Review #3`):**
   - NEVER composes, resolves, repairs, or synthesizes flags; verification failure NEVER falls back to composition.
   - Creates/updates `curator-session-record/2` and acquires all lease fences (`prepared`) FIRST (identical for `run` and `plan + exec`!), then **under the fence** re-verifies `plan_digest`, `generation_digest`, store `launch_verify_level`, exported command presence, and every `dependency_pins[]` digest (`LAUNCH_DIGEST_MISMATCH` on any change/revocation between `plan` and `exec`).
   - Flushes durable `start_requested`, then dispatches strictly verbatim `argv` (via `native` foreground process group with signal relay `H3` & `Presence<T>` stdin `H4`, OR `session-host/1 spawn` with zero fallback on `SESSION_UNAVAILABLE`, OR `gui-host-v1` exclusive GUI instance).
4. **`curator run` (`plan + exec`, Decision 0033 `2A`):**
   - **`run` NEVER writes `curator-lock/2`** (lock updates occur strictly via explicit `update`).
   - If the generation for the current lock is absent on an **idle** (zero active/unknown leases) healthy home, `run` MAY materialize it via the journaled lock-preserving path before `plan + exec`; otherwise refuses (`LEASE_CONFLICT` / `HOME_STALE_REPAIR_REQUIRED`).
5. **`curator resume` (`1A` Class-Based Resume Policy, `D-52`, `Q4`, `O4`):**
   - Takes profile, harness, host, and workspace strictly from `curator-session-record/2` (NEVER re-resolving project/machine defaults!), verifies workspace `KernelFileID` + two-way Git worktree link (`WORKSPACE_IDENTITY_CHANGED`), and runs metadata-only `runtime-provider/1 inspect` (`SESSION_UNAVAILABLE` if native transcript was deleted!). Dispatches via typed `LaunchSpec.resume_handle` (`argv` or `app_server_rpc`).
   - **Fresh Authority Check Always:** Every resume re-evaluates current policy, workspace trust, revocation (`TRUST_REVOKED_PERMANENT` renders affected sessions non-resumable even with `--rebind-generation`!), `profile.min_instruction_version`, and current `harness_build_digest` qualification.
   - **Three-Class Generation Drift (`1A` Default = `rebind_reference`):** Compares `lock_digest`, `system_digest`, and `capability_digest` declared in `curator-generation-manifest/2` (`registry/resource-kinds.json`):
     - Under **`rebind_reference`** (default): `reference`-only skill text updates rebind automatically, print old/new digests, and record `generation_rebound`; ANY change to **`system`** (system prompts, context, permissions, network) OR **`capability`** (MCP, tools, builds, hooks, **skill `scripts/`**) refuses **`SESSION_GENERATION_MISMATCH`** until explicit `--rebind-generation` (recorded with old/new digest and actor).
     - Under **`pinned`** (opt-in `--pin-generation`, requiring session-private projection such as a managed worktree — in-place refuses `pin_unavailable_in_place`): stays on `pinned_generation_digest` (retained by GC until `session close` / retention expiry) while still enforcing current policy & revocations!
     - Under **`rebind_always`** (opt-in per-session policy for stations, capped monotonically by System Policy `session.resume_policy`): rebinds cleanly and records the transition.

### 5.1 Safe Module Absence & v1/v2 Coexistence Migration (`CR-HOME-010`, `decided`)
1. **Safe Absence:** Disabling any Optional Conformance Module (`mcp-v1`, `project-context-v1`, `session-host-v1`, `gui-host-v1`, `tool-provisioning-v1`, `script-worker-v1`, `build-*-v1`, `attended-ssh-v1`) MUST keep Core `install`, `env materialize`, `plan`, `exec`, `run`, `resume`, `gc`, and `doctor` fully functional for pure-Core workloads while failing closed (`MODULE_UNSUPPORTED`) whenever a disabled slot is requested.
2. **v1/v2 Coexistence & Migration (`D-46`, `HK-1`, `JR-4`):** Curator v2 uses a distinct default manager home (`~/.curator-v2` on POSIX; `%LOCALAPPDATA%\Curator\v2` on Windows) so v1 and v2 coexist without clobbering. `curator migrate v1-to-v2` requires quiescent v1 state (zero pending v1 journals), preserves `harness_owned_paths[]` logins/transcripts byte-for-byte, backs up unmanaged takeovers before first write, recognizes released v1 shell fragments by LF/CRLF digest (warning once and leaving edited fragments inactive), and stops listing any lossy field rather than dropping it silently.

---

## 6. Exact Refusal Precedence Order (`CR-HOME-011`, `decided`)

1. `SPEC-01`..`SPEC-04` wire, manifest, lock, policy, and consent checks (`WIRE_*`, `LEGACY_STATE_MIGRATION_REQUIRED`, `POLICY_WIDENING_FORBIDDEN`, `TRUST_BIND_REQUIRED`, `INTERACTION_REQUIRED`)
2. Home marker, `provisioning_origin`, generation & command binary presence (`HOME_STALE_REPAIR_REQUIRED`, `HOOK_SETUP_FAILED`)
3. Harness & network route qualification (`HARNESS_UNQUALIFIED`, `PERMISSION_MAPPING_UNVERIFIED`, `ROOT_CONTEXT_EXCLUSION_UNQUALIFIED`, `NETWORK_ROUTE_UNQUALIFIED`, `NETWORK_ROUTE_CONFLICT`, `GUI_HOST_UNQUALIFIED`)
4. Passthrough, env & secret-carrier hygiene (`PERMISSION_ARG_FORBIDDEN`, `PASSTHROUGH_ARG_DENIED`, `ENV_RESERVED_NAME`, `SECRET_CARRIER_FORBIDDEN`, `NETWORK_ROUTE_ENV_OVERRIDDEN`)
5. Credential channel & readiness (`CREDENTIAL_CHANNEL_UNAVAILABLE`)
6. Lease fencing, `dependency_pins[]` & digest recheck (`LEASE_RECONCILE_REQUIRED` -> `LEASE_CONFLICT` -> `SESSION_IDENTITY_HELD` -> `SESSION_GENERATION_MISMATCH` -> `LAUNCH_DIGEST_MISMATCH`)
7. Host dispatch & liveness (`SESSION_CAPABILITY_MISSING` -> `SESSION_UNAVAILABLE` -> `NETWORK_ROUTE_UNAVAILABLE` -> `SESSION_LIVENESS_UNKNOWN`)

---

## 7. Conformance Mapping

- **Schemas:** [`schemas/curator-generation-manifest.schema.json`](../schemas/curator-generation-manifest.schema.json), [`schemas/curator-home-marker.schema.json`](../schemas/curator-home-marker.schema.json), [`schemas/curator-home-lease.schema.json`](../schemas/curator-home-lease.schema.json), [`schemas/curator-session.schema.json`](../schemas/curator-session.schema.json), [`schemas/curator-qualification.schema.json`](../schemas/curator-qualification.schema.json).
- **Vectors:** `vectors/homes-leases-and-run.json`.
- **Legacy P1 Obligations Closed Here:** `G01-C22` (`CR-HOME-008`), `G03-C03` (`CR-HOME-005`), `G03-C67` (`CR-HOME-001`), `G04-C01` (`CR-HOME-008`), `G09-C01` (`CR-HOME-001`), `G09-C02` (`CR-HOME-001`).
