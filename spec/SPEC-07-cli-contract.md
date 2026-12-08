# SPEC-07: Canonical CLI Contract, Machine Envelopes, Claims, and Exit Semantics

- **Version:** `2.0.0-draft.6`
- **Status:** `draft` (all normative rules tagged `decided`)
- **Evidence / Maturity:** `vectors`
- **Normative Language:** RFC 2119 and RFC 8174
- **Registries:** [`registry/refusal-codes.json`](../registry/refusal-codes.json), [`registry/knobs.json`](../registry/knobs.json), [`registry/modules.json`](../registry/modules.json), [`registry/limits.json`](../registry/limits.json)
- **Schemas:** [`schemas/curator-cli-envelope.schema.json`](../schemas/curator-cli-envelope.schema.json)

---

## 1. Scope and Explicit Non-Goals

`SPEC-07` defines Curator v2's canonical CLI verb grammar, closed per-verb input sets, machine-readable `--json` output envelope (`curator-cli-envelope/2`), evidence and claims registries, non-interactive/TTY confirmation rules, secret-free argument and diagnostic hygiene, shell tab completion, read-only / `--dry-run` zero-write guarantees, multi-target evaluation semantics, and exit code + child exit-code propagation rules shared identically by Go `curator` and Python `cocoaskills`.

### 1.1 Explicit Non-Goals
- Does NOT prescribe visual TUI layout, color themes, or keybindings for interactive TTY pickers (`curator run` / `curator resume` with no arguments), which are thin interactive frontends over canonical `--json` data.
- Does NOT define station mailbox/delivery CLI commands (`station up/deliver/down`), which belong to the sibling `agent-stations` / `a2a` specification.

---

## 2. Honest Threat Model

- **Argv Secret & Control-Character Injection (`SEC-1`, `CLI-5`):** CLI options that accept raw secrets leak into `ps`/audit logs and parser usage errors; unescaped ANSI/OSC sequences in repository error messages can hijack operator terminals. `CR-CLI-004` bans secret-value CLI flags, scrubs all argv values from usage errors, and escapes C0/C1 controls on human output.
- **Unattended Prompt Deadlocks & Piped Confirmation Bypass (`CLI-1`, `CLI-3`):** Waiting on stdin in CI or agent stations stalls fleets indefinitely; accepting piped `y` or `yep` on destructive verbs turns accidental pipes into data loss. `CR-CLI-003` closes the headless predicate and strictly gates interactive confirmations on a real controlling TTY + exact `y`/`yes`.
- **Exit-Code Collision (`H1`, `H2`):** Direct harness processes can exit with codes `3`, `4`, `5`, or `6`. Reclassifying child exit codes by number alone confuses harness failures with Curator policy refusals; `CR-CLI-005` mandates identifying Curator/host refusals strictly by structured envelope or fd-4 record.

---

## 3. Canonical Verb Grammar and Closed Input Sets

### 3.1 Canonical Verb Table (`CR-CLI-001`, `decided`)
Every conforming `core-store` implementation MUST expose the storage, scope, config, trust, authoring, recovery, audit, doctor, and schema verb families below (`config`, `profile`, `project`, `mcp`, `trust`, `tool`, `provider`, `skill`, `gc`, `recover`, `audit`, `doctor`, `completion`, `schema`), and every conforming `core-launch` implementation MUST expose all Core verb families including managed-home and session lifecycle verbs (`env`, `runtime`, `plan`, `exec`, `run`, `resume`, `session`, `migrate`, per [`CONFORMANCE.md`](../CONFORMANCE.md); optional-module verbs fail closed with `MODULE_UNSUPPORTED` when disabled):

| Verb Family | Subcommands | Read-Only? | Closed Purpose |
| --- | --- | --- | --- |
| **`config`** | `get`, `set`, `unset`, `effective` | `get`, `effective` | Typed `[namespace, key]` management; `effective` prints value + origin (`builtin\|system\|system-locked\|machine\|profile\|cli`) + refused/overridden layers (`CF-3`). |
| **`profile`** | `install`, `update`, `rollback`, `list`, `status`, `remove`, `exec` | `list`, `status` | Profile scope management (`curator-lock/2`, generations, including reserved `"default"` profile); `rollback` switches back to a retained prior generation; `exec` dispatches a verified profile command directly. |
| **`project`** | `init`, `add`, `set`, `rebind`, `install`, `update`, `status`, `remove`, `trust`, `context approve` | `status` | Project registration (refusing reserved runtime/verb/UUID aliases), `default_*` binding, `rebind` on changed `KernelFileID`, `.agents/` install/update, exact-path workspace trust, and explicit project-context approval (`project-context-v1`). |
| **`mcp`** | `status`, `restore` | `status` | Entry-owned MCP status inspection and atomic restoration of Curator-owned entries (`mcp-v1`). |
| **`trust`** | `status`, `import-bundle`, `reanchor` | `status` | Registry trust state inspection, offline bundle import (`curator-offline-bundle/2`), and explicit System-Policy-backed re-anchoring after `TRUST_LOG_COMPROMISED`. |
| **`env`** | `status`, `repair`, `materialize`, `migrate-credentials`, `trust-hooks [--profile P] [--harness H] [--confirm-digest D] [--dry-run]` | `status` | Managed home health, explicit safe repair, standalone `env materialize --into <dir>`, explicit credential-domain migration (`D-57`), and explicit third-party hook inventory admission/re-registration (`HOOK_SETUP_FAILED`, `W-06`): `env trust-hooks` inspects `third_party_hook_paths[]` under `StrictModes` (`O_NOFOLLOW`, `nlink == 1`, owner/mode ancestry), computes the canonical `hook_inventory` pin digest (`curator-dependency-pin/2`), and requires interactive TTY `y`/`yes` OR headless `--confirm-digest <sha256:...>` (`--yes` alone MUST NOT satisfy digest-bound hook consent!) before updating `curator-home-marker/2` via `curator-journal/2`. |
| **`tool`** | `list`, `status`, `prune` | `list`, `status` | Tool-provisioning inventory and safe pruning (`tool-provisioning-v1`). |
| **`runtime`** | `list`, `status`, `pin`, `qualify` | `list`, `status` | Registered `runtime-provider/1` harnesses, binary custody pinning (`curator runtime pin <id>`), and qualification inspection. |
| **`provider`** | `list`, `status`, `verify` | `list`, `status`, `verify` | Bundled & external provider inventory and `executable_sha256` custody verification. |
| **`plan`** | `plan [--project P] [--profile P] [--harness H] [--host ID] [--workspace W] [--cwd DIR] [--worktree --branch B\|--in-place] [-- <args>]` | **Yes** | Typed-selector read-only planner emitting digest-bound secret-free `curator-launch-spec/2` with zero disk writes, zero leases, zero secrets. |
| **`exec`** | `exec --plan-fd <fd> [--refusal-fd N]` | No | Pure verbatim executor of a verified `curator-launch-spec/2` under lease fence (`SPEC-06 CR-HOME-009`). |
| **`run`** | `run [project\|path] [--profile P] [--harness H] [--host ID] [--workspace W] [--cwd DIR] [--env NAME=VALUE] [--worktree [--branch B]\|--in-place] [--full-copy] [--pin-generation] [--no-defaults] [--operation-id ID] [--request -\|--request-fd N] [--refusal-fd N] [-- <args>]` | No | Project-first or projectless `plan + exec` (v2 grammar ONLY — v1 `curator-run` stays a separate compatibility entry point; never writes `curator-lock/2`); no args on live TTY opens interactive launcher (`INTERACTION_REQUIRED` headless). |
| **`resume`** | `resume [target] [--session ID\|--native ID --harness H\|--project P] [--rebind-generation [--confirm-digest D]] [--to H [--move]] [--operation-id ID] [--refusal-fd N]` | No | Resumes durable logical session (never silently picking newest on ambiguity!); `--to H` invokes `PROFILE-session-import-v1` (preserving source unless `--move` is passed); no args on live TTY opens session picker (`INTERACTION_REQUIRED` headless). |
| **`session`** | `list`, `show`, `status`, `attach`, `deliver`, `stop`, `close [--discard-unmerged]`, `reconcile`, `adopt`, `convert`, `events` | `list`, `show`, `status` | Core-owned session catalog (never shadowed by external `curator-session`!), explicit `close` releasing managed worktrees, explicit `adopt` for native sessions, and delegated `session-host/1` ops. |
| **`skill`** | `check` | **Yes** | Authoring validator sharing the EXACT same URL/manifest/tree validator as `install` (`MF-4`, offline by default). |
| **`gc`** | `gc [--dry-run] [--prune-missing <id>]` | `--dry-run` | Safe store & generation garbage collection with 3-way status (`complete` 0, `complete-with-retention` 0, `incomplete` 1); never removes worktrees. |
| **`recover`** | `recover [--dry-run] [--abandon <tx_id>]` | `--dry-run` | Independent transactional journal recovery across `CP-1..CP-10` (`SPEC-03 CR-LOCK-013`). |
| **`audit`** | `audit [--all]` | **Yes** | Trust, signature, capability drift, and static/supply-chain audit across scopes. |
| **`doctor`** | `doctor [--all]` | **Yes** | Comprehensive host, System Policy, store L3, home, credential readiness, shadowing, and qualification diagnostics. |
| **`migrate`** | `migrate v1-to-v2 [--dry-run]` | `--dry-run` | Explicit Clean-Break migration from quiescent v1 state preserving `harness_owned_paths[]` (`SPEC-06 CR-HOME-010`). |
| **`completion`** | `completion <bash\|zsh\|fish\|powershell>`, `__complete` | **Yes** | Shell tab completion generator + offline read-only `__complete` (zero writes, zero locks, zero provider spawns, zero cwd project reads; `SHOULD` finish `< 20 ms`; emits SafeName/session-id/flag candidates ONLY, never raw transcript titles). |
| **`schema`** | `schema [list\|show <type>]` | **Yes** | Prints registered canonical verb list, registries, and Draft 2020-12 JSON schemas. |

**Disjoint Grammar, Reserved Names & Pre-Side-Effect Validation Rules (`Q1`, `R5`, `G01-C07`, `CLI-2`, `CLI-6`, `H-18`, `H-21`):**
1. **Reserved Project Aliases & v1 Harness Positional Guard:** Project aliases (`project_alias` in CLI/config, distinct from Core-minted opaque `project_id = proj-<hex>`) MUST refuse any alias matching:
   - the closed reserved runtime / v1 subcommand set (**12** identifiers): `claude`, `claude-code`, `codex`, `codex-cli`, `pi`, `muse`, `opencode`, `antigravity`, `gemini`, `cursor`, `aider`, `session-manager`;
   - the closed reserved verb set (**26** identifiers): `config`, `profile`, `project`, `mcp`, `trust`, `env`, `tool`, `runtime`, `provider`, `plan`, `exec`, `run`, `resume`, `session`, `skill`, `gc`, `recover`, `audit`, `doctor`, `migrate`, `completion`, `__complete`, `schema`, `install`, `update`, `verify`;
   - any UUID (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, case-insensitive); or
   - the **`ses-`** / **`proj-`** reserved ID prefixes (`CLI_USAGE_ERROR`, exit `2`, `reason = "project_id_reserved"`).
   Passing a reserved runtime ID or reserved verb positionally to `curator run` (e.g. `curator run codex --profile p`) MUST refuse exit `2` (`reason = "v1_harness_positional"`) with a migration hint (`--harness codex`) and zero side effects.
2. **Syntax-Only Path vs. Alias:** A positional target on `run` / `resume` is a path **iff** it is `.` or `..`, starts with `/`, `./`, `../`, or `~/`, or contains a path separator (`/` or Windows `\` / drive prefix). Any bare word is an alias looked up ONLY in the project registry — NEVER falling back to `./<word>`.
3. **Unambiguous Resume Resolution:** Normative selectors are `--session <ses-id>`, `--native <id> --harness <h>`, and `--project <id>`. A bare operand refuses `CLI_USAGE_ERROR` (`reason = "ambiguous_session_ref"`) if it matches >1 namespace; `--project <id>` with >1 resumable session opens the TTY picker on a terminal and refuses `INTERACTION_REQUIRED` (`reason = "selection_required"`) listing candidates in headless — NEVER silently choosing the newest!
4. **One Owner Per Noun (`R5`):** Core owns EVERY `SPEC-07` noun (including `curator session`); a `curator-<noun>` binary MUST NEVER shadow a Core verb (`PROVIDER_REGISTRY_SHADOWED` reported by `doctor`).
5. **Closed Inputs, Idempotent Machine Entry & Pre-Side-Effect Checks (`CLI-2`, `CLI-6`, `Q1-8`):** Every verb's input set is closed (`cwd` is an input ONLY where specified). All argument, range, and incompatible-flag checks finish BEFORE any network, provider, lock, or disk call (exit `2`, zero side effects). Machine callers MAY pass `--operation-id <id>` and `--request -` (closed JSON request whose JCS digest is the idempotency key). For `curator run --operation-id <id>`, retry lookup MUST persist and index closed **`curator-run-operation/2`** (`schemas/curator-session.schema.json#/$defs/RunOperationRecord`) strictly at **`<manager-home>/state/operations/run-<hex(SHA256("curator-run-op/2\x00" || operation_id))[:32]>.json`** (`SPEC-01 §3.4.3`, serialized under `claims.lock`, decoupled from per-attempt `launch_id`!): replaying with an identical `request_digest` returns the stored idempotent result (or reconciles `in_flight`/`uncertain` state via `session-host/1 status` without spawning a duplicate incarnation), while a differing `request_digest` MUST refuse **`SESSION_OPERATION_CONFLICT`** (`reason = "operation_id_digest_mismatch"`).

---

## 4. Machine Envelope, Evidence Vocabulary, and Non-Interactive Contract

### 4.1 Canonical `--json` Envelope & Closed Claims Registry (`CR-CLI-002`, `decided`)
1. Every verb supporting `--json` MUST emit one valid `curator-cli-envelope/2` ([`schemas/curator-cli-envelope.schema.json`](../schemas/curator-cli-envelope.schema.json)) on stdout containing `verdict`, `exit_code`, `refusal_code`, optional `secondary_refusal_code`, `recovery_class ∈ {"none", "retry_safe", "reconcile_first"}` (matching `registry/refusal-codes.json`), `reason` (from the code's closed `reasons[]`), optional `observation ∈ {"present", "absent", "unavailable"}` (unified with `ObservationKind`), optional `pending_recovery`, optional `fencing_token` (returned ONLY to the direct caller of `run`/`exec`/`resume`/`session deliver`/`session stop`, NEVER exported to child env), `evidence_class ∈ {"observed", "declared"}`, `complete` (`true | false`), `obligations[]`, `warnings[]`, optional `extensions`, and `data`.
2. **Bounded Enumeration Completeness (`XP-8`):** Every bounded listing or scan MUST report `"complete": true | false` (naming `truncation_bound` when `false`). A policy/audit gate MUST NEVER treat `complete == false` with zero findings as `admit` (an incomplete scan is `Unavailable`, never `Absent`!).
3. **Test-Mode Tagging (`X14`):** A `test-mode` binary (accepting `--test-system-config`) MUST set `"test_mode": true` in EVERY `curator-cli-envelope/2`.
4. **Closed Security Claims Registry (`D-22`, `D-56`, `D-67`):** Guarantees and mechanisms are reported separately; a claim token MAY ONLY be emitted by the owning rule that verified it:

| Claim Phrase | Permitted ONLY When | Mandatory Honest Label Otherwise |
| --- | --- | --- |
| `"os-contained"` / `"sandboxed"` | Mandatory OS containment control probed AND applied (`build-*-v1`, `script-worker-v1`) | `"containment unavailable"` / omit claim |
| `"credential stores not shared"` | Managed home bound to separate `native_per_home` or broker domain | NEVER print `"isolated from other homes"` for same-user separation (`D-56`) |
| `"verified consumed by harness"` | Exact harness build has valid `curator-qualification-record/2` (`root_context_canary_passed=true`) | `"materialized by Curator"` (`SPEC-02 CR-MNFT-006`) |
| `"project context strictly additive"` | Qualified strict `PROFILE-project-context-v1` mode | `"project sources not isolated"` (`D-67`) |
| `"turn completed"` | `session-host/1` advertises frozen `turn-observation/1` capability | `"submitted"` only (`SPEC-05 CR-PROV-008`) |

### 4.2 Non-Interactive Contract & Strict TTY Confirmations (`CR-CLI-003`, `decided`)
1. **Closed Headless Predicate (`D-32`):** A run is `headless` iff ANY of the following holds:
   - `--non-interactive` is passed, OR
   - stdin, stdout, or stderr is NOT attached to a controlling terminal, OR
   - any environment variable in the closed CI marker set `{CI, GITHUB_ACTIONS, GITLAB_CI, BUILDKITE, JENKINS_URL}` is set to a non-empty value (other variables MUST NOT flip the predicate!).
2. **Strict Confirmation Prompt (`CLI-1`):** Confirmation prompts are displayed ONLY when NOT headless (live controlling TTY). Piped `y` on stdin MUST refuse (`INTERACTION_REQUIRED`, zero side effects) unless `--yes` (or `--confirm-digest <digest>` for system/MCP deltas) is explicitly passed. On a TTY, ONLY exact `y` or `yes` (case-insensitive) confirms; `yep`, empty Enter, EOF, or any other input aborts with zero side effects.
3. **No-Hang Guarantee (`CLI-3`):** Detached from any terminal (`setsid`, stdin `/dev/null`), every non-long-running verb (all verbs except `run`, `exec`, `resume`, `session attach`, `session events`) MUST complete or refuse within its bounded deadline and NEVER block waiting for input.

### 4.3 Secret-Free CLI, Scrubbing, Terminal Hygiene & Executable Remedies (`CR-CLI-004`, `decided`)
1. **No Secret-Value CLI Flags (`SEC-1`):** No verb may define an option accepting a raw secret value (e.g., `--token <secret>`). Secrets enter strictly via `--token-file`, `--token-env NAME`, stdin, or `credential-broker/1`.
2. **Parser Usage Error Scrubbing (`SEC-1`):** Usage errors MUST be assembled strictly from parser-declared tokens (option names, metavars, choices), replacing every argv option value with `<redacted>` across all subcommand positions, `--opt=val`, abbreviations, and clustered flags.
3. **Child Stderr Scrubbing (`SEC-4`):** Raw child stderr is NEVER printed verbatim; failures render a fixed classification + scrubbed excerpt masked against secret fixtures.
4. **Deterministic Output & Control Escaping (`CLI-4`, `CLI-5`):** `--json` and non-TTY output MUST contain ZERO ANSI escape sequences and ZERO `COLUMNS`-dependent wrapping. Human output and prompts MUST escape C0 and C1 control characters from any untrusted source (repository/remote text), while JSON carries exact JSON-escaped values.
5. **Executable Shell-Quoted Remedies, First-Token Refusal Stderr & Benign Sibling Preservation (`CLI-8`, `D-57`, `H-06`):** Every printed `remedy` MUST be executable verbatim, properly quoted for the platform shell (POSIX `sh` on Unix, PowerShell on Windows), and MUST name ONLY verbs listed in `curator schema`. On human stderr refusals, the **first whitespace-delimited token of the first line MUST be the canonical `refusal_code`** (enabling reliable scripting even without `--json`). Running `status --check` against a resource whose owning module is disabled MUST explicitly report `MODULE_UNSUPPORTED` rather than silently reporting `current`. Core MUST preserve provider-private directories (`<manager-home>/providers/<provider_id>/`) and benign non-Curator files in `<manager-home>` (such as `.DS_Store`) untouched across `install`, `update`, `gc`, and `repair`.

---

## 5. Exit Codes, Child Propagation, Multi-Target & Read-Only Laws

### 5.1 Exit Codes & Child Exit-Code Collision Law (`CR-CLI-005`, `decided`)

| Exit Code | Meaning (`registry/refusal-codes.json`) |
| --- | --- |
| **`0`** | Success (`admit`; includes GC `complete` and `complete-with-retention`) |
| **`1`** | Runtime, I/O, transport unavailability, provider protocol error, missing host prerequisite, or GC `incomplete` |
| **`2`** | CLI usage error, syntax error, or incompatible flag combination (zero side effects) |
| **`3`** | Policy, trust, schema, wire, cryptographic, qualification, consent, or permanent closure refusal |
| **`4`** | Lock, lease, or fencing contention (`LOCK_TIMEOUT`, `STATE_CONTENTION`, `LEASE_CONFLICT`) |
| **`5`** | Drift, stale state, legacy v1 state, or explicit repair/recovery required |
| **`6`** | `OUTCOME_UNKNOWN`, `SESSION_LIVENESS_UNKNOWN`, or `committed_cleanup_pending` (never demoted to `1`!) |

> **v1 → v2 Exit-Code Migration Note (`B5`):** Legacy v1 `curator-run` used exit `6` for session-host capability/protocol errors and exit `16` for policy/secret refusals. In v2, exit `6` means **`OUTCOME_UNKNOWN` / `SESSION_LIVENESS_UNKNOWN`** (NEVER launch a replacement on exit `6`!), capability/policy/secret refusals exit `3`, and usage errors exit `2`. Stations migrating from v1 MUST key on `curator-cli-envelope/2` / fd-4 refusal codes rather than legacy v1 exit numbers.

1. **Direct Child Exit-Code Propagation & POSIX vs. Windows `exit_code` Range (`H1`, `H2`, `D5-05`):** In `exec`, `run`, and `resume`, when the launched harness process executes and exits, its exit code propagates verbatim: on **POSIX** (`linux`/`darwin`), child exit codes lie in **`0..255`** (termination by signal `N` exits `128 + N`); on **Windows**, child exit codes are unsigned 32-bit `DWORD` values (**`0..4294967295` / `uint32`**, e.g. NTSTATUS `0xC0000005` = `3221225477`), which `curator-cli-envelope/2#exit_code`, `SessionHostStatusResponse#exit_code`, `SessionHostStopResponse#exit_code`, `SessionHostAttachResponse#exit_code`, `SessionRecord#exit_code`, and `SessionLiveness#exit_code` represent losslessly as `0..4294967295` while Curator's own CLI status/refusal exit codes remain strictly `0..6`! Because child codes `3`/`4`/`5`/`6` overlap Curator's exit table, **a Curator or `session-host/1` refusal is identified STRICTLY by its structured `curator-cli-envelope/2` or fd-4 typed refusal record — NEVER by exit number alone!** No refusal ever retries with a different model or weaker launch.
2. **Order-Independent Multi-Target Semantics (`CLI-7`):** Multi-target verbs (`--all`) MUST evaluate EVERY target independently, produce identical per-target verdicts regardless of iteration order, and exit with the most severe exit code (precedence: `6 > 3 > 5 > 4 > 1 > 0`), while malformed shared inputs refuse before any target runs.

### 5.2 Read-Only & `--dry-run` Zero-Write Law (`CR-CLI-006`, `decided`)
Every read-only verb (`config get`, `config effective`, `profile list/status`, `project status`, `mcp status`, `trust status`, `env status`, `tool list/status`, `runtime list/status`, `provider list/status/verify`, `plan`, `session list/show/status`, `skill check`, `audit`, `doctor`, `completion`, `__complete`, `schema`) and any verb invoked with `--dry-run` MUST write ZERO bytes anywhere under `<manager-home>`, workspace, or `$HOME`, MUST NOT open or create any `.lock` file, MUST acquire ZERO leases, and MUST emit `"verdict": "pending_close"` with `"status": "pending_readonly"` for any closing obligation. Where an external read-only helper (e.g., `git`, `ssh`, or a throwaway-HOME probe) requires an isolated `HOME` directory, Core creates a private ephemeral directory strictly under OS `$TMPDIR` and deletes it before exit (`D2-W24`).

---

## 6. Test-Mode & Deterministic Differential Injection Contract (`CR-CLI-007`, `decided`)

To enable byte-identical 3-way live differential and cross-over crash-recovery testing across Go, Python, and Rust (`tools/differential_gate.py`, `D2-B10`), implementations MAY ship a dedicated `test-mode` build (compiled behind an explicit build tag/feature flag, or an unshipped separate test entrypoint in Python — **production binaries and shipped Python entrypoints MUST reject `--test-mode` and every `--test-*` flag and MUST ignore every `CURATOR_FIXED_*` variable!**):

1. **Explicit Opt-In Flag & Stderr Banner:** Test-mode hooks activate **ONLY** when `--test-mode` is passed explicitly on the command line (causing the binary to emit `[CURATOR TEST-MODE ACTIVE]` on stderr and set `"test_mode": true` in EVERY `curator-cli-envelope/2` output).
2. **Deterministic Clock (`now_utc`) & Per-Verb ID Derivation Order:**
   - `CURATOR_FIXED_UNIX=<uint53>` pins `now_utc` globally for BOTH persisted timestamps (`created_at_unix`, `updated_at_unix`, `published_at_unix`, `observed_at_unix`, `issued_at_unix`) AND time-sensitive cryptographic/freshness/expiry/grace-window comparisons.
   - `CURATOR_FIXED_UUID_SEED=<32-hex>` pins deterministic ID generation: the `k`-th generated ID (`k = 0, 1, 2, ...` per process) MUST equal `hex(SHA256("curator-test-id/2\x00" || seed_hex_lower || 0x00 || u64be(k)))[:32]` (prefixed `proj-` or `ses-` where typed), minted in this exact per-verb order so Go, Python, and Rust produce byte-identical IDs:
     - `project init` / `project add`: `k=0` -> `project_id` (`proj-...`), `k=1` -> `tx_id`;
     - `project update` / `profile update` / `install` / `gc` / `config set`: `tx_id`s minted in exact journal creation order (`k=0, 1, ...`);
     - `plan`: `k=0` -> `launch_id`, `k=1` -> `session_id` (`ses-...`, when `session_mode == "new"`);
     - `run` / `exec`: `launch_id` (if newly planned), `session_id` (if `new`), `operation_id` (if not caller-supplied), `lease_id`, then `tx_id`s in exact journal creation order.
3. **Privileged Policy Injection Guard (`X14`):** `--test-system-config <path>` (requires `--test-mode`) supplies an unprivileged test System Policy file ONLY if no real privileged System Policy exists at the compile-time path (otherwise refuses `CONFIG_SYSTEM_UNTRUSTED`).
4. **Crash-Point Injection Hook:** `--test-crash-at <CP-n>[:<step_index>]` (requires `--test-mode`; `CP-1..CP-10`, optional 0-based `step_index` defaulting to `0`) MUST flush the preceding durable checkpoint and immediately terminate via `_exit(99)` (skipping normal cleanup/atexit handlers!) at the exact crash boundary defined in `SPEC-03 CR-LOCK-013` so a sibling implementation can execute cross-over crash recovery.
5. **Differential Comparison Field Mask, Verb `data` Schemas & Token-Free Test Doubles:** Differential comparison across hosts (defined normatively in [`conformance/differential-scenarios.json`](../conformance/differential-scenarios.json) and executed by `tools/differential_gate.py`) normalizes strictly the closed host-dependent field mask: (a) `KernelFileID.{volume_id,file_id,boot_id,volume_uuid}` (preserving `platform`), (b) `KernelProcessIdentity.{boot_id,pid,start_time,uid,pid_namespace_id}`, (c) `state/claims.json` `file_id:<platform>:<vol>:<fid>` and `parent_leaf:<platform>:<vol>:<fid>:<leaf>` keys (preserving `platform` and `leaf_hex`), (d) host-specific absolute root prefixes (`<manager-home>`, `<project-root>`, `<worktree-root>`) matched strictly on `/` path-segment boundaries (never rewriting sibling prefixes like `/home2`), (e) when comparing runs executed on differing temporary root directories, derived root-path-dependent hashes `locks/scope-project-<root_hash32>.lock` / `projects/<project_id>/roots/<root_hash32>/{ownership,project-context}.json` AND **`LaunchSpec.plan_digest` ONLY** on `curator-launch-spec/2` objects AFTER independently verifying `plan_digest` self-consistency (NEVER recursively masking arbitrary `plan_digest` fields in other records!), and (f) `test_mode` — requiring **exact byte equality** on every other field in state files and `curator-cli-envelope/2`. Per-verb `curator-cli-envelope/2#data` payloads in all 15 differential scenarios MUST validate against the 10 closed Draft 2020-12 schemas in [`schemas/curator-cli-envelope.schema.json#/$defs/`](../schemas/curator-cli-envelope.schema.json) (`CliDataStatus`, `CliDataDoctor`, `CliDataInstallOrUpdate`, `CliDataPlan`, `CliDataExecOrRun`, `CliDataGc`, `CliDataRecover`, `CliDataSessionStatus`, `CliDataSessionDeliver`, `CliDataSessionConvert`). Suites use two deterministic bundled/harnessed test doubles speaking verbatim `SPEC-05` envelopes: **`curator-fake-harness/1`** (`runtime-provider/1` emitting fixed projections, qualification-bound launch specs, and deterministic exit codes) and **`curator-fake-host/1`** (`session-host/1` exercising WAL `operation_id` replay, `fencing_token`, `fd-4` refusal framing, and lost-spawn-ack reconciliation without real LLM tokens).

---

## 7. Conformance Mapping

- **Schema:** [`schemas/curator-cli-envelope.schema.json`](../schemas/curator-cli-envelope.schema.json).
- **Vectors:** `vectors/cli-and-exit-contracts.json`.
