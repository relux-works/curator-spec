# GUIDE-04: Role Profiles, Managed Homes, Slots & Launch Control

> **Status:** Informative (non-normative) for **Curator `2.0.0-draft.14`**. Normative requirements live in [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md), [`PROFILE-sandbox-runtime-v1`](../profiles/PROFILE-sandbox-runtime-v1.md), and [`registry/commands.json`](../registry/commands.json).

Curator separates **what an agent knows** (role profiles, weighted overlays, and immutable generations) from **where a session lives** (managed homes, Depth-1 `HomeSlot` clones, and Copy-on-Write worktrees) and **what a launch is allowed to do** (monotone policy floors, typed permission modes, and verified execution plans). This guide walks through designing role profiles, running concurrent sessions safely, inspecting `plan` vs. `exec` vs. `run`, and rolling back or repairing managed homes.

---

## 1. Role Profiles, Composition & Overlays

Curator uses a single two-scope model across all conforming managers: `project` (repository `.agents/` state) and `profile` (named machine-local role environments under `<manager-home>/scopes/profiles/<name>/`, with the reserved profile `"default"` replacing legacy global installs).

### Composing Context Packages (`curator-context-manifest/2`)

A role profile's instruction modules live in a `context-manifest.json` (`type: "curator-context-manifest/2"`, [`schemas/curator-context-manifest.schema.json`](../schemas/curator-context-manifest.schema.json)). Contexts can compose other contexts via `requires.contexts[]`, either from external Git repositories declared in `sources` or from the same repository using the reserved `"source": "self"` token (which requires a non-empty `dir` and forbids `range`/`tag`/`revision` so it binds atomically to the declaring commit):

```json
{
  "type": "curator-context-manifest/2",
  "name": "backend-reviewer",
  "version": "1.3.0",
  "weight": 100,
  "sources": {
    "platform": "https://git.example.com/platform/agent-contexts.git"
  },
  "modules": [
    { "id": "review-standards", "path": "CONTEXT.md", "pinned": true },
    { "id": "security-boundary", "path": "SECURITY-RULES.md", "boundary": true }
  ],
  "requires": {
    "contexts": [
      { "name": "org-baseline", "source": "self", "dir": "contexts/org-baseline", "weight": 10 },
      { "name": "go-conventions", "source": "platform", "dir": "contexts/go", "weight": 50, "range": "^2.0.0" }
    ],
    "skills": [
      { "name": "pr-diff-audit", "source": "self", "dir": "skills/pr-diff-audit", "mode": "full" }
    ]
  }
}
```

### Deterministic Weighting & Four-Layer Overlays

Within any overlay layer, composed contexts sort strictly by ascending **`(weight, name, source_id, dir)`** (default `weight` is `100`, bounded `0..1000`). Cycles in `requires.contexts[]` fail closed with `SCOPE_RESOLUTION_CONFLICT` (`reason: "dependency_cycle"`).

Across layers, Core computes one deterministic `EffectiveContext` and canonical `context_digest` in exact authority order (`SPEC-02 CR-MNFT-006`):

```text
(0) machine base context (optional, System/Machine config only; default null)
 -> (1) package profile
 -> (2) process overlay
 -> (3) operator overlay (persona and memory)
```

Key invariants:
- **Content never selects machine policy (`CR-MNFT-001`).** Overlay sources live strictly in System or Machine configuration — never in a project repository or remote skill package. Even a cryptographically signed context cannot widen permissions, tools, MCP servers, or network routes.
- **`mode: "full"` vs. `mode: "runtime"`.** A skill required with `"mode": "runtime"` exports its verified commands without leaking `SKILL.md` prose into the model context.
- **Byte-identical rendering.** Root context modules must use UTF-8 LF endings with a single trailing LF; Core renders them with the fixed header `# Curator Root Context v2\n\n` and zero timestamps or host paths.
- **Honest delivery claims.** Core labels prompt context `"verified consumed by harness"` only when the exact harness binary holds a verified `curator-qualification-record/2` with `root_context_canary_passed: true`; otherwise it reports `"materialized by Curator"`.

---

## 2. Immutable Generations & Three-Zone Managed Homes

Updating a profile must never corrupt a running agent or break binaries on its `PATH`. Curator achieves this by decoupling **immutable generations** from **leased-live managed homes**.

### Immutable Generations (`<manager-home>/generations/<alg>/<hex>/`)

When `curator profile update <profile>` locks a profile and `curator profile install <profile>` materializes it, Core builds an immutable, symlink-free directory keyed by `generation_digest` (`curator-generation-manifest/2`):
- Every file references the read-only content-addressed store (`0555` directories/executables, `0444` files on POSIX).
- Exported commands live in the generation's immutable relative `protected_tool_dir` (`generations/<alg>/<hex>/bin/`), verified present by binary digest before any launch (`HOME_REPAIR_REQUIRED`, `reason: "exported_command_missing"` if absent).
- Active pointers are small atomic-renamed JSON files (`active-generation.json`, `curator-generation-pointer/2`) — **never** directory symlinks.

```text
<manager-home>/
├── generations/<alg>/<hex>/
│   ├── generation-manifest.json     # lock_digest, system_digest, capability_digest, files[], exported_commands[]
│   └── bin/                         # immutable protected_tool_dir (first segment of D-PATH)
└── homes/<home_id>/                 # Depth-1 managed home (or HomeSlot)
    ├── home-marker.json             # curator-home-marker/2 (provisioning_origin, slot metadata, hooks)
    ├── ownership.json               # curator-ownership/2 (whole_file, seed_once, entry_owned, tree_copy)
    ├── active-generation.json       # generation_digest, previous_generation_digest, pending_generation_digest
    └── leases/<lease_id>.json       # curator-home-lease/2 (two-phase durable lease)
```

If you run `curator profile update` while an active session holds a lease on that profile's home, Core writes the new generation directory, pins its digest in `active-generation.json#pending_generation_digest` (protecting it from `curator gc`), and leaves the live session untouched on its pinned generation. The active pointer advances atomically once the final active lease releases.

### Three-Zone Managed Home Partition

Every managed home enforces strict ownership boundaries (`SPEC-06 CR-HOME-001`):

1. **Core-owned paths & entries (`ownership.json`):** Instruction projections, skill `tree_copy` subtrees, and co-owned settings entries (`entry_owned`). Local edits to Core-owned files trigger drift protection rather than silent overwrites.
2. **`third_party_hook_paths[]`:** Integration hooks are admitted only at managed-home scope under `StrictModes` checks (`O_NOFOLLOW`, `nlink == 1`, non-writable ancestry) via explicit digest-bound consent:
   ```bash
   curator env trust-hooks --profile backend-reviewer --harness claude-code --dry-run
   curator env trust-hooks --profile backend-reviewer --harness claude-code --confirm-digest sha256:<hex64>
   ```
3. **`harness_owned_paths[]`:** Vendor login state, conversation transcripts, SQLite databases, and mutable runtime caches. Materialization, generation switches, updates, and `curator gc` never modify or delete these paths.

Before mutating a home for the first time, Core records `provisioning_origin` (`{profile_name, initial_lock_digest, credential_domain, created_at_unix}`) in `home-marker.json`. `provisioning_origin` is the sole authority for credential and adoption checks; a marker-bearing home lacking or contradicting `provisioning_origin` fails closed with `HOME_REPAIR_REQUIRED`.

To export a standalone copy of a generation without credentials or `harness_owned_paths[]`, run:

```bash
curator env materialize --into ./exported-env
```

---

## 3. Depth-1 `HomeSlot` Model & Parallel Sessions

Some harnesses do not advertise `concurrent_home_safe`, so only one exclusive lease can occupy a managed home at a time. When a second session needs the same role profile in parallel — or when you want isolated runtime state for a separate review or branch — use a **Depth-1 `HomeSlot`**.

### How Slots Work

- Every slot lives strictly at depth 1 under `<manager-home>/homes/<home_id>/`, where `home_id` is derived via `curator-home-id/2` over `{credential_domain, profile, runtime_id, project_id?, slot_tag}`.
- `slot_tag` is a portable `SafeName` (`<= 48` chars, forbidding `@`, `~`, trailing `.`, and Windows reserved device stems). Ephemeral slots use `tmp-<12hex>` with `ephemeral: true`.
- Every profile policy lookup (`scopes/profiles/<root_profile>/config.json`) and System Policy lock resolves strictly against **`root_profile`** — a slot tag can never widen or escape its parent profile's policy ceiling.
- On the CLI, `profile@tag` is ingress sugar only; Core parses it into `(root_profile, slot_tag)` identically to `--profile <profile> --slot <tag>`.

### Choosing `slot_auth_mode`

Forking a slot requires an explicit `--slot-auth-mode <mode>` (`SPEC-06 §4.1`):

| `slot_auth_mode` | Behavior | Qualification & Sandbox Rules |
| --- | --- | --- |
| `brokered_placeholder` | Zero real secrets enter the slot home; synthetic per-session placeholders swap outside the harness via `network-gateway/1`. | Gold standard for parallel and sandboxed runs. Vendor OAuth requires `placeholder_oauth_qualified: true` on the harness build (`SLOT_AUTH_MODE_UNSUPPORTED` otherwise). |
| `none` | Clean isolated slot home with zero copied or linked credentials. | Default for fresh manual non-gateway slots; operator logs in explicitly if needed. |
| `copy_api_token` | Copies static API-token config for direct non-proxied runs only. | Requires `"copy_api_token"` in `supported_slot_auth_modes[]`. **Unconditionally refused** under `sandboxed_bypass` (`SANDBOX_REQUIRED_FOR_BYPASS`, `real_secret_in_sandbox`). |
| `symlink_subscription` | Symlinks rotating subscription auth files from the parent home. | Permitted only when `"symlink_subscription"` is declared in `supported_slot_auth_modes[]` (unconditionally refused on unqualified harnesses such as `claude_code` -> `SLOT_AUTH_MODE_UNSUPPORTED`) and **unconditionally refused** under `sandboxed_bypass`. |

### Managing Slots via CLI

```bash
# Fork a named parallel slot under the backend-reviewer profile
curator profile fork backend-reviewer pr-482 --slot-auth-mode brokered_placeholder

# Inspect all slots and their lease state (read-only)
curator profile slots backend-reviewer --json

# Launch against the forked slot
curator run api --profile backend-reviewer --slot pr-482 --sandbox --harness claude-code

# Prune idle, unreferenced slots (preserves active leases, rollback targets, and pinned sessions)
curator profile prune-slots backend-reviewer
```

**Busy-home behavior (`LEASE_CONFLICT`, `reason: "home_busy"`):** When `curator run` hits an active exclusive lease on a home:
- On a **live controlling TTY**, Core offers an explicit interactive confirmation (`y`/`yes`) to fork a slot only if effective `environments.allow_slot_cloning` is `true` (its `hardened` default is `false`).
- In **headless / non-TTY** runs, Core always fails closed with exit `4` (`LEASE_CONFLICT`) unless you explicitly pass `--slot <tag>` or select a pre-forked slot.

---

## 4. Operator Launch Defaults (`launch-defaults.json`)

For interactive human ergonomics, `<manager-home>/launch-defaults.json` (`curator-launch-defaults/2`, [`schemas/curator-launch-defaults.schema.json`](../schemas/curator-launch-defaults.schema.json)) stores three-level adapter preferences (`defaults`, `profiles.<name>`, `projects.<id>`):

```json
{
  "type": "curator-launch-defaults/2",
  "schema_version": 2,
  "defaults": {
    "claude-code": {
      "permissions": { "level": "prompt" },
      "effort": "high"
    }
  },
  "profiles": {
    "backend-reviewer": {
      "claude-code": {
        "permissions": { "level": "sandboxed_bypass" },
        "model": "claude-sonnet-4-6",
        "env": { "RUST_LOG": "info" }
      }
    }
  }
}
```

Strict safety rules govern `launch-defaults.json` (`SPEC-04 §4.1`, `SPEC-06 §3.4`):
- Preferences apply **strictly** when `owner == "operator"` **and** `launch_class == "interactive"` **and** `--no-defaults` is absent. Headless, CI, and station launches ignore operator defaults completely and fail with `CLI_USAGE_ERROR` (`missing_required_selector`) if required selectors are omitted.
- `--no-defaults` skips operator preferences only — it never weakens System Policy floors.
- `env` accepts only safe non-reserved variables (loader, CA, proxy, credential, and `CLAUDE_*` variables refuse `ENV_RESERVED_NAME`).
- `args[]` is scanned before launch against Curator's full denied-selector grammar (`--dangerously-skip-permissions`, `--yolo`, `--permission-mode`, `--mcp-config`, `--sandbox`, etc. -> `PASSTHROUGH_ARG_DENIED`).

---

## 5. The `plan` / `exec --plan-fd` / `run` / `resume` Pipeline

Curator separates read-only planning from verbatim execution so automated callers and operators can audit every resolved policy, digest, and mount before spawning a harness.

### Two Output Channels on `curator plan`

`curator plan` is strictly read-only (`SPEC-07 §5.2`: zero writes, zero locks, zero leases, zero open sockets, zero secret reads):

1. **Executable `LaunchSpec` channel (no `--json`):** Writes one compact, secret-free `curator-launch-spec/2` JSON object to stdout with no trailing newline. Pass it via an inherited file descriptor to `curator exec --plan-fd`:
   ```bash
   exec 3< <(curator plan --project api --profile backend-reviewer --slot pr-482 --sandbox --harness claude-code)
   curator exec --plan-fd 3
   ```
2. **Preview envelope channel (`--json`):** Writes a `curator-cli-envelope/2` (`CliDataPlan`) carrying `launch_id`, `generation_digest`, `lock_digest`, `requested_policy`, `available_capabilities`, and any `pending_gateway_confirmation_digest`. A `--json` preview cannot be fed to `exec --plan-fd`.

### `Requested` vs. `Available` vs. `Realized` Diagnostics

Curator never blurs intent with runtime proof (`SPEC-07 §4.1`, `PROFILE-sandbox-runtime-v1`):

| Diagnostic Object | Reported By | Meaning |
| --- | --- | --- |
| **`requested_policy`** | `plan --json` | Effective policy floors requested (`requested_containment_tier`, `requested_custody_tier`). Never asserts enforcement. |
| **`available_capabilities`** | `plan --json`, `gateway status` | Host-probed capabilities (`containment_tiers[]`, `custody_tiers[]`). An empty array means zero verified support. |
| **`realized_containment_tier` / `realized_custody_tier`** | Post-launch `exec`, `run`, `resume`, scoped `gateway status --session <id> --launch-id <id>` | Post-launch observations bound strictly to `(session_id, launch_id)`. A `prepared` or `start_requested` lease can never emit realized tiers. |

### Verbatim Execution (`curator exec --plan-fd`)

`curator exec --plan-fd <fd>` treats the incoming `LaunchSpec` as **untrusted input** (`SPEC-06 §5`):
1. Runs stateless wire, policy, passthrough, and environment checks before acquiring any durable state.
2. Acquires locks in global 6-level rank order (`trust -> home -> claims -> scope -> store -> generation`) and establishes an ephemeral `prepared` lease fence.
3. Enforces single-use replay protection in `<manager-home>/state/consumed-launches.json` (`launch_id` TTL `<= 300s`, strict `clock_skew_seconds = 0` -> `SESSION_OPERATION_CONFLICT` if replayed or expired).
4. Under the fence, re-derives live System Policy and `gateway_chain_binding`, verifies all `dependency_pins[]` (`system_policy`, `lock`, `workspace_trust`, `qualification`, `hook_inventory`, `mcp_consent`, `project_context`, `gateway_profile`, `auth_adapter`, `revocation_hwm`), rebuilds `D-PATH` (`protected_tool_dir : verified base OS PATH : project bin`), checks FD disjointness (`5..64`), and verifies workspace `KernelFileID`. Any drift refuses `LAUNCH_DIGEST_MISMATCH` (exit `5`) and rolls back the `prepared` fence cleanly.
5. Flushes `start_requested` with a monotonic `fencing_token` and dispatches verbatim `provider_argv + passthrough_argv`.

### Combined `curator run` & Managed CoW Worktrees

`curator run` executes `plan + exec` in one invocation (and materializes an absent generation on an idle healthy home without ever rewriting `curator-lock/2`):

```bash
# Project-first syntax (first positional arg is always a registered project alias or explicit path)
curator run api --profile backend-reviewer --harness claude-code --worktree --branch feat/audit

# Idempotent unattended automation using a closed operation ID
curator run api --profile backend-reviewer --slot ci-1 --sandbox --harness codex-cli \
  --worktree --branch ci/pr-482 --operation-id ci-build-2026-pr482-run01 --json
```

When `--worktree` is passed, Core creates a Copy-on-Write Git worktree strictly outside `<manager-home>` (`workspace.worktree_root`, default sibling `~/.curator-v2-worktrees/<project_hex>/<session_hex>/`), neutralizing repo hooks and `.gitattributes` filters (`GIT_CONFIG_COUNT`, `--no-replace-objects`) and taking an exclusive workspace claim. Core never removes worktrees during `curator gc` — cleanup happens only via explicit `curator session close <session>` (requiring a clean worktree unless `--discard-unmerged` is passed).

### Resuming Sessions (`curator resume`)

`curator resume` reads profile, harness, host, and workspace strictly from `<manager-home>/sessions/<session_id>.json`, re-checks live System Policy and revocations, and applies monotone `session.resume_policy` (`rebind_always < rebind_reference < confirm_all < pinned`):

| `session.resume_policy` | Default Posture | Behavior on Generation Change |
| --- | --- | --- |
| `rebind_always` | Opt-in (stations) | Rebinds automatically when allowed by System Policy. |
| `rebind_reference` | `standard` default | Auto-rebinds `reference`-only skill prose edits; refuses `SESSION_GENERATION_MISMATCH` on any `system_digest` or `capability_digest` change until `--rebind-generation`. |
| `confirm_all` | `hardened` default | Refuses `SESSION_GENERATION_MISMATCH` on **any** generation change (defending against indirect prompt injection in `SKILL.md`) until `--rebind-generation --confirm-digest <digest>`. |
| `pinned` | Opt-in (`--pin-generation`) | Keeps the session bound to `pinned_generation_digest` (requires an `exclusive` lease or `generation_addressed_projection`). |

Select sessions unambiguously — `curator resume` never guesses the newest session on ambiguity unless `--last` is explicitly passed:

```bash
curator resume --session ses-0123456789abcdef0123456789abcdef
curator resume --project api --last --rebind-generation --confirm-digest sha256:<hex64>
```

---

## 6. Permission Modes: `prompt`, `sandboxed_bypass`, and `bypass`

Curator governs harness autonomy through two typed knobs in [`registry/knobs.json`](../registry/knobs.json) — never through raw native harness flags like `--yolo` or `--dangerously-skip-permissions` after `--` (which are unconditionally blocked with `PASSTHROUGH_ARG_DENIED`, including single-dash, abbreviated, camelCase, and bundled forms):

- **`permissions.level`** (`bypass < sandboxed_bypass < prompt`, monotone `ascending`, default `"prompt"` in both `standard` and `hardened`).
- **`permissions.mapping`** (`native < qualified`, monotone `ascending`, default `"qualified"`; `hardened` locks `"qualified"` so only signed exact-build `curator-qualification-record/2` flag mappings are admitted).

| Mode | Intended Use | Containment & Qualification Requirements |
| --- | --- | --- |
| **`prompt`** *(default)* | Interactive and guarded launches where the harness asks before side-effecting tool calls. | Always permitted; safe fallback whenever a harness build lacks bypass qualification. |
| **`sandboxed_bypass`** | Autonomous, non-blocking agent execution confined inside a verified Tier-2 OS sandbox (`sandbox-runtime-v1`). | Requires **all 5 mandatory preconditions** below; maps cleanly per harness (`claude_code`: `--dangerously-skip-permissions`; `codex_cli`: `--dangerously-bypass-approvals-and-sandbox`; `opencode`: env-only `OPENCODE_CONFIG_CONTENT`; `pi`: build-qualified `--no-approve`). |
| **`bypass`** *(unsandboxed native)* | Unsandboxed autonomous execution in `standard` posture only when explicitly allowed by System Policy and `sandbox.required_for_bypass` is `false`. | Blocked by `sandbox.required_for_bypass: true` (`hardened` default) -> `SANDBOX_REQUIRED_FOR_BYPASS`. Under Safe Absence (`sandbox-runtime-v1` disabled), `standard` posture retains existing admission when `permissions.mapping` is satisfied. |

### The Five Mandatory Preconditions of `sandboxed_bypass`

Core evaluates monotone `permissions.level` **first** (so a CLI flag trying to widen a System Policy floor of `"prompt"` immediately refuses `POLICY_WIDENING_FORBIDDEN`, while lower config files clamp to `"prompt"`). Once effective policy resolves to `"sandboxed_bypass"`, all five checks must pass (`SANDBOX_REQUIRED_FOR_BYPASS`, exit `3` otherwise):

1. **Tier-2 OS sandbox active** (`containment_tier >= tier2_os_sandbox`: macOS `sandbox-exec` with `KERN_PROCARGS2` blocked and post-RW last-match-wins denies; Linux `bwrap --unshare-all --cap-drop ALL` with persistent `PR_SET_DUMPABLE=0` init-shim; Windows fails closed with `CONTAINMENT_UNAVAILABLE`, `sandbox_platform_unsupported`).
2. **Default-deny egress** (`network_policy.default_egress == "deny"` allowing only explicit `allowed_endpoints[]`).
3. **Workspace hygiene** (`ro_git_hooks` or `clone_or_cow`, protecting `.git/hooks` and `.git/config`, never mounting a parent repo's shared `.git` writable in a linked worktree, and never targeting `/`, `$HOME`, or any Curator root).
4. **Zero real secrets inside Tier 2** (strictly incompatible with `slot_auth_mode: "copy_api_token"`, `slot_auth_mode: "symlink_subscription"`, and legacy Mode C `curator-mcp-exec`; Core mounts only a dedicated `SESSION_PROJECTION_RO` directory — never `sessions/` or `sessions/<id>.caps.json`).
5. **Unlocked System Policy** (`["permissions", "level"]` is not locked to `"prompt"`).

**Destructive-operation escalation (`allow_destructive_bypass` / `allow_destructive_bypass_in_sandbox`):** Neither `bypass` nor `sandboxed_bypass` enables destructive override environment variables (such as `CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS`). Unsandboxed interactive escalation requires `permissions.allow_destructive_bypass: true` + interactive operator TTY + build qualification. Inside Tier 2, `permissions.allow_destructive_bypass_in_sandbox` is **unconditionally forbidden in `hardened` posture** (`destructive_bypass_forbidden_in_hardened`), and in `standard` posture requires explicit `true` in **both** Machine Config and Profile policy (`destructive_bypass_double_opt_in_missing`).

---

## 7. Safe Rollback, Repair & Recovery

Because every mutation runs inside a preimage-checked `curator-journal/2` transaction and every managed home retains its previous generation pointer, recovery is deterministic and non-destructive:

```bash
# Roll back a profile home to previous_generation_digest
curator profile rollback backend-reviewer

# Inspect home health and effective policy provenance (strictly read-only)
curator env status --json
curator config effective --json
curator doctor --all

# Repair a detached credential link or stale generation pointer
curator env repair

# Preview and recover interrupted journals (CP-1..CP-10)
curator recover --dry-run
curator recover

# Reconcile an interrupted start_requested or unknown-liveness session
curator session reconcile ses-0123456789abcdef0123456789abcdef
```

### Troubleshooting Common Refusals

| Refusal Code (Exit) | Typical Cause | Operator Action |
| --- | --- | --- |
| `HOME_REPAIR_REQUIRED` (`5`) | Missing/mismatched `provisioning_origin`, missing exported binary, or detached credential symlink. | Run `curator env status --json`, inspect the reason, then run `curator env repair`. |
| `LEASE_CONFLICT` (`4`) | Target home holds an exclusive lease (`home_busy`), worktree branch is in use, or exclusive workspace claim is active. | Pass `--slot <tag>` (after `curator profile fork`), choose a fresh `--branch`, or close the active session. |
| `LEASE_RECONCILE_REQUIRED` (`5`) | Prior process died in `start_requested` or left unconfirmed kernel liveness. | Run `curator session reconcile <session>` before starting any replacement. |
| `SESSION_LIVENESS_UNKNOWN` (`6`) | Kernel termination could not be verified (`pid_namespace_id` mismatch or unreachable host). | **Never launch a replacement.** Inspect host state and run `curator session reconcile <session>`. |
| `SESSION_GENERATION_MISMATCH` (`5`) | Profile generation changed since last turn (`system_digest`, `capability_digest`, or `confirm_all`). | Review diff via `curator profile status`, then run `curator resume ... --rebind-generation --confirm-digest <digest>`. |
| `LAUNCH_DIGEST_MISMATCH` (`5`) | Live System Policy, `gateway_chain_binding`, lock, or workspace changed between `plan` and `exec --plan-fd`. | Re-run `curator plan` and verify the updated `LaunchSpec` before executing. |
| `SANDBOX_REQUIRED_FOR_BYPASS` (`3`) | Missing Tier-2 containment, `default_egress != "deny"`, bad workspace root, real secret in sandbox, or missing destructive double opt-in. | Switch to `--slot-auth-mode brokered_placeholder`, add `--sandbox`, and check `curator doctor` for sandbox backend readiness. |
| `SLOT_AUTH_MODE_UNSUPPORTED` (`3`) | Harness build is not qualified for the requested `slot_auth_mode` (e.g., `symlink_subscription` on `claude_code`). | Use `--slot-auth-mode brokered_placeholder` or `none`, or check `curator runtime status`. |
