# SPEC-07: Canonical CLI Contract, Machine Envelopes, Claims, and Exit Semantics

- **Version:** `2.0.0-draft.14`
- **Status:** `draft` (all normative rules tagged `decided`)
- **Evidence / Maturity:** `vectors`
- **Normative Language:** RFC 2119 and RFC 8174
- **Registries:** [`registry/refusal-codes.json`](../registry/refusal-codes.json), [`registry/knobs.json`](../registry/knobs.json), [`registry/modules.json`](../registry/modules.json), [`registry/limits.json`](../registry/limits.json)
- **Schemas:** [`schemas/curator-cli-envelope.schema.json`](../schemas/curator-cli-envelope.schema.json)

---

## 1. Scope and Explicit Non-Goals

`SPEC-07` defines Curator v2's canonical CLI verb grammar, closed per-verb input sets, machine-readable `--json` output envelope (`curator-cli-envelope/2`), evidence and claims registries, non-interactive/TTY confirmation rules, secret-free argument and diagnostic hygiene, shell tab completion, read-only / `--dry-run` zero-write guarantees, multi-target evaluation semantics, and exit code + child exit-code propagation rules shared identically by all conforming implementations (`DEC-20`).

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
[commands.json](../registry/commands.json) is authoritative. The checked view below lists all 101 accepted verb labels. The input label is preserved in the envelope. Alias resolution changes only dispatch. `status` uses profile status and `install` / `update` use the project forms. Bare `schema` lists schemas and bare `migrate` selects the v1-to-v2 migration. A `meta` verb is common to both classes. The shell completion protocols have no JSON envelope. Every other row accepts the shared `--json` output selector.

Apply all listed modules and their unconditional dependencies, then any feature-specific gate. In particular `catalog install --bind-gateway <slot>=<local_id>` requires `network-gateway-v1`. Reject an unsupported verb or malformed grammar before side effects. Disabled optional commands use `MODULE_UNSUPPORTED` with `reason: "module_disabled"`. Possible writes are an upper bound for mutating invocations. Class boundaries still apply. Store-only profile operations never change managed homes, generations or slots. A slot fork requires the explicit `slot_auth_mode` defined in SPEC-06.

<!-- commands:begin -->
| Grammar | Canonical verb | Class | Requires | Read-only | JSON data | Possible writes |
| --- | --- | --- | --- | --- | --- | --- |
| `status [<profile>] [--check]` | `profile status` | `core-store` | — | always | `CliDataStatus` | — |
| `install [--dev]` | `project install` | `core-store` | — | never | `CliDataInstallOrUpdate` | `manager-home`, `workspace`, `store` |
| `update [--dev]` | `project update` | `core-store` | — | never | `CliDataInstallOrUpdate` | `manager-home`, `workspace`, `store` |
| `config get <namespace> <key>` | `config get` | `core-store` | — | always | `CliDataConfig` | — |
| `config set <namespace> <key> <value>` | `config set` | `core-store` | — | never | `CliDataMutation` | `manager-home` |
| `config unset <namespace> <key>` | `config unset` | `core-store` | — | never | `CliDataMutation` | `manager-home` |
| `config effective [<namespace> <key>]` | `config effective` | `core-store` | — | always | `CliDataConfig` | — |
| `profile install [<profile>] [--dry-run]` | `profile install` | `core-store` | — | `--dry-run` | `CliDataInstallOrUpdate` | `manager-home`, `store`, `managed-home` |
| `profile update [<profile>]` | `profile update` | `core-store` | — | never | `CliDataInstallOrUpdate` | `manager-home`, `store`, `managed-home` |
| `profile rollback [<profile>]` | `profile rollback` | `core-launch` | — | never | `CliDataMutation` | `manager-home`, `managed-home` |
| `profile list` | `profile list` | `core-store` | — | always | `CliDataInventory` | — |
| `profile status [<profile>] [--check]` | `profile status` | `core-store` | — | always | `CliDataStatus` | — |
| `profile remove <profile>` | `profile remove` | `core-store` | — | never | `CliDataMutation` | `manager-home`, `managed-home` |
| `profile exec <profile> -- <command> [<args>...]` | `profile exec` | `core-launch` | — | never | `CliDataExecOrRun` | `manager-home`, `managed-home` |
| `profile fork <profile> <tag> --slot-auth-mode <mode>` | `profile fork` | `core-launch` | — | never | `CliDataStatus` | `manager-home`, `managed-home` |
| `profile slots [<profile>]` | `profile slots` | `core-launch` | — | always | `CliDataSlots` | — |
| `profile prune-slots [<profile>]` | `profile prune-slots` | `core-launch` | — | never | `CliDataStatus` | `manager-home`, `managed-home` |
| `project init` | `project init` | `core-store` | — | never | `CliDataMutation` | `manager-home`, `workspace` |
| `project add [<path>]` | `project add` | `core-store` | — | never | `CliDataMutation` | `manager-home` |
| `project set [--profile P] [--harness H] [--gateway G\|direct] [--route direct\|proxy\|gateway]` | `project set` | `core-store` | — | never | `CliDataMutation` | `manager-home` |
| `project rebind <project>` | `project rebind` | `core-store` | — | never | `CliDataMutation` | `manager-home` |
| `project install [--dev]` | `project install` | `core-store` | — | never | `CliDataInstallOrUpdate` | `manager-home`, `workspace`, `store` |
| `project update [--dev]` | `project update` | `core-store` | — | never | `CliDataInstallOrUpdate` | `manager-home`, `workspace`, `store` |
| `project status [--check]` | `project status` | `core-store` | — | always | `CliDataStatus` | — |
| `project remove <project>` | `project remove` | `core-store` | — | never | `CliDataMutation` | `manager-home`, `workspace` |
| `project trust [revoke]` | `project trust` | `core-store` | — | never | `CliDataMutation` | `manager-home`, `workspace`, `managed-home` |
| `project context approve [--confirm-digest D]` | `project context approve` | `core-store` | `project-context-v1` | never | `CliDataMutation` | `manager-home` |
| `mcp status` | `mcp status` | `core-store` | `mcp-v1` | always | `CliDataInventory` | — |
| `mcp restore` | `mcp restore` | `core-store` | `mcp-v1` | never | `CliDataMutation` | `manager-home`, `workspace` |
| `trust status` | `trust status` | `core-store` | — | always | `CliDataInventory` | — |
| `trust import-bundle <file>` | `trust import-bundle` | `core-store` | `registry-service-v1` | never | `CliDataMutation` | `manager-home` |
| `trust reanchor <log_id>` | `trust reanchor` | `core-store` | — | never | `CliDataMutation` | `manager-home` |
| `env status` | `env status` | `core-launch` | — | always | `CliDataStatus` | — |
| `env repair` | `env repair` | `core-launch` | — | never | `CliDataMutation` | `manager-home`, `managed-home` |
| `env materialize --into <dir>` | `env materialize` | `core-launch` | — | never | `CliDataMutation` | `manager-home`, `workspace`, `store`, `managed-home` |
| `env migrate-credentials` | `env migrate-credentials` | `core-launch` | — | never | `CliDataMutation` | `manager-home`, `managed-home`, `credential-store` |
| `env trust-hooks [--profile P] [--harness H] [--confirm-digest D] [--dry-run]` | `env trust-hooks` | `core-launch` | — | `--dry-run` | `CliDataMutation` | `manager-home`, `managed-home` |
| `tool list` | `tool list` | `core-store` | `tool-provisioning-v1` | always | `CliDataInventory` | — |
| `tool status` | `tool status` | `core-store` | `tool-provisioning-v1` | always | `CliDataInventory` | — |
| `tool prune [--dry-run]` | `tool prune` | `core-store` | `tool-provisioning-v1` | `--dry-run` | `CliDataMutation` | `manager-home`, `store` |
| `runtime list` | `runtime list` | `core-launch` | — | always | `CliDataInventory` | — |
| `runtime status` | `runtime status` | `core-launch` | — | always | `CliDataInventory` | — |
| `runtime pin <id>` | `runtime pin` | `core-launch` | — | never | `CliDataMutation` | `manager-home` |
| `runtime qualify <id>` | `runtime qualify` | `core-launch` | `harness-qualification-v1` | never | `CliDataMutation` | `manager-home` |
| `provider list` | `provider list` | `core-store` | — | always | `CliDataInventory` | — |
| `provider status` | `provider status` | `core-store` | — | always | `CliDataInventory` | — |
| `provider verify <id>` | `provider verify` | `core-store` | — | always | `CliDataInspection` | — |
| `plan [--gateway <G\|direct>] [--project P] [--profile P] [--slot TAG] [--sandbox] [--harness H] [--host ID] [--workspace W] [--cwd DIR] [--worktree --branch B\|--in-place] [-- <args>]` | `plan` | `core-launch` | — | always | `CliDataPlan` | — |
| `exec --plan-fd <fd> [--refusal-fd N]` | `exec` | `core-launch` | — | never | `CliDataExecOrRun` | `manager-home`, `workspace`, `managed-home` |
| `run [project\|path] [--gateway <G\|direct>] [--confirm-gateway-digest <sha256:hex64>] [--profile P] [--slot TAG] [--sandbox] [--harness H] [--host ID] [--workspace W] [--cwd DIR] [--env NAME=VALUE] [--worktree [--branch B]\|--in-place] [--full-copy] [--pin-generation] [--no-defaults] [--operation-id ID] [--request -\|--request-fd N] [--refusal-fd N] [-- <args>]` | `run` | `core-launch` | — | never | `CliDataExecOrRun` | `manager-home`, `workspace`, `store`, `managed-home` |
| `resume [target] [--session ID\|--native ID --harness H\|--project P] [--last] [--rebind-generation [--confirm-digest D]] [--to H [--move]] [--operation-id ID] [--refusal-fd N]` | `resume` | `core-launch` | — | never | `CliDataExecOrRun` | `manager-home`, `workspace`, `store`, `managed-home` |
| `session list` | `session list` | `core-launch` | — | always | `CliDataInventory` | — |
| `session show <session>` | `session show` | `core-launch` | — | always | `CliDataSessionStatus` | — |
| `session status <session>` | `session status` | `core-launch` | — | always | `CliDataSessionStatus` | — |
| `session attach <session>` | `session attach` | `core-launch` | `session-host-v1` | never | `CliDataSessionStatus` | `manager-home`, `managed-home` |
| `session deliver <session> [--operation-id ID]` | `session deliver` | `core-launch` | `session-host-v1` | never | `CliDataSessionDeliver` | `manager-home`, `managed-home` |
| `session stop <session>` | `session stop` | `core-launch` | `session-host-v1` | never | `CliDataSessionStatus` | `manager-home`, `managed-home` |
| `session close <session> [--discard-unmerged]` | `session close` | `core-launch` | — | never | `CliDataSessionStatus` | `manager-home`, `workspace`, `managed-home` |
| `session reconcile <session>` | `session reconcile` | `core-launch` | — | never | `CliDataSessionStatus` | `manager-home`, `managed-home` |
| `session adopt <native> --harness H` | `session adopt` | `core-launch` | `session-import-v1` | never | `CliDataSessionConvert` | `manager-home`, `managed-home` |
| `session convert <session> --to H [--move]` | `session convert` | `core-launch` | `session-import-v1` | never | `CliDataSessionConvert` | `manager-home`, `managed-home` |
| `session import <bundle>` | `session import` | `core-launch` | `session-import-v1` | never | `CliDataSessionConvert` | `manager-home`, `managed-home` |
| `session events <session>` | `session events` | `core-launch` | `session-host-v1` | always | `CliDataInventory` | — |
| `skill check [<path>]` | `skill check` | `core-store` | — | always | `CliDataInspection` | — |
| `gc [--dry-run] [--prune-missing <id>]` | `gc` | `core-store` | — | `--dry-run` | `CliDataGc` | `manager-home`, `store`, `managed-home` |
| `recover [--dry-run] [--abandon <tx_id>]` | `recover` | `core-store` | — | `--dry-run` | `CliDataRecover` | `manager-home`, `workspace`, `store`, `managed-home` |
| `audit [--all]` | `audit` | `core-store` | — | always | `CliDataInspection` | — |
| `doctor [--all]` | `doctor` | `core-store` | — | always | `CliDataDoctor` | — |
| `migrate [--scope project\|profile] [--dry-run]` | `migrate v1-to-v2` | `core-store` | — | `--dry-run` | `CliDataMutation` | `manager-home`, `workspace`, `store`, `managed-home` |
| `migrate v1-to-v2 [--scope project\|profile] [--dry-run]` | `migrate v1-to-v2` | `core-store` | — | `--dry-run` | `CliDataMutation` | `manager-home`, `workspace`, `store`, `managed-home` |
| `completion <bash\|zsh\|fish\|powershell>` | `completion` | `meta` | — | always | — | — |
| `__complete [<word>...]` | `__complete` | `meta` | — | always | — | — |
| `schema` | `schema list` | `meta` | — | always | `CliDataInventory` | — |
| `schema list` | `schema list` | `meta` | — | always | `CliDataInventory` | — |
| `schema show <type>` | `schema show` | `meta` | — | always | `CliDataSchema` | — |
| `catalog add <catalog>` | `catalog add` | `core-store` | `network-gateway-v1` | never | `CliDataCatalog` | `manager-home` |
| `catalog list` | `catalog list` | `core-store` | `network-gateway-v1` | always | `CliDataCatalog` | — |
| `catalog update <catalog>` | `catalog update` | `core-store` | `network-gateway-v1` | never | `CliDataCatalog` | `manager-home` |
| `catalog install <catalog> [--gateway <G\|direct>] [--bind-gateway <slot>=<local_id>] [--confirm-gateway-digest <sha256:hex64>]` | `catalog install` | `core-store` | `network-gateway-v1` | never | `CliDataCatalog` | `manager-home`, `store`, `managed-home` |
| `catalog status <catalog>` | `catalog status` | `core-store` | `network-gateway-v1` | always | `CliDataCatalog` | — |
| `catalog remove <catalog>` | `catalog remove` | `core-store` | `network-gateway-v1` | never | `CliDataCatalog` | `manager-home` |
| `gateway add <gateway>` | `gateway add` | `core-store` | `network-gateway-v1` | never | `CliDataGateway` | `manager-home` |
| `gateway list` | `gateway list` | `core-store` | `network-gateway-v1` | always | `CliDataGateway` | — |
| `gateway status <gateway> [--session ID --launch-id ID]` | `gateway status` | `core-store` | `network-gateway-v1` | always | `CliDataGateway` | — |
| `gateway login <gateway>` | `gateway login` | `core-store` | `network-gateway-v1` | never | `CliDataGateway` | `manager-home`, `credential-store` |
| `gateway logout <gateway>` | `gateway logout` | `core-store` | `network-gateway-v1` | never | `CliDataGateway` | `manager-home`, `credential-store` |
| `gateway sync <gateway>` | `gateway sync` | `core-store` | `network-gateway-v1` | never | `CliDataGateway` | `manager-home`, `credential-store` |
| `gateway alias <gateway> <alias>` | `gateway alias` | `core-store` | `network-gateway-v1` | never | `CliDataGateway` | `manager-home` |
| `gateway remove <gateway>` | `gateway remove` | `core-store` | `network-gateway-v1` | never | `CliDataGateway` | `manager-home`, `credential-store` |
| `gateway set-secret <gateway>` | `gateway set-secret` | `core-store` | `network-gateway-v1` | never | `CliDataGateway` | `manager-home`, `credential-store` |
| `gateway start <gateway>` | `gateway start` | `core-store` | `network-gateway-v1` | never | `CliDataGateway` | `manager-home` |
| `gateway stop <gateway> [--force]` | `gateway stop` | `core-store` | `network-gateway-v1` | never | `CliDataGateway` | `manager-home` |
| `gateway usage <gateway>` | `gateway usage` | `core-store` | `network-gateway-v1` | always | `CliDataGateway` | — |
| `local-model list` | `local-model list` | `core-store` | `network-gateway-v1` | always | `CliDataLocalModel` | — |
| `local-model status <model>` | `local-model status` | `core-store` | `network-gateway-v1` | always | `CliDataLocalModel` | — |
| `local-model pull <model>` | `local-model pull` | `core-store` | `network-gateway-v1`, `model-fetcher-v1` | never | `CliDataLocalModel` | `manager-home`, `store` |
| `local-model install <model>` | `local-model install` | `core-store` | `network-gateway-v1`, `model-fetcher-v1` | never | `CliDataLocalModel` | `manager-home`, `store` |
| `local-model start <model>` | `local-model start` | `core-store` | `network-gateway-v1` | never | `CliDataLocalModel` | `manager-home` |
| `local-model stop <model> [--force]` | `local-model stop` | `core-store` | `network-gateway-v1` | never | `CliDataLocalModel` | `manager-home` |
| `local-model remove <model> [--purge-blobs]` | `local-model remove` | `core-store` | `network-gateway-v1` | never | `CliDataLocalModel` | `manager-home`, `store` |
| `local-model recommend` | `local-model recommend` | `core-store` | `network-gateway-v1` | always | `CliDataLocalModel` | — |
<!-- commands:end -->

### 3.2 Command behavior

- **`config`** — Typed `[namespace, key]` management; `effective` prints value + origin (`builtin|system|system-locked|machine|profile|project|cli`) + refused/overridden layers (`CF-3`).
- **`profile`** — Profile scope management (`curator-lock/2`, generations, including reserved `"default"` profile); `rollback` switches back to a retained prior generation; `exec` dispatches a verified profile command directly; `fork` creates a Depth-1 `HomeSlot` under `root_profile` with `slot_tag` (`SafeName`, `maxLength: 48`, or ephemeral `tmp-<12hex>`) and explicit `slot_auth_mode`; `slots` lists slot homes read-only; `prune-slots` removes unused slots while preserving all active GC reachability roots (`SPEC-03`, `SPEC-06`).
- **`project`** — Project registration (refusing reserved runtime/verb/UUID aliases), `default_*` and `gateway`/`route` binding, `rebind` on changed `KernelFileID`, `.agents/` install/update, exact-path workspace trust, and explicit project-context approval (`project-context-v1`).
- **`mcp`** — Entry-owned MCP status inspection and atomic restoration of Curator-owned entries (`mcp-v1`).
- **`trust`** — Registry trust state inspection, offline bundle import (`curator-offline-bundle/2`), and explicit System-Policy-backed re-anchoring after `TRUST_LOG_COMPROMISED`.
- **`env`** — Managed home health, explicit safe repair, standalone `env materialize --into <dir>`, explicit credential-domain migration (`D-57`), and explicit third-party hook inventory admission/re-registration (`HOOK_SETUP_FAILED`, `W-06`): `env trust-hooks` inspects `third_party_hook_paths[]` under `StrictModes` (`O_NOFOLLOW`, `nlink == 1`, owner/mode ancestry), computes the canonical `hook_inventory` pin digest (`curator-dependency-pin/2`), and requires interactive TTY `y`/`yes` OR headless `--confirm-digest <sha256:...>` (`--yes` alone MUST NOT satisfy digest-bound hook consent!) before updating `curator-home-marker/2` via `curator-journal/2`.
- **`tool`** — Tool-provisioning inventory and safe pruning (`tool-provisioning-v1`).
- **`runtime`** — Registered `runtime-provider/1` harnesses, binary custody pinning (`curator runtime pin <id>`), and qualification inspection.
- **`provider`** — Bundled & external provider inventory and `executable_sha256` custody verification.
- **`plan`** — Use the executable or preview channel defined in §4.1.
- **`exec`** — Pure verbatim executor of a verified `curator-launch-spec/2` under lease fence (`SPEC-06 CR-HOME-009`).
- **`run`** — Project-first or projectless `plan + exec` (v2 grammar ONLY — v1 `curator-run` stays a separate compatibility entry point; never writes `curator-lock/2`; `--slot <tag>` targets a Depth-1 `HomeSlot` while `profile@tag` is CLI ingress sugar ONLY parsed into `(root_profile, slot_tag)`; `--sandbox` requests orthogonal Tier 2 containment; `--operation-id` matches `^[A-Za-z0-9._-]{16,128}$` with `curator-op-id/2` derivation for non-hex IDs; `--request -` / `--request-fd N` accepts closed `curator-run-request/2` with required `issued_at_unix`/`expires_at_unix` and optional `slot`/`sandbox`); no args on live TTY opens interactive launcher (`INTERACTION_REQUIRED` headless).
- **`resume`** — Resumes durable logical session (never silently picking newest on ambiguity unless `--last` is explicitly passed!); `--to H` invokes `PROFILE-session-import-v1` (preserving source unless `--move` is passed); no args on live TTY opens session picker (`INTERACTION_REQUIRED` headless).
- **`session`** — Core-owned session catalog (never shadowed by external `curator-session`!), explicit `close` releasing managed worktrees, explicit `adopt`/`import` for native or converted sessions, and delegated `session-host/1` ops.
- **`skill`** — Authoring validator sharing the EXACT same URL/manifest/tree validator as `install` (`MF-4`, offline by default) and scanning `SKILL.md`, text files across all closed agent-visible roots from `registry/resource-kinds.json#closed_skill_package_roots` (`agents/`, `references/`, `.skill_triggers/`, `assets/`, `templates/`, `examples/`, `data/`), and `agent-skill.json#description` for invisible/spoofing Unicode characters (all pinned Unicode 15.1.0 `Default_Ignorable_Code_Point` & `Cf` ranges, Variation Selectors, Bidi overrides/isolates, zero-width/BOM, Tag characters, C0 controls except `\t`/`\n`, C1/DEL, `U+2028`/`U+2029`, `U+2800` Braille Pattern Blank, and Hangul fillers) plus XML-breakout tokens on `description`, emitting structured `SKILL_HIDDEN_UNICODE` warning findings per `SPEC-02 §3.2 CR-MNFT-004A` (`DEC-23`).
- **`gc`** — Safe store & generation garbage collection with 3-way status (`complete` 0, `complete-with-retention` 0, `incomplete` 1); never removes worktrees.
- **`recover`** — Independent transactional journal recovery across `CP-1..CP-10` (`SPEC-03 CR-LOCK-013`).
- **`audit`** — Trust, signature, capability drift, invisible-Unicode skill content audit (`SKILL_HIDDEN_UNICODE`: warning in `standard` posture; refuses `ARTIFACT_POLICY_DENIED` with `reason = "skill_hidden_unicode"` in `hardened` audit gate per `SPEC-02 §3.2`), and static/supply-chain audit across scopes.
- **`doctor`** — Comprehensive host, System Policy, store L3, home, credential readiness, shadowing, and qualification diagnostics.
- **`migrate`** — Explicit Clean-Break migration from quiescent v1 state preserving `harness_owned_paths[]` (`SPEC-06 CR-HOME-010`).
- **`completion`** — Shell tab completion generator + offline read-only `__complete` (zero writes, zero locks, zero provider spawns, zero cwd project reads; `SHOULD` finish `< 20 ms`; emits SafeName/session-id/flag candidates ONLY, never raw transcript titles).
- **`schema`** — Prints registered canonical verb list, registries, and Draft 2020-12 JSON schemas.
- **`catalog`** — Catalog (`curator-catalog/2`, `catalog.json`) registration, read-only listing/drift inspection, consumer-bound profile/gateway-slot admission, and safe updates (`network-gateway-v1`).
- **`gateway`** — Managed `network-gateway/1` (`curator-gateway-profile/2`) registration, interactive OIDC device login, secret-free vault provisioning (`set-secret` via `--secret-file`/`--secret-env NAME`/stdin ONLY — NEVER a raw secret CLI flag!), `shared_pool` lifecycle (`start`, `stop` refusing `LEASE_CONFLICT` with `reason = "gateway_pool_holders_active"` when active live holders exist unless `--force` is passed), metadata-only JSONL telemetry summary (`usage`, zero prompt/completion/header/token leakage), durable revocation-epoch logout/removal, alias binding, and drift sync (`network-gateway-v1`).
- **`local-model`** — Offline local hardware estimation, zero-trust `model-fetcher/1` weight acquisition into CAS store, `curator-local-model-profile/2` lifecycle, holder-safe `managed_shared` `stop`, and 5-root GC blob pruning (`network-gateway-v1`, `model-fetcher-v1`).

**Disjoint Grammar, Reserved Names & Pre-Side-Effect Validation Rules (`Q1`, `R5`, `G01-C07`, `CLI-2`, `CLI-6`, `H-18`, `H-21`):**
1. **Reserved Project Aliases & v1 Harness Positional Guard:** Project aliases (`project_alias` in CLI/config, distinct from Core-minted opaque `project_id = proj-<hex>`) MUST refuse any alias matching:
   - the closed reserved runtime / v1 subcommand set (**12** identifiers): `claude`, `claude-code`, `codex`, `codex-cli`, `pi`, `muse`, `opencode`, `antigravity`, `gemini`, `cursor`, `aider`, `session-manager`;
   - the closed reserved verb set (**29** identifiers): `config`, `profile`, `project`, `mcp`, `trust`, `env`, `tool`, `runtime`, `provider`, `plan`, `exec`, `run`, `resume`, `session`, `skill`, `gc`, `recover`, `audit`, `doctor`, `migrate`, `completion`, `__complete`, `schema`, `install`, `update`, `verify`, `catalog`, `gateway`, `local-model`;
   - any UUID (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, case-insensitive); or
   - the **`ses-`** / **`proj-`** reserved ID prefixes (`CLI_USAGE_ERROR`, exit `2`, `reason = "project_id_reserved"`).
   Passing a reserved runtime ID or reserved verb positionally to `curator run` (e.g. `curator run codex --profile p`) MUST refuse exit `2` (`reason = "v1_harness_positional"`) with a migration hint (`--harness codex`) and zero side effects.
2. **Syntax-Only Path vs. Alias:** A positional target on `run` / `resume` is a path **iff** it is `.` or `..`, starts with `/`, `./`, `../`, or `~/`, or contains a path separator (`/` or Windows `\` / drive prefix). Any bare word is an alias looked up ONLY in the project registry — NEVER falling back to `./<word>`.
3. **Unambiguous Resume Resolution:** Normative selectors are `--session <ses-id>`, `--native <id> --harness <h>`, and `--project <id>`. A bare operand refuses `CLI_USAGE_ERROR` (`reason = "ambiguous_session_ref"`) if it matches >1 namespace; `--project <id>` with >1 resumable session opens the TTY picker on a terminal and refuses `INTERACTION_REQUIRED` (`reason = "selection_required"`) listing candidates in headless — NEVER silently choosing the newest!
4. **One Owner Per Noun (`R5`):** Core owns EVERY `SPEC-07` noun (including `curator session`); a `curator-<noun>` binary MUST NEVER shadow a Core verb (`PROVIDER_REGISTRY_SHADOWED` reported by `doctor`).
5. **Closed Inputs, `curator-run-request/2`, Unified `operation_id` Derivation (`W-04`), Context-Bound `request_digest` (`SCH-H3`) & Pre-Side-Effect Checks (`CLI-2`, `CLI-6`, `Q1-8`):** Every verb's input set is closed (`cwd` is an input ONLY where specified). All argument, range, and incompatible-flag checks finish BEFORE any network, provider, lock, or disk call (exit `2`, zero side effects). **PQC Trust-Verifier Delegation Flag (`DEC-02`):** `--trust-verifier-bin <path>` (requiring an absolute, non-symlink path with non-writable parent ancestry and explicit `--trust-verifier-sha256 <hex64>` pin; `PROVIDER_BINARY_UNTRUSTED` otherwise) delegates `trust-verifier/1` `verify-signature` over `stdio-json` (`DEC-02`, `SPEC-05 §4.4`) and MUST NEVER override a System-Policy-pinned `trust-verifier/1` provider (`SPEC-04 CR-PLCY-003` -> `POLICY_WIDENING_FORBIDDEN`). Machine callers MAY pass `--operation-id <id>` (strict grammar **`^[A-Za-z0-9._-]{16,128}$`** (`minLength: 16`); invalid syntax refuses `CLI_USAGE_ERROR` exit `2`) and `--request -` / `--request-fd N` supplying a closed **`curator-run-request/2`** JSON object (`schemas/curator-session.schema.json#/$defs/RunRequest`, `max_bytes: 65536`; passing conflicting CLI run flags alongside `--request` or mismatched `--operation-id` vs `RunRequest.operation_id` refuses `CLI_USAGE_ERROR`!). Every `curator-run-request/2` MUST carry `issued_at_unix` and `expires_at_unix` bounded by `0 <= issued_at_unix <= expires_at_unix <= issued_at_unix + 300` (checked with `clock_skew_seconds = 0` against `now_utc` [`issued_at_unix <= now_utc <= expires_at_unix`] and `issued_at_unix > pruned_before_unix` on the run-operations ledger BEFORE ledger lookup, refusing `SESSION_OPERATION_CONFLICT` when stale/expired or `WIRE_MEMBER` on invalid TTL bounds!), and Core MUST unconditionally enforce full `RunRequest` schema validation (`GitBranchName`, `SafeName`, `UnsignedDecimal128` bounds) plus `SPEC-06 §4.3` env-allowlist, reserved-var, and secret checks on BOTH `RunRequest.env` and `RunRequest.integration_env` (`ENV_RESERVED_NAME` on any denylisted/reserved/colliding variable!). **Unified CLI-to-Hex `operation_id` Derivation (`W-04`, LOCKED):** Whenever a valid CLI `--operation-id` (`^[A-Za-z0-9._-]{16,128}$`) already matches `^[0-9a-f]{32,64}$`, Core uses it verbatim as the downstream provider/session/import `operation_id` (and `SessionRecord.host_operation_id`); otherwise, Core deterministically derives the downstream 32-lowercase-hex ID as **`hex32(SHA256("curator-op-id/2\x00" || cli_op_id_utf8))`**. **Context-Bound Canonical `request_digest` & `result_digest` Preimages (`SCH-H3`, `DEC-25`, Identical for Flag-Only `run` and `run --request -`):** For flag-only `curator run --operation-id <id>`, Core deterministically normalizes the supplied CLI inputs into the exact equivalent closed `curator-run-request/2` object (omitting unset optional fields, omitting `--refusal-fd` and `operation_id`, setting `issued_at_unix = now_utc` and `expires_at_unix = now_utc + 300`, sorting `--env NAME=VALUE` into `env` while refusing duplicate keys with `CLI_USAGE_ERROR`, and mapping `-- <args>` to `passthrough_argv` when non-empty). For BOTH flag-only `curator run` and `curator run --request -`, Core validates TTL (`0 <= issued_at_unix <= expires_at_unix <= issued_at_unix + 300` and `now_utc <= expires_at_unix`) BEFORE ledger lookup, binds the resolved execution context `(owner, workspace_file_id, resolved_cwd, policy_defaults_digest, operation_id)`, and computes:
   - `request_digest = "sha256:" || hex(SHA256("curator-run-request-digest/2\x00" || JCS({"operation_id": operation_id, "owner": owner, "policy_defaults_digest": policy_defaults_digest, "request": run_request_without_op_id_and_ttl, "resolved_cwd": resolved_cwd, "workspace_file_id": workspace_file_id})))` (strictly stripping `"operation_id"`, `"issued_at_unix"`, and `"expires_at_unix"` from the nested `"request"` object per `DEC-25` so retries at later timestamps remain idempotent while binding top-level `operation_id`, `owner`, `workspace_file_id`, `resolved_cwd`, and `policy_defaults_digest`);
   - `result_digest = "sha256:" || hex(SHA256("curator-run-result-digest/2\x00" || JCS(result_envelope)))` over the exact `curator-cli-envelope/2` object produced by the operation (recomputed directly at `SPEC-01 §5` Step 8 wire ingress as one of the **5 Step-8 recomputed digests** alongside `curator-lock/2#lock_digest`, `curator-provider-envelope/2#binding.request_digest`, `curator-import-bundle/2#events[].content_sha256`, and `curator-route-witness/2#witness_digest`, whereas `curator-launch-spec/2#plan_digest` and `curator-generation-manifest/2#generation_digest` are the **2 Step-8 format-only digests** recomputed at `exec`/generation verification per `A-W06`).
   Retry lookup persists and indexes closed **`curator-run-operation/2`** (`schemas/curator-session.schema.json#/$defs/RunOperationRecord`, carrying REQUIRED `"owner"`) strictly at **`<manager-home>/state/operations/run-<hex32(SHA256("curator-run-op/2\x00" || owner_utf8 || 0x00 || operation_id_utf8))>.json`** (first 32 lowercase ASCII hex characters per `SPEC-01 §3.4.3`, serialized under `claims.lock` at global rank 2, decoupled from per-attempt `launch_id` and isolated per `owner`!), with a monotonic NTP-safe run-operations ledger watermark `pruned_before_unix < now_utc` (failing closed `SESSION_OPERATION_CONFLICT` if `issued_at_unix <= pruned_before_unix` or `pruned_before_unix >= now_utc`). `RunOperationRecord` enforces strict state/timestamp/envelope parity: whenever `result_envelope` is present, `result_envelope` MUST pass full `curator-cli-envelope/2` semantic validation, `result_envelope.verb` MUST be in `{"run", "resume"}`, top-level `result_envelope.fencing_token` (when present) MUST match `fencing_token` (refusing `WIRE_MEMBER` on mismatch or omitted record `fencing_token`), and `result_envelope.data.operation_id` (when present) MUST match `operation_id`; `state == "completed"` requires `result_envelope` with `verdict == "admit"`, `refusal_code == null`, `exit_code == data.child_exit_code` (`0..4294967295`) when `data.classified_as == "child_exit"` else `exit_code == 0` (`DEC-22`), and matching `session_id`/`launch_id`/`fencing_token` when present in `data`; `state == "refused"` requires `result_envelope` with `verdict ∈ {"refuse", "close", "pending_close"}`, a non-null registered `refusal_code`, and `exit_code ∈ 1..6` matching that code's `cli_exit_code` in `registry/refusal-codes.json`; `state ∈ {"in_flight", "uncertain", "tombstoned"}` forbids `result_envelope` and `result_digest`; `issued_at_unix <= created_at_unix` when `issued_at_unix` is present; `issued_at_unix > pruned_before_unix` when both are present; `updated_at_unix >= created_at_unix` when `updated_at_unix` is present; and `created_at_unix >= pruned_before_unix` when `pruned_before_unix` is present. Replaying with an identical `request_digest` emits the byte-identical stored `result_envelope` (or reconciles `in_flight`/`uncertain` state via `session-host/1 status`/`reconcile` without spawning a duplicate incarnation), while a differing `request_digest` MUST refuse **`SESSION_OPERATION_CONFLICT`** (`reason = "operation_id_digest_mismatch"`).

---

## 4. Machine Envelope, Evidence Vocabulary, and Non-Interactive Contract

### 4.1 Canonical `--json` Envelope & Closed Claims Registry (`CR-CLI-002`, `decided`)
1. Every verb supporting `--json` MUST emit one valid `curator-cli-envelope/2` ([`schemas/curator-cli-envelope.schema.json`](../schemas/curator-cli-envelope.schema.json)) on stdout containing `verdict`, `exit_code`, `refusal_code`, optional `secondary_refusal_code`, `recovery_class ∈ {"none", "retry_safe", "reconcile_first"}` (matching `registry/refusal-codes.json`), `reason` (from the code's closed `reasons[]`), optional `observation ∈ {"present", "absent", "unavailable"}` (unified with `ObservationKind`), optional `pending_recovery`, optional `fencing_token` (returned ONLY to the direct caller of `run`/`exec`/`resume`/`session deliver`/`session stop`, NEVER exported to child env), `evidence_class ∈ {"observed", "declared"}`, `complete` (`true | false`), `obligations[]` (each entry carrying `kind: "durable_close"`, **`closure_scope`** matching `^(log|target|rel|act|cred):[0-9a-f]{64}$` aligned identically with `curator-provider-ops.schema.json` and `curator-state-internal.schema.json`, `refusal_code`, and `status ∈ {"committed", "pending_readonly", "pending_close", "commit_failed"}`), `warnings[]`, optional `extensions`, and `data`.

   For an admit, `data` MUST be a non-null object matching exactly the registered `cli_data_schema` definition. A refusal or closure carries null or the closed `CliRefusalData` matching the envelope. Lists use bounded arrays. For catalogs, gateways and local models, list output (also `local-model recommend`) contains only `items`. Other successes require the corresponding identifier. Never expose secrets, provider handles or unredacted secret configuration in any output.

   **Requested policy** describes the requested containment and custody floors. **Available capabilities** lists supported tiers as `containment_tiers` and `custody_tiers`. An empty list means no verified support. Neither predicts a realized guarantee. **Realized** tiers are observations tied to a launched workload by `session_id` and `launch_id`. Post-launch exec/run results report `realized_containment_tier` and `realized_custody_tier`. A prepared or start-requested lease cannot assert either.

   **Gateway status.** The unscoped view reports `gateway_id`, `running`, `available_capabilities`, and the configured or declared `custody_tier`. Even a running gateway does not establish workload containment. A workload view requires both IDs and `containment_status`. A live `realized` observation requires `running: true` and `realized_containment_tier`. For `unavailable`, omit both realized tiers. An idle gateway has zero holders.

   **Plan output.** On success, ordinary `plan` writes exactly one compact secret-free `curator-launch-spec/2` to stdout without a trailing newline. Diagnostics go to stderr. `plan --json` writes only the preview envelope to stdout. Never mix the channels. `CliDataPlan` carries `launch_id`, `generation_digest`, `lock_digest`, `requested_policy` (`requested_containment_tier`, `requested_custody_tier`), `available_capabilities` and optionally `pending_gateway_confirmation_digest`. Compute `plan_digest` as `sha256:` followed by lowercase hex of `SHA256("curator-launch-digest/2\x00" || JCS(LaunchSpec without top-level plan_digest))` over that same planning operation. Two separate calls may choose different launch IDs or timestamps. A preview carries no realized tiers, consumes no lease and cannot be supplied to `exec --plan-fd`. The executor revalidates everything under SPEC-06 §5.

2. **Bounded Enumeration Completeness (`XP-8`):** Every bounded listing or scan MUST report `"complete": true | false` (naming `truncation_bound` when `false`). A policy/audit gate MUST NEVER treat `complete == false` with zero findings as `admit` (an incomplete scan is `Unavailable`, never `Absent`!).
3. **Test-Mode Tagging (`X14`):** A `test-mode` binary (accepting `--test-system-config`) MUST set `"test_mode": true` in EVERY `curator-cli-envelope/2`.
4. **Closed Security Claims Registry (`D-22`, `D-56`, `D-67`):** Guarantees and mechanisms are reported separately; a claim token MAY ONLY be emitted by the owning rule that verified it:

| Claim Phrase | Permitted ONLY When | Mandatory Honest Label Otherwise |
| --- | --- | --- |
| `"os-contained"` / `"sandboxed"` | Mandatory OS containment control probed AND applied (`build-*-v1`, `script-worker-v1`, or `sandbox-runtime-v1` realized `containment_tier >= tier2_os_sandbox`) | `"containment unavailable"` / report actual `containment_tier` and omit claim |
| `"hardware/app-bound custody"` | Realized `custody_tier >= tier2_app_bound_keychain` verified by OS codesign/UID/MSIX checks (`PROFILE-custody-signer-v1`) | Report actual `custody_tier` (`tier0_ephemeral_memory`, `tier1_same_uid_scripting`, or `tier1_5_vault_proxy_no_export`) |
| `"credential stores not shared"` | Managed home bound to separate `native_per_home` or broker domain | NEVER print `"isolated from other homes"` for same-user separation (`D-56`) |
| `"verified consumed by harness"` | Exact harness build has valid `curator-qualification-record/2` (`root_context_canary_passed=true`) | `"materialized by Curator"` (`SPEC-02 CR-MNFT-006`) |
| `"project context strictly additive"` | Qualified strict `PROFILE-project-context-v1` mode | `"project sources not isolated"` (`D-67`) |
| `"turn completed"` | `session-host/1` advertises frozen `turn-observation/1` capability | `"submitted"` only (`SPEC-05 CR-PROV-008`) |

### 4.2 Non-Interactive Contract & Strict TTY Confirmations (`CR-CLI-003`, `decided`)
1. **Closed Headless Predicate (`D-32`):** A run is `headless` iff ANY of the following holds:
   - `--non-interactive` is passed, OR
   - stdin, stdout, or stderr is NOT attached to a controlling terminal, OR
   - any environment variable in the closed CI marker set `{CI, GITHUB_ACTIONS, GITLAB_CI, BUILDKITE, JENKINS_URL}` is set to a non-empty value (other variables MUST NOT flip the predicate!).
2. **Strict Confirmation Prompt (`CLI-1`) & Busy Home TTY vs. Non-TTY Slot Flow:** Confirmation prompts are displayed ONLY when NOT headless (live controlling TTY). Piped `y` on stdin MUST refuse (`INTERACTION_REQUIRED`, zero side effects) unless `--yes` (or `--confirm-digest <digest>` for system/MCP/`auth_delta` deltas) is explicitly passed. On a TTY, ONLY exact `y` or `yes` (case-insensitive) confirms; `yep`, empty Enter, EOF, or any other input aborts with zero side effects. When `curator run` encounters an active exclusive lease on the target managed home (`LEASE_CONFLICT`, `reason = "home_busy"`):
   - On a **live controlling TTY** (not headless), Core MAY offer an explicit interactive confirmation prompt (`y`/`yes`) to fork a named or ephemeral (`tmp-<12hex>`) Depth-1 `HomeSlot` under the same `root_profile` IF AND ONLY IF effective `environments.allow_slot_cloning == true` (refusing `LEASE_CONFLICT` with `reason = "home_busy"` if declined or if `environments.allow_slot_cloning == false`);
   - In **non-TTY / headless** invocations, Core MUST **fail closed** (`LEASE_CONFLICT`, `reason = "home_busy"`, exit `4`, zero writes) unless an explicit `--slot <tag>` (or `profile@tag` CLI ingress sugar) or pre-forked slot was provided on the command line (NEVER silently cloning a slot in headless mode!).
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
The authoritative [command registry](../registry/commands.json) gives each verb an `always`, `never` or `flag_controlled` read-only mode. For `flag_controlled`, any registered read-only flag selects the read-only contract, including `gc --dry-run` and `recover --dry-run`. The entire process tree MUST perform zero writes and acquire zero locks or leases inside protected roots (workspace, real HOME, manager home and store). Do not even open a lock file. Report closures as `pending_close` with `pending_readonly` and active journals as pending recovery.

A helper may use only a fresh owner-private scratch directory strictly below the OS `TMPDIR`, physically disjoint from protected roots. Confine helper HOME, configuration, caches and temporaries there, scrub inherited overrides and clean up on every exit. Check both observable operations (including transient creates, renames, lock and lease attempts) and final filesystem state. A reverted write or leaked scratch fails conformance.

---

## 6. Test-Mode & Deterministic Differential Injection Contract (`CR-CLI-007`, `decided`)

To enable byte-identical multi-implementation live differential and cross-over crash-recovery testing (`tools/differential_gate.py`, `D2-B10`, `DEC-20`), implementations MAY ship a dedicated `test-mode` build (compiled behind an explicit build tag/feature flag, or an unshipped separate test entrypoint — **production binaries and shipped entrypoints MUST reject `--test-mode` and every `--test-*` flag and MUST ignore every `CURATOR_FIXED_*` variable!**):

1. **Explicit Opt-In Flag & Stderr Banner:** Test-mode hooks activate **ONLY** when `--test-mode` is passed explicitly on the command line (causing the binary to emit `[CURATOR TEST-MODE ACTIVE]` on stderr and set `"test_mode": true` in EVERY `curator-cli-envelope/2` output).
2. **Deterministic Clock (`now_utc`) & Per-Verb ID Derivation Order (`M-1r`, `D7-9`):**
   - `CURATOR_FIXED_UNIX=<uint53>` pins `now_utc` globally for BOTH persisted timestamps (`created_at_unix`, `updated_at_unix`, `published_at_unix`, `observed_at_unix`, `issued_at_unix`) AND time-sensitive cryptographic/freshness/expiry/grace-window comparisons.
   - `CURATOR_FIXED_UUID_SEED=<32-hex>` is the **sole canonical test-mode seed variable** (alternate/legacy seed variable names MUST be ignored) pinning deterministic ID, `import_id`, and capability-token generation:
     - The `k`-th generated ID (`k = 0, 1, 2, ...` per process) MUST equal the first 32 lowercase ASCII hex characters of `hex(SHA256("curator-test-id/2\x00" || seed_hex_lower || 0x00 || u64be(k)))` (prefixed `proj-` or `ses-` where typed; bare 32-hex for `launch_id`, `operation_id`, `lease_id`, `tx_id`, and `import_id`; in non-test-mode production runs, `import_id` is freshly minted from 16..32 CSPRNG bytes as lowercase hex `^[0-9a-f]{32,64}$`), minted in this exact per-verb order so all conforming implementations produce byte-identical IDs:
       - `project init` / `project add`: `k=0` -> `project_id` (`proj-...`), `k=1` -> `tx_id`;
       - `project update` / `profile update` / `install` / `gc` / `config set`: `tx_id`s minted in exact journal creation order (`k=0, 1, ...`);
       - `plan`: `k=0` -> `launch_id`, `k=1` -> `session_id` (`ses-...`, when `session_mode == "new"`);
       - `run` / `exec`: `launch_id` (if newly planned), `session_id` (if `new`), `operation_id` (if not caller-supplied), `lease_id`, then `tx_id`s in exact journal creation order;
       - `resume`: `launch_id`, `operation_id` (if not caller-supplied), `lease_id`, then `tx_id`s in exact journal creation order; when `--to <harness>` invokes cross-harness session conversion, mints `operation_id` (if not caller-supplied), `import_id` (`D7-9`), `target_session_id` (`ses-...`), `launch_id` (for `official_harness_import` or subsequent resume launch), `lease_id`, then `tx_id`s in exact journal creation order (`M-1r`);
       - `session import` / `session convert` / `session adopt`: `operation_id` (if not caller-supplied), `import_id` (`D7-9`), `target_session_id` (`ses-...`), then `tx_id`s in exact journal creation order.
     - Right after `lease_id` is minted (during `run` / `exec` / `resume` when creating `sessions/<id>.caps.json`), Core deterministically derives each 64-hex capability token via **`hex(SHA256("curator-test-cap/2\x00" || seed_utf8 || "\x00" || label || "\x00" || seq_dec))`** (where `seed_utf8` is the lowercase 32-hex `CURATOR_FIXED_UUID_SEED`, `label ∈ {"read", "control", "broker"}`, and `seq_dec` is the unpadded ASCII base-10 counter `"0"`, `"1"`, `"2"`, ... per process) in exact order: `read_capability_token` (`label = "read"`, `seq_dec = "0"`), `control_capability_token` (`label = "control"`, `seq_dec = "1"`), and — when `credential-broker/1` is active for the launch — `broker_capability_token` (`label = "broker"`, `seq_dec = "2"`), advancing `seq_dec` sequentially for any subsequent launches in the same process.
3. **Privileged Policy Injection Guard (`X14`):** `--test-system-config <path>` (requires `--test-mode`) supplies an unprivileged test System Policy file ONLY if no real privileged System Policy exists at the compile-time path (otherwise refuses `CONFIG_SYSTEM_UNTRUSTED`).
4. **Crash-Point Injection Hook (`ST-C1`):** `--test-crash-at <CP-n>[:<step_index>]` (requires `--test-mode`; `CP-1..CP-10`, optional 0-based `step_index` defaulting to `0`) — and additionally **`worktree_create:pre_rekey`** (after `git worktree add`/`lock` and `created_by_core: true` journal flush, before `rekey_parent_leaf`) and **`worktree_create:post_rekey`** (after `rekey_parent_leaf` updates `claims.json` to `file_id`, before `worktree_create` journal `committed`) — MUST flush the preceding durable checkpoint and immediately terminate via `_exit(99)` (skipping normal cleanup/atexit handlers!) at the exact crash boundary defined in `SPEC-03 CR-LOCK-013` so a sibling implementation can execute cross-over crash recovery.
5. **Differential Comparison Field Mask, Multi-Scenario `differential_digest_sha256` (`W-01`), Verb `data` Schemas & Token-Free Test Doubles:** Differential comparison across hosts (defined normatively in [`conformance/differential-scenarios.json`](../conformance/differential-scenarios.json) and executed by `tools/differential_gate.py`) normalizes strictly the closed host-dependent field mask: (a) `KernelFileID.{volume_id,file_id,boot_id,volume_uuid}` -> `"<MASKED>"` (preserving `platform` and `volume_uuid` presence), (b) `KernelProcessIdentity.{boot_id,pid,start_time,uid,pid_namespace_id}` -> `"<MASKED>"` (preserving `pid_namespace_id` presence), (c) `state/claims.json` `file_id:<platform>:<MASKED>:<MASKED>` and `parent_leaf:<platform>:<MASKED>:<MASKED>:<leaf_hex>` keys (preserving `platform`, `leaf_hex`, and exact array order — unsorted `claims.json` MUST fail!), (d) host-specific absolute root prefixes (`<MANAGER_HOME>`, `<PROJECT_ROOT>`, `<WORKTREE_ROOT>`) matched strictly on `/` path-segment boundaries (never rewriting sibling prefixes like `/home2`), (e) when comparing runs executed on differing temporary root directories, derived root-path-dependent hashes `locks/scope-project-<ROOT_HASH32_<i>>.lock` / `projects/<project_id>/roots/<ROOT_HASH32_<i>>/{ownership,project-context}.json` (using per-scenario indexed first-appearance no-collision `<ROOT_HASH32_<i>>` placeholders) AND **`LaunchSpec.plan_digest` -> `"<MASKED_PLAN_DIGEST>"` ONLY** on `curator-launch-spec/2` objects AFTER independently verifying `plan_digest` self-consistency (NEVER recursively masking arbitrary `plan_digest` fields in other records!), (f) `test_mode` -> `"<MASKED>"`, and (g) free-text human-diagnostic strings `warnings[].message`, `remedy`, and `doctor` `data.checks[].detail` -> `"<MASKED_FREE_TEXT>"` (preserving `warnings[].code`, `checks[].name`, and `checks[].status`) — requiring **exact byte equality** on every other field in state files and `curator-cli-envelope/2`. Any non-JSON regular file (e.g., `.agents/.gitattributes`, `.agents/.gitignore`, raw/binary files) MUST be encoded as `{"byte_length": <uint53>, "encoding": "raw_sha256", "sha256": "<64-lowercase-hex>"}`. For live qualification, compare every applicable variant’s observed contract and masked snapshot in signed pair order under GOVERNANCE §4.2 and CONFORMANCE §4. Diagnostic base-only comparison cannot establish release coverage. Per-verb `curator-cli-envelope/2#data` payloads in all 18 differential scenarios (`diff-01..diff-18`) MUST validate against the 19 closed Draft 2020-12 `CliData*` schemas (and `CliRefusalData` / `null` on non-`admit`) bound directly via `allOf` in [`schemas/curator-cli-envelope.schema.json`](../schemas/curator-cli-envelope.schema.json). Suites use two deterministic bundled/harnessed test doubles speaking verbatim `SPEC-05` envelopes: **`curator-fake-harness/1`** (`runtime-provider/1` emitting fixed projections, qualification-bound launch specs, and deterministic exit codes) and **`curator-fake-host/1`** (`session-host/1` exercising WAL `operation_id` replay, `host_admin_token`, `fencing_token`, `fd-4` refusal framing, and lost-spawn-ack reconciliation without real LLM tokens).

---

## 7. Conformance Mapping

- **Schema:** [`schemas/curator-cli-envelope.schema.json`](../schemas/curator-cli-envelope.schema.json).
- **Vectors:** `vectors/cli-and-exit-contracts.json`.
