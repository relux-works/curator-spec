# GUIDE-01: Clean-Break Migration from Curator v1 to Curator v2

> **Status:** Informative (non-normative). Normative requirements live in [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), and [`SPEC-07`](../spec/SPEC-07-cli-contract.md).

---

## 1. Clean-Break On-Disk Detection (`LEGACY_STATE_MIGRATION_REQUIRED`)

Curator v2 Core NEVER silently mutates or dual-reads legacy Curator v1 on-disk state (`schema_version` markers v1–v6, legacy `Skillfile.lock.json`, `Skillfile.mcp-lock.json`, `.curator-managed.json`, `.curator-shim.json`, `.curator-home`, legacy `config.json`, or legacy managed homes). Whenever v2 detects v1 state, it fails closed with `LEGACY_STATE_MIGRATION_REQUIRED` (exit `5`) and directs the operator to:

```text
curator migrate v1-to-v2 [--dry-run] [--scope project|profile]
```

Migration runs inside a `curator-journal/2` transaction:
1. Snapshots v1 state into `<manager-home>/backups/v1-<timestamp>/`.
2. Rewrites locks (`Skillfile.lock.json`, `Skillfile.mcp-lock.json`, `profiles/<name>/lock.json`) to `curator-lock/2` (migrating legacy global state and `profiles/current` into the reserved `"default"` profile, adding explicit `dir` in every `ResourceID`, algorithm-tagged `sha256:`/`sha512:` `curator-dir-tree-*/2` digests, unified `mcp_pin`, and `protected_commands_pin`).
3. Replaces legacy install markers (v1–v6, `.curator-managed.json`, `.curator-shim.json`, `environments/<profile>/commands`, `hook-approvals.tsv`) and co-owned entries with unified `curator-ownership/2` and immutable `generations/<alg>/<hex>/bin/`.
4. Rewrites managed home markers (`.curator-home`) into unified `curator-home-marker/2` with explicit `provisioning_origin`, flags any managed home carrying path-bound OS keychain credentials (e.g., macOS Claude Code Keychain entries keyed by `sha256(config_dir)[0:8]`) in `--dry-run` with in-place adoption or explicit re-login guidance (`H-03`), inventories legacy `catalog.toml` / `consumers.json` / `contexts/` / `sources/` / `source-bindings/` / `tools/` / `network-qualified.toml`, refuses `LEASE_CONFLICT` (`reason: "v1_session_live"`) if a live v1 launcher session holds the target checkout, and strips migrated v1 workspace hook duplicates so hooks never fire twice (`doctor` flags residual duplicate hooks, `H-01`/`H-02`).
5. Refuses with `MANIFEST_INVALID` (`reason: "v1_translation_lossy"`) or `MODULE_UNSUPPORTED` (`reason: "v1_enforced_policy_unsupported"`) rather than silently dropping any v1 security restriction.

### Verb Migration Shortcuts (`H-06`, `A-08`)

- Legacy `curator env resolve` -> `curator plan` + `curator exec --plan-fd` (for launching) or `curator env materialize --into <dir>` (for exporting standalone runtime trees).
- Legacy `curator global upgrade` -> `curator profile update --profile default`.

---

## 2. CLI Grammar & Exit Code Migration (v1 -> v2)

### Project-First CLI Grammar vs. Legacy `curator-run`

- Legacy v1 positional `curator run codex` or `curator run claude-code` is NOT accepted on `curator` v2 (refuses `CLI_USAGE_ERROR`, exit `2`, with a direct hint).
- In v2, the first positional argument to `curator run` is ALWAYS the **project alias or explicit path**:
  ```text
  curator run my-project --profile relux --harness claude-code
  curator run ./local-repo --worktree --branch feat/auth
  curator resume my-project
  ```
- Existing scripts relying on legacy v1 `curator run <harness>` positional syntax can invoke the separate legacy entry point `curator-run` during the transition period.

### Exit Code Mapping Table

| Legacy v1 Exit Code | Meaning in v1 | Curator v2 Exit Code | Meaning in v2 (`registry/refusal-codes.json`) |
| --- | --- | --- | --- |
| `0` | Success | `0` | Success (`admit`) |
| `1` | Generic error / policy error / runtime failure | `1` | Runtime, network, or I/O error (`TRANSPORT_UNAVAILABLE`, `PROVIDER_PROTOCOL_ERROR`) |
| `2` | CLI flag/usage error (incl. v1 `curator-run` extended syntax errors) | `2` | CLI syntax/usage error (`CLI_USAGE_ERROR`) |
| `1` / `10` / `16` (`curator-run`) | Policy, secret-carrier, schema, or trust refusal | `3` | Policy, trust, crypto, or schema refusal / durable `close` |
| `1` / `11` | Lock busy | `4` | Lock, lease, or workspace contention (`LOCK_TIMEOUT`, `LEASE_CONFLICT`) |
| `1` / `12` | Drift / repair needed | `5` | Drift, stale state, legacy v1 state, or repair required (`HOME_REPAIR_REQUIRED`, `LEGACY_STATE_MIGRATION_REQUIRED`) |
| `6` (`curator-run` host/cap error) | v1 `curator-run` host capability/protocol error (reassigned in v2!) | `3` / `1` (`6` = `OUTCOME_UNKNOWN`) | In v2, exit `6` is strictly `OUTCOME_UNKNOWN` / `SESSION_LIVENESS_UNKNOWN` (NEVER launch a replacement!); host capability -> exit `3`, protocol -> exit `1` (`H-07`) |
| Child `N` | Child exit (collided with v1 exits) | `N` (or `128 + sig`) | Direct child exit verbatim; Curator refusals distinguished by CLI envelope or `fd-4` record (`H1`/`H2`) |

---

## 3. Released Legacy Shell Helper Digests (`env.sh` / `env.ps1`)

When migrating legacy v1 managed homes that previously wrote shell hooks (`env.sh` / `env.ps1`), `curator migrate v1-to-v2` verifies whether an on-disk helper file matches a known released v1 template digest before replacing it with v2 immutable `protected_tool_dir` generation pointers. Any unrecognized or operator-customized helper file is preserved and flagged as `OWNERSHIP_CONFLICT` rather than overwritten.

| Legacy Artifact | Format | Handling During `migrate v1-to-v2` |
| --- | --- | --- |
| `env.sh` (known v1 template digest) | POSIX sh | Archived to `backups/v1-*/` and replaced by immutable generation `protected_tool_dir` |
| `env.ps1` (known v1 template digest) | PowerShell | Archived to `backups/v1-*/` and replaced by immutable generation `protected_tool_dir` |
| `env.sh` / `env.ps1` (modified by operator) | Custom | Preserved untouched; migration reports `OWNERSHIP_CONFLICT` until operator reconciles |

---

## 3.1 Legacy Curator v1 On-Disk Artifact Migration (`H1`, `DEC-29`)

When migrating an existing Curator v1 installation to Curator v2, `curator migrate v1-to-v2` recognizes and maps every legacy Curator v1 artifact deterministically inside a `curator-journal/2` transaction:

| Legacy Curator v1 Artifact | Location | Handling During `migrate v1-to-v2` |
| --- | --- | --- |
| `Skillfile.lock.json` & v1 install markers (`schema_version` 1–6, pretty-printed JSON + trailing LF) | `<project>/.agents/` or `<v1-home>/global/` | Detected before Step 5 JCS validation (`LEGACY_STATE_MIGRATION_REQUIRED` exit `5` on ordinary v2 verbs); translated into canonical JCS `curator-lock/2` and `curator-ownership/2` (`whole_file` + `entry_owned`) and archived to `backups/v1-*/` |
| `.curator-managed.json`, `.curator-shim.json` & `~/.curator/` v1 home | Machine home | Migrated into v2's distinct default `<manager-home>` (`~/.curator-v2` / `FOLDERID_LocalAppData\Curator\v2`) mapping legacy global installs into the reserved `"default"` profile (`scopes/profiles/default/`) |
| `global/bin/*` & `environments/<profile>/commands/*` command shims | `<v1-home>/global/bin/` | Audited against `data/protected-commands.json` and replaced by immutable generation `protected_tool_dir` entries (`generations/<alg>/<hex>/bin/`) |
| `curator shell-init` fragments | Shell RC files (`~/.zshrc`, `~/.bashrc`, PowerShell profile) | Recognized by released template LF/CRLF digest; replaced cleanly with v2 no-source activation (or preserved with warning if customized by operator) |
| `.gitignore` / `.git/info/exclude` & MCP entry markers | Project / runtime configs | Carried over as typed `curator-ownership/2` `entry_owned` records (`entry_path[]` + `syntax: "line_block" \| "json"`) preserving foreign user lines/entries byte-for-byte |

---

## 4. Adopting Existing Unmanaged Native Sessions

Curator v2 NEVER silently imports unmanaged harness sessions during `run` or `resume`. To bring an existing unmanaged native session into a v2 managed home, enable `session-import-v1` and run:

```text
curator session adopt --project <alias> --profile <name> --harness <runtime> --native-session <id>
```
