# GUIDE-01: Clean-Break Migration from Curator v1 to Curator v2

> **Status:** Informative (non-normative). Normative requirements live in [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), and [`SPEC-07`](../spec/SPEC-07-cli-contract.md).

---

## 1. Clean-Break On-Disk Detection (`LEGACY_STATE_MIGRATION_REQUIRED`)

Curator v2 Core NEVER silently mutates or dual-reads legacy Curator v1 on-disk state (`schema_version` markers v1–v6, legacy `skills.lock.json`, legacy `config.json`, or legacy managed homes). Whenever v2 detects v1 state, it fails closed with `LEGACY_STATE_MIGRATION_REQUIRED` (exit `5`) and directs the operator to:

```text
curator migrate v1-to-v2 [--dry-run] [--scope project|global|profile]
```

Migration runs inside a `curator-journal/2` transaction:
1. Snapshots v1 state into `<manager-home>/backups/v1-<timestamp>/`.
2. Rewrites locks to `curator-lock/2` (adding explicit `dir` in every `ResourceID`, algorithm-tagged `sha256:`/`sha512:` `curator-dir-tree-*/2` digests, and `protected_commands_pin`).
3. Replaces legacy install markers (v1–v6) with `curator-install-marker/2` and initializes `curator-entry-ownership/2` for co-owned files.
4. Rewrites managed home markers into unified `curator-home-marker/2` with explicit `provisioning_origin`.
5. Refuses with `MANIFEST_INVALID` (`reason: "v1_translation_lossy"`) or `MODULE_UNSUPPORTED` (`reason: "v1_enforced_policy_unsupported"`) rather than silently dropping any v1 security restriction.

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
| `2` | CLI flag/usage error | `2` | CLI syntax/usage error (`CLI_USAGE_ERROR`) |
| `1` / `10` | Policy / schema / trust refusal | `3` | Policy, trust, crypto, or schema refusal / durable `close` |
| `1` / `11` | Lock busy | `4` | Lock, lease, or workspace contention (`LOCK_TIMEOUT`, `LEASE_CONFLICT`, `WORKSPACE_HELD`) |
| `1` / `12` | Drift / repair needed | `5` | Drift, stale state, legacy v1 state, or repair required (`HOME_STALE_REPAIR_REQUIRED`, `LEGACY_STATE_MIGRATION_REQUIRED`) |
| *(unclassified)* | Ambiguous failure | `6` | Outcome unknown (`OUTCOME_UNKNOWN`, `SESSION_LIVENESS_UNKNOWN`) |
| Child `N` | Child exit (collided with v1 exits) | `N` (or `128 + sig`) | Direct child exit verbatim; Curator refusals distinguished by CLI envelope or `fd-4` record (`H1`/`H2`) |

---

## 3. Released Legacy Shell Helper Digests (`env.sh` / `env.ps1`)

When migrating legacy v1 managed homes that previously wrote shell hooks (`env.sh` / `env.ps1`), `curator migrate v1-to-v2` verifies whether an on-disk helper file matches a known released v1 template digest before replacing it with v2 immutable `protected_tool_dir` generation pointers. Any unrecognized or operator-customized helper file is preserved and flagged as `ENTRY_OWNERSHIP_CONFLICT` rather than overwritten.

| Legacy Artifact | Format | Handling During `migrate v1-to-v2` |
| --- | --- | --- |
| `env.sh` (known v1 template digest) | POSIX sh | Archived to `backups/v1-*/` and replaced by immutable generation `protected_tool_dir` |
| `env.ps1` (known v1 template digest) | PowerShell | Archived to `backups/v1-*/` and replaced by immutable generation `protected_tool_dir` |
| `env.sh` / `env.ps1` (modified by operator) | Custom | Preserved untouched; migration reports `ENTRY_OWNERSHIP_CONFLICT` until operator reconciles |

---

## 4. Adopting Existing Unmanaged Native Sessions

Curator v2 NEVER silently imports unmanaged harness sessions during `run` or `resume`. To bring an existing unmanaged native session into a v2 managed home, enable `session-import-v1` and run:

```text
curator session adopt --project <alias> --profile <name> --harness <runtime> --native-session <id>
```
