# GUIDE-05: Team Git Catalogs & Replayable Locks

> **Status:** Informative (non-normative) for **Curator `2.0.0-draft.14`**. Normative requirements live in [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md), [`PROFILE-network-gateway-v1`](../profiles/PROFILE-network-gateway-v1.md), [`schemas/curator-catalog.schema.json`](../schemas/curator-catalog.schema.json), [`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json), and [`registry/commands.json`](../registry/commands.json).

Engineering teams rarely maintain skills, role profiles, overlays, gateway templates, and local model definitions one Git URL at a time. Curator's **unified Git catalog** (`catalog.json`, `curator-catalog/2`) lets platform teams publish a single curated index while preserving strict supply-chain isolation: catalogs never supply executable paths or arbitrary CLI flags, updates never silently escalate privileges, and `curator-lock/2` replays deterministically even after upstream Git tags are deleted.

---

## 1. Anatomy of a Unified Git Catalog (`catalog.json`)

A catalog is an ordinary Git repository with a closed `curator-catalog/2` JSON file named `catalog.json` at its root ([`schemas/curator-catalog.schema.json`](../schemas/curator-catalog.schema.json)). One catalog can index five resource families:

- **`skills`:** Reusable skill repositories and subdirectories.
- **`profiles`:** Named role profiles with optional `recommended_overlays`, `gateway_slot`, `gateway_mode` (`none | optional | required`), and non-privilege `recommended_launch_params` (`model`, `effort`, `safe_launch_env` — never `permissions`, `allow_destructive_bypass`, or `args`).
- **`overlays`:** Reusable instruction layers with optional `default_weight` (`0..1000`).
- **`gateway_templates`:** Narrow, non-privileged endpoint templates (display name, `upstream_base_url`, `issuer`, `client_id`, `auth_header`, `provider_prefixes`, and optional `connect_broker_url` + host rules).
- **`models`:** Hardware-aware local model artifacts with exact per-file byte sizes, SHA-256 digests, fetcher sources, and closed typed `launch_presets`.

```json
{
  "type": "curator-catalog/2",
  "schema_version": 2,
  "catalog_id": "platform-team",
  "gateway_templates": {
    "corp-llm": {
      "display_name": "Platform LLM Gateway",
      "upstream_base_url": "https://gateway.example.com",
      "issuer": "https://idp.example.com",
      "client_id": "curator-cli",
      "auth_header": "X-Platform-Token",
      "provider_prefixes": {
        "anthropic": "/v1/anthropic",
        "openai": "/v1/openai"
      }
    }
  },
  "profiles": {
    "backend-reviewer": {
      "display_name": "Backend Code Reviewer",
      "source": "https://git.example.com/platform/profiles.git",
      "dir": "profiles/backend-reviewer",
      "recommended_overlays": ["platform-team/security-baseline"],
      "gateway_slot": "corp-llm",
      "gateway_mode": "required",
      "recommended_launch_params": {
        "model": "claude-sonnet-4-6",
        "effort": "high"
      }
    }
  },
  "overlays": {
    "security-baseline": {
      "display_name": "Security Review Baseline",
      "source": "https://git.example.com/platform/overlays.git",
      "dir": "overlays/security-baseline",
      "default_weight": 20
    }
  },
  "skills": {
    "sql-audit": {
      "display_name": "SQL Migration Auditor",
      "source": "https://git.example.com/platform/skills.git",
      "dir": "skills/sql-audit"
    }
  },
  "models": {
    "coder-32b": {
      "display_name": "Coder 32B Local",
      "family": "qwen2.5-coder",
      "dialects": ["openai_chat", "openai_responses"],
      "supported_engines": ["llama.cpp", "mlx-lm"],
      "artifacts": {
        "q4-k-m": {
          "format": "gguf",
          "min_hardware": { "accelerator": ["metal", "cuda"], "memory_gb": 24 },
          "recommended_hardware": { "memory_gb": 32 },
          "files": [
            {
              "rel_path": "coder-32b-q4_k_m.gguf",
              "bytes": 19842105344,
              "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }
          ],
          "sources": [
            {
              "fetcher": "https",
              "url": "https://models.example.com/coder-32b/coder-32b-q4_k_m.gguf"
            }
          ],
          "launch_presets": {
            "balanced": {
              "min_memory_gb": 24,
              "ctx_size": 32768,
              "gpu_layers": 99,
              "flash_attn": "on",
              "cache_type_k": "q8_0",
              "cache_type_v": "q8_0",
              "parallel": 2,
              "temperature_milli": 200
            }
          }
        }
      }
    }
  }
}
```

### Strict Non-Executable Boundary (`CATALOG_EXECUTABLE_FORBIDDEN`)

Catalogs are strictly index metadata — they are never trusted with host execution or TLS trust roots (`PROFILE-network-gateway-v1 PR-NGTW-004`). Any catalog, Git profile, or overlay that includes any of the following refuses immediately with **`CATALOG_EXECUTABLE_FORBIDDEN`** (exit `3`):
- An `executable` path, `extra_args[]`, or shell command string inside `models.*.artifacts.*.launch_presets.*`;
- Privileged gateway fields (`ca_bundle_path`, `upstream_proxy`, `aliases[]`, `keychain_namespace`, or DLP/redaction switches) inside `gateway_templates.*`.

Catalog repositories are fetched over Curator's unified hardened Git transport (`SPEC-02 CR-MNFT-009`): `--no-replace-objects`, hooks and checkout filters neutralized via `GIT_CONFIG_COUNT`, direct Git object-DB reads (never `git archive` or working-tree checkout), ASCII/Punycode A-label host validation, dial-time RFC 6890 SSRF checks, and optional PQC `signed-git-registry` commit/tag verification.

---

## 2. Onboarding & Managing a Team Catalog

Catalog CLI verbs are registered under the `network-gateway-v1` module in [`registry/commands.json`](../registry/commands.json) (if that module is disabled, every `catalog` verb fails closed with `MODULE_UNSUPPORTED` and zero disk writes):

```bash
# 1. Register a team catalog (stored at <manager-home>/catalogs/<id>/catalog.json under locks/catalogs/<id>.lock)
curator catalog add platform-team

# 2. List registered catalogs (read-only)
curator catalog list --json

# 3. Inspect catalog entries, gateway slot bindings, and drift (read-only)
curator catalog status platform-team --json

# 4. Install catalog items, explicitly binding a gateway slot or confirming a narrow template digest
curator catalog install platform-team --bind-gateway corp-llm=my-corp-gateway

# 5. Fetch catalog updates without silently mutating admitted gateways or permissions
curator catalog update platform-team

# 6. Deregister a catalog when retired
curator catalog remove platform-team
```

Every mutating catalog command acquires Tier-3 `locks/catalogs/<id>.lock` in global lock order (`SPEC-03 CR-LOCK-008`) and commits atomically via `curator-journal/2`.

---

## 3. Explicit `<catalog>/<item>` Qualification & Dependency-Confusion Defense

Implicit global search paths across multiple repositories invite dependency confusion: a malicious or accidental name collision in one catalog can hijack a profile or overlay expected from another. Curator prevents this at three layers:

1. **Explicit `<catalog>/<item>` references:** Catalog cross-references such as `profiles.<name>.recommended_overlays[]` strictly require the qualified syntax `<catalog_id>/<overlay_name>` (`^[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,63}$`, e.g., `"platform-team/security-baseline"`). Unqualified bare names are rejected at schema validation (`WIRE_MEMBER`).
2. **Named sources & 5-part `ResourceID`:** Inside `Skillfile.json`, every entry binds an explicit `source` alias declared in `sources{}` (never an ambient search list). Every resolved resource carries a canonical 5-part identity:
   ```text
   ResourceID = (scope, kind, source_id, dir, name)
   ```
   `dir` is an immutable part of identity: moving a skill from `skills/a` to `skills/b` within the same repository and commit produces a distinct `ResourceID`, classifies as `moved`, and re-fires every confirmation gate (`SPEC-02 CR-MNFT-002`).
3. **Strict internal name cross-check & no sibling borrowing:** Whenever `agent-skill.json` exists at `(source_id, dir)`, its internal `name` must equal the requested `name` (`MANIFEST_INVALID` on mismatch). Manifestless mode (`SKILL.md` without `agent-skill.json`) activates **only** when `lstat("agent-skill.json")` returns `ENOENT`; symlinks, unreadable manifests, or malformed JSON always fail closed rather than falling back or borrowing a parent directory's manifest.

---

## 4. Fail-Closed Name, Command & Ownership Conflicts

When teams combine multiple catalogs, profiles, and project skills, Curator refuses every ambiguity before touching disk:

- **Dependency resolution conflicts (`SCOPE_RESOLUTION_CONFLICT`, exit `3`):** Curator runs a deterministic greedy fixed-point resolver with zero backtracking (`SPEC-02 CR-MNFT-008`). Conflicts report exact machine-readable reasons in fixed precedence: `source_or_dir_mismatch` -> `conflicting_exact_constraints` -> `ambiguous_version_tag` -> `no_matching_version` -> `backtracking_required` -> `dependency_cycle`.
- **Protected & duplicate command collisions (`PROTECTED_CMD_COLLISION`, exit `3`):** Exported commands across `builds[]`, `scripts[]`, and `tools[]` are normalized ASCII case-insensitively across all OSes (plus Windows executable suffix stripping against `data/protected-commands.json`). Any collision with the baseline protected inventory (both locked and current), a reserved prefix (`git-*`, `ssh-*`, `curator-*`, `docker-*`, `kubectl-*`, `gh-*`, `cargo-*`, `swift-*`, `python3.*`, `pip3.*`), or another skill/tool export fails closed.
- **Unified ownership protection (`OWNERSHIP_CONFLICT`, exit `3`):** Every Core-managed path is tracked outside `.agents/` in `<manager-home>` via `curator-ownership/2` (`whole_file`, `seed_once`, `entry_owned`, `tree_copy`). Foreign sibling files, duplicate keys in co-owned JSON/TOML files, or pre-existing foreign entries at the same `entry_path[]` refuse `OWNERSHIP_CONFLICT` even when their contents match byte-for-byte.
- **Fresh Clone Adoption guards:** On a fresh Git checkout containing `.agents/curator-lock.json`, mutating `project install` adopts the checkout only after confirming workspace trust, lock/manifest parity, exact 24-byte `.agents/.gitattributes` (`curator-lock.json -text\n`), a strict `/bin/` ignore line in `.agents/.gitignore`, zero files under `.agents/bin/`, and exact `tree_digest` matches on any present `.agents/skills/*`.

---

## 5. Digest-Pinned Updates Without Silent Escalation

A remote `curator catalog update` or `curator project update` can propose new skills, profiles, MCP servers, auth adapters, or gateway templates, but it can **never** silently escalate privileges or re-route traffic.

### Live-System-First Gateway Slot Resolution

When a catalog profile declares `gateway_slot` (`PROFILE-network-gateway-v1 PR-NGTW-004`), Core evaluates bindings in exact order:

1. **Live System Policy Ceiling (always first):** Checks `network.gateway`, `network.allowed_gateway_origins[]`, and `catalog.allow_gateway_templates`. If System Policy locks a gateway that does not match `gateway_slot` (by `gateway_id` or System-owned `gateway_policies.<id>.aliases`), Core refuses **`POLICY_WIDENING_FORBIDDEN`** (`reason: "gateway_slot_incompatible"`) immediately — even if an older consumer receipt exists.
2. **Prior Consumer-Bound Admission:** Reuses an already-admitted `(catalog_id, profile_name, gateway_slot) -> gateway_id` mapping only after re-validating it against live System Policy. A remote `catalog update` never silently replaces an admitted gateway or widens `gateway_mode`.
3. **Operator-Explicit Binding:** Applies `--bind-gateway <slot>=<local_id>` or a confirmed `curator gateway alias`.
4. **Digest-Bound Template Admission:** Permitted only when `catalog.allow_gateway_templates` is `true` (default `false` in `hardened` -> `POLICY_WIDENING_FORBIDDEN`, `catalog_gateway_templates_disabled`), no System lock conflicts, and all template origins pass `network.allowed_gateway_origins[]`. Core computes:
   ```text
   template_digest = "sha256:" || hex(SHA256("curator-gateway-template/2\x00" || JCS(template)))
   ```
   and requires interactive TTY `y`/`yes` or headless `--confirm-gateway-digest <template_digest>` (`INTERACTION_REQUIRED` otherwise) before persisting the gateway and consumer binding atomically.
5. **Unresolved Required Slot:** Fails closed with **`NETWORK_ROUTE_UNAVAILABLE`** (`reason: "gateway_slot_unbound"`).

### Parallel Consent Gates on MCP & Tool Auth

- **MCP deltas (`mcp-v1`):** Any added, removed, or modified MCP server recomputes the sorted `cumulative_approval_digest` (`curator-mcp-approval/2`) and requires subject-scoped `mcp_delta` consent in `curator-workspace-trust/2`.
- **Tool-auth adapter deltas (`service-broker-v1`):** Any added or modified `dependencies.auth` adapter binds `{"adapter_digest", "service_id", "skill_id"}` into `curator-consent-target/2` (`scope_kind: "auth_delta"`) and requires explicit operator consent (`INTERACTION_REQUIRED`, `auth_delta_confirmation_required`).

---

## 6. `curator-lock/2` Replay vs. Explicit Tag Resolution

Both `project` (`.agents/curator-lock.json`) and `profile` (`<manager-home>/scopes/profiles/<name>/curator-lock.json`) write the exact same `curator-lock/2` schema ([`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json)) serialized as **Canonical Pretty JCS** (sorted ASCII keys, 2-space indent, LF endings, single trailing LF, zero BOM, zero machine-local `project_id`):

```json
{
  "entries": [
    {
      "manifest_mode": "manifest",
      "mode": "full",
      "requested": {
        "range": "^1.0.0"
      },
      "requirers": [],
      "resource_id": {
        "dir": "skills/sql-audit",
        "kind": "skill",
        "name": "sql-audit",
        "scope": "project",
        "source_id": "git:https://git.example.com/platform/skills.git"
      },
      "source_pin": {
        "commit_locator": "0123456789abcdef0123456789abcdef01234567",
        "endpoint": "https://git.example.com/platform/skills.git",
        "tag": "v1.4.2"
      },
      "tree_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
      "version": "1.4.2"
    }
  ],
  "lock_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
  "protected_commands_pin": {
    "digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
    "version": "2.0.0"
  },
  "scope": "project",
  "spec_version": "2.0.0-draft.14",
  "type": "curator-lock/2"
}
```

### Locked Replay vs. Explicit Update

| Operation | Writes Lock? | Upstream Tag Behavior | Integrity Anchor |
| --- | --- | --- | --- |
| **Locked install** (`curator install`, `curator profile install`) | **Never.** Missing or corrupt lock refuses `LOCK_INTEGRITY_FAILED` (`lock_missing_or_corrupt`). | **Bypasses tag resolution.** Fetches strictly by `source_pin.commit_locator` if absent from store. **Succeeds even if the upstream Git tag was deleted**, as long as the commit is reachable and matches `tree_digest`. | Verifies `curator-dir-tree-sha256/2` (or `sha512`) against `tree_digest` (`CRYPTO_DIGEST_MISMATCH` on any tampering). |
| **Explicit update** (`curator project update`, `curator profile update`) | **Yes**, inside `curator-journal/2` after all audit/trust gates pass. | Requests only the exact tag ref (never falls back to a same-named branch). If an existing tag pin now peels to a different commit OID, refuses **`TRANSPORT_TAG_BINDING_FAILED`** in every posture. | Rejects ambiguous `vX.Y.Z` vs. `X.Y.Z` tag pairs pointing to different commits (`ambiguous_version_tag`), verifies signatures/trust tickets, then updates `lock_digest`. |

> **Development Substitutions (`Skillfile.dev.json`).** Project checkouts can use an uncommitted `Skillfile.dev.json` with `--dev` to substitute local paths during development. Substituted locks record both `declared_source` and effective `source_pin`, and are **unconditionally refused in `hardened` posture** (`SCOPE_SOURCE_INVALID`) so local overrides never slip into production locks.
