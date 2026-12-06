# PROFILE-mcp-v1: Unified Profile & Project MCP Server Provisioning and Ownership

- **Status:** `decided`
- **Module ID:** `mcp-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md)
- **Legacy P1 Closure:** Closes `G07-C05` (undefined project MCP owned-entry lifecycle: drift/removal/restore) and `G07-C13` (undefined canonical `project_id` and MCP carrier location).

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies unified, digest-bound MCP server governance across both profile scope (`requires.mcp`) and project scope (`Skillfile.json` `mcp[]`), eliminating the v1 split between profile and project MCP lifecycles.

- `PR-MCPV-001` (`decided`) **Fail-Closed Module & Safe Absence:** If `mcp-v1` is disabled, any manifest declaring `mcp[]` MUST refuse `MODULE_UNSUPPORTED`, AND Core MUST instruct `runtime-provider/1` to suppress/neutralize ambient workspace `.mcp.json` files so disabling `mcp-v1` NEVER silently activates unapproved project MCP servers (`CONFORMANCE.md §1.1`).
- **Explicit Non-Goals:** Inline arbitrary command/shell MCP servers in project `Skillfile.json` are UNCONDITIONALLY FORBIDDEN (`MCP_OWNERSHIP_DRIFT`, `reason: "inline_project_server_forbidden"`). The legacy `runners-evaluators` ad-hoc execution model is removed permanently.

---

## 2. Honest Threat Model

- **Silent Capability Escalation via Project Repos:** Untrusted Git repositories routinely ship `.mcp.json` or `Skillfile.json` entries spawning arbitrary executables or exfiltrating workspace contents to remote MCP endpoints. Curator enforces:
  1. Closed server kinds (`package` pinned in verified store/catalog OR HTTPS `endpoint` allowlisted by policy — zero inline shell commands in project scope);
  2. Exact digest-bound cumulative exposure consent (`cumulative_approval_digest`) that MUST be re-approved on ANY delta (`SPEC-04` `CR-PLCY-009`) and is NEVER inherited across `worktree_derived` trust (`CR-PLCY-008`);
  3. Strict entry-level ownership (`curator-entry-ownership/2`) inside co-owned runtime MCP config files so Curator never overwrites foreign user MCP entries and immediately detects out-of-band drift.

---

## 3. Canonical Data Model & Schema References

- **Unified MCP Lock:** `curator-mcp-lock/2` in [`schemas/curator-mcp.schema.json`](../schemas/curator-mcp.schema.json), carrying `scope` (`profile | project`), canonical `project_id`, explicit `carrier_rel_path`, `entries[]` (`server_kind: "package" | "endpoint"`), `owned_projections[]`, and `cumulative_approval_digest`.
- **Entry Ownership Table:** `curator-entry-ownership/2` (`schemas/curator-entry-ownership.schema.json`) stored strictly outside the edited target config file.

---

## 4. Canonical `project_id`, Carrier Location & Owned-Entry Lifecycle

- `PR-MCPV-002` (`decided`) **Canonical `project_id` & Carrier Location (`G07-C13`):**
  1. Every project-scope MCP lock MUST compute its canonical `project_id` deterministically as:
     ```text
     project_id = "proj-" + hex(SHA-256("curator-project-id/2\x00" || canonical_root_path_utf8 || "\x00" || volume_id || ":" || file_id))
     ```
     binding both canonical workspace path and `KernelFileID` (`volume_id`, `file_id`).
  2. The project MCP lock carrier lives strictly at the Core-owned relative path `.curator/mcp-lock.json` inside `<manager-home>/projects/<project_id>/` (machine-private, NEVER inside user-editable repo `.mcp.json`!), and `curator-mcp-lock/2` records `carrier_rel_path` explicitly.
- `PR-MCPV-003` (`decided`) **Closed Server Kinds & No Inline Project Servers:**
  1. Every `entries[]` item MUST declare `server_kind` in `{"package", "endpoint"}`.
  2. `package` servers resolve exclusively from pinned store/catalog packages verified under `SPEC-03`/`PROFILE-tool-provisioning-v1`.
  3. `endpoint` servers MUST use `https://` with zero embedded userinfo (`SPEC-02` `CR-MNFT-009`), satisfy `allowed_endpoints`, and authenticate strictly via `none`, `broker_ref` (`credential-broker/1`), or `browser_sso_mediated` — raw tokens are NEVER written into projected MCP configs (`SECRET_CARRIER_FORBIDDEN`).
  4. Any project declaration supplying an inline command/args server MUST refuse `MCP_OWNERSHIP_DRIFT` (`reason: "inline_project_server_forbidden"`).
- `PR-MCPV-004` (`decided`) **Digest-Bound Cumulative Consent:** Before projecting any MCP entry, Core computes `cumulative_approval_digest = sha256(JCS(sorted(entries[])))`. If the operator has not explicitly consented to this exact digest for this `(project_id | profile_name)` in `curator-workspace-trust/2` (`scope_kind: "mcp_delta"`), Core refuses `INTERACTION_REQUIRED` (or `MCP_OWNERSHIP_DRIFT`, `reason: "approval_digest_mismatch"` on digest tamper).
- `PR-MCPV-005` (`decided`) **Complete Owned-Entry Lifecycle: Create, Drift, Remove & Restore (`G07-C05`):**
  1. **Create/Update:** Core checks `curator-entry-ownership/2` before editing co-owned runtime config files (e.g. `.mcp.json`, `settings.json`). If `entry_key` already exists and is NOT in `owned_projections[]`, Core refuses `ENTRY_OWNERSHIP_CONFLICT` even when bytes are identical (`SPEC-03` `CR-LOCK-003`).
  2. **Drift Detection:** Before update, launch, or removal, Core hashes the live projected `entry_key` value and compares it against `owned_projections[].entry_digest`. Any mismatch transitions the observed state to `drifted` and refuses `MCP_OWNERSHIP_DRIFT` (`reason: "owned_mcp_entry_drifted"`) without overwriting user edits.
  3. **Removal:** Removing an MCP server from `Skillfile.json` deletes ONLY Curator-owned keys whose live digest matches `entry_digest`, transitions `owned_projections[].state` to `removed`, and leaves all foreign entries untouched.
  4. **Explicit Restore:** Only explicit `curator mcp restore --force` (with operator confirmation or `--yes`) re-projects a `drifted` entry from the locked `definition_digest` and refreshes `entry_digest` atomically via `curator-journal/2`.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `mcp-v1` disabled.
2. `WIRE_MEMBER` / `MANIFEST_INVALID` — schema failure on `curator-mcp-lock/2`.
3. `MCP_OWNERSHIP_DRIFT` (`inline_project_server_forbidden`) — inline project MCP server attempted.
4. `SECRET_CARRIER_FORBIDDEN` — raw credential in MCP declaration or projected file.
5. `TRUST_BIND_REQUIRED` / `INTERACTION_REQUIRED` — missing workspace trust or unapproved `cumulative_approval_digest`.
6. `ENTRY_OWNERSHIP_CONFLICT` — foreign same-name MCP entry or unpreservable config syntax.
7. `MCP_OWNERSHIP_DRIFT` (`owned_mcp_entry_drifted` / `approval_digest_mismatch`) — out-of-band edit to Curator-owned MCP entry (`G07-C05`).

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-manager`.
- **Legacy P1 Vector Coverage:**
  - `G07-C05`: `mcp-owned-entry-drift-refuses-g07-c05`, `mcp-owned-entry-clean-removal-admits-g07-c05`, and `mcp-owned-entry-explicit-restore-admits-g07-c05` in `vectors/security-conformance.json`.
  - `G07-C13`: `mcp-canonical-project-id-and-carrier-valid-g07-c13` and `mcp-refuse-inline-project-server-g07-c13` in `vectors/security-conformance.json`.
