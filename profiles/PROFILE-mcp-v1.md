# PROFILE-mcp-v1: Unified Profile & Project MCP Server Provisioning and Ownership

- **Version:** `2.0.0-draft.14`
- **Status:** `decided`
- **Module ID:** `mcp-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Related specifications:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`PROFILE-sandbox-runtime-v1`](PROFILE-sandbox-runtime-v1.md), [`PROFILE-service-broker-v1`](PROFILE-service-broker-v1.md)
- **Legacy P1 Closure:** Closes `G07-C05` (undefined project MCP owned-entry lifecycle: drift/removal/restore) and `G07-C13` (undefined canonical `project_id` and MCP carrier location).

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies unified, digest-bound MCP server governance across both profile scope (`requires.mcp`) and project scope (`Skillfile.json` `mcp[]`), eliminating the v1 split between profile and project MCP lifecycles.

- `PR-MCPV-001` (`decided`) **Fail-Closed Module & Safe Absence:** If `mcp-v1` is disabled, any manifest declaring `mcp[]` MUST refuse `MODULE_UNSUPPORTED`, AND Core MUST instruct `runtime-provider/1` to suppress/neutralize ambient workspace `.mcp.json` files (verifying `curator-qualification-record/2#mcp_suppression_qualified == true` in `hardened`, refusing `QUALIFICATION_REQUIRED` with `reason: "mcp_suppression_unqualified"` otherwise) so disabling `mcp-v1` NEVER silently activates unapproved project MCP servers (`CONFORMANCE.md §1.1`).
- **Explicit Non-Goals:** Inline arbitrary command/shell MCP servers in project `Skillfile.json` are UNCONDITIONALLY FORBIDDEN (`OWNERSHIP_CONFLICT`, `reason: "inline_project_mcp_forbidden"`). The legacy `runners-evaluators` ad-hoc execution model is removed permanently.

---

## 2. Honest Threat Model

- **Silent Capability Escalation via Project Repos:** Untrusted Git repositories routinely ship `.mcp.json` or `Skillfile.json` entries spawning arbitrary executables or exfiltrating workspace contents to remote MCP endpoints. Curator enforces:
  1. Closed server kinds (`package` pinned in verified store/catalog OR HTTPS `endpoint` allowlisted by policy — zero inline shell commands or `npx` execution in project scope);
  2. Exact subject-scoped digest-bound cumulative exposure consent (`subject_kind: "project" | "profile"`, `scope_kind: "mcp_delta"`, `cumulative_approval_digest`) that MUST be re-approved on ANY delta (`SPEC-04` `CR-PLCY-009`) and is NEVER inherited across `worktree_derived` trust (`CR-PLCY-008`);
  3. Strict entry-level ownership (`curator-ownership/2`, `write_class: "entry_owned"`, typed `entry_path[]`) inside co-owned runtime MCP config files so Curator never overwrites foreign user MCP entries and immediately detects out-of-band drift.

---

## 3. Canonical Data Model & Schema References

- **Unified Lock Integration (`S-02`, `D2-B03`):** MCP server pins live directly inside `curator-lock/2` (`entries[].mcp_pin` in [`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json) — zero separate MCP lockfile!), binding `server_kind: "package" | "endpoint"`, `auth_mode`, `exposure_class`, `carrier_rel_path`, `definition_digest`, and `cumulative_approval_digest` (`endpoint` MCP entries omit `tree_digest`). Machine-local `project_id` MUST NOT appear inside Git-committed `.agents/curator-lock.json`; it lives strictly in machine-local `config.json` and `state/consumers.json`.
- **Unified Ownership Record:** `curator-ownership/2` ([`schemas/curator-ownership.schema.json`](../schemas/curator-ownership.schema.json), `write_class: "entry_owned"`, `entry_path[]` array) stored strictly outside the edited target config file.

---

## 4. Canonical `project_id`, Carrier Location & Owned-Entry Lifecycle

- `PR-MCPV-002` (`decided`) **Canonical Machine-Local `project_id` & Carrier Location (`G07-C13`, `D2-B03`):**
  1. Each registered project checkout binds a stable machine-local opaque `project_id` (`proj-<32-hex>`, minted once at `curator project init`/`add` via `curator-project-id/2` in `SPEC-01 §3.4.3`, and mapped to `KernelFileID` in `curator-config-machine/2` & `curator-consumer-registry/2` — NEVER written into portable `.agents/curator-lock.json` — so moving/rebinding a checkout never forks MCP ownership state and Git locks remain byte-identical across machines).
  2. Machine-private per-root project ownership & projection state lives at `<manager-home>/projects/<project_id>/roots/<root_hash32>/ownership.json` (where `<root_hash32>` is the exact 32-hex `curator-scope-lock/2` hash of that checkout/worktree's canonical root, guarded 1-to-1 by `<manager-home>/locks/scope-project-<root_hash32>.lock` — NEVER inside portable `.agents/` or user-editable repo `.mcp.json`!), and `mcp_pin` records `carrier_rel_path` explicitly.
- `PR-MCPV-003` (`decided`) **Closed Server Kinds & No Inline Project Servers:**
  1. Every MCP declaration MUST specify `server_kind` in `{"package", "endpoint"}` (zero inline `command`/`args` or `npx`).
  2. `package` servers (`McpDecl.server.kind == "package"`) MUST declare a mandatory `runtime_pin ∈ {"uv_wheel", "binary"}` and a strict pinned `package_ref` matching `^(@[a-z0-9._-]+/)?[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}(==|@)[A-Za-z0-9._+-]{1,128}$` (forbidding URL/VCS schemes `://`, `file:`, `git+`, `http:`, `https:`, `ssh:`, `ftp:`, `@http`, `@file`, `@git+`, whitespace, shell metacharacters, `..` traversal, and ephemeral package runners `npx`, `pnpx`, `bunx`, `uvx` case-insensitively across `curator-skillfile/2`, `curator-context-manifest/2`, `curator-lock/2`, `v1_translate`, and `mcp_gate`; `EB-H7`), resolving exclusively from pinned store/catalog packages verified under `SPEC-03`/`PROFILE-tool-provisioning-v1`.
  3. `endpoint` servers (`McpDecl.server.endpoint` and `mcp_pin.endpoint_url`, required iff `server_kind == "endpoint"`) MUST use `https://` (including bare origin `https://host[:port]`) with valid RFC 1123 ASCII/A-label hostnames (strictly forbidding `_` underscores in hostnames, trailing `.` on host, and embedded userinfo per `SPEC-02` `CR-MNFT-009`), MUST reject `\`, `?`, `#`, `%` (percent-encoding), control/space/DEL/C1/`Cf`/unassigned characters, and empty/`.`/`..` path segments (`WIRE_MEMBER`; in `mcp_gate`, printable RFC 3986 sub-delimiter path characters such as `!` are permitted while `%` is refused, whereas wire schemas `curator-lock.schema.json#endpoint_url` and `curator-skillfile.schema.json` restrict paths to `[A-Za-z0-9._~/-]*`), MUST enforce the full closed RFC 6890 global-unicast-only SSRF guard (`TRANSPORT_ENDPOINT_DENIED`, `reason: "ssrf_blocked"` on loopback, link-local, RFC 1918, `localhost`, or non-global IP literals), MUST satisfy `allowed_endpoints`, and MUST authenticate strictly via `auth.mode ∈ {"none", "broker_ref", "browser_sso_mediated"}` (requiring `credential_ref_id` iff `auth.mode == "broker_ref"` and forbidding it otherwise) — raw tokens are NEVER written into projected MCP configs (`SECRET_CARRIER_FORBIDDEN`).
  4. Any project declaration supplying an inline command/args server (`inline_project_server: true`, `server.kind == "inline"`, or `"command"` key on entry/server) MUST refuse **`OWNERSHIP_CONFLICT`** (`reason: "inline_project_mcp_forbidden"`). Every MCP server `name` in a scope manifest, lockfile, `mcp_gate` entry list, or approval set MUST satisfy `SafeName` (lowercase ASCII, forbidding Windows reserved device stems such as `con`/`nul`) and MUST be unique case-insensitively (invalid `SafeName` or duplicate MCP server names refuse `WIRE_MEMBER`). Each `server` object MUST enforce closed per-kind key sets (`{"kind", "endpoint"}` for `kind == "endpoint"`; `{"kind", "package_ref", "runtime_pin"}` for `kind == "package"` — stray keys such as `endpoint` on `kind == "package"` refuse `WIRE_MEMBER`).
- `PR-MCPV-004` (`decided`) **Subject-Scoped Digest-Bound Cumulative Consent (`W7`):** Before projecting any MCP entry, Core verifies all MCP server names in `mcp_entries[]` are unique (refusing `WIRE_MEMBER` on duplicate names), sorts `mcp_entries[]` strictly in ascending UTF-8 byte order of each entry's canonical server `name`, computes `cumulative_approval_digest = "sha256:" || hex(SHA256("curator-mcp-approval/2\x00" || JCS(sorted_by_name(mcp_entries[]))))` (`SPEC-01 §3.4.3`), and wraps it in the canonical **`curator-consent-target/2`** preimage for `scope_kind = "mcp_delta"`: `target_digest = "sha256:" || hex(SHA256("curator-consent-target/2\x00mcp_delta\x00" || JCS({"mcp_approval_digest": cumulative_approval_digest, "scope": scope})))` (`SPEC-01 §3.4.3`). If the operator has not explicitly consented to `(subject_kind: "project" | "profile", subject_id: project_id | profile_name, scope_kind: "mcp_delta", target_digest)` in `curator-workspace-trust/2`, Core refuses `INTERACTION_REQUIRED` (or `OWNERSHIP_CONFLICT`, `reason: "approval_digest_mismatch"` on digest tamper).
- `PR-MCPV-005` (`decided`) **Complete Owned-Entry Lifecycle: Create, Drift, Remove & Restore (`G07-C05`):**
  1. **Create/Update:** Core checks `curator-ownership/2` (`write_class: "entry_owned"`, `entry_path[]`) before editing co-owned runtime config files (e.g. `.mcp.json`, `settings.json`). If `entry_path[]` already exists and is NOT recorded as Curator-owned (or if the target file has duplicate keys), Core refuses **`OWNERSHIP_CONFLICT`** (`reason: "entry_ownership_conflict"` / `"duplicate_key_in_coowned_file"`) even when bytes are identical (`SPEC-03` `CR-LOCK-003`).
  2. **Drift Detection (Fail-Closed):** Before update, launch, or removal, Core hashes the live projected entry at `entry_path[]` and compares the non-empty `observed_entry_digest` against the non-empty `recorded_entry_digest` (`curator-ownership/2#last_written_digest`). Any mismatch OR omitted/missing digest transitions the observed state to `drifted` and refuses **`OWNERSHIP_CONFLICT`** (`reason: "owned_entry_drifted"`) without overwriting user edits (NEVER admitting omitted digests!).
  3. **Removal:** Removing an MCP server from `Skillfile.json` deletes ONLY Curator-owned entries whose live digest matches `last_written_digest`, removes their ownership record atomically, and leaves all foreign entries untouched.
  4. **Explicit Restore:** Only explicit `curator mcp restore --force` (with operator confirmation or `--yes`) re-projects a `drifted` entry from the locked `definition_digest` and refreshes `curator-ownership/2` atomically via `curator-journal/2`.
- `PR-MCPV-006` (`decided`) **Tier 2 Sandbox Compatibility: Mode C `curator-mcp-exec` Refusal & Out-of-Sandbox `curator-mcp-bridge`:**
  1. **Mode C `curator-mcp-exec` Refusal in Tier 2 `hardened`:** Legacy Mode C `curator-mcp-exec` (which injects scoped upstream secrets into an MCP child process environment via `credential-broker/1` launch-time leases) MUST refuse **`AUTH_SCOPED_ENV_REFUSED`** (`reason: "mode_c_refused_in_tier2_hardened"`, exit `3`) inside Tier 2 `hardened` posture unless an explicit per-server waiver is active.
  2. **Unconditional Incompatibility with `sandboxed_bypass`:** Even with an explicit per-server waiver in `standard` posture, Mode C `curator-mcp-exec` places real upstream secrets inside the sandbox boundary and is therefore **unconditionally incompatible** with `permissions.level == "sandboxed_bypass"`, refusing **`SANDBOX_REQUIRED_FOR_BYPASS`** (`reason: "real_secret_in_sandbox"`, exit `3`). Across forbidden credential modes, evaluation executes strictly in the deterministic `SPEC-06` order: `SLOT_AUTH_MODE_UNSUPPORTED` -> `AUTH_SCOPED_ENV_REFUSED` -> `SANDBOX_REQUIRED_FOR_BYPASS` (`real_secret_in_sandbox`).
  3. **Out-of-Sandbox `curator-mcp-bridge` Hosting (`service-broker/1`):** Tier 2 sandboxed MCP deployments MUST host **`curator-mcp-bridge`** out-of-sandbox on **`service-broker/1`** (`mcp_bridge` / `tool_auth_gateway` Rung 2 `dummy_carrier` with dedicated per-`(session, service)` listener per `PROFILE-service-broker-v1`), keeping all real MCP credentials strictly outside Tier 2.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `mcp-v1` disabled.
2. `QUALIFICATION_REQUIRED` — harness lacks `mcp_suppression_qualified` when safe absence is required in `hardened`.
3. `WIRE_MEMBER` / `MANIFEST_INVALID` — exact split: **`WIRE_MEMBER`** on wire schema/structural validation failures (`curator-lock/2` `mcp_pin`, `curator-skillfile/2` / `curator-context-manifest/2` `McpDecl`, `curator-ownership/2`), invalid `SafeName` or case-fold-duplicate MCP server names, missing/non-object `server` (when no inline `command` key is present), unknown `server.kind` outside `{"endpoint", "package", "inline"}` (taking strict precedence over inline `command`!), stray keys outside the closed per-kind sets (endpoint has only `kind, endpoint`, package only `kind, package_ref, runtime_pin`, inline only `kind, command?, args?` with a nonempty command string and a string array when present). Inspect every entry before any ownership refusal. Report structural errors (e.g., `kind: "package"` carrying `endpoint`), or non-`https://` MCP endpoints; **`MANIFEST_INVALID`** on invalid/unpinned/URL-scheme `package_ref` or missing/invalid `runtime_pin` on `package` servers during `v1_translate` and `mcp_gate` evaluation.
4. `TRANSPORT_ENDPOINT_DENIED` — MCP `endpoint` / `endpoint_url` blocked by SSRF, private/loopback IP, or host allowlist policy (`PR-MCPV-003`).
5. `OWNERSHIP_CONFLICT` (`inline_project_mcp_forbidden`) — inline project MCP server attempted (`inline_project_server: true`, `server.kind == "inline"`, or inline `command` key at entry level after Steps 3–4. A command inside an endpoint or package is a Step 3 structural defect).
6. `SECRET_CARRIER_FORBIDDEN` — raw credential in MCP declaration or projected file.
7. `AUTH_SCOPED_ENV_REFUSED` (`mode_c_refused_in_tier2_hardened`) — Mode C `curator-mcp-exec` attempted in Tier 2 `hardened` without per-server waiver (evaluated after `SLOT_AUTH_MODE_UNSUPPORTED` and before `SANDBOX_REQUIRED_FOR_BYPASS`).
8. `SANDBOX_REQUIRED_FOR_BYPASS` (`real_secret_in_sandbox`) — waived Mode C `curator-mcp-exec` combined with `sandboxed_bypass`.
9. `TRUST_BIND_REQUIRED` / `INTERACTION_REQUIRED` — missing workspace trust or unapproved subject-scoped `cumulative_approval_digest`.
10. `OWNERSHIP_CONFLICT` (`entry_ownership_conflict` / `duplicate_key_in_coowned_file` / `owned_entry_drifted` / `approval_digest_mismatch`) — foreign same-name MCP entry, unpreservable syntax, or out-of-band edit (`G07-C05`).

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-store` and `core-launch`.
- **Legacy P1 Vector Coverage:**
  - `G07-C05`: `mcp-owned-entry-drift-refuses-g07-c05`, `mcp-owned-entry-clean-removal-admits-g07-c05`, and `mcp-owned-entry-explicit-restore-admits-g07-c05` in `vectors/security-conformance.json`.
  - `G07-C13`: `mcp-canonical-project-id-and-carrier-valid-g07-c13` and `mcp-refuse-inline-project-server-g07-c13` in `vectors/security-conformance.json`.
  - Tier 2 Mode C / `curator-mcp-bridge` alignment: `d13-mcp-*` in `vectors/security-conformance.json`.
