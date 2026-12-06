# PROFILE-session-import-v1: Cross-Harness Session Conversion & Explicit Native Adoption

- **Status:** `decided`
- **Module ID:** `session-import-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies safe cross-harness session conversion (`curator session convert` / `resume --into-harness`) and explicit unmanaged native session adoption (`curator session adopt`) using the optional 7th provider role `session-converter/1` (`SPEC-05` `CR-PROV-010`).

- `PR-SIMP-001` (`decided`) **Fail-Closed Module Gate:** If `session-import-v1` is disabled, `session convert`, `session adopt`, `curator-import-bundle/2`, and `curator-import-receipt/2` MUST refuse `MODULE_UNSUPPORTED`.
- **Explicit Non-Goals:** `session-converter/1` NEVER migrates system prompts, hooks, permissions, MCP server configs, credentials, or trust grants across harnesses. `curator run` and `curator resume` NEVER auto-adopt unmanaged native sessions silently.

---

## 2. Honest Threat Model

- **Direct Home Tampering & Prompt-Injection Smuggling:** Giving an external converter plugin read/write access to source and target harness homes allows credential theft, corruption of SQLite/JSONL harness stores, or smuggling privileged `role: "system"` instructions into the target session.
- **Unanimous Three-Stage Write Boundary:** Curator enforces strict privilege separation:
  1. **Stage 1 (Core Capture):** Core captures ONLY the source transcript into an ephemeral `0700` read-only staging input directory (after confirming the source session is stopped/detached or snapshotted cleanly). The converter NEVER sees the source managed home or credentials.
  2. **Stage 2 (Offline Staging-Only Transform):** `session-converter/1` transforms the staged transcript offline (`env_clear()`, zero network, zero target-home access) into a closed `curator-import-bundle/2` (roles strictly `user | assistant | tool_call | tool_result`) plus optional create-only seed artifacts inside a `0700` staging sink.
  3. **Stage 3 (Core Publication & Receipt):** Core validates `curator-import-bundle/2` against [`schemas/curator-session-import.schema.json`](../schemas/curator-session-import.schema.json), acquires the target home exclusive lease, publishes via either **create-only seed** (`O_CREAT|O_EXCL`, refusing `IMPORT_TARGET_COLLISION` if target exists) OR qualified `runtime-provider/1 plan-import` (**`official_harness_import`**, required for SQLite-backed runtimes), and writes `curator-import-receipt/2` + the new `curator-session-record/2` itself!

---

## 3. Canonical Data Model & Schema References

- **Neutral Bundle:** `curator-import-bundle/2` in [`schemas/curator-session-import.schema.json`](../schemas/curator-session-import.schema.json) (`#/$defs/NeutralImportBundle`), restricting `events[].role` strictly to `["user", "assistant", "tool_call", "tool_result"]` and declaring `fidelity_class` (`text_only | tool_faithful`) and `dropped_state_classes[]`.
- **Core-Authored Receipt:** `curator-import-receipt/2` (`#/$defs/ImportReceipt`) pinning `operation_id`, `source_session_id`, `target_session_id`, `source_build_digest`, `target_build_digest`, `converter_sha256`, `bundle_digest`, `target_home_id`, `target_lock_digest`, `target_native_session_id`, `publication_mode`, and `state` (`pending_import | published | uncertain | aborted`).

---

## 4. Deterministic Conversion, Policy & Adopt Rules

- `PR-SIMP-002` (`decided`) **Monotone Cross-Vendor Egress Policy (`session_import.cross_vendor`):** Controlled strictly by `session_import.cross_vendor` in [`registry/knobs.json`](../registry/knobs.json) with ascending strictness `allow < confirm < deny`:
  - `standard` default: **`allow`** (operator can convert freely across harnesses/local models);
  - `hardened` default: **`confirm`** (prompts interactive operator or requires explicit confirmation flag — NOT hardcoded `deny`);
  - System Policy MAY lock `deny`, which unconditionally refuses `SESSION_IMPORT_EGRESS_DENIED` (`reason: "cross_vendor_denied_by_policy"`). Lower layers or CLI flags attempting to widen a locked setting refuse `POLICY_WIDENING_FORBIDDEN`.
- `PR-SIMP-003` (`decided`) **Strict Converter Boundary & Role Closure:**
  1. Any `curator-import-bundle/2` containing `role: "system"` or unknown fields refuses `WIRE_MEMBER`.
  2. Any converter attempting direct reads from source home or writes to target `harness_owned_paths[]` refuses `PROVIDER_PROTOCOL_ERROR`.
  3. Core NEVER trusts a converter-authored receipt; Core computes `bundle_digest`, verifies target read-back, and writes `curator-import-receipt/2` atomically via `curator-journal/2`.
- `PR-SIMP-004` (`decided`) **Create-Only Seed vs. Official Harness Import:**
  1. If the target runtime build advertises `official_import` (`capabilities.json`), Core MUST prefer `publication_mode: "official_harness_import"` via `runtime-provider/1 plan-import`.
  2. If using `create_only_seed`, Core MUST create target seed files strictly with `O_CREAT | O_EXCL` (`IMPORT_TARGET_COLLISION` if any target path already exists).
  3. If `session convert --move` is specified, Core transitions the source `curator-session-record/2` to `status: "superseded"` with `superseded_by_session_id` ONLY inside the same journaled commit after the target receipt reaches `published`.
- `PR-SIMP-005` (`decided`) **Explicit Native Session Adoption (`curator session adopt`):** Adopting an unmanaged native session into a Curator managed home MUST be invoked explicitly via `curator session adopt`, validates the target project trust binding (`TRUST_BIND_REQUIRED`), copies the transcript under `create_only_seed` or `official_harness_import`, records provenance in `curator-import-receipt/2`, and mints a fresh `ses-<hex>` `curator-session-record/2` pinned to the current managed generation.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `session-import-v1` disabled.
2. `POLICY_WIDENING_FORBIDDEN` — CLI/lower layer attempting to widen locked `session_import.cross_vendor`.
3. `SESSION_IMPORT_EGRESS_DENIED` — `session_import.cross_vendor == "deny"`.
4. `INTERACTION_REQUIRED` — `session_import.cross_vendor == "confirm"` without operator confirmation.
5. `WIRE_MEMBER` — invalid `curator-import-bundle/2` (e.g. `role: "system"`).
6. `PROVIDER_BINARY_UNTRUSTED` / `PROVIDER_PROTOCOL_ERROR` — unpinned converter or unauthorized home access.
7. `SESSION_CAPABILITY_MISSING` — `official_harness_import` required but unsupported.
8. `LEASE_CONFLICT` / `IMPORT_TARGET_COLLISION` / `IMPORT_RECEIPT_INVALID`.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`session-import-v1` module).
- **Vectors:** `session-import-*`, `import-bundle-*`, `import-receipt-*`, and `session-converter-*` cases across `vectors/config-policy-and-trust.json`, `vectors/providers-and-envelopes.json`, and `vectors/refusal-coverage-matrix.json`.
