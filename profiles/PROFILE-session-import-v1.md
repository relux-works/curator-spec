# PROFILE-session-import-v1: Cross-Harness Session Conversion & Explicit Native Adoption

- **Version:** `2.0.0-draft.11`
- **Status:** `decided`
- **Module ID:** `session-import-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies safe cross-harness session conversion (`curator session convert` / `curator resume --to <harness> [--move]`) and explicit unmanaged native session adoption (`curator session adopt`) using the optional 7th provider role `session-converter/1` (`SPEC-05 §4.7`).

- `PR-SIMP-001` (`decided`) **Fail-Closed Module Gate & Read-Only GC Carve-Out:** If `session-import-v1` is disabled, `session convert`, `session adopt`, `curator-import-bundle/2`, and `curator-import-receipt/2` MUST refuse `MODULE_UNSUPPORTED`, **with the sole narrow read-only GC carve-out** that `core-store` / `curator gc` read-only root traversal (`gc_readonly_root_traversal == true`, `SPEC-03 §4.7`) MAY parse `curator-import-receipt/2` files under `<manager-home>/sessions/imports/*.json` strictly to pin `target_generation_digest` reachability roots without admitting any `session-import-v1` convert, adopt, or write operation.
- **Explicit Non-Goals:** `session-converter/1` NEVER migrates system prompts, hooks, permissions, MCP server configs, credentials, or trust grants across harnesses. `curator run` and `curator resume` NEVER auto-adopt unmanaged native sessions silently.

---

## 2. Honest Threat Model

- **Direct Home Tampering & Prompt-Injection Smuggling:** Giving an external converter plugin read/write access to source and target harness homes allows credential theft, corruption of SQLite/JSONL harness stores, or smuggling privileged `role: "system"` instructions into the target session.
- **Unanimous Three-Stage Write Boundary:** Curator enforces strict privilege separation:
  1. **Stage 1 (Core Capture):** Core verifies the source session is **`stopped | exited`** (`IMPORT_FAILED`, `reason: "source_session_not_stopped"` if running or unknown liveness!) and captures ONLY the source transcript into an ephemeral `0700` read-only staging input directory (invoking `runtime-provider/1 export-snapshot` for SQLite WAL-backed runtimes so live WAL files are never copied raw!). The converter NEVER sees the source managed home or credentials.
  2. **Stage 2 (Offline Contained Staging-Only Transform):** `session-converter/1` runs offline (scrubbed empty environment, zero network, zero target-home access, **mandatory fail-closed OS containment in `hardened`** — defaulting `containment_available == false` and refusing `CONTAINMENT_UNAVAILABLE` if absent or unverified!) transforming the snapshot strictly into a single closed **`curator-import-bundle/2`** JSON file (roles strictly `user | assistant | tool_call | tool_result`, with `content_sha256` on every event) inside a `0700` staging sink. Converters MUST **NEVER** emit arbitrary raw native seed files, settings, or hooks (`PROVIDER_PROTOCOL_ERROR`).
  3. **Stage 3 (Core Publication & Receipt):** Core validates `curator-import-bundle/2` and every `content_sha256` against [`schemas/curator-session-import.schema.json`](../schemas/curator-session-import.schema.json), acquires the target home exclusive lease, and serializes/publishes the target transcript **strictly from the validated `curator-import-bundle/2`** via either qualified `runtime-provider/1 plan-import` (**`official_harness_import`**, required for SQLite-backed runtimes) OR Core/trusted `runtime-provider/1` **create-only seed** (`O_CREAT|O_EXCL`, refusing `IMPORT_FAILED` with `reason: "target_file_exists"` if target exists), writing `curator-import-receipt/2` + the new `curator-session-record/2` atomically via `curator-journal/2` (`operation: "session_import"`).

---

## 3. Canonical Data Model & Schema References

- **Neutral Bundle:** `curator-import-bundle/2` in [`schemas/curator-session-import.schema.json`](../schemas/curator-session-import.schema.json) (`#/$defs/NeutralImportBundle`), restricting `events[].role` strictly to `["user", "assistant", "tool_call", "tool_result"]`, supporting structured tool fields (`call_id`, `tool_name`, `arguments_json`, `is_error`, `content_sha256`), optional `extensions`, and declaring `fidelity_class` (`text_only | tool_faithful`) and `dropped_state_classes[]`. **Exact `events[].content_sha256` Formula:** For EVERY event (including `tool_call` / `tool_result` events without `text`), `content_sha256 = hex(SHA256(JCS(event_without_content_sha256)))` over the compact Restricted RFC 8785 JCS encoding of that event object with only `"content_sha256"` stripped.
- **Core-Authored Receipt:** `curator-import-receipt/2` (`#/$defs/ImportReceipt`, stored at `<manager-home>/sessions/imports/<operation_id>.json`) carrying `origin_kind ∈ {"convert", "adopt"}` (`source_session_id` and `converter_sha256` required iff `origin_kind == "convert"`), `operation_id`, `target_session_id`, `target_build_digest`, `bundle_digest`, `target_home_id`, `target_lock_digest`, required `target_generation_digest` (pinned as a GC reachability root per `SPEC-03 §4.7`!), `target_native_session_id`, `publication_mode`, and `state` (`pending_import | published | uncertain | aborted`).

---

## 4. Deterministic Conversion, Policy, Adopt Rules & Crash Matrix

- `PR-SIMP-002` (`decided`) **Monotone Cross-Vendor & Sensitive-Egress Policy (`session_import.cross_vendor`):** Controlled strictly by `session_import.cross_vendor` in [`registry/knobs.json`](../registry/knobs.json) with ascending strictness `allow < confirm < deny`:
  - `standard` default: **`allow`** (operator can convert freely across harnesses/local models);
  - `hardened` default: **`confirm`** (prompts interactive operator or requires explicit confirmation flag — NOT hardcoded `deny`);
  - System Policy MAY lock `deny`, which unconditionally refuses `SESSION_IMPORT_EGRESS_DENIED` (`reason: "cross_vendor_denied_by_policy"`). Lower layers or CLI flags attempting to widen policy refuse `POLICY_WIDENING_FORBIDDEN`.
  - **Interaction with `network.sensitive_egress` (`B-17`):** When `network.sensitive_egress == true`, converting a session into a harness whose effective egress route is `"direct"` (or to an unapproved vendor) MUST unambiguously refuse **`SESSION_IMPORT_EGRESS_DENIED`** (`reason: "sensitive_egress_forbids_vendor"`; note `NETWORK_ROUTE_CONFLICT` applies strictly to runtime launch route selection in `SPEC-06 §4.2`).
- `PR-SIMP-003` (`decided`) **Strict Converter Boundary & Role Closure:**
  1. Any `curator-import-bundle/2` containing `role: "system"`, mismatched `content_sha256`, or unknown fields refuses `WIRE_MEMBER` / `CRYPTO_DIGEST_MISMATCH`.
  2. Any converter attempting direct reads from source home or writes to target `harness_owned_paths[]` refuses `PROVIDER_PROTOCOL_ERROR`.
  3. Core NEVER trusts a converter-authored receipt; Core computes `bundle_digest`, verifies target read-back, and writes `curator-import-receipt/2` atomically via `curator-journal/2` (`operation: "session_import"`).
- `PR-SIMP-004` (`decided`) **Create-Only Seed vs. Official Harness Import:**
  1. If the target runtime build advertises `official_import` (`capabilities.json`), Core MUST prefer `publication_mode: "official_harness_import"` via `runtime-provider/1 plan-import` (whose returned `curator-launch-spec/2` MUST pass full `LaunchSpec` TTL and pairwise FD `5..64` wire validation identical to `plan-launch`!).
  2. If using `create_only_seed`, Core (using the target `runtime-provider/1`'s deterministic bundle-to-seed serializer, NEVER converter-authored raw files!) MUST create target seed files strictly with `O_CREAT | O_EXCL` (`IMPORT_FAILED`, `reason: "target_file_exists"` if any target path already exists).
  3. If `session convert --move` / `resume --to <h> --move` is specified, Core verifies source kernel liveness == `exited`, and inside the same journaled commit acquiring locks in global 6-level rank order (`home-<src_home_id>.lock` and `home-<dst_home_id>.lock` at rank 1 in ascending byte order BEFORE `claims.lock` at rank 2) atomically transitions the source `curator-session-record/2` to `status: "superseded"` with `superseded_by_session_id` AND transfers `exclusive_claims[]` and `integration_env` to the new target session record so autonomous station lanes preserve identity without split-brain (`H-06`; non-moving `convert` / `fork` MUST strip `exclusive_claims[]` and `integration_env`!).
- `PR-SIMP-005` (`decided`) **Explicit Native Session Adoption (`curator session adopt`):** Adopting an unmanaged native session into a Curator managed home MUST be invoked explicitly via `curator session adopt`, validates the target project trust binding (`TRUST_BIND_REQUIRED`), copies the transcript under `create_only_seed` or `official_harness_import`, records provenance in `curator-import-receipt/2` with **`origin_kind: "adopt"`**, and mints a fresh `ses-<hex>` `curator-session-record/2` pinned to the current managed generation.

| Crash Point | Recovery Rule (`curator recover`) |
| --- | --- |
| `SI-1` (during Stage 1/2 staging) | Ephemeral `0700` snapshot/staging dirs discarded cleanly; zero target or source mutations occurred. |
| `SI-2` (`pending_import` receipt on disk before journal `committed`) | Receipt retains target generation against GC; `curator recover` checks target `create_only_seed` / `official_harness_import` outcome, marking `aborted` (if uncreated) or `uncertain` (`IMPORT_FAILED`, `reason: "pending_requires_reconcile"`) for explicit reconciliation. |
| `SI-3` (after target published, before `--move` source supersede) | `curator-journal/2` (`operation: "session_import"`) deterministically completes source `superseded` transition or reports `OUTCOME_UNKNOWN` (exit `6`). |

---

## 5. Exact Refusal Precedence Order

For the two separate runner inputs, first validate strict booleans. Policy checks enum values, widening, sensitive egress (including same-vendor transfers), then cross-vendor deny or confirmation. The converter checks module closure, publication mode (`WIRE_MEMBER`), containment, unauthorized access (`PROVIDER_PROTOCOL_ERROR`), missing official import capability, then running source, existing target or receipt failure (`IMPORT_FAILED`). Apply the following order across the full transaction.

1. `MODULE_UNSUPPORTED` — `session-import-v1` disabled.
2. `POLICY_WIDENING_FORBIDDEN` — CLI/lower layer attempting to widen `session_import.cross_vendor`.
3. `SESSION_IMPORT_EGRESS_DENIED` — `session_import.cross_vendor == "deny"` or `network.sensitive_egress == true` forbids target vendor or `"direct"` route (`B-17`; route-level env overrides refuse `NETWORK_ROUTE_CONFLICT`).
4. `TRUST_BIND_REQUIRED` / `INTERACTION_REQUIRED` — unmanaged native session adoption missing workspace trust (`PR-SIMP-005`), or `session_import.cross_vendor == "confirm"` without operator confirmation.
5. `WIRE_MEMBER` / `CRYPTO_DIGEST_MISMATCH` — invalid `curator-import-bundle/2` (e.g. `role: "system"`) or `content_sha256` mismatch.
6. `CONTAINMENT_UNAVAILABLE` / `PROVIDER_BINARY_UNTRUSTED` / `PROVIDER_PROTOCOL_ERROR` — missing mandatory containment, unpinned converter, or unauthorized home access.
7. `SESSION_CAPABILITY_MISSING` — `official_harness_import` required but unsupported.
8. `LEASE_CONFLICT` / `IMPORT_FAILED` / `OUTCOME_UNKNOWN` (`SI-3` post-publication source-supersede journal failure, exit `6`).

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`session-import-v1` module).
- **Vectors:** `session-import-*`, `import-bundle-*`, `import-receipt-*`, and `session-converter-*` cases across `vectors/config-policy-and-trust.json`, `vectors/providers-and-envelopes.json`, and `vectors/refusal-coverage-matrix.json`.
