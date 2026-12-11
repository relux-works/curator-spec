# PROFILE-project-context-v1: Additive Project Context Composition & External Dispatcher Leases

- **Version:** `2.0.0-draft.10`
- **Status:** `decided`
- **Module ID:** `project-context-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies permanently additive project-context composition (`curator-project-context/2`), separating unapproved repository `candidate` instructions from operator-approved immutable `approved_copy` snapshots, explicit checkout registration, and kernel-liveness external protected-dispatcher leases.

- `PR-PCTX-001` (`decided`) **Fail-Closed Module & Safe Absence:** If `project-context-v1` is disabled, project-context composition requests MUST refuse `MODULE_UNSUPPORTED` and Core MUST NOT auto-merge unapproved repo context into the immutable root context (`CONFORMANCE.md §1.1`).
- **Explicit Non-Goals:** Project context NEVER overrides, strips, or rewrites System Policy, Machine Base Context, or Profile Root Context (`SPEC-02` `CR-MNFT-006`).

---

## 2. Honest Threat Model

- **Prompt Injection via Checked-Out Repo Instructions:** A freshly cloned repository's `CLAUDE.md` / `AGENTS.md` / `.curator/context/` is untrusted input. Loading it directly without explicit operator approval or claiming isolation when the native harness reads repo files directly is dishonest.
- **Honest Mode Declaration:** When a harness cannot suppress native repo instruction discovery, `composition_mode` MUST be `"native_unisolated"` and `isolation_claim` MUST be `"project_sources_not_isolated"` (`schemas/curator-project-context.schema.json`).

---

## 3. Canonical Data Model & Schema References

- **Composition Record & Approved Copy Location:** `curator-project-context/2` in [`schemas/curator-project-context.schema.json`](../schemas/curator-project-context.schema.json), stored per checkout/worktree root at **`<manager-home>/projects/<project_id>/roots/<root_hash32>/project-context.json`** (matching `ownership.json`, guarded 1-to-1 by `<manager-home>/locks/scope-project-<root_hash32>.lock`), paired with the immutable Core-managed approved snapshot directory registered in [`registry/scopes.json#canonical_layout.project_context_approved_copy`](../registry/scopes.json) at **`<manager-home>/projects/<project_id>/roots/<root_hash32>/approved-copy`**. The record binds `project_id`, `checkout_root`, `checkout_file_id`, `composition_mode` (`strict_additive | native_unisolated`), `isolation_claim`, `approved_copy`, optional `candidate_copy_digest`, and optional `external_lease_id` (referencing a standard kernel-liveness `curator-home-lease/2` — zero wall-clock TTL leases!). **GC Reachability Root:** Both `<manager-home>/projects/<project_id>/roots/<root_hash32>/approved-copy` and any CAS store objects referenced by `approved_copy.modules[].content_digest` MUST be treated as GC reachability roots by `curator gc` (`SPEC-03 CR-LOCK-012`) while the project checkout binding exists (an unreadable `project-context.json` triggers the Zero-Deletion Law!).

---

## 4. Deterministic Composition & Approval Rules

- `PR-PCTX-002` (`decided`) **Permanently Additive Order:** In `strict_additive` mode, Core renders project context strictly AFTER the 4-layer base/profile/overlay root context (`SPEC-02` `CR-MNFT-006`, `SPEC-06` `CR-HOME-002`), reading ONLY from the immutable Core-managed `approved_copy` (never directly from the mutable repo checkout).
- `PR-PCTX-003` (`decided`) **Candidate vs. Approved Separation:**
  1. Checkout registration and composition require an active exact-path binding in `curator-workspace-trust/2` (fail-closed: absent or untrusted workspace MUST refuse `TRUST_BIND_REQUIRED`).
  2. `approved_copy.copy_digest` and `candidate_copy_digest` are computed deterministically over `modules[]` (`[{rel_path, content_digest}]`, unique NFC `RelPosixPath` `rel_path`, sorted in ascending UTF-8 byte order of `rel_path`) as `"sha256:" || hex(SHA256("curator-project-context-copy/2\x00" || JCS(sorted_modules[])))`. Before composing from `approved_copy`, Core MUST recompute `copy_digest` over `approved_copy.modules[]` and refuse **`CRYPTO_DIGEST_MISMATCH`** (`reason: "content_digest_mismatch"`) on any divergence (or `WIRE_MEMBER` on duplicate/invalid `rel_path`). When live repo context files change relative to `approved_copy.copy_digest`, Core records the new digest strictly as `candidate_copy_digest` and refuses to promote it automatically (`INTERACTION_REQUIRED`) until explicit `curator project context approve --digest <sha256:...>` verifies exact TOCTOU-safe equality **`approved_candidate_digest == candidate_copy_digest`** (refusing `INTERACTION_REQUIRED` if omitted or mutated between inspection and approval!) and records subject-scoped consent `subject_kind: "project"`, `scope_kind: "project_context"`.
  3. Worktree-derived trust (`worktree_derived`) NEVER auto-approves a changed `candidate_copy_digest` (`SPEC-04` `CR-PLCY-008`).
- `PR-PCTX-004` (`decided`) **Honest Native Claim & Kernel-Liveness External Leases (`H-18`):**
  1. `isolation_claim` MUST belong to the closed enum `{"approved_copy_additive", "project_sources_not_isolated"}` (values such as `"isolated"` are forbidden). If `composition_mode == "native_unisolated"`, `isolation_claim` MUST equal `"project_sources_not_isolated"` (schema- AND gate-enforced; pairing `"native_unisolated"` with `"isolated"`, `"approved_copy_additive"`, or any other claim MUST refuse `WIRE_MEMBER`).
  2. Protected dispatcher `external_lease_id` binds to a standard `curator-home-lease/2` (`SPEC-06 CR-HOME-008`) holding `exclusive_claims: ["curator:project-context:<project_id>"]`, governed strictly by authoritative kernel liveness `{boot_id, pid, start_time, uid}` and monotonic `fencing_token` (NEVER wall-clock TTL!); stale or conflicting leases refuse `LEASE_CONFLICT`.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `project-context-v1` disabled.
2. `WIRE_MEMBER` — schema violation (including dishonest `isolation_claim` such as `"isolated"` or `"approved_copy_additive"` under `native_unisolated`, or duplicate/invalid `modules[].rel_path`).
3. `TRUST_BIND_REQUIRED` / `IDENTITY_CHANGED` — unregistered checkout or changed `checkout_file_id`.
4. `CRYPTO_DIGEST_MISMATCH` — recomputed `approved_copy.copy_digest` disagrees with recorded `approved_copy.modules[]`.
5. `POLICY_WIDENING_FORBIDDEN` — project context attempting to override base/profile layers.
6. `INTERACTION_REQUIRED` — unapproved `candidate_copy_digest` pending operator consent.
7. `LEASE_CONFLICT` — conflicting or fenced `external_lease_id`.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`project-context-v1` module).
- **Vectors:** `project-context-valid-strict-additive`, `project-context-refuse-dishonest-native-isolation-claim`, and `project-context-refuse-unapproved-candidate-copy` in `vectors/security-conformance.json`.
