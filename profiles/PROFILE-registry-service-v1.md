# PROFILE-registry-service-v1: PQC-Native Transparency & Revocation Registry Service (`https-witness`)

- **Status:** `decided`
- **Module ID:** `registry-service-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), SealLink `1.0.0-draft.22` (pinned in [`spec-config.json`](../spec-config.json))

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile defines Curator's centralized or federated PQC-native HTTPS transparency and revocation registry (`https-witness`) plus air-gapped offline bundles (`curator-offline-bundle/2`), built directly over canonical SealLink artifact/release/notarization/denial data types so migration to decentralized `PROFILE-seallink-trust-v1` requires ZERO re-signing of artifact payloads.

- `PR-REGS-001` (`decided`) **Fail-Closed Module Gate:** If `registry-service-v1` is disabled, presenting `curator-registry-checkpoint/2`, `curator-trust-ticket/2`, or `curator-offline-bundle/2` MUST refuse `MODULE_UNSUPPORTED`.
- **Explicit Non-Goals:** `https-witness` does NOT provide decentralized consensus against a colluding witness threshold; clients requiring public PoW/SPV finality anchor identically-typed records under `PROFILE-seallink-trust-v1`.

---

## 2. Honest Threat Model

- **Split-View & Rollback Attacks:** A compromised registry operator could serve a rolled-back revocation state (hiding a recent `seallink-log-revocation/1`) or serve two conflicting checkpoints at the same `checkpoint_seq` (equivocation). Curator defeats this through:
  1. Monotonic persisted high-water marks `(log_id, checkpoint_seq, revocation_state_seq, checkpoints_root)` that NEVER regress even across key rotation (`SPEC-04` `CR-PLCY-007`, `REVOCATION_STATE_ROLLBACK`);
  2. RFC 9162 Merkle consistency proofs linking prior observed checkpoints to newer checkpoints (`TICKET_PROOF_INVALID` / closing `TRUST_LOG_COMPROMISED`);
  3. Fixed-Depth-256 Sparse Merkle Tree (`SMT256`) inclusion/non-inclusion proofs over `denials_root` for `act:`, `rel:`, and `target:` denial keys;
  4. Closing equivocation (`TRUST_LOG_COMPROMISED`) whenever two valid witness-signed checkpoints diverge at equal `checkpoint_seq` or `revocation_state_seq`.
- **No Unbounded Network or `.netrc` Leakage:** Registry HTTP queries obey `SPEC-02` `CR-MNFT-010` (strict TLS, no `.netrc`, permanent cross-origin credential stripping, bounded timeouts).

---

## 3. Canonical Data Model & Schema References

All wire objects live in [`schemas/curator-trust-records.schema.json`](../schemas/curator-trust-records.schema.json):
- `curator-registry-checkpoint/2` (`#/$defs/RegistryCheckpoint`) — `log_id`, `checkpoint_seq`, `tree_size`, `batch_root`, `denials_root`, `checkpoints_root`, `revocation_state_seq`, PQC `witness_signatures[]`.
- `curator-trust-ticket/2` (`#/$defs/TrustTicket`) — self-contained verification ticket binding `target_sha256`, `checkpoint`, `inclusion_proof`, optional `consistency_proof`, `seallink-release/1`, `seallink-notary/1[]`, and `Smt256Proof[]`.
- `curator-offline-bundle/2` (`#/$defs/OfflineBundle`) — PQC-signed air-gapped bundle of checkpoints, consistency proofs, and trust tickets.
- Shared canonical SealLink payload types: `seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1` (all signed over Restricted RFC 8785 JCS with absent optional fields — NEVER `null` — per `SL-WIRE-004..006`).

---

## 4. Deterministic Proof, Snapshot Cursor & Offline Bundle Algorithms

- `PR-REGS-002` (`decided`) **Exact Domain-Separated Merkle & SMT256 Hashing:** Verifiers MUST compute tagged digests using `H_tag(tag, msg) = SHA-256(SHA-256(tag) || SHA-256(tag) || msg)` (`SPEC-01` `CR-WIRE-005`) with domain tags registered in [`registry/object-types.json`](../registry/object-types.json):
  - `seallink-artifact-id/1` for `target_sha256`,
  - `curator-registry-ckpt-leaf/2` and `curator-registry-ckpt-node/2` for RFC 9162 log inclusion/consistency trees,
  - `seallink-smt-empty/1`, `seallink-smt-leaf/1`, and `seallink-smt-node/1` for Fixed-Depth-256 SMT denial proofs.
- `PR-REGS-003` (`decided`) **Witness Quorum & PQC Enforcement:** Every `curator-registry-checkpoint/2` MUST verify at least the locally pinned `witness_threshold` distinct signatures from pinned witness public keys, all meeting `crypto.min_suite` and absent from `crypto.denied_algorithms`. Unmet quorum refuses `CRYPTO_SIGNATURE_INVALID`; invalid Merkle or SMT proof refuses `TICKET_PROOF_INVALID`.
- `PR-REGS-004` (`decided`) **Equivocation & Rollback Closure (`D-03`):**
  1. If `checkpoint.revocation_state_seq < persisted.revocation_state_seq` (or `checkpoint_seq` regresses), refuse `REVOCATION_STATE_ROLLBACK`.
  2. If `checkpoint_seq == persisted.checkpoint_seq` (or `revocation_state_seq == persisted.revocation_state_seq`) and `checkpoints_root` / `denials_root` differs under valid witness signatures, emit closing verdict `TRUST_LOG_COMPROMISED` (committing durable log closure in mutating verbs; `pending_close` in read-only verbs).
- `PR-REGS-005` (`decided`) **Cursor Snapshot Boundary (`D-04`):** Paginated HTTPS registry queries MUST bind every page to a single immutable `checkpoint_seq` cursor. If the server advances or switches `checkpoint_seq` mid-pagination, clients MUST treat the enumeration as incomplete (`complete: false`) and refuse `STATE_CONTENTION` rather than stitching inconsistent pages.
- `PR-REGS-006` (`decided`) **Gatekeeper Policy & Offline Bundles (`D-05`):**
  1. Local Gatekeeper evaluates all verified `seallink-notary/1` acts against `target_sha256`: ANY verified `"fail"` claim verdict from a trusted notary vetoes admission (`ARTIFACT_POLICY_DENIED`, `reason: "fail_verdict_veto"`); an active non-reinstated `seallink-log-revocation/1` closes with `TRUST_REVOKED_PERMANENT`.
  2. Air-gapped `curator-offline-bundle/2` files MUST carry pinned PQC `bundle_signatures[]`, satisfy the same monotonic rollback/equivocation checks, and refuse `TICKET_PROOF_INVALID` (`reason: "bundle_key_unpinned"`) if signed by an unpinned key.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `registry-service-v1` disabled.
2. `WIRE_SIZE` / `WIRE_JSON` / `WIRE_NOT_CANONICAL` / `WIRE_MEMBER` — malformed JCS or `null` in signed SealLink payload.
3. `CRYPTO_ALG_DENIED` / `CRYPTO_SUITE_POLICY_DENIED` / `CRYPTO_KEY_INVALID` / `CRYPTO_SIGNATURE_INVALID` — invalid PQC signature or witness quorum.
4. `TRUST_LOG_COMPROMISED` (verdict `close` / `pending_close`) — checkpoint equivocation or fraud proof.
5. `REVOCATION_STATE_ROLLBACK` — regressed `checkpoint_seq` or `revocation_state_seq`.
6. `TICKET_PROOF_INVALID` — invalid RFC 9162 inclusion/consistency proof, SMT256 denial proof, or unpinned offline bundle.
7. `TRUST_REVOKED_PERMANENT` (verdict `close` / `pending_close`) — active revocation for `target:`, `rel:`, or `act:`.
8. `ARTIFACT_POLICY_DENIED` — Gatekeeper quorum unmet or `"fail"` claim veto.
9. `TRUST_VERIFICATION_UNAVAILABLE` — registry unreachable or checkpoint stale.

---

## 6. Conformance & Vector Mapping

- **Required For:** `registry-service`; optional for `core-manager` and `trust-verifier`.
- **Vectors:** `registry-checkpoint-valid-schema`, `registry-smt256-proof-invalid-refuses`, `registry-fail-verdict-veto-refuses`, `registry-offline-bundle-unpinned-key-refuses`, and `registry-merkle-inclusion-admit` in `vectors/security-conformance.json`.
