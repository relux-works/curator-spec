# PROFILE-registry-service-v1: PQC-Native Transparency & Revocation Registry Service (`https-witness`)

- **Status:** `decided`
- **Module ID:** `registry-service-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), SealLink `1.0.0-draft.22` (pinned in [`spec-config.json`](../spec-config.json))

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile defines Curator's centralized or federated PQC-native HTTPS transparency and revocation registry (`https-witness`) plus air-gapped offline bundles (`curator-offline-bundle/2`), built directly over canonical SealLink artifact/release/notarization/denial data types so migration to decentralized `PROFILE-seallink-trust-v1` requires ZERO re-signing of artifact payloads.

- `PR-REGS-001` (`decided`) **Fail-Closed Module Gate:** If `registry-service-v1` is disabled, presenting `curator-registry-checkpoint/2`, `curator-trust-ticket/2`, or `curator-offline-bundle/2` MUST refuse `MODULE_UNSUPPORTED`. Shared `seallink-*` payload types (`seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1`) are admitted when EITHER `registry-service-v1` OR `seallink-trust-v1` is enabled (`registry/object-types.json#modules`).
- **Explicit Non-Goals:** `https-witness` protects a single client against silent rollback and observed equivocation, but does NOT provide decentralized consensus or cross-client split-view detection against a colluding witness threshold serving distinct timelines to clients that never gossip; clients requiring public PoW/SPV finality anchor identically-typed records under `PROFILE-seallink-trust-v1` or external multi-witness gossip.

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

## 4. Normative HTTP API, Deterministic Proof Algorithms & Offline Bundles

### 4.1 Normative HTTPS Registry Endpoints (`PR-REGS-002`, `decided`)
Every `https-witness` server MUST serve canonical UTF-8 JSON (`Content-Type: application/json`, strict TLS per `SPEC-02 CR-MNFT-010`) at these five routes:
- `GET /v2/checkpoints/latest` -> `curator-registry-checkpoint/2`
- `GET /v2/checkpoints/{seq}` -> `curator-registry-checkpoint/2` (for integer `checkpoint_seq`)
- `GET /v2/consistency?first={first_size}&second={second_size}` -> `{"first_size": uint53, "second_size": uint53, "audit_path": [<hex64>...]}`
- `GET /v2/tickets/{target_sha256}` -> `curator-trust-ticket/2` (for 64-char lowercase hex `target_sha256`)
- `GET /v2/entries?checkpoint_seq={seq}&cursor={opaque}&limit={n}` -> `{"checkpoint_seq": uint53, "entries": [...], "next_cursor"?: string, "complete": boolean}`

### 4.2 Exact Domain-Separated Merkle Inclusion, Consistency & Fixed-Depth-256 SMT256 (`CRIT-01`, `CRIT-02`)
Verifiers MUST compute tagged digests using `H_tag(tag, msg) = SHA-256(SHA-256(tag) || SHA-256(tag) || msg)` (`SPEC-01 CR-WIRE-005`) with the unified SealLink domain tags registered in [`registry/object-types.json`](../registry/object-types.json):
- `seallink-artifact-id/1` for `target_sha256`,
- `seallink-log-ckpt-leaf/1`, `seallink-log-ckpt-node/1`, and `seallink-log-ckpt-empty/1` for RFC 9162 log inclusion and consistency trees,
- `seallink-smt-key/1`, `seallink-smt-empty/1`, `seallink-smt-leaf/1`, and `seallink-smt-node/1` for Fixed-Depth-256 SMT denial proofs.

1. **RFC 9162 Inclusion Proof (`merkle_inclusion(leaf_hash, leaf_index, tree_size, audit_path[], expected_root)`):**
   - Reject (`TICKET_PROOF_INVALID`) unless `0 <= leaf_index < tree_size`, `tree_size > 0`, `len(leaf_hash) == 32`, and every element of `audit_path[]` is exact 32 bytes.
   - Set `fn = leaf_index`, `sn = tree_size - 1`, `h = leaf_hash`.
   - For each `sib` in `audit_path[]`:
     - **If `sn == 0`: refuse `TICKET_PROOF_INVALID`** (prevents trailing-sibling forgery!).
     - If `(fn & 1) == 1` OR `fn == sn`: `h = H_tag("seallink-log-ckpt-node/1", sib || h)`, and while `(fn & 1) == 0` and `fn != 0`: `fn >>= 1; sn >>= 1`.
     - Else: `h = H_tag("seallink-log-ckpt-node/1", h || sib)`.
     - Shift `fn >>= 1; sn >>= 1`.
   - After the loop, verify **`fn == 0` AND `sn == 0` AND `h == expected_root`** (`TICKET_PROOF_INVALID` otherwise).
2. **RFC 9162 Consistency Proof (`merkle_consistency(first_size, second_size, first_root, second_root, proof[])`):**
   - Reject (`TICKET_PROOF_INVALID`) unless `0 < first_size <= second_size` and every element of `proof[]` is exact 32 bytes.
   - If `first_size == second_size`: admit iff `len(proof) == 0` and `first_root == second_root`.
   - Otherwise follow RFC 9162 §2.1.4.2 verbatim: let `p = proof` (or `[first_root] + proof` when `first_size` is a power of two), `fn = first_size - 1`, `sn = second_size - 1`; while `(fn & 1) == 1`: `fn >>= 1; sn >>= 1`; initialize `fr = sr = p[0]`; for each `c` in `p[1:]`: if `sn == 0` refuse; if `(fn & 1) == 1` or `fn == sn`: `fr = H_node(c, fr); sr = H_node(c, sr)` and while `(fn & 1) == 0` and `fn != 0`: `fn >>= 1; sn >>= 1`; else `sr = H_node(sr, c)`; shift `fn >>= 1; sn >>= 1`. After the loop, verify `sn == 0` AND `fr == first_root` AND `sr == second_root` (a valid witness-signed checkpoint failing consistency against a prior persisted checkpoint triggers closing **`TRUST_LOG_COMPROMISED`**!).
3. **Fixed-Depth-256 Sparse Merkle Tree (`SMT256`) Proof (`smt256_verify(proof, denials_root)`):**
   - Compute 32-byte key path `smt_key = H_tag("seallink-smt-key/1", key_prefix_utf8 || bytes.fromhex(key_id))` (`key_prefix ∈ {"target:", "rel:", "act:"}`). Bit `d` (`0 <= d <= 255`, level `0` = root child, level `255` = leaf) is `(smt_key[d >> 3] >> (7 - (d & 7))) & 1`.
   - Precompute 257 canonical empty subtree roots: `E[256] = H_tag("seallink-smt-empty/1", b"")`, and for `d = 255` down to `0`: `E[d] = H_tag("seallink-smt-node/1", E[d+1] || E[d+1])`.
   - Leaf binding:
     - If `state == "absent"`: `cur = E[256]` (`state_seq` MUST be absent).
     - If `state ∈ {"revoked", "reinstated"}`: `state_seq` (`uint53`) is REQUIRED, `state_byte = 0x01` (`revoked`) or `0x02` (`reinstated`), and `cur = H_tag("seallink-smt-leaf/1", smt_key || state_byte || uint64_be(state_seq))`.
   - Canonical compression (`bitmap_hex` = 64 lowercase hex chars = 256 bits, MSB-first bit `d` = level `d`): `popcount(bitmap_hex)` MUST equal `len(non_empty_siblings[])`. Pop siblings bottom-up from `d = 255` down to `0`: if bit `d` is `1`, consume next 32-byte sibling `sib` (refusing `TICKET_PROOF_INVALID` if `sib == E[d+1]`, non-canonical compression!), else `sib = E[d+1]`. Update `cur = H_tag("seallink-smt-node/1", cur || sib)` when `smt_key_bit(d) == 0`, else `H_tag("seallink-smt-node/1", sib || cur)`. After level `0`, verify `cur == denials_root` (`TICKET_PROOF_INVALID` otherwise).
   - **Ticket Denial-Set Completeness:** Every `curator-trust-ticket/2` MUST include verified `Smt256Proof` entries for **`target:<target_sha256>`**, **`rel:<release_id>`**, AND **`act:<act_id>` for EVERY notarization act** in the ticket (`TICKET_PROOF_INVALID` if any proof is omitted!).

- `PR-REGS-003` (`decided`) **Witness Quorum, Freshness & PQC Enforcement:** Every `curator-registry-checkpoint/2` MUST verify at least the locally pinned `witness_threshold` distinct signatures from `trust_anchors[]` carrying `role == "registry_witness"`, all meeting `crypto.min_suite` and absent from `crypto.denied_algorithms`. Any checkpoint with `issued_at > now_utc + trust.clock_skew_seconds` MUST refuse `TICKET_PROOF_INVALID`. Unmet quorum refuses `CRYPTO_SIGNATURE_INVALID`; invalid Merkle or SMT proof refuses `TICKET_PROOF_INVALID`.
- `PR-REGS-004` (`decided`) **Equivocation & Rollback Closure (`D-03`, `B-11`):**
  1. If `checkpoint.checkpoint_seq < persisted.checkpoint_seq` OR `checkpoint.revocation_state_seq < persisted.revocation_state_seq`, refuse `REVOCATION_STATE_ROLLBACK`.
  2. **Exact Two-Axis Equivocation Rule (Never Closes Healthy Growth):**
     - If `checkpoint.checkpoint_seq == persisted.checkpoint_seq` and ANY of `(checkpoints_root, batch_root, denials_root)` differs under valid witness signatures, emit closing verdict `TRUST_LOG_COMPROMISED`.
     - If `checkpoint.checkpoint_seq > persisted.checkpoint_seq` and `checkpoint.revocation_state_seq == persisted.revocation_state_seq`: `checkpoints_root` and `batch_root` are EXPECTED to advance (normal checkpoint growth with zero new revocations -> **Admit** after verifying RFC 9162 consistency!), while `denials_root` MUST equal `persisted.denials_root` (if `denials_root` differs at equal `revocation_state_seq` under valid witness signatures -> `TRUST_LOG_COMPROMISED`!).
     - If a valid newer witness-signed checkpoint fails RFC 9162 consistency against the persisted checkpoint, emit closing verdict `TRUST_LOG_COMPROMISED`.
  3. On `TRUST_LOG_COMPROMISED`, mutating verbs commit durable log closure in `curator-trust-state/2` BEFORE returning (returning `OUTCOME_UNKNOWN` exit `6` if commit fails), while read-only verbs report `pending_close` with zero disk writes.
- `PR-REGS-005` (`decided`) **Cursor Snapshot Boundary (`D-04`):** Paginated HTTPS registry queries (`GET /v2/entries`) MUST bind every page to a single immutable `checkpoint_seq` cursor. If the server advances or switches `checkpoint_seq` mid-pagination, clients MUST treat the enumeration as incomplete (`complete: false`) and refuse `STATE_CONTENTION` (`reason: "cursor_snapshot_changed"`) rather than stitching inconsistent pages.
- `PR-REGS-006` (`decided`) **Gatekeeper Policy & Offline Bundles (`D-05`):**
  1. Local Gatekeeper evaluates all verified `seallink-notary/1` acts against `target_sha256`: ANY verified `"fail"` claim verdict from a trusted notary vetoes admission (`ARTIFACT_POLICY_DENIED`, `reason: "fail_verdict_veto"`); an active non-reinstated `seallink-log-revocation/1` closes with `TRUST_REVOKED_PERMANENT`.
  2. Air-gapped `curator-offline-bundle/2` files (imported via `curator trust import-bundle`) MUST carry pinned PQC `bundle_signatures[]`, satisfy all-or-nothing proof and monotonic rollback/equivocation checks BEFORE any disk write, and refuse `TICKET_PROOF_INVALID` (`reason: "bundle_key_unpinned"`) if signed by an unpinned key.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `registry-service-v1` disabled.
2. `WIRE_SIZE` / `WIRE_JSON` / `WIRE_NOT_CANONICAL` / `WIRE_MEMBER` — malformed JCS or `null` in signed SealLink payload.
3. `CRYPTO_ALG_DENIED` / `CRYPTO_ALG_UNSUPPORTED` / `MODULE_UNSUPPORTED` (disabled signature module) / `CRYPTO_SUITE_POLICY_DENIED` / `CRYPTO_KEY_INVALID` / `CRYPTO_SIGNATURE_INVALID` — invalid PQC signature or witness quorum.
4. `TRUST_LOG_COMPROMISED` (verdict `close` / `pending_close`) — checkpoint equivocation or consistency fraud proof.
5. `REVOCATION_STATE_ROLLBACK` — regressed `checkpoint_seq` or `revocation_state_seq`.
6. `TICKET_PROOF_INVALID` — invalid RFC 9162 inclusion/consistency proof, SMT256 denial proof, future-dated checkpoint, or unpinned offline bundle.
7. `TRUST_REVOKED_PERMANENT` (verdict `close` / `pending_close`) — active revocation for `target:`, `rel:`, or `act:`.
8. `TRUST_VERIFICATION_UNAVAILABLE` — registry unreachable or checkpoint stale (matches `SPEC-04 CR-PLCY-010`).
9. `ARTIFACT_POLICY_DENIED` — Gatekeeper quorum unmet or `"fail"` claim veto.

---

## 6. Conformance & Vector Mapping

- **Required For:** `registry-service`; optional for `core-manager` and `trust-verifier`.
- **Vectors:** `registry-checkpoint-valid-schema`, `registry-smt256-proof-invalid-refuses`, `registry-fail-verdict-veto-refuses`, `registry-offline-bundle-unpinned-key-refuses`, and `registry-merkle-inclusion-admit` in `vectors/security-conformance.json`.
