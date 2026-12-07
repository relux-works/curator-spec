# PROFILE-registry-service-v1: PQC-Native Transparency & Revocation Registry Service (`https-witness`)

- **Version:** `2.0.0-draft.5`
- **Status:** `decided`
- **Module ID:** `registry-service-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), SealLink `1.0.0-draft.25` (pinned in [`spec-config.json`](../spec-config.json))

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile defines Curator's centralized or federated Post-Quantum Native HTTPS transparency and revocation registry (`https-witness`) plus air-gapped offline bundles (`curator-offline-bundle/2`), byte-compatible with SealLink `v1.0.0-draft.25` canonical artifact, wrapped `{"payload", "signatures"}` release/notarization/revocation/reinstatement records, `BatchMerkleProof` + `CheckpointsInclusionProof`, and SMT256 denial structures so migration to decentralized `PROFILE-seallink-trust-v1` requires ZERO re-signing of artifact payloads (`N-B4`).

- `PR-REGS-001` (`decided`) **Fail-Closed Module Gate:** If `registry-service-v1` is disabled, presenting `curator-registry-checkpoint/2`, `curator-registry-consistency/2`, `curator-registry-entries-page/2`, `curator-trust-ticket/2`, or `curator-offline-bundle/2` MUST refuse `MODULE_UNSUPPORTED`. Shared `seallink-*` payload types (`seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1`) are admitted when EITHER `registry-service-v1` OR `seallink-trust-v1` is enabled (`registry/object-types.json#modules`).
- **Explicit Non-Goals:** `https-witness` protects a single client against silent rollback and observed equivocation, but does NOT provide decentralized consensus or cross-client split-view detection against a colluding witness threshold serving distinct timelines to clients that never gossip; clients requiring public PoW/SPV finality anchor identically-typed records under `PROFILE-seallink-trust-v1` or external multi-witness gossip.

---

## 2. Honest Threat Model

- **Split-View & Rollback Attacks:** A compromised registry operator could serve a rolled-back revocation state (hiding a recent `seallink-log-revocation/1`) or serve two conflicting checkpoints at the same `checkpoint_seq` (equivocation). Curator defeats this through:
  1. Monotonic persisted high-water marks `(log_id, checkpoint_seq, tree_size, checkpoints_root, batch_root, denials_root, revocation_state_seq)` stored under `<manager-home>/locks/trust.lock` that NEVER regress even across key rotation (`SPEC-04` `CR-PLCY-007`, `REVOCATION_STATE_ROLLBACK`);
  2. RFC 9162 Merkle consistency proofs linking prior observed checkpoints to newer checkpoints (**an unsigned corrupted consistency proof refuses non-closing `TICKET_PROOF_INVALID` with ZERO `durable_close`**, preventing MITM bricking DoS!);
  3. SealLink `v1.0.0-draft.25` Fixed-Depth-256 Sparse Merkle Tree (`SMT256`) inclusion/non-inclusion proofs over `denials_root` for `act:<hex64>|*`, `rel:<hex64>|*`, `cred:<hex64>|*`, and `target:<hex64>|*` denial keys;
  4. Closing equivocation (`TRUST_LOG_COMPROMISED`) ONLY when two valid witness-signed checkpoints diverge at equal `checkpoint_seq` or `revocation_state_seq`, or truncate `tree_size`.
- **No Unbounded Network or `.netrc` Leakage:** Registry HTTP queries obey `SPEC-02` `CR-MNFT-010` (strict TLS, no `.netrc`, permanent cross-origin credential stripping, bounded timeouts).

---

## 3. Canonical Data Model & Schema References

All wire objects live in [`schemas/curator-trust-records.schema.json`](../schemas/curator-trust-records.schema.json):
- `curator-registry-checkpoint/2` (`#/$defs/RegistryCheckpoint`) — `log_id`, `checkpoint_seq`, `tree_size`, `batch_size`, `batch_root`, `denials_root`, `checkpoints_root`, `revocation_state_seq`, `issued_at_unix`, PQC `witness_signatures[]`; anti-equivocation leaf identity hashed under dedicated domain tag `curator-checkpoint-state-id/2` over the 8-field acyclic checkpoint state strictly excluding `checkpoints_root` and `witness_signatures`.
- `curator-registry-consistency/2` (`#/$defs/RegistryConsistencyResponse`) — typed RFC 9162 consistency proof response (`D2-B13`).
- `curator-registry-entries-page/2` (`#/$defs/RegistryEntriesPage`) — typed cursor-paginated log entries response (`D2-B13`).
- `curator-trust-ticket/2` (`#/$defs/TrustTicket`) — self-contained verification ticket binding `target_sha256`, `checkpoint`, `release_inclusion_proof` (`RecordInclusionBinding` pairing `BatchMerkleProof` + `CheckpointsInclusionProof`), `notarization_inclusion_proofs[]`, optional `consistency_proof`, wrapped `seallink-release/1`, wrapped `seallink-notary/1[]`, `denial_proofs` (`Smt256Proof[]`, `minItems: 3`), `state_records[]` (wrapped signed `seallink-log-revocation/1` or `seallink-log-reinstatement/1` records whenever an `Smt256Proof` has `state == "included"`), and optional `extensions`.
- `curator-offline-bundle/2` (`#/$defs/OfflineBundle`) — PQC-signed air-gapped bundle of checkpoints, consistency proofs, and trust tickets.
- Shared canonical SealLink `v1.0.0-draft.25` wrapped envelopes: `{"payload": {"type": "seallink-...", ...}, "signatures": {"policy": SealLinkThresholdPolicy, "sigs": [{"i": idx, "sig": b64url}]}}` for `seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1` (all signed over Restricted RFC 8785 JCS with absent optional fields — NEVER `null` — per `SL-WIRE-004..006`).

---

## 4. Normative HTTP API, Deterministic Proof Algorithms & Offline Bundles

### 4.1 Normative HTTPS Registry Endpoints (`PR-REGS-002`, `decided`)
Configured endpoints live in `curator-config-system/2#registry_endpoints[]` (`https://`, zero userinfo, strict TLS per `SPEC-02 CR-MNFT-010`, preferring TLS 1.3 `X25519MLKEM768` / `ML-KEM-768` key exchange over HTTPS and Tailscale). Every `https-witness` server MUST serve canonical compact JCS UTF-8 JSON (`Content-Type: application/json`) at these five typed routes (`D2-B13`):
- `GET /v2/logs/{log_id}/checkpoints/latest` -> `curator-registry-checkpoint/2`
- `GET /v2/logs/{log_id}/checkpoints/{seq}` -> `curator-registry-checkpoint/2` (for integer `checkpoint_seq`)
- `GET /v2/logs/{log_id}/consistency?first={first_size}&second={second_size}` -> `curator-registry-consistency/2`
- `GET /v2/logs/{log_id}/tickets/{target_sha256}` -> `curator-trust-ticket/2` (for 64-char lowercase hex `target_sha256`)
- `GET /v2/logs/{log_id}/entries?checkpoint_seq={seq}&cursor={opaque}&limit={n}` -> `curator-registry-entries-page/2`

### 4.2 Exact SealLink `v1.0.0-draft.25` Merkle Inclusion, Consistency, Cross-Binding & SMT256 (`N-B4`, `CRIT-01`, `CRIT-02`)
Verifiers MUST compute tagged digests using `H_tag(tag, msg) = SHA-256(SHA-256(tag) || SHA-256(tag) || msg)` (`SPEC-01 CR-WIRE-005`) with the exact SealLink `v1.0.0-draft.25` domain tags registered in [`registry/object-types.json`](../registry/object-types.json):
- `seallink-artifact-id/1` for `target_sha256`,
- `seallink-log-id/1` for `log_id`,
- `seallink-log-entry/1`, `seallink-merkle-leaf/1`, `seallink-merkle-node/1`, and `seallink-batch-empty/1` for `batch_root` entry Merkle trees (`d_i = H_tag("seallink-log-entry/1", kind_byte || content_addr_32B)` where `kind_byte ∈ {0x01: issue, 0x02: revocation, 0x03: reinstatement}`, leaf `L_i = H_tag("seallink-merkle-leaf/1", d_i)`, internal node `H_tag("seallink-merkle-node/1", L || R)`, empty `H_tag("seallink-batch-empty/1", b"")`),
- `seallink-log-ckpt-leaf/1`, `seallink-log-ckpt-node/1`, and `seallink-log-ckpt-empty/1` for `checkpoints_root` RFC 9162 log trees (`C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i + 1) || checkpoint_state_id_32B)` where `checkpoint_state_id_32B = H_tag("curator-checkpoint-state-id/2", JCS({"batch_root", "batch_size", "checkpoint_seq", "denials_root", "issued_at_unix", "log_id", "revocation_state_seq", "tree_size"}))` strictly excludes `checkpoints_root` and `witness_signatures`),
- `seallink-smt-empty/1`, `seallink-smt-leaf/1`, and `seallink-smt-node/1` for `denials_root` Fixed-Depth-256 SMT denial proofs (key hash is plain `SHA256(UTF8(denial_key))` — NEVER a tagged key hash!).

1. **RFC 9162 Inclusion Proofs (`merkle_inclusion(tree_domain, leaf_hash, leaf_index, tree_size, audit_path[], expected_root)`):**
   - REQUIRED on BOTH `https-witness` AND `offline-bundle` tickets (`schemas/curator-trust-records.schema.json`), with explicit **`tree_domain ∈ {"batch", "checkpoints"}`**. Both `batch_proof` and `checkpoint_proof` are **unconditionally required** on every `RecordInclusionBinding`:
     - Let `target_ckpt = binding.entry_checkpoint` if `entry_checkpoint` is present, else head `ticket.checkpoint`.
     - `BatchMerkleProof` (`tree_domain == "batch"`, `H_node = seallink-merkle-node/1`): binds each wrapped `release` and every `notarizations[]` entry 1-to-1 (`len(notarization_inclusion_proofs) == len(notarizations)`) using exact leaf preimage `d_i = H_tag("seallink-log-entry/1", 0x01 || SHA256(JCS(record)))` and `L_i = H_tag("seallink-merkle-leaf/1", d_i)` into `target_ckpt.batch_root`, requiring `batch_proof.tree_size == target_ckpt.batch_size`;
     - `CheckpointsInclusionProof` (`tree_domain == "checkpoints"`, `H_node = seallink-log-ckpt-node/1`): binds `target_ckpt`'s checkpoint leaf `C_i` into head `checkpoint.checkpoints_root`, requiring `checkpoint_proof.tree_size == checkpoint.tree_size` (when `entry_checkpoint` is absent, `checkpoint_proof` proves head `checkpoint` itself at `leaf_index == checkpoint.tree_size - 1` inside `checkpoint.checkpoints_root`).
   - Reject (`TICKET_PROOF_INVALID`) unless `0 <= leaf_index < tree_size`, `tree_size > 0`, `len(leaf_hash) == 32`, `leaf_payload_hex` is strict lowercase hex, and every element of `audit_path[]` is strict lowercase 64-char hex (32 bytes).
   - Set `fn = leaf_index`, `sn = tree_size - 1`, `h = leaf_hash`.
   - For each `sib` in `audit_path[]`:
     - **If `sn == 0`: refuse `TICKET_PROOF_INVALID`** (prevents trailing-sibling forgery!).
     - If `(fn & 1) == 1` OR `fn == sn`: `h = H_node(sib || h)`, and while `(fn & 1) == 0` and `fn != 0`: `fn >>= 1; sn >>= 1`.
     - Else: `h = H_node(h || sib)`.
     - Shift `fn >>= 1; sn >>= 1`.
   - After the loop, verify **`fn == 0` AND `sn == 0` AND `h == expected_root`** (`TICKET_PROOF_INVALID` otherwise).
2. **RFC 9162 Consistency Proof (`merkle_consistency(first_size, second_size, first_root, second_root, proof_hashes[])`):**
   - Binds strictly to **`checkpoint.checkpoints_root`** with `first_size = persisted.tree_size`, `second_size = checkpoint.tree_size`, `first_root = persisted.checkpoints_root`, `second_root = checkpoint.checkpoints_root`, using `H_node(L, R) = H_tag("seallink-log-ckpt-node/1", L || R)` and `H_empty = H_tag("seallink-log-ckpt-empty/1", b"")`.
   - Reject (`TICKET_PROOF_INVALID`) unless `0 <= first_size <= second_size` and every element of `proof_hashes[]` is exact 32 bytes.
   - **Empty-Log Base Case (`first_size == 0`):** Admit iff `len(proof_hashes) == 0` AND `first_root == H_empty` (and if `second_size == 0`, ALSO `second_root == first_root`).
   - **Equal-Size Case (`first_size == second_size > 0`):** Admit iff `len(proof_hashes) == 0` and `first_root == second_root` (if `first_root != second_root` under valid witness signatures on BOTH checkpoints -> `TRUST_LOG_COMPROMISED`; otherwise non-closing `TICKET_PROOF_INVALID`!).
   - **Growth Case (`0 < first_size < second_size`):** Follow RFC 9162 §2.1.4.2 verbatim: let `p = [first_root] + proof_hashes` when `first_size` is a power of two (`(first_size & (first_size - 1)) == 0`), else `p = list(proof_hashes)`. **If `len(p) == 0`: refuse `TICKET_PROOF_INVALID` BEFORE indexing `p[0]`!** Let `fn = first_size - 1`, `sn = second_size - 1`; while `(fn & 1) == 1`: `fn >>= 1; sn >>= 1`; initialize `fr = sr = p[0]`; for each `c` in `p[1:]`: if `sn == 0` refuse; if `(fn & 1) == 1` or `fn == sn`: `fr = H_node(c, fr); sr = H_node(c, sr)` and while `(fn & 1) == 0` and `fn != 0`: `fn >>= 1; sn >>= 1`; else `sr = H_node(sr, c)`; shift `fn >>= 1; sn >>= 1`. After the loop, verify `sn == 0` AND `fr == first_root` AND `sr == second_root`.
   - **CRITICAL Non-Closing MITM Guard:** Because `proof_hashes[]` itself is **unsigned** wire transport data, ANY mathematical failure of `merkle_consistency` MUST refuse **non-closing `TICKET_PROOF_INVALID` with ZERO `durable_close` obligation!** A network MITM corrupting `consistency_proof` bytes MUST NEVER brick a client with `TRUST_LOG_COMPROMISED`!
3. **SealLink `v1.0.0-draft.25` Fixed-Depth-256 Sparse Merkle Tree (`SMT256`) Proof (`smt256_verify(proof, denials_root, checkpoint.revocation_state_seq)`):**
   - **Closed Denial Key Grammar & Exact Formulas:** `denial_key` MUST match `^(act|rel|cred|target):[0-9a-f]{64}\|\*$`, constructed strictly as:
     - `target:<target_sha256>|*` where `target_sha256 = H_tag("seallink-artifact-id/1", JCS({"digest": ai.digest, "scheme": ai.scheme})).hex()`,
     - `rel:<release_id>|*` where `release_id = release.payload.release_id`,
     - `act:<act_id>|*` where `act_id = notary.payload.act_id`,
     - `cred:<cred_id>|*` where `cred_id = SHA256(JCS(signatures.policy)).hex()` (exact match with Namecoin L1 `{"p": "<sha256>"}` role policy hash!).
   - **Plain SHA-256 Key Path:** Compute 32-byte key hash **`k = SHA256(UTF8(denial_key))`** (byte-identical to SealLink `SPEC-05` §179–203!). Bit `d` (`0 <= d <= 255`, depth `0` = root child, depth `255` = leaf) is `(k[d >> 3] >> (7 - (d & 7))) & 1`.
   - **Canonical Precomputed Empty Subtree Defaults:** `D[0] = H_tag("seallink-smt-empty/1", b"")` (leaf-level empty hash, i.e., `E[256] = D[0]`), and for height `h = 1..256`: `D[h] = H_tag("seallink-smt-node/1", D[h-1] || D[h-1])` (equivalently `E[d] = D[256 - d]`).
   - **Leaf Value Binding (`absent` vs. `included`), Role Check Precedence & Tombstone Semantics:**
     - If `state == "absent"`: `state_record_content_addr` MUST be omitted, and `cur = D[0]` (`E[256]`).
     - If `state == "included"`: `state_record_content_addr` (`Hex64`, 32-byte `SHA-256(JCS(state_record))` content address of the wrapped signed `seallink-log-revocation/1` or `seallink-log-reinstatement/1` record) is REQUIRED, and **`cur = H_tag("seallink-smt-leaf/1", k || bytes.fromhex(state_record_content_addr))`**. `TrustTicket.state_records[]` MUST carry the verified wrapped record signed by a pinned `revocation_authority` anchor (missing `revocation_authority` role MUST refuse **`CRYPTO_KEY_INVALID`** strictly BEFORE `state_seq` checks!) matching `(denial_key, state_record_content_addr)` with exact integer (non-boolean) `1 <= payload.state_seq <= checkpoint.revocation_state_seq` (`TICKET_PROOF_INVALID` otherwise; `seallink-log-reinstatement/1` requires `payload.state_seq >= 2` and `payload.prev_record_id`).
     - **Unconditional Local Tombstone Check & Notary Scoping (`MED-02`, `MED-03`):** Before admitting ANY SMT proof (whether `state == "included"` or `state == "absent"`), Core MUST check whether a local permanent tombstone is already active in `curator-trust-state/2`; if active, immediately emit closing `TRUST_REVOKED_PERMANENT`. Before committing ANY NEW permanent `TRUST_REVOKED_PERMANENT` tombstone from a checkpoint, verifiers MUST confirm checkpoint freshness (`now_utc - checkpoint.issued_at_unix <= checkpoint_max_age_seconds`; stale checkpoints refuse non-closing `TRUST_VERIFICATION_UNAVAILABLE`). On a fresh checkpoint with an included `seallink-log-revocation/1`: `target:`, `rel:`, and release-issuer `cred:` revocations trigger closing **`TRUST_REVOKED_PERMANENT`** on the artifact; a revoked notary `act:` or notary `cred:` persists the notary tombstone and disqualifies that act from quorum and `fail` veto without permanently bricking otherwise valid artifacts.
   - **Exact Bottom-Up Sibling Order & Canonical Compression:** `bitmap_hex` is 64 lowercase hex chars (256 bits, MSB-first bit `d` = depth `d`, `0 <= d <= 255`). `popcount(bitmap_hex)` MUST equal `len(siblings[])`. Elements of `siblings[]` are ordered strictly **bottom-up**: **`siblings[0]` corresponds to the deepest set bit (largest `d <= 255`), advancing sequentially upward to the shallowest set bit (smallest `d >= 0`)**. Walking `d` from `255` down to `0` (height `h = 256 - d` from `1` to `256`): if bit `d` is `1`, consume the next 32-byte sibling `sib` (refusing `TICKET_PROOF_INVALID` if `sib == D[h-1]`, non-canonical compression!), else `sib = D[h-1]`. Update `cur = H_tag("seallink-smt-node/1", cur || sib)` when `bit(k, d) == 0`, else `H_tag("seallink-smt-node/1", sib || cur)`. After depth `0`, verify `cur == denials_root` (`TICKET_PROOF_INVALID` otherwise).
   - **Ticket Denial-Set Completeness & Cross-Object Binding (`ticket_cross_binding_mismatch`):** Every `curator-trust-ticket/2` MUST verify ALL of the following BEFORE admission (refusing `TICKET_PROOF_INVALID`, `reason = "ticket_cross_binding_mismatch"` on any mismatch):
     1. Verified `Smt256Proof` entries exist for **`target:<target_sha256>|*`**, **`rel:<release_id>|*`**, **`act:<act_id>|*` for EVERY notarization act** in `notarizations[]`, AND **`cred:<cred_id>|*` for the release issuer AND EVERY counted notary** (where `cred_id = SHA256(JCS(signatures.policy)).hex()`);
     2. `log_id` MUST match identically across `checkpoint.log_id`, every `entry_checkpoint.log_id`, `release.payload.log_id`, every `notary.payload.log_id`, every `state_records[].payload.log_id`, persisted HWM `log_id`, any anchor's pinned `log_id`, and every `OfflineBundle` checkpoint and ticket;
     3. **`H_tag("seallink-artifact-id/1", JCS({"digest": release.payload.artifact.digest, "scheme": release.payload.artifact.scheme})).hex() == ticket.target_sha256`** AND `notary.payload.target_sha256 == ticket.target_sha256` for every act in `notarizations[]`;
     4. `signatures.policy` is NEVER self-authenticating: `release.signatures` MUST verify against a pinned `role: "release_issuer"` `TrustAnchor` (`policy_sha256` match or single-key `m == 1 && pks == [anchor.pubkey] && alg == anchor.alg`), `notary.signatures` MUST verify against a pinned `role: "notary"` `TrustAnchor`, and every `state_records[]` entry MUST verify against a pinned `role: "revocation_authority"` `TrustAnchor`, with EVERY signature in `sigs[]` verifying cryptographically;
     5. `len(notarization_inclusion_proofs) == len(notarizations)`, and BOTH `release_inclusion_proof` and every `notarization_inclusion_proofs[j]` verify `BatchMerkleProof` (`leaf_preimage = H_tag("seallink-log-entry/1", 0x01 || SHA256(JCS(record)))`, `batch_proof.tree_size == target_ckpt.batch_size`) AND `CheckpointsInclusionProof` (`checkpoint_proof.tree_size == checkpoint.tree_size`) against `checkpoint.checkpoints_root`.

- `PR-REGS-003` (`decided`) **Distinct-Lineage Witness & Notary Quorum, Freshness & PQC Enforcement:** Verifiers MUST collapse `supersedes_key_id` rotation chains to their canonical `lineage_root_id` (rejecting cycles, dangling refs, duplicate `key_id`, and duplicate `(alg, pubkey)` or `policy_sha256` on config load). Every `curator-registry-checkpoint/2` MUST verify at least the locally pinned `witness_threshold` valid signatures over distinct **`lineage_root_id`** (and distinct `(alg, pubkey)` key material) from `trust_anchors[]` carrying `role == "registry_witness"` (multiple signatures from the same key, duplicate key material, or one rotation lineage count ONCE), all meeting `crypto.min_suite` and absent from `crypto.denied_algorithms`. Likewise, Gatekeeper notary quorum (`trust.notary_quorum`) MUST count strictly over distinct **`lineage_root_id`** (and distinct `(alg, pubkey)` / `policy_sha256` key material) bearing `role == "notary"` (multiple acts from one notary or its rotated keys count ONCE toward quorum!). Any checkpoint with `issued_at_unix > now_utc + trust.clock_skew_seconds` MUST refuse `TICKET_PROOF_INVALID` (`reason: "checkpoint_future_dated"`). After ruling out `TRUST_LOG_COMPROMISED`, any checkpoint with `now_utc - issued_at_unix > trust.checkpoint_max_age_seconds` MUST refuse non-closing `TRUST_VERIFICATION_UNAVAILABLE` (`reason: "checkpoint_stale"`) BEFORE committing any permanent `TRUST_REVOKED_PERMANENT` tombstone. Unmet witness quorum refuses `CRYPTO_SIGNATURE_INVALID`; invalid Merkle or SMT proof refuses `TICKET_PROOF_INVALID`.
- `PR-REGS-004` (`decided`) **Equivocation & Rollback Closure (`D-03`, `B-11`):**
  1. **Exact Multi-Axis Equivocation Check Runs FIRST (Under Valid Witness Signatures ONLY; Before Rollback & Staleness; Never Closes Healthy Growth; Never Fires on Unsigned Proofs):**
     - **Prerequisites:** Equivocation detection runs **ONLY AFTER** `checkpoint.witness_signatures[]` passes `PR-REGS-003` signature/quorum verification (`witness_signed == true`). Unverified or forged checkpoints MUST refuse `CRYPTO_SIGNATURE_INVALID` and MUST NEVER emit `TRUST_LOG_COMPROMISED` or `pending_close`!
     - If `checkpoint.checkpoint_seq == persisted.checkpoint_seq` and ANY of `(tree_size, checkpoints_root, batch_root, denials_root, revocation_state_seq)` differs from persisted HWM, emit closing verdict `TRUST_LOG_COMPROMISED` (`reason: "checkpoint_equivocation"` / `"tree_size_or_batch_root_equivocation"`).
     - If `checkpoint.tree_size == persisted.tree_size` and `checkpoint.checkpoints_root != persisted.checkpoints_root` (even when `checkpoint.checkpoint_seq > persisted.checkpoint_seq`!), emit closing verdict `TRUST_LOG_COMPROMISED` (`reason: "checkpoint_equivocation"`).
     - If `checkpoint.checkpoint_seq > persisted.checkpoint_seq` and EITHER `checkpoint.tree_size < persisted.tree_size` OR `checkpoint.revocation_state_seq < persisted.revocation_state_seq`, emit closing verdict `TRUST_LOG_COMPROMISED` (`reason: "tree_size_or_batch_root_equivocation"`).
     - If `checkpoint.checkpoint_seq < persisted.checkpoint_seq` and EITHER `checkpoint.tree_size > persisted.tree_size` OR `checkpoint.revocation_state_seq > persisted.revocation_state_seq` (witness-signed timeline fork!), emit closing verdict `TRUST_LOG_COMPROMISED` (`reason: "log_state_divergence"`).
     - If `checkpoint.checkpoint_seq > persisted.checkpoint_seq` and `checkpoint.revocation_state_seq == persisted.revocation_state_seq`: `tree_size`, `checkpoints_root`, and `batch_root` are EXPECTED to advance (normal checkpoint growth with zero new revocations -> **Admit** after verifying RFC 9162 consistency!), while `denials_root` MUST equal `persisted.denials_root` (if `denials_root` differs at equal `revocation_state_seq` under valid witness signatures -> `TRUST_LOG_COMPROMISED` with `reason: "checkpoint_equivocation"`!).
     - If an unsigned `consistency_proof` fails verification for a witness-signed newer checkpoint, refuse **non-closing `TICKET_PROOF_INVALID`** (ZERO `durable_close`, preventing MITM DoS!).
  2. Otherwise, if `checkpoint.checkpoint_seq < persisted.checkpoint_seq` OR `checkpoint.revocation_state_seq < persisted.revocation_state_seq`, refuse **`REVOCATION_STATE_ROLLBACK`**.
  3. On `TRUST_LOG_COMPROMISED`, mutating verbs commit durable log closure in `curator-trust-state/2` under `<manager-home>/locks/trust.lock` BEFORE returning (returning `OUTCOME_UNKNOWN` exit `6` if commit fails), while read-only verbs report `pending_close` with zero disk writes.
- `PR-REGS-005` (`decided`) **Cursor Snapshot Boundary (`D-04`):** Paginated HTTPS registry queries (`GET /v2/logs/{log_id}/entries`) MUST bind every page to a single immutable `checkpoint_seq` cursor. If the server advances or switches `checkpoint_seq` mid-pagination, clients MUST treat the enumeration as incomplete (`complete: false`) and refuse `STATE_CONTENTION` (`reason: "cursor_snapshot_changed"`) rather than stitching inconsistent pages.
- `PR-REGS-006` (`decided`) **Gatekeeper Policy & Offline Bundles (`D-05`):**
  1. Local Gatekeeper evaluates all non-revoked verified `seallink-notary/1` acts against `target_sha256`: ANY verified `"fail"` claim verdict from a non-revoked trusted notary vetoes admission (`ARTIFACT_POLICY_DENIED`, `reason: "fail_verdict_veto"`); an active non-reinstated `seallink-log-revocation/1` for `target:`, `rel:`, or release-issuer `cred:` closes with `TRUST_REVOKED_PERMANENT`, while a revoked notary `act:` or notary `cred:` persists the notary tombstone and disqualifies that act from quorum and veto without permanently bricking valid artifacts.
  2. Air-gapped `curator-offline-bundle/2` files (imported via `curator trust import-bundle`) MUST carry pinned PQC `bundle_signatures[]`, bind identical `log_id` across bundle header, all checkpoints, and all tickets, satisfy all-or-nothing proof and monotonic rollback/equivocation checks BEFORE any disk write, and refuse `TICKET_PROOF_INVALID` (`reason: "bundle_key_unpinned"`) if signed by an unpinned key.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `registry-service-v1` disabled.
2. `WIRE_SIZE` / `WIRE_JSON` / `WIRE_NOT_CANONICAL` / `WIRE_MEMBER` — malformed JCS or `null` in signed SealLink payload.
3. `CRYPTO_ALG_DENIED` / `CRYPTO_ALG_UNSUPPORTED` / `MODULE_UNSUPPORTED` (disabled signature module) / `CRYPTO_SUITE_POLICY_DENIED` / `CRYPTO_KEY_INVALID` / `CRYPTO_SIGNATURE_INVALID` — invalid PQC signature, missing `revocation_authority` role, or witness quorum.
4. `TRUST_LOG_COMPROMISED` (verdict `close` / `pending_close`) — verified witness-signed checkpoint equivocation or timeline fork (evaluated BEFORE rollback and BEFORE staleness).
5. `REVOCATION_STATE_ROLLBACK` — regressed `checkpoint_seq` or `revocation_state_seq`.
6. `TICKET_PROOF_INVALID` — invalid RFC 9162 inclusion/consistency proof, SMT256 denial proof, future-dated checkpoint, or unpinned offline bundle.
7. `TRUST_VERIFICATION_UNAVAILABLE` — registry unreachable or checkpoint stale beyond `checkpoint_max_age_seconds` (evaluated BEFORE committing new permanent `TRUST_REVOKED_PERMANENT` tombstones from an expired checkpoint; pre-existing local tombstones still close unconditionally!).
8. `TRUST_REVOKED_PERMANENT` (verdict `close` / `pending_close`) — pre-existing local tombstone OR active fresh-checkpoint revocation for `target:`, `rel:`, or release-issuer `cred:` (revoked notary `act:`/`cred:` persists tombstone and disqualifies the act without bricking valid artifacts).
9. `ARTIFACT_POLICY_DENIED` — Gatekeeper distinct-lineage notary quorum unmet or non-revoked `"fail"` claim veto.

---

## 6. Conformance & Vector Mapping

- **Required For:** `registry-service`; optional for `core-store`, `core-launch`, and `trust-verifier`.
- **Vectors:** `registry-checkpoint-valid-schema`, `registry-smt256-proof-invalid-refuses`, `registry-fail-verdict-veto-refuses`, `registry-offline-bundle-unpinned-key-refuses`, and `registry-merkle-inclusion-admit` in `vectors/security-conformance.json`.
