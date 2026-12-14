# PROFILE-seallink-trust-v1: Decentralized SealLink `PROFILE-artifact-v1` Verification & SealLink `v1.0-draft.27` Invocation Interop

- **Version:** `2.0.0-draft.13`
- **Status:** `decided`
- **Module ID:** `seallink-trust-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`PROFILE-registry-service-v1`](PROFILE-registry-service-v1.md), [`PROFILE-custody-signer-v1`](PROFILE-custody-signer-v1.md), [`PROFILE-service-broker-v1`](PROFILE-service-broker-v1.md) *(optional PQC-ledger and SealLink `v1.0-draft.27` interop profile; self-contained Curator PQC v4 parity per `DEC-28`, zero external SealLink Git tag pin)*

---

## 1. Scope, Module Tag & Explicit Non-Goals

This optional profile governs **two strictly separated interoperability domains** (with zero external SealLink Git tag pin per `DEC-28`):

- **Domain (A) — Curator PQC Artifact Trust (`PROFILE-artifact-v1` over `seallink-ledger`):** Decentralized artifact verification via `trust-verifier/1` supporting **Tier-1 ChainView** (authenticated local/federated node chainview) and **Tier-2 SPV** (self-contained block-header chain + Merkle inclusion proof) over `seallink-ledger` with Zero-Exposure Rolling Custody on Namecoin L1 (`nc28.0`) and 100% Post-Quantum L2 signatures over `H_tag512` (zero `bip340` in Curator PQC artifact trust).
- **Domain (B) — SealLink `v1.0-draft.27` Invocation Interoperability (`seallink_invocation_broker` & Stateful Guardian Intake):** Out-of-sandbox autonomous/ward delegation invocation, pre-provisioned Depth-2 lanes, exploratory Pattern 2b `seallink-session-open/1` `compute` sessions, exploratory sovereign local `wallet`, and stateful `agent/guardian-message` executor intake using `custody-signer/1` (`profile: "seallink_v1"`, 32-byte `H_tag` classical `DeviceKeySpec` algorithms strictly isolated from Domain A).

- `PR-SLNK-001` (`decided`) **Fail-Closed Module Gate & Domain Separation:** If `seallink-trust-v1` is disabled, `seallink-ticket/1`, `seallink-ledger` verification requests, and SealLink `v1.0-draft.27` invocation/delegation flows MUST refuse `MODULE_UNSUPPORTED`. Domain (A) Curator PQC artifact trust (`profile: "curator_v2"`, `H_tag512`, PQ-only L2) and Domain (B) SealLink `v1.0-draft.27` invocation interop (`profile: "seallink_v1"`, 32-byte `H_tag`, classical `DeviceKeySpec`) MUST remain strictly separated (`PROFILE-custody-signer-v1` `PR-CUST-004`).
- **Explicit Non-Goals:** Curator Core NEVER embeds a blockchain P2P node or miner; all ledger header validation and SPV proof checking executes behind `trust-verifier/1` (`SPEC-05` `CR-PROV-007`), all invocation signing executes behind `custody-signer/1`, and all outbound invocation transport executes behind `service-broker/1` (`seallink_invocation_broker`). Private signing keys NEVER enter a Tier 2 sandbox.

---

## 2. Honest Threat Model

- **Three-Level Optional PQC-Ledger Interop (`SPEC-04` `CR-PLCY-006`, `DEC-28`):**
  1. **Level 1 (Data Isomorphism):** `ArtifactIdentity`, `seallink-artifact-id/1` (`target_sha256`), and wrapped `{"payload": ..., "signatures": SealLinkSignatureSet}` envelopes (`seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1`) are 100% byte-identical between `PROFILE-registry-service-v1` and `PROFILE-seallink-trust-v1`.
  2. **Level 2 (Post-Quantum Native L2 over `H_tag512` & Zero-Exposure Rolling Custody L1):** ALL L2 role `SealLinkThresholdPolicy` roles (`grant`, `cred`, `notary`, `release`, `receipt_key`, `auth`, `devices`) are **100% Post-Quantum ONLY at the JSON Schema level (`min_role_pq_category >= 1`, `CryptoPolicyParam.min_pq_category ∈ {1, 2, 3, 5}` under `pqc-or-hybrid`/`pqc-only`, `{0, 1, 2, 3, 5}` under `transitional`)** across the exact **6** `PQRoleAlgorithm` values (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, strict unpadded `base64url` per `SL-WIRE-012`, signing over 64-byte `signing_digest_512 = H_tag512(record_type, JCS(body))` with intra-policy hybrid component uniqueness `SL-IDEN-003`), while the 7th Core `mti_pq` algorithm `ssh-mldsa44-ed25519` is scoped strictly to `SignatureEntry` (SSH/Git/qualification/witness/RC.1 signatures, NOT inside `SealLinkThresholdPolicy`), paired with `x25519+ml-kem-768` / `ml-kem-768` TLS 1.3 & Tailscale transport. **`bip340` is 100% removed from L2.** In Namecoin L1 (`nc28.0`), names use Zero-Exposure Rolling Custody (`rolling_owner`, compact wire tag `"c":"r"`, `hashlocked_key` / `hashlocked_multisig` via `ecdsa-secp256k1-bip66` + `hash160`), and L2 role `ThresholdPolicy` sets are committed strictly as compact SHA-256 hashes **`{"p": SHA256(JCS(ThresholdPolicy))}`** (never placing raw multi-kilobyte PQC public keys in Namecoin L1 values). Classical `ecdsa-secp256k1-bip66` (`family: "l1_consensus_signature"`) is **strictly isolated inside Namecoin L1 UTXO seals** until PQ-L1 / Namecoin upgrade and MUST NEVER be accepted for L2 artifact, release, notary, revocation, or checkpoint signatures (`CRYPTO_ALG_UNSUPPORTED`).
  3. **Level 3 (Tiered Ledger Finality & Comparison-Peer Hardening):** For Domain (A) artifact trust, Tier-1 ChainView trusts a pinned ChainView endpoint while Tier-2 SPV independently verifies PoW/finality header chains and Merkle inclusion without trusting any single HTTP witness. For Domain (B) live `seallink_invocation_broker` and stateful `agent/guardian-message` executors, Tier-1 ChainView MUST additionally pair the Namecoin reading node with **at least ONE independent comparison peer** (`PR-SLNK-005`) to detect eclipse or stale-view attacks.

---

## 3. Canonical Data Model & Schema References

- **Domain (A) Curator Artifact Trust Records** live in [`schemas/curator-trust-records.schema.json`](../schemas/curator-trust-records.schema.json):
  - `seallink-ticket/1` (`#/$defs/SealLinkTicketRef`),
  - `seallink-release/1` (`#/$defs/ReleaseRecord`),
  - `seallink-notary/1` (`#/$defs/ArtifactNotarization`),
  - `seallink-log-revocation/1` (`#/$defs/LogRevocation`),
  - `seallink-log-reinstatement/1` (`#/$defs/LogReinstatement`).
- **Domain (B) External SealLink `v1.0-draft.27` Interoperability Wire Types** are classified under `external_interop_types` in [`registry/object-types.json`](../registry/object-types.json) (not Curator-owned wire schemas or `reserved_internal_domains`):
  - `seallink-invocation/1`,
  - `seallink-session-open/1`,
  - `seallink-grant/1`,
  - `seallink-receipt/1`.

---

## 4. Deterministic Verification Rules

- `PR-SLNK-002` (`decided`) **Exact `seallink-artifact-id/1` Parity:** Every `seallink-ticket/1` verification MUST independently recompute `target_sha256 = H_tag("seallink-artifact-id/1", JCS({"digest": ai.digest, "scheme": ai.scheme}))` strictly excluding `params` (`SPEC-01` `CR-WIRE-005`) and refuse `CRYPTO_DIGEST_MISMATCH` if it differs from the ticket or release record.
- `PR-SLNK-003` (`decided`) **Zero-`null` Signed Payload Discipline:** Signed SealLink records (`seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1`) MUST omit absent optional properties rather than encoding `null` (`SL-WIRE-004..006`). Any `null` member inside a signed SealLink payload MUST refuse `WIRE_MEMBER` (`reason: "null_where_absent_required"`).
- `PR-SLNK-004` (`decided`) **Tier-1 / Tier-2 Finality & Mandatory Closure Propagation:**
  1. `trust-verifier/1` MUST return explicit `verification_tier` (`tier1_chainview` or `tier2_spv`), `anchor_height`, `revocation_state_seq`, and `verdict` (`admit | refuse | close`).
  2. Core enforces `min_verification_tier` policy (if `tier2_spv` is required and only `tier1_chainview` is offered, refuse `ARTIFACT_POLICY_DENIED`).
  3. Any `TRUST_LOG_COMPROMISED` or `TRUST_REVOKED_PERMANENT` closing verdict propagates through Core's mandatory obligation pipeline (`SPEC-01` `CR-WIRE-008`).

- `PR-SLNK-005` (`decided`) **SealLink `v1.0-draft.27` Invocation Interop (`autonomous`, `ward`, Pre-Provisioned Depth-2 & Stateful Guardian Intake):**
  1. **Public Read-Only Identity Inside Sandbox:** Sandboxed Tier 2 agents receive strictly public read-only identity artifacts: `CURATOR_AGENT_SEALLINK_NAME`, `agent_mode ∈ {"autonomous", "ward"}`, optional `origin_id`, and read-only `grants_inventory`. Private signing keys NEVER enter Tier 2.
  2. **Pattern 1 (`autonomous`, `recipient.mode = "name"`):**
     - Off-chain presentation bundles MUST include **BOTH** **`recipient_auth_proof`** AND **`recipient_manifest`** proving active signing-key inclusion in `manifest.sets.auth` (missing or unverified presentation refuses **`DELEGATION_VERIFICATION_FAILED`**, `reason: "delegation_missing"` / `"delegation_revoked"`).
     - `seallink_invocation_broker` (`PROFILE-service-broker-v1`) MUST query a live **Tier-1 `ChainView` paired with at least ONE independent comparison peer** alongside the Namecoin reading node.
     - Remote executors MUST be authenticated via `service.tls_spki_sha256` OR a verified `transport-binding` in `manifest.sets.certs`. Operator-local UDS executors MUST be dialed strictly from operator-local configuration and NEVER from `manifest.service.endpoint`.
     - Invocations (`seallink-invocation/1`) MUST be signed via `custody-signer/1` (`profile: "seallink_v1"`), and returned `seallink-receipt/1` objects MUST be verified against `service.receipt_key`.
  3. **`ward` Agents & `forbid_ward` Enforcement:** Guardian approvals authorize grant issuance on behalf of a `ward` and **NEVER override `forbid_ward = true`** on `recipient.mode = "name"`; attempting name-mode autonomous invocation for a `ward` MUST refuse **`DELEGATION_VERIFICATION_FAILED`** (`reason: "ward_autonomous_forbidden"`, exit `3`). Grants received by a `ward` MUST use `recipient.mode = "key"` (or `"group"`) pinned to a custody key held in `custody-signer/1`.
  4. **Pre-Provisioned Depth-2 (Long-Lived Lanes ONLY):** Ephemeral disposable Depth-2 lanes are permanently retired. Long-lived pre-provisioned Depth-2 lanes MUST distinguish pre-confirmed L1 row coins from individual child issuance anchors (`0x01`), MUST require `recipient.mode = "name"` plus a live `MemberEntryProof` for `member_class`, MUST enforce a separated `delegate.child_seal_key`, and MUST allow notary-only `stop_coin` strictly when `notary_mode != "none"` (forbidding `stop_coin` whenever `notary_mode == "none"`).
  5. **Stateful `agent/guardian-message` Intake (`strict_drop` & Settlement Replay Hardening):**
     - External `agent/guardian-message` intake MUST default to `delivery_mode = "strict_drop"` and operate as a stateful SealLink Executor backed by a **`FencedJournal`**, an **external CAS witness**, and a **live Tier-1 `ChainView` with at least ONE independent comparison peer**.
     - Intake MUST unconditionally **reject bearer sessions** (`DELEGATION_VERIFICATION_FAILED`, `reason: "seallink_session_invalid"`), MUST verify **`event_class == "effect_grant"`** and **`revocation.mode == "seal"`**, MUST verify external `pinned_ward_origin_id`, live revision, disjoint guardian keys, raw-message digest, and canonical `frame_sha256`, and MUST emit a **signed BIP-340 `seallink-receipt/1`** (omitting `alg` in wire output via `custody-signer/1`, `profile: "seallink_v1"`).
     - **Orphan / Duplicate Settlement & Post-Recovery Replay Hardening:** Stateful executors MUST fail closed on orphan settlements, duplicate settlement records, and post-recovery replay attempts across journal restarts with **`DELEGATION_VERIFICATION_FAILED`** (`reason: "settlement_replay_or_orphan"`).

- `PR-SLNK-006` (`open`) **Pattern 2b `seallink-session-open/1` Exploratory `compute` Alignment (tracked in `OPEN-QUESTIONS.md`):**
  1. **Revocable Seal-Mode Backing Grant:** The backing `seallink-grant/1` MUST use `revocation.mode = "seal"` (`kind = "revocable"`, NEVER `window_only` or `single_use`). Any SealLink `SESSION_INVALID` condition MUST map fail-closed to **`DELEGATION_VERIFICATION_FAILED`** (`reason: "seallink_session_invalid"`).
  2. **`op = "open"`:** `session_id` is FORBIDDEN; enforce **`iat <= decision_now < exp <= min(decision_now + 3600, not_after_unix)`**, active `not_after_unix` (`delegation_expired` on expiry), matching **`slot_binding`**, and complete coverage of **`required_quotas`** (`seallink/tokens`, `seallink/cost`) with **`resource == target`**.
  3. **`op = "extend"` (Strict 4-Step Verification Order):** `session_id` is REQUIRED; execute strictly in this order:
     1. Target session referenced by `session_id` MUST exist, MUST NOT be closed, and MUST be **non-expired** (`decision_now < current_session.exp`);
     2. Verify ALL **opener/root seals and `member_class` seals** from the backing grant remain unrevoked and preserved (bound opener/grant identity unchanged) **STRICTLY BEFORE** re-verifying the backing grant (`DELEGATION_VERIFICATION_FAILED`, `reason: "delegation_revoked"`);
     3. Re-verify the backing grant and enforce ALL `open` checks (`iat`/`exp`/`not_after_unix`/`slot_binding`/`required_quotas`/`resource == target`);
     4. **Strict Quota-Tuple Preservation & Non-Widening:** EVERY previously declared **`(kind, resource, unit, window)`** tuple in `current_session.quotas` MUST remain present in `extend.quotas` (omitting or dropping any previously declared quota tuple refuses **`DELEGATION_VERIFICATION_FAILED`**, `reason: "seallink_session_invalid"`) AND every ceiling in `extend.quotas` MUST be monotonically `<=` the existing session's active ceiling (forbidding widening existing quotas or adding unauthorized quota budgets).
  4. **`op = "close"`:** `session_id` is REQUIRED; exempt from `+3600`, `not_after_unix`, and required-quota coverage, passing **`quotas: []`** to satisfy schema.
  5. **`token_sha256` Non-Reuse Rule:** `token_sha256` MUST equal `SHA256(UTF8(bearer_token))`. Reusing ANY historical `token_sha256` digest across sessions or rotations is strictly forbidden (`DELEGATION_VERIFICATION_FAILED`, `reason: "seallink_session_invalid"`), with the **SOLE permitted exception** of a non-rotating `extend` presenting that same session's currently active token.
  6. **Session-Use (`compute`) & `:p1` Bearer Isolation:** `(action, target, arguments)` are passed on session-use; re-verify proof path, seals, and quotas on EVERY call with atomic session, own, and row accounting. The real 64-hex `bearer_token` stays strictly inside `:p1` outside Tier 2, while the sandbox receives strictly a prefix-bound `brokered_placeholder` (`PROFILE-network-gateway-v1`).

- `PR-SLNK-007` (`open`) **Sovereign Local `wallet` Exploratory Execution (tracked in `OPEN-QUESTIONS.md`):**
  - Sovereign local `wallet` execution MUST unconditionally forbid bearer sessions (`DELEGATION_VERIFICATION_FAILED`, `reason: "seallink_session_invalid"`) and MUST independently execute all 12 verification steps locally without trusting remote session delegation.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `seallink-trust-v1` disabled.
2. `WIRE_NOT_CANONICAL` / `WIRE_MEMBER` — non-canonical JCS or `null` inside signed SealLink payload.
3. `CRYPTO_ALG_DENIED` / `CRYPTO_ALG_UNSUPPORTED` / `MODULE_UNSUPPORTED` (disabled signature module) / `CRYPTO_SUITE_POLICY_DENIED` / `CRYPTO_SIGNATURE_INVALID` / `CRYPTO_DIGEST_MISMATCH`.
4. `TRUST_LOG_COMPROMISED` (verdict `close` / `pending_close`) — ledger equivocation or checkpoint fraud.
5. `REVOCATION_STATE_ROLLBACK` — regressed `revocation_state_seq`.
6. `TRUST_REVOKED_PERMANENT` (verdict `close` / `pending_close`, pre-existing local artifact/release-issuer tombstone) — pre-existing local tombstone closes unconditionally BEFORE availability/staleness checks.
7. `TRUST_VERIFICATION_UNAVAILABLE` — ChainView/SPV verifier unreachable or checkpoint stale beyond `checkpoint_max_age_seconds` (evaluated BEFORE committing any new permanent `TRUST_REVOKED_PERMANENT` tombstone from an expired checkpoint, matching `SPEC-04 CR-PLCY-010`).
8. `TRUST_REVOKED_PERMANENT` (verdict `close` / `pending_close`, fresh-checkpoint remote revocation) — active denial key on a fresh verified checkpoint.
9. `DELEGATION_VERIFICATION_FAILED` — Domain (B) invocation/session/guardian verification failures (`delegation_missing`, `delegation_expired`, `delegation_revoked`, `ward_autonomous_forbidden`, `seallink_session_invalid`, or `settlement_replay_or_orphan`).
10. `ARTIFACT_POLICY_DENIED` — unmet verification tier, quorum, or `"fail"` claim veto.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`seallink-trust-v1` module, `trust-verifier` class).
- **Vectors:** `seallink-artifact-target-id-golden` (`vectors/wire-jcs-and-hashes.json`), `seallink-ticket-ref-valid-schema`, `seallink-release-refuse-null-optional-member`, `seallink-tier2-spv-required-refuses-tier1`, and `d13-slnk-*` (`autonomous` presentation bundle, Tier-1 ChainView comparison peer, `ward` `forbid_ward`, pre-provisioned Depth-2, `seallink-session-open/1` `open`/`extend`/`close`/`token_sha256`, sovereign local `wallet`, and stateful guardian intake `strict_drop` + orphan/duplicate/post-recovery settlement replay negatives) in `vectors/security-conformance.json`.
