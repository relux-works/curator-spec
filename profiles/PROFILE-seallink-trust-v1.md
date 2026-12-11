# PROFILE-seallink-trust-v1: Decentralized SealLink `PROFILE-artifact-v1` Verification (`seallink-ledger`)

- **Version:** `2.0.0-draft.10`
- **Status:** `decided`
- **Module ID:** `seallink-trust-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`PROFILE-registry-service-v1`](PROFILE-registry-service-v1.md) *(optional PQC-ledger interop profile; self-contained Curator PQC v4 parity per `DEC-28`, zero external SealLink Git tag pin)*

---

## 1. Scope, Module Tag & Explicit Non-Goals

This optional profile specifies decentralized artifact verification via `trust-verifier/1` against SealLink `PROFILE-artifact-v1` (PQC-ledger interop with zero external SealLink tag pin per `DEC-28`), supporting both **Tier-1 ChainView** (authenticated local/federated node chainview) and **Tier-2 SPV** (self-contained block-header chain + Merkle inclusion proof) over `seallink-ledger` with Zero-Exposure Rolling Custody on Namecoin L1 (`nc28.0`).

- `PR-SLNK-001` (`decided`) **Fail-Closed Module Gate:** If `seallink-trust-v1` is disabled, `seallink-ticket/1` and `seallink-ledger` verification requests MUST refuse `MODULE_UNSUPPORTED`.
- **Explicit Non-Goals:** Curator Core NEVER embeds a blockchain P2P node or miner; all ledger header validation and SPV proof checking executes behind the `trust-verifier/1` out-of-process provider boundary (`SPEC-05` `CR-PROV-007`).

---

## 2. Honest Threat Model

- **Three-Level Optional PQC-Ledger Interop (`SPEC-04` `CR-PLCY-006`, `DEC-28`):**
  1. **Level 1 (Data Isomorphism):** `ArtifactIdentity`, `seallink-artifact-id/1` (`target_sha256`), and wrapped `{"payload": ..., "signatures": SealLinkSignatureSet}` envelopes (`seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1`) are 100% byte-identical between `PROFILE-registry-service-v1` and `PROFILE-seallink-trust-v1`.
  2. **Level 2 (Post-Quantum Native L2 over `H_tag512` & Zero-Exposure Rolling Custody L1):** ALL L2 role `SealLinkThresholdPolicy` roles (`grant`, `cred`, `notary`, `release`, `receipt_key`, `auth`, `devices`) are **100% Post-Quantum ONLY at the JSON Schema level (`min_role_pq_category >= 1`, `CryptoPolicyParam.min_pq_category ∈ {1, 2, 3, 5}` under `pqc-or-hybrid`/`pqc-only`, `{0, 1, 2, 3, 5}` under `transitional`)** across the exact **6** `PQRoleAlgorithm` values (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, strict unpadded `base64url` per `SL-WIRE-012`, signing over 64-byte `signing_digest_512 = H_tag512(record_type, JCS(body))` with intra-policy hybrid component uniqueness `SL-IDEN-003`), while the 7th Core `mti_pq` algorithm `ssh-mldsa44-ed25519` is scoped strictly to `SignatureEntry` (SSH/Git/qualification/witness/RC.1 signatures, NOT inside `SealLinkThresholdPolicy`), paired with `x25519+ml-kem-768` / `ml-kem-768` TLS 1.3 & Tailscale transport. **`bip340` is 100% removed from L2.** In Namecoin L1 (`nc28.0`), names use Zero-Exposure Rolling Custody (`rolling_owner`, compact wire tag `"c":"r"`, `hashlocked_key` / `hashlocked_multisig` via `ecdsa-secp256k1-bip66` + `hash160`), and L2 role `ThresholdPolicy` sets are committed strictly as compact SHA-256 hashes **`{"p": SHA256(JCS(ThresholdPolicy))}`** (never placing raw multi-kilobyte PQC public keys in Namecoin L1 values). Classical `ecdsa-secp256k1-bip66` (`family: "l1_consensus_signature"`) is **strictly isolated inside Namecoin L1 UTXO seals** until PQ-L1 / Namecoin upgrade and MUST NEVER be accepted for L2 artifact, release, notary, revocation, or checkpoint signatures (`CRYPTO_ALG_UNSUPPORTED`).
  3. **Level 3 (Tiered Ledger Finality):** Tier-1 ChainView trusts a pinned ChainView endpoint; Tier-2 SPV independently verifies PoW/finality header chains and Merkle inclusion without trusting any single HTTP witness.

---

## 3. Canonical Data Model & Schema References

All SealLink record schemas live in [`schemas/curator-trust-records.schema.json`](../schemas/curator-trust-records.schema.json):
- `seallink-ticket/1` (`#/$defs/SealLinkTicketRef`),
- `seallink-release/1` (`#/$defs/ReleaseRecord`),
- `seallink-notary/1` (`#/$defs/ArtifactNotarization`),
- `seallink-log-revocation/1` (`#/$defs/LogRevocation`),
- `seallink-log-reinstatement/1` (`#/$defs/LogReinstatement`).

---

## 4. Deterministic Verification Rules

- `PR-SLNK-002` (`decided`) **Exact `seallink-artifact-id/1` Parity:** Every `seallink-ticket/1` verification MUST independently recompute `target_sha256 = H_tag("seallink-artifact-id/1", JCS({"digest": ai.digest, "scheme": ai.scheme}))` strictly excluding `params` (`SPEC-01` `CR-WIRE-005`) and refuse `CRYPTO_DIGEST_MISMATCH` if it differs from the ticket or release record.
- `PR-SLNK-003` (`decided`) **Zero-`null` Signed Payload Discipline:** Signed SealLink records (`seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1`) MUST omit absent optional properties rather than encoding `null` (`SL-WIRE-004..006`). Any `null` member inside a signed SealLink payload MUST refuse `WIRE_MEMBER` (`reason: "null_where_absent_required"`).
- `PR-SLNK-004` (`decided`) **Tier-1 / Tier-2 Finality & Mandatory Closure Propagation:**
  1. `trust-verifier/1` MUST return explicit `verification_tier` (`tier1_chainview` or `tier2_spv`), `anchor_height`, `revocation_state_seq`, and `verdict` (`admit | refuse | close`).
  2. Core enforces `min_verification_tier` policy (if `tier2_spv` is required and only `tier1_chainview` is offered, refuse `ARTIFACT_POLICY_DENIED`).
  3. Any `TRUST_LOG_COMPROMISED` or `TRUST_REVOKED_PERMANENT` closing verdict propagates through Core's mandatory obligation pipeline (`SPEC-01` `CR-WIRE-008`).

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
9. `ARTIFACT_POLICY_DENIED` — unmet verification tier, quorum, or `"fail"` claim veto.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`seallink-trust-v1` module, `trust-verifier` class).
- **Vectors:** `seallink-artifact-target-id-golden` (`vectors/wire-jcs-and-hashes.json`), plus `seallink-ticket-ref-valid-schema`, `seallink-release-refuse-null-optional-member`, and `seallink-tier2-spv-required-refuses-tier1` in `vectors/security-conformance.json`.
