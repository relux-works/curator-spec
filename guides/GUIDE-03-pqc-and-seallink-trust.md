# GUIDE-03: Operating PQC-First Registries & Migrating to SealLink

> **Status:** Informative (non-normative). Normative requirements live in [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`PROFILE-registry-service-v1`](../profiles/PROFILE-registry-service-v1.md), and [`PROFILE-seallink-trust-v1`](../profiles/PROFILE-seallink-trust-v1.md).

---

## 1. Zero-Rewrite Upgrade Path from HTTPS Registry to SealLink

Curator v2 is designed with self-contained PQC v4 parity (`DEC-28`: 64-byte `H_tag512` PQ signing digests, active `allowed_crypto_families` emergency switch, and zero external SealLink Git tag pin) so organizations can start with a lightweight internal PQC-signed HTTPS registry (`PROFILE-registry-service-v1`) on Day 1 and optionally anchor the exact same signed artifacts on decentralized SealLink (`PROFILE-seallink-trust-v1`) with **zero re-signing**:

1. **Identical Artifact Target IDs:** Every skill, tool, and qualification record computes `target_sha256 = H_tag("seallink-artifact-id/1", JCS({"digest", "scheme"}))` (strictly excluding `params`).
2. **Identical Wrapped Signed Envelopes:** Both profiles share `{"payload": ..., "signatures": SealLinkSignatureSet}` for `seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, and `seallink-log-reinstatement/1` (Restricted RFC 8785 JCS, zero `null` members, strict unpadded `base64url`, signed over 64-byte `signing_digest_512 = H_tag512(record_type, JCS(payload))`).
3. **Identical Merkle & SMT256 Proof Semantics:** `denials_root` uses Fixed-Depth-256 SMT (`act:`, `rel:`, `cred:`, `target:`) and checkpoints use RFC 9162 `BatchMerkleProof` + `CheckpointsInclusionProof` + consistency proofs in both modes.

---

## 2. Recommended PQC Suite Configuration

| Deployment Posture | `crypto.min_suite` | Recommended Signing Algorithms | Notes |
| --- | --- | --- | --- |
| **Default (`standard` & `hardened`)** | `pqc-or-hybrid` | `ml-dsa-65` / `ml-dsa-87` (releases/witnesses), `p256+ml-dsa-65` (Day-1 hardware-backed devices), `ssh-mldsa44-ed25519` (Git commits on OpenSSH >= 10.6), `slh-dsa-sha2-128s` / `slh-dsa-sha2-192s` (stateless hash-based roots) | Quantum-safe out of the box across all 7 Core `mti_pq` algorithms; zero `bip340` in L2 |
| **CNSA 2.0 / Pure PQC** | `pqc-only` | `ml-dsa-87`, `slh-dsa-sha2-192s` (root/offline keys), `sha384` / `sha512` tree digests | Pure FIPS 204 / FIPS 205 verification |
| **Emergency Hash-Only Cutoff (`DEC-28`)** | `pqc-only` + `allowed_crypto_families: ["hash"]` | `slh-dsa-sha2-128s` / `slh-dsa-sha2-192s` | Immediately refuses all lattice/hybrid/classical algorithms with `CRYPTO_SUITE_POLICY_DENIED` without wire format changes |
| **Legacy Migration Only** | `transitional` + `legacy-ecc-v1` | Existing `p384` / `rsa-pss-3072` / `p256` / `ed25519` / `ssh-ed25519` repos (zero `bip340`, signed over 32-byte `digest_32B`) | Emits `CRYPTO_CLASSICAL_LEGACY_WARNING` in `doctor` and CLI envelopes; never permitted in `hardened` or PQ-only `ThresholdPolicy` |

---

## 3. Air-Gapped Environments (`curator-offline-bundle/2`)

For air-gapped fleets, export a signed `curator-offline-bundle/2` containing the latest `curator-registry-checkpoint/2`, consistency proof from the previous deployed checkpoint, and all required `curator-trust-ticket/2` entries. Pin the bundle signing public key in System Policy (`/etc/curator/config.json`) so clients verify every artifact offline with full rollback and equivocation protection.
