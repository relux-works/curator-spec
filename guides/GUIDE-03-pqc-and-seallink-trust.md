# GUIDE-03: Operating PQC-First Registries & Migrating to SealLink

> **Status:** Informative (non-normative). Normative requirements live in [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`PROFILE-registry-service-v1`](../profiles/PROFILE-registry-service-v1.md), and [`PROFILE-seallink-trust-v1`](../profiles/PROFILE-seallink-trust-v1.md).

---

## 1. Zero-Rewrite Upgrade Path from HTTPS Registry to SealLink

Curator v2 is designed so organizations can start with a lightweight internal PQC-signed HTTPS registry (`PROFILE-registry-service-v1`) on Day 1 and later anchor the exact same signed artifacts on decentralized SealLink (`PROFILE-seallink-trust-v1`, pinned to `1.0.0-draft.22`) with **zero re-signing**:

1. **Identical Artifact Target IDs:** Every skill, tool, and qualification record computes `target_sha256 = H_tag("seallink-artifact-id/1", JCS({"digest", "scheme"}))` (strictly excluding `params`).
2. **Identical Signed Payload Schemas:** Both profiles share `seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, and `seallink-log-reinstatement/1` (Restricted RFC 8785 JCS, zero `null` members).
3. **Identical Merkle & SMT256 Proof Semantics:** `denials_root` uses Fixed-Depth-256 SMT (`act:`, `rel:`, `target:`) and checkpoints use RFC 9162 consistency proofs in both modes.

---

## 2. Recommended PQC Suite Configuration

| Deployment Posture | `crypto.min_suite` | Recommended Signing Algorithms | Notes |
| --- | --- | --- | --- |
| **Default (`standard` & `hardened`)** | `pqc-or-hybrid` | `ml-dsa-87` (releases/witnesses), `ssh-mldsa44-ed25519` (Git commits on OpenSSH >= 10.6), `bip340+ml-dsa-65` (SealLink hybrid) | Quantum-safe out of the box; rejects classical-only signatures |
| **CNSA 2.0 / Pure PQC** | `pqc-only` | `ml-dsa-87`, `slh-dsa-shake-256s` (root/offline keys), `sha384` / `sha512` tree digests | Pure FIPS 204 / FIPS 205 verification |
| **Legacy Migration Only** | `transitional` + `legacy-ecc-v1` | Existing `ssh-ed25519` / `ed25519` / `p384` repos | Emits `CRYPTO_CLASSICAL_LEGACY_WARNING` in `doctor` and CLI envelopes; never permitted in `hardened` |

---

## 3. Air-Gapped Environments (`curator-offline-bundle/2`)

For air-gapped fleets, export a signed `curator-offline-bundle/2` containing the latest `curator-registry-checkpoint/2`, consistency proof from the previous deployed checkpoint, and all required `curator-trust-ticket/2` entries. Pin the bundle signing public key in System Policy (`/etc/curator/config.json`) so clients verify every artifact offline with full rollback and equivocation protection.
