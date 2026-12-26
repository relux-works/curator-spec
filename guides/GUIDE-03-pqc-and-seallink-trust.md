# GUIDE-03: Operating PQC-First Registries & Migrating to SealLink

> **Status:** Informative (non-normative). Normative requirements live in [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`PROFILE-registry-service-v1`](../profiles/PROFILE-registry-service-v1.md), and [`PROFILE-seallink-artifact-v1`](../profiles/PROFILE-seallink-artifact-v1.md).

---

## 1. Migrating an artifact

Keep the local content digest and recompute the shared target from `digest` and `scheme`. Check interchange compatibility first. The shared SHA-256 target in [the artifact profile](../profiles/PROFILE-seallink-artifact-v1.md) is an interoperability test. It conveys no invocation rights.

Curator registry release, notary, revocation and reinstatement records have their own signed payloads under `curator-v2`. Reissue signatures, addresses, proof paths and checkpoints when records change. Never present a local unsigned ticket reference as an external ticket. Keep per-log high-water marks and permanent closures across migrations. [Invocation authority](../profiles/PROFILE-seallink-authority-v1.md) is separate. Use the [v2 adapter](../vectors/RUNNERS.md) for signed payloads and direct or transparency evidence. Successful evidence still needs a local policy decision.

---

Use the [offline adapter](../vectors/RUNNERS.md#seallink-v2-adapter-abi) with an authenticated result. A direct publication has a release anchor and cannot establish complete veto coverage. For a tracked publication compare the selected publisher head against its stored mark. At checkpoint one, the history contains zero earlier checkpoints. An empty second batch advances the history by one even when the number of entries stays fixed. On refusal retain any independently verified adverse facts and discard provisional heads.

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
