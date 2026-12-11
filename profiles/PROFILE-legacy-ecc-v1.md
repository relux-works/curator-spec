# PROFILE-legacy-ecc-v1: Transitional Verification of Classical Signature Algorithms

- **Version:** `2.0.0-draft.10`
- **Status:** `decided`
- **Module ID:** `legacy-ecc-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies bounded, opt-in verification of legacy classical signature algorithms (`p384`, `rsa-pss-3072`, `p256`, `ssh-ed25519`, `ed25519` registered with `suite_tier: "transitional"` in [`registry/crypto-algorithms.json`](../registry/crypto-algorithms.json)) solely for transitional verification of historical artifacts and temporary legacy hardware fallback (`p256` / `fido2-es256` until YubiKey PQC ML-DSA deploys). **`bip340` is 100% removed from L2 signatures** (even under `legacy-ecc-v1`).

- `PR-LECC-001` (`decided`) **Double Opt-In Gate (Module + `transitional` Suite):** Classical algorithms are NEVER admitted by default, **`ssh-ed25519` MUST NOT be treated as a target deployment standard**, and classical algorithms are strictly forbidden inside SealLink PQ-only `ThresholdPolicy` objects (`WIRE_MEMBER`). Verifying any `suite_tier: "transitional"` algorithm MUST require BOTH:
  1. `legacy-ecc-v1` module enabled (`MODULE_UNSUPPORTED` if disabled), AND
  2. Effective `crypto.min_suite == "transitional"` (`CRYPTO_SUITE_POLICY_DENIED` under default `pqc-or-hybrid` or `pqc-only`).
- **Explicit Non-Goals:** New Curator v2 registries, release tools, and qualification authorities MUST NOT mint new signatures solely under classical algorithms; classical algorithms NEVER satisfy `hardened` posture (`crypto.min_suite >= "pqc-or-hybrid"`).

---

## 2. Honest Threat Model

- **Harvest-Now / Forge-Later Exposure:** Classical ECC (`p256`, `p384`, `ed25519`, `ssh-ed25519`) and RSA (`rsa-pss-3072`) provide zero quantum resistance. Quarantine into an explicit optional module ensures clean-sheet v2 Core implementations can compile and ship strictly quantum-safe verifiers while operators migrating legacy repositories retain an auditable, time-bounded escape hatch.

---

## 3. Canonical Data Model & Schema References

- **Algorithm Registry:** Every transitional algorithm ID (`p384`, `rsa-pss-3072`, `ssh-ed25519`, `ed25519`, `p256`) is registered in [`registry/crypto-algorithms.json`](../registry/crypto-algorithms.json) with `"module": "legacy-ecc-v1"`, `"suite_tier": "transitional"`, `"pq_category": 0`, `"encoding": "hex"` (strict lowercase hex), and `"quantum_safe": false`.
- **Exact Signing Preimages & Strict Ed25519 Profile (`SPEC-01 §3.5.3`):** All 5 `legacy-ecc-v1` (`pq_category == 0`) algorithms verify strictly over the 32-byte tagged digest `digest_32B = H_tag(record_type, JCS(body))` (43-char `base64url`; supplying a 64-byte `signing_digest_512` refuses `CRYPTO_DIGEST_MISMATCH`): `p256` verifies strict low-S ECDSA directly over `digest_32B` (preserving cross-protocol domain separation from `p256+ml-dsa-65`'s `SHA256(ctx || signing_digest_512)`); `p384` verifies strict low-S ECDSA over `SHA-384(digest_32B)`; `rsa-pss-3072` verifies RSASSA-PSS (`SHA-384`, `MGF1-SHA-384`, `salt_len=48`, `e=65537`, exact 3072-bit odd 384 B BE modulus `n` satisfying `2^3071 <= n < 2^3072` [most-significant bit of byte 0 set], `n` odd, `n mod 65537 != 0`) over `digest_32B`; `ed25519` verifies over `digest_32B` and `ssh-ed25519` verifies over OpenSSH `M_sshsig` (including Core-native armored Git SSHSIG with `namespace == "git"` per `SPEC-01 §3.5.3`, never invoking `git verify-commit` / `git verify-tag`) strictly under the **Curator Strict Cofactorless Ed25519 Profile** (`SPEC-01 §3.5.3`: reject non-canonical `y >= p` or `x == 0 && sign == 1` on `A` or `R`; reject small-order `A` (`8*A == O`) with `CRYPTO_KEY_INVALID`; reject small-order `R` (`8*R == O`) or `S >= L` with `CRYPTO_SIGNATURE_INVALID`; enforce exact cofactorless `[S]B == R + [k]A`, never delegating unchecked to permissive or cofactored library routines). Every registered `legacy-ecc-v1` algorithm MUST be fully implemented with real deterministic cryptographic KATs across all 5 registered algorithms and zero unimplemented stubs when the module is enabled.

---

## 4. Deterministic Enforcement & Audit Warning Rules

- `PR-LECC-002` (`decided`) **Emergency Deny-List Supremacy:** During `SPEC-01 §5` Step 8 cryptographic policy evaluation, any algorithm listed in System Policy `crypto.denied_algorithms` MUST immediately refuse `CRYPTO_ALG_DENIED` BEFORE checking `legacy-ecc-v1` enablement or `crypto.min_suite` (`SPEC-01` `CR-WIRE-007`). (Note: wire objects whose top-level `type` requires a disabled optional module still refuse `MODULE_UNSUPPORTED` at `SPEC-01 §5` Step 7 before Step 8 runs.)
- `PR-LECC-003` (`decided`) **Mandatory Structured Audit Warning:** Every admitted verification using a `transitional` classical algorithm MUST emit the structured warning token `CRYPTO_CLASSICAL_LEGACY_WARNING` in `curator-cli-envelope/2.warnings[]` and in `curator doctor` reports so transitional usage remains continuously visible and auditable.

---

## 5. Exact Refusal Precedence Order

Within `SPEC-01 §5` Step 8 cryptographic verification (after Steps 1–7 wire ingress):
1. `WIRE_MEMBER` — malformed wire schema on `TrustAnchor` / `SignatureEntry` or classical algorithm placed in a PQ-only `SealLinkThresholdPolicy`.
2. `CRYPTO_ALG_DENIED` — algorithm present in `crypto.denied_algorithms` (emergency kill-switch supremacy).
3. `CRYPTO_ALG_UNSUPPORTED` — unregistered or reserved algorithm ID.
4. `MODULE_UNSUPPORTED` — `legacy-ecc-v1` disabled for a `transitional` algorithm.
5. `CRYPTO_SUITE_POLICY_DENIED` — effective `crypto.min_suite` is `pqc-or-hybrid` or `pqc-only`.
6. `CRYPTO_KEY_INVALID` / `CRYPTO_SIGNATURE_INVALID` — malformed classical key, unauthorized role, wrong length, or invalid signature.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`legacy-ecc-v1` module; NOT included in `core-store`, `core-launch`, or `standard-manager`).
- **Vectors:** `crypto-refuse-legacy-ecc-disabled-module`, `crypto-refuse-legacy-ecc-under-pqc-or-hybrid`, and `crypto-admit-legacy-ecc-transitional-warns` in `vectors/wire-jcs-and-hashes.json`.
