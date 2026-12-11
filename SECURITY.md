# Security Policy

## Scope

This repository contains the normative Curator Protocol Specification (v2.0), 16 machine-readable SSOT registries, closed Draft 2020-12 JSON Schemas (RE2-safe regex subset), and executable conformance tooling.

## Cryptographic Posture (Algorithm-Agile, PQC-First)

In December 2026, NSA, CISA, and ONCD issued an advisory accelerating migration to NIST Post-Quantum Cryptography (CNSA 2.0) — flagging elliptic curves outside P-384/P-521 while noting no immediate widespread threat and citing RSA-3072 / P-384 as interim stopgaps — alongside a joint statement from OpenAI and Anthropic disclosing mathematical cryptographic weaknesses (without publicly naming specific curves).

Curator v2 responds with **self-contained, algorithm-agile, post-quantum native L2 authenticity** from Day 1 (Curator PQC v4 `H_tag512` 64-byte `signing_digest_512` parity per `DEC-28`, [`registry/crypto-algorithms.json`](registry/crypto-algorithms.json)):
- **7 Core MTI Post-Quantum Signatures (`mti_pq`, strict unpadded `base64url`):** `ml-dsa-44` (FIPS 204 Cat 2), `ml-dsa-65` (FIPS 204 Cat 3, primary L2 default), `ml-dsa-87` (FIPS 204 Cat 5 / CNSA 2.0 root), `slh-dsa-sha2-128s` (FIPS 205 Cat 1 compact stateless hash-based root), `slh-dsa-sha2-192s` (FIPS 205 Cat 3 stateless hash-based cold root), `p256+ml-dsa-65` (Cat 3 hardware-backed Secure Enclave / StrongBox / TPM / YubiKey 5 PIV P-256 + ML-DSA-65 AND-hybrid), and `ssh-mldsa44-ed25519` (Cat 2 OpenSSH `>= 10.6` composite `SSHSIG`, verified strictly via Core-native armored Git SSHSIG parsing + cofactorless Ed25519/ML-DSA-44 without invoking `git verify-commit`/`git verify-tag`).
- **Transport KEMs & Reserved Hardware Slots:** Preferred TLS 1.3 / Tailscale PQ hybrid key exchange `x25519+ml-kem-768` / `ml-kem-768` (`FIPS 203`), and `reserved_open` slots `slh-dsa-sha2-256s`, `slh-dsa-shake-256s`, `ssh-mldsa87-p384`, and `sk-ssh-mldsa44-ed25519` (future YubiKey PQC ML-DSA FIDO2).
- **Namecoin L1 Isolation & Zero `bip340` in L2:** `bip340` is 100% removed from all L2 signatures. Classical `ecdsa-secp256k1-bip66` and `hash160` are isolated strictly inside Namecoin L1 `rolling_owner` / `hashlocked_key` / `hashlocked_multisig` UTXO seals, with L2 role policies committed strictly as `{"p": SHA256(JCS(ThresholdPolicy))}`.
- **Emergency Rollover & Scoped Enforcement:** System Policy supports `crypto.denied_algorithms` for immediate algorithm rollover without waiting for a protocol revision. `crypto.min_suite` (ascending strictness: `transitional < pqc-or-hybrid < pqc-only`; default `pqc-or-hybrid`) governs **artifact, qualification, and registry authenticity**, not availability-only Git/TLS transport. Transitional classical algorithms (`p384`, `rsa-pss-3072`, `p256`, `ed25519`, `ssh-ed25519`) live strictly in the optional `legacy-ecc-v1` module, require explicit `transitional` policy with `CRYPTO_CLASSICAL_LEGACY_WARNING`, and are forbidden in SealLink PQ-only `ThresholdPolicy`.

## Reporting a Security Defect in the Specification

If you discover a protocol-level flaw, fail-open bypass, cryptographic weakness, canonicalization ambiguity, or missing refusal vector:

1. Use GitHub Private Vulnerability Reporting on `relux-works/curator-spec`, or contact the maintainers via the public security contact listed in the organization profile.
2. Include the exact `CR-<AREA>-<NNN>` rule ID(s), schema or registry file, and a minimal counterexample fixture when possible.
3. Never commit real credentials, private keys, or live exploit payloads targeting third-party services into public issues or pull requests.
