# Security Policy

## Scope

This repository contains the normative Curator Protocol Specification (v2.0), 16 machine-readable SSOT registries, closed Draft 2020-12 JSON Schemas (RE2-safe regex subset), and executable conformance tooling.

## Cryptographic Posture (Algorithm-Agile, PQC-First)

In December 2026, NSA, CISA, and ONCD issued an advisory accelerating migration to NIST Post-Quantum Cryptography (CNSA 2.0) — flagging elliptic curves outside P-384/P-521 while noting no immediate widespread threat and citing RSA-3072 / P-384 as interim stopgaps — alongside a joint statement from OpenAI and Anthropic disclosing mathematical cryptographic weaknesses (without publicly naming specific curves).

Curator v2 responds with **algorithm-agile, PQC-first artifact authenticity** from Day 1 (`registry/crypto-algorithms.json`):
- **Core MTI Signatures:** `ml-dsa-87` (FIPS 204 Level 5 / CNSA 2.0 default), `ml-dsa-65` (FIPS 204 Level 3, SealLink interop), `slh-dsa-shake-256s` (FIPS 205 Level 5 stateless hash-based cold root), and `ssh-mldsa44-ed25519` (shipped in OpenSSH >= 10.6 for hybrid `SSHSIG` / signed Git registries today).
- **CNSA-Aligned Composite & Future Hardware Keys:** `p384+ml-dsa-87` (IETF LAMPS composite), `bip340+ml-dsa-65` (SealLink interop), and reserved `open` slot `sk-ssh-mldsa44-ed25519` for future post-quantum FIDO2/hardware keys.
- **Emergency Rollover:** System Policy supports `crypto.denied_algorithms` to immediately reject any compromised algorithm without waiting for a protocol revision.
- **Scoped Enforcement:** `crypto.min_suite` (ascending strictness: `transitional < pqc-or-hybrid < pqc-only`) governs **artifact and registry authenticity**, not availability-only Git/TLS transport. Classical algorithms (`p384`, `rsa-pss-3072`, `ssh-ed25519`, `ed25519`, `bip340`, `p256`) live in the optional `legacy-ecc-v1` module and require explicit `transitional` policy with `doctor` warnings.

## Reporting a Security Defect in the Specification

If you discover a protocol-level flaw, fail-open bypass, cryptographic weakness, canonicalization ambiguity, or missing refusal vector:

1. Use GitHub Private Vulnerability Reporting on `relux-works/curator-spec`, or contact the maintainers via the public security contact listed in the organization profile.
2. Include the exact `CR-<AREA>-<NNN>` rule ID(s), schema or registry file, and a minimal counterexample fixture when possible.
3. Never commit real credentials, private keys, or live exploit payloads targeting third-party services into public issues or pull requests.
