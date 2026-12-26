# PROFILE-custody-signer-v1: Five-Tier Key Custody, Crash-Safe Envelope Vault & Isolated Cryptographic Signer

- **Version:** `2.0.0-draft.15`
- **Status:** `decided`
- **Module ID:** `custody-signer-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Provider Role:** `custody-signer/1` (11th registered role in [`registry/provider-roles.json`](../registry/provider-roles.json))
- **Related specifications:** [`SPEC-00`](../spec/SPEC-00-architecture.md), [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md), [`PROFILE-seallink-authority-v1`](PROFILE-seallink-authority-v1.md), [`PROFILE-legacy-ecc-v1`](PROFILE-legacy-ecc-v1.md), [`PROFILE-service-broker-v1`](PROFILE-service-broker-v1.md)

Dependency links are informational unless named in the registries. The role's own module gates every operation. Only `service-broker/1 acquire-endpoint` with `broker_kind == "seallink_invocation_broker"` additionally requires `custody-signer-v1` and `seallink-authority-v1`. A `tool_auth_gateway` request needs neither. The classical draft.27 `seallink_v1` compatibility profile is explicit. The `seallink_v2` profile uses the independent signed SealLink v2 domain. A disabled module refuses before any key access, endpoint acquisition or fallback.

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies Curator v2's five-tier key custody taxonomy (`security.min_custody_tier`), the unified cross-OS crash-safe two-phase AES-256-GCM envelope vault (`curator-vault-entry/2`), and the non-exporting cryptographic signing provider role **`custody-signer/1`** enforcing strict profile separation between `profile: "seallink_v1"` (SealLink `v1.0-draft.27` invocation interoperability) and `profile: "curator_v2"` (Curator PQC artifact and Git trust).

- `PR-CUST-001` (`decided`) **Fail-Closed Module Gate, Five-Tier Custody Taxonomy & Platform Caller Authentication:**
  1. If `custody-signer-v1` is disabled, `custody-signer/1` provider envelopes MUST refuse `MODULE_UNSUPPORTED` with zero key-store reads or signing operations.
  2. **Five-Tier Custody Taxonomy (`security.min_custody_tier`, monotone `ascending`):**
     `tier0_ephemeral_memory < tier1_same_uid_scripting < tier1_5_vault_proxy_no_export < tier2_app_bound_keychain < tier3_hardware_non_exportable`
     (default `"tier0_ephemeral_memory"`, `hardened` default `"tier2_app_bound_keychain"`).
     - Any custody backend whose realized tier falls strictly below effective `security.min_custody_tier` MUST refuse **`CUSTODY_TIER_INSUFFICIENT`** (`reason: "provider_below_min_custody_tier"`, exit `3`).
     - Specifically, `tier1_5_vault_proxy_no_export` (a same-principal vault proxy that withholds raw key export) MUST unconditionally refuse whenever effective `security.min_custody_tier >= "tier2_app_bound_keychain"` with **`CUSTODY_TIER_INSUFFICIENT`** (`reason: "tier1_5_refused_for_tier2_floor"`, exit `3`).
  3. **Platform Caller Verification (`tier2_app_bound_keychain` and above):**
     - **macOS:** Custody principal MUST be a Developer ID signed, Notarized Hardened-Runtime binary. Every IPC peer MUST be authenticated via kernel **`audit_token_t`** (`LOCAL_PEERTOKEN`) and dynamic code-signing status flags **`CS_VALID | CS_HARD | CS_KILL | CS_RUNTIME | !CS_DEBUGGED`**. Invalid or untrusted code signature refuses **`CUSTODY_CALLER_UNAUTHORIZED`** (`reason: "caller_signature_invalid"`); debugged or unhardened peers refuse **`CUSTODY_CALLER_UNAUTHORIZED`** (`reason: "caller_debugged_or_unhardened"`).
     - **Linux:** Custody principal runs under a dedicated vault UID with TPM2 / `systemd-creds` KEK sealing, authenticating IPC peers via **`SO_PEERCRED` / `SO_PEERPIDFD`** AND pinned executable identity at `/proc/<pid>/exe`; any peer credential or executable mismatch refuses **`CUSTODY_CALLER_UNAUTHORIZED`** (`reason: "caller_peer_cred_mismatch"`).
     - **Windows:** Custody principal uses MSIX package identity or a dedicated Service SID with DPAPI-NG / TPM KSP protection and Authenticode signature verification; signature or peer mismatch refuses **`CUSTODY_CALLER_UNAUTHORIZED`** (`reason: "caller_signature_invalid"` / `"caller_peer_cred_mismatch"`).
- **Explicit Non-Goals:** `custody-signer/1` NEVER exports private keys (`export-private-key` does not exist), NEVER signs untagged raw hash digests, NEVER mediates outbound HTTP/CLI credentials (`PROFILE-service-broker-v1`), NEVER replaces `credential-broker/1`'s launch-time env-secret leases (`SPEC-05`), and NEVER provides OS process containment (`PROFILE-sandbox-runtime-v1`).

---

## 2. Honest Threat Model

| Custody Tier | Storage / Boundary | Realized Guarantees | Explicit Non-Guarantees |
| --- | --- | --- | --- |
| **`tier0_ephemeral_memory`** | Process RAM only | Zero durable disk secrets; suitable for ephemeral test or throwaway sessions. | Lost on exit; readable by same-UID debugger or host root. |
| **`tier1_same_uid_scripting`** | Same-UID `0600` file or unprotected same-UID OS keychain item | Protects against cross-UID local users and casual environment/argv leaks. | Any same-UID script or compromised uncontained agent can read or sign directly. |
| **`tier1_5_vault_proxy_no_export`** | Separate daemon process refusing raw export, sharing OS principal / lacking hardware/app-bound OS enforcement | Prevents direct secret-extraction over protocol APIs and enforces policy/audit logging. | Does **NOT** satisfy `tier2_app_bound_keychain` because a same-UID attacker outside Tier 2 containment can still attack the host user's keychain or binary (`tier1_5_refused_for_tier2_floor`). |
| **`tier2_app_bound_keychain`** | macOS Developer ID + Notarized Hardened-Runtime Data Protection Keychain (`audit_token_t` + `CS_*`); Linux dedicated vault UID + TPM2/`systemd-creds` (`SO_PEERCRED`/`SO_PEERPIDFD` + `/proc/<pid>/exe`); Windows MSIX/Service SID + DPAPI-NG/TPM KSP + Authenticode | Defeats same-UID unprivileged script extraction, unsigned/debugged callers, and rollback attacks via OS-store KEK + composite manifest; isolates keys inside non-exporting custody principal. | Compromise of host root/kernel or of the signed custody principal binary itself. |
| **`tier3_hardware_non_exportable`** | Hardware-isolated Secure Enclave, TPM2 non-exportable handle, FIDO2/CTAP2 authenticator, or HSM | Private key material cannot be extracted even from compromised custody-host memory; supports hardware user-presence (`up`) / user-verification (`uv`) gates. | Authorized signing oracle abuse if caller-policy checks are bypassed, or physical hardware compromise. |

- **Signing-Oracle Defense:** Even with hardware non-exportable keys (`tier3_hardware_non_exportable`), a signer that blindly signs arbitrary hashes or trusts unauthenticated caller-supplied JSON claims becomes a signing oracle. `custody-signer/1` eliminates blind signing by requiring explicit profile/role/object-type/algorithm binding, full schema-valid JCS payload parsing, and independent verification against trusted IPC caller identity plus Core-registered session/policy authorization (`PR-CUST-003`).

---

## 3. Canonical Data Model & Schema References

- **Provider Role & Operation Schemas:** `custody-signer/1` (`transports: ["uds-ndjson", "named-pipe-ndjson"]`, `default_timeout_ms: 15000`) in [`registry/provider-roles.json`](../registry/provider-roles.json) and [`schemas/curator-provider-ops.schema.json`](../schemas/curator-provider-ops.schema.json):
  - `describe` (`#/$defs/ProviderDescribeRequest`, `#/$defs/ProviderDescribeResponse`),
  - `list-keys` (`#/$defs/CustodySignerListKeysRequest`, `#/$defs/CustodySignerListKeysResponse`),
  - `get-public-key` (`#/$defs/CustodySignerGetPublicKeyRequest`, `#/$defs/CustodySignerGetPublicKeyResponse`),
  - `sign` (`#/$defs/CustodySignerSignRequest`, `#/$defs/CustodySignerSignResponse`),
  - `health` (`#/$defs/ProviderHealthRequest`, `#/$defs/ProviderHealthResponse`),
  wrapped in [`schemas/curator-provider-envelope.schema.json`](../schemas/curator-provider-envelope.schema.json). There is strictly **NO** `export-private-key` operation.
- **Vault AAD Domain:** **`curator-vault-entry/2`** registered in [`registry/object-types.json`](../registry/object-types.json) (`reserved_internal_domains`) and documented in `SPEC-01 §3.4.3`.
- **Limits Distinction:** Vault AES-256-GCM ciphertext ceiling is **`262144` bytes (`256 KiB`)** in [`registry/limits.json`](../registry/limits.json), explicitly distinct from the **`65536`-byte (`64 KiB`)** `file_0600` secret-carrier limit.
- **Policy Knob:** `security.min_custody_tier` (`enum` of the 5 ascending custody tiers, `module: "custody-signer-v1"`, default `"tier0_ephemeral_memory"`, `hardened` default `"tier2_app_bound_keychain"`) in [`registry/knobs.json`](../registry/knobs.json) and system/machine config schemas.

---

## 4. Deterministic Vault, Crash-Point Matrix & Signer Rules

- `PR-CUST-002` (`decided`) **Crash-Safe Two-Phase AES-256-GCM Envelope Vault, Composite `(service, account_id)` Anti-Rollback Manifest, NIST SP 800-38D Nonce Uniqueness & Legacy Migration:**
  1. **Unified Cross-OS Envelope Architecture:** Across macOS (Data Protection Keychain), Linux (TPM2-sealed `systemd-creds`), and Windows (CredMan / DPAPI-NG), the native OS secret store holds **ONLY**:
     1. A single 32-byte AES-256 Key Encryption Key (KEK) indexed under **`<domain>.curator.custody.kek.v1`**, AND
     2. The compact anti-rollback manifest.
     All encrypted credential and key-blob payloads live on disk as owner-only `0600` **`AES-256-GCM`** ciphertext files (`<= 262144` bytes / `256 KiB`) under `<manager-home>/auth-store/` (explicitly separate from the `65536`-byte `file_0600` secret-carrier limit in `registry/limits.json`).
  2. **Composite `(service, account_id)` Manifest Keying:** Anti-rollback manifest entries MUST be keyed strictly by the composite pair **`(service, account_id)`** (`manifest[service][account_id] = { "version": N, "sha256": "<64-hex>" }` — NEVER bare `account_id`!). On every read, the vault MUST verify the exact ciphertext file SHA-256 digest against `manifest[service][account_id].sha256` AND authenticate the AES-256-GCM tag against the composite AAD before exposing plaintext inside the custody daemon.
  3. **Canonical `curator-vault-entry/2` AAD:** Every AES-256-GCM encryption and decryption MUST bind exact Additional Authenticated Data:
     ```text
     AAD = ASCII("curator-vault-entry/2") || 0x00 ||
           UTF8(JCS({ "account_id": account_id, "service": service, "version": version }))
     ```
  4. **Post-Crash GCM Nonce Uniqueness (NIST SP 800-38D §§8–9):** Because crash recovery after Step 1 and before Step 2 unlinks an uncommitted orphan `<entry_hash>.v<N>.enc` while keeping the manifest at `version: N - 1`, a subsequent retry writing `version: N` MUST **NEVER** reuse a 96-bit GCM nonce under the same 32-byte KEK. Implementations MUST generate a **fresh 96-bit CSPRNG nonce per encryption** (rotating the 32-byte KEK well below NIST SP 800-38D §8.3's `2^32` random-IV invocation limit) or combine a separately persisted monotonic write-attempt counter with random salt — **NEVER** derive the GCM nonce deterministically from `version` alone!
  5. **Three-Step Two-Phase Durable Commit & Legacy Slot Migration:**
     1. Write the new encrypted ciphertext to `<entry_hash>.v<N>.enc.tmp` (`0600`, `O_NOFOLLOW`) -> `fsync` file -> atomic rename to `<entry_hash>.v<N>.enc` -> `fsync` parent directory (**keeping previous committed `<entry_hash>.v<N-1>.enc` intact!**).
     2. Durably commit the updated OS-store anti-rollback manifest recording `(service, account_id) -> { "version": N, "sha256": <hex> }`.
     3. **ONLY AFTER** Step 2 commits durably, unlink `<entry_hash>.v<N-1>.enc` (and during migration from legacy direct Keychain entries or Windows chunked `CredWriteW` gateway slots, delete the legacy slot or record a migration tombstone strictly after Step 2 succeeds).

  **Vault Crash-Point Matrix:**

  | Crash Point | Durable State on Disk & OS Store | Deterministic Recovery Action |
  | --- | --- | --- |
  | **`CV-1` (before Step 1 rename)** | `.v<N>.enc.tmp` partial/orphan; manifest still points to `version: N - 1` and `.v<N-1>.enc` is intact. | Read and verify `.v<N-1>.enc` against manifest `(service, account_id)` SHA-256 + `curator-vault-entry/2` AAD; unlink orphan `.tmp`. Retry of version `N` uses a fresh 96-bit CSPRNG nonce. |
  | **`CV-2` (after Step 1 rename, before Step 2 manifest commit)** | Both `.v<N-1>.enc` and `.v<N>.enc` exist on disk; OS-store manifest still points to `version: N - 1`. | Manifest is authoritative: read and verify `.v<N-1>.enc` (zero data loss, zero rollback window), safely garbage-collect uncommitted orphan `.v<N>.enc`, and enforce fresh 96-bit CSPRNG nonce on any future write of version `N`. |
  | **`CV-3` (after Step 2 manifest commit, before Step 3 unlink)** | OS-store manifest points to `version: N`; both `.v<N>.enc` and old `.v<N-1>.enc` (or legacy slot) exist. | Read and verify `.v<N>.enc` against manifest; complete Step 3 by unlinking stale `.v<N-1>.enc` (or retiring the migrated legacy Keychain / `CredWriteW` slot). |

- `PR-CUST-003` (`decided`) **`custody-signer/1` 5-Operation Contract, No Export, No Raw-Hash Signing & Three Mandatory Signer Authorization Checks:**
  1. **Closed 5-Operation Surface:** `custody-signer/1` exposes ONLY `describe`, `list-keys`, `get-public-key`, `sign`, and `health`. It NEVER implements `export-private-key`, NEVER accepts raw untagged hash bytes for signing, and NEVER infers `profile` from `object_type` alone (`profile` MUST be supplied explicitly on `sign`; omission or mismatch refuses `WIRE_MEMBER` / `CUSTODY_CALLER_UNAUTHORIZED`, `reason: "signer_profile_role_mismatch"`).
  2. **Three Mandatory Signer Checks on Every `sign` Request:**
     1. **Tuple Admission:** Verify the explicit `(profile, key_role, object_type, algorithm)` tuple is permitted for the referenced key's bound role (`CUSTODY_CALLER_UNAUTHORIZED`, `reason: "signer_profile_role_mismatch"`).
     2. **Schema-Valid Payload Parsing:** Decode canonical padded RFC 4648 base64 `jcs_payload_b64`, parse the UTF-8 payload as strict Restricted JCS, and verify it conforms to the declared `object_type` schema before the signer itself computes the canonical domain-tagged preimage (`WIRE_NOT_CANONICAL` / `WIRE_MEMBER`).
     3. **Trusted Caller & Policy Authorization:** Independently verify against BOTH the **trusted IPC caller identity** (`PR-CUST-001`) AND the **Core-registered session/policy authorization context** (NEVER trusting unauthenticated fields inside the payload alone!) that THIS caller is authorized to sign THIS exact **`(object_type, subject, audience, action)`** under the target key. Unauthorized signing requests MUST refuse **`CUSTODY_CALLER_UNAUTHORIZED`** (`reason: "signer_policy_unauthorized"`).
  3. **Canonical Wire Encodings (`pubkey_encoding` & `signature_encoding`):** On `get-public-key` and `sign` responses, `"base64url"` carries strict unpadded RFC 4648 §5 base64url, `"hex"` carries strict lowercase hexadecimal, **`pubkey_encoding == "ssh"`** carries canonical RFC 4648 base64 of the raw binary RFC 4253 SSH public-key wire blob (matching `^[A-Za-z0-9_+/:=-]+$` with zero OpenSSH ASCII line spaces, key-type prefixes, or comments), and **`signature_encoding == "sshsig"`** carries canonical RFC 4648 base64 of the raw binary SSHSIG wire blob (matching `^[A-Za-z0-9_+/:=-]+$` with zero PEM armor headers or newlines).

- `PR-CUST-004` (`decided`) **Explicit signing profiles**
  1. **`profile: "seallink_v1"` (SealLink `v1.0-draft.27` Invocation Interoperability):**
     - Admits strictly SealLink `v1.0-draft.27` active classical `DeviceKeySpec` algorithms:
       - `bip340` *(wire output MUST omit `alg` per SealLink `v1.0-draft.27`)*,
       - `p256`,
       - `ed25519`,
       - `ssh-ed25519` *(OpenSSH SSHSIG namespace `"seallink-v1"`)*,
       - optional WebAuthn/FIDO2 `fido2-es256` and `fido2-eddsa`, carrying exact SealLink parameters **`rp_id`** and **`presence`** (`"up" | "uv"`) and returning **`authenticator_data_hex`** and **`client_data_hex`**.
     - Computes the exact **32-byte** tagged digest `H_tag(payload.type, UTF8(JCS(payload)))` for invocation, session, and receipt payloads, and computes the separate **slot-bound preimage** for guardian approvals (`PROFILE-seallink-authority-v1`).
     - Keys scoped to `profile: "seallink_v1"` MUST NEVER sign Curator v2 artifact, release, qualification, or Git objects (`CUSTODY_CALLER_UNAUTHORIZED`, `reason: "signer_profile_role_mismatch"`).
  2. **`profile: "curator_v2"` (Curator PQC Artifact & Git Trust):**
     - Sign Curator registry records only in the `curator-v2` domain using the release issuer, notary or revocation authority role respectively. Both log-state record families require `revocation_authority`. Never use the Git preimage for a registry record. Reject a request to turn an unsigned local ticket reference into signed trust evidence.
     - Preserves 64-byte **`H_tag512`** (`signing_digest_512`) and ALL **7 MTI algorithms** (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, `ssh-mldsa44-ed25519`) plus Git SSHSIG (`domain_separator: "git"`).
     - Standalone classical `ed25519` / `ssh-ed25519` stays restricted strictly to `legacy-ecc-v1` under `crypto.min_suite == "transitional"`; `bip340` is unconditionally forbidden under `profile: "curator_v2"` (`CRYPTO_ALG_UNSUPPORTED` / `CUSTODY_CALLER_UNAUTHORIZED`, `reason: "signer_profile_role_mismatch"`).

  3. **`profile: "seallink_v2"` (SealLink draft.29)**

     Require the registered external `/2` type, matching key role, pinned key algorithm and explicit profile. Only `ml-dsa-65` and `slh-dsa-sha2-192s` may sign. The only valid optional overrides are `domain_separator = "seallink-v2"` and `preimage_mode = "h_tag512_64"`. The signer MUST reject cross-profile keys, unapproved types, wrong roles, raw-hash requests and classical downgrades without retrying through `seallink_v1`. Require trusted IPC identity, signature, peer credentials, caller hardening and local policy approval just as for `curator_v2`.

     Decode canonical padded base64 `jcs_payload_b64`. Require the exact compact Restricted JCS bytes of an object with matching `type`. Let `T = SHA512(ASCII(payload.type))` and `B = UTF8(JCS(payload))`. Sign `signing_digest_512 = SHA512(T || T || B)`, exactly 64 bytes, with `ctx = ASCII("seallink-v2:" || algorithm)`. Return the verified signature as unpadded base64url and include `alg`. The proof of possession MUST be checked against the actual signing key before returning an envelope.

     | External type stem | `key_role` |
     | --- | --- |
     | `controller-record`, `credential-break` | `controller`, `credential_break` respectively |
     | `invocation`, `grant`, `receipt` | `invocation`, `grant`, `receipt` respectively |
     | `release`, `notary` | `release`, `notary` respectively |
     | `session-open`, `guardian-approval` | `session_open`, `guardian_approval` respectively |
     | `log-revocation`, `log-reinstatement` | `log_revocation`, `log_reinstatement` respectively |

     The [external type registry](../registry/object-types.json) owns these domain assignments. A named domain alone supplies no approval to sign a particular action. Check the operation payload under the external profile, including separate guardian authorization where applicable. For a single-key `{alg,pk}` policy use index zero. A threshold `{alg,m,pks}` policy uses distinct public keys and strictly increasing `sigs[].i`, at least `m` valid signatures and no invalid extras. The key limits are 16 for ML-DSA-65 and four for SLH-DSA-SHA2-192s. The two composite verification controls do not add signing algorithms.

     Hash the exact presented policy as `SHA256(UTF8(JCS(policy)))`. A one-of-one threshold and a direct public key are distinct commitments. Match the hash to `caller_policy_sha256` for an invocation, `executor_policy_sha256` for a receipt, `authorizing_policy_sha256` for a credential break and `role_policy_sha256` for a role-issued record. A genesis controller has epoch one and binds `controller_policy_sha256`. A controller successor can name a replacement policy while the previous controller authorizes it. Verify that continuity separately before use. A public key or inventory reply for this profile MUST name one of the two signing algorithms. Key and signature bytes use unpadded base64url.

     Qualify against `conformance/joint-interop-v2-signer.json` at the pinned revision (SHA-256 `d5eaeed4fc4da1dccfe0f86120adda95e4bb98e67fdd03b9b16cce1b7da71f08`). All sixteen envelopes must verify. A signature from a different domain or algorithm context fails with `CRYPTO_SIGNATURE_INVALID`.

---

## 5. Exact Refusal Precedence Order

1. Disabled `custody-signer-v1` returns `MODULE_UNSUPPORTED` with `module_disabled`. An enabled but unreachable credential channel returns `CREDENTIAL_CHANNEL_UNAVAILABLE`.
2. `WIRE_NOT_CANONICAL` / `WIRE_MEMBER` / `WIRE_SIZE` / `RESOURCE_LIMIT_EXCEEDED` — malformed `custody-signer/1` envelope, missing explicit `profile`, invalid `jcs_payload_b64` for `object_type`, raw-hash signing attempt, or vault ciphertext exceeding `max_vault_ciphertext_bytes` (`262144` bytes).
3. `CUSTODY_TIER_INSUFFICIENT` — `provider_below_min_custody_tier` or `tier1_5_refused_for_tier2_floor` when realized custody tier is below effective `security.min_custody_tier`.
4. `CUSTODY_CALLER_UNAUTHORIZED` — `caller_signature_invalid`, `caller_debugged_or_unhardened`, `caller_peer_cred_mismatch`, `signer_profile_role_mismatch`, or `signer_policy_unauthorized`.
5. `CRYPTO_ALG_DENIED` / `CRYPTO_ALG_UNSUPPORTED` / `CRYPTO_SUITE_POLICY_DENIED` — algorithm denied by policy, incompatible with declared profile, or disallowed by `crypto.min_suite`.
6. `CRYPTO_DIGEST_MISMATCH` / `CRYPTO_SIGNATURE_INVALID` — vault manifest SHA-256 mismatch, `curator-vault-entry/2` AEAD authentication failure, or signature verification failure.
7. `INTERACTION_REQUIRED` — hardware `fido2-es256` / `fido2-eddsa` `presence` (`"up"` / `"uv"`) gesture unavailable in headless execution (`attended_fido_touch_required`).

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`custody-signer-v1` module).
- **Vectors:** `d14b-p2-*`, `d13-cust-*` and `d13-wire-custody-signer-*` cases in `vectors/security-conformance.json`, `vectors/providers-and-envelopes.json`, and `vectors/wire-jcs-and-hashes.json`, covering the 5-tier custody floor (including `tier1_5_refused_for_tier2_floor`), platform caller verification, `curator-vault-entry/2` AAD & crash-safe two-phase vault recovery + post-crash nonce uniqueness, all 5 `custody-signer/1` ops, signing-oracle caller-policy refusal (`signer_policy_unauthorized`), and strict `seallink_v1` vs `curator_v2` profile separation.
