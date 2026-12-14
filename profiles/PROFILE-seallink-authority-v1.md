# SealLink delegated invocation authority

- **Version:** `2.0.0-draft.14`
- **Status:** `decided`
- **Module ID:** `seallink-authority-v1`
- **Unconditional dependencies:** none

## 1. Invocation and guardian boundary

Only this module evaluates invocation grants, recipient proofs, receipts and guardian intake. It requires neither `registry-service-v1` nor HTTPS witnesses. A valid artifact, publisher key or registry checkpoint grants no invocation rights. Neither a broker receipt nor an approved delegation establishes package trust. A call through `service-broker/1` requires the broker itself and, precisely at `acquire-endpoint` with `broker_kind == "seallink_invocation_broker"`, both this module and `custody-signer-v1`. The comparison and grant checks below apply even with all three available.

The sole live compatibility profile in this draft is classical `seallink_v1` for draft.27. It has no standing in Curator PQC policy. The reserved `seallink_v2` selector MUST return `MODULE_UNSUPPORTED` with `reason: "module_unimplemented"`, without acquiring a handle, signing, persisting a request, dispatching or retrying through a classical profile. See [the 14B roadmap](../OPEN-QUESTIONS.md). External object names reserve a namespace. No SealLink codec is defined here.

## 2. Threat model

A caller can possess a legitimate package while lacking an invocation grant. A remote executor may replay an old settlement, present a stale chain view or substitute a recipient. Check each fact independently. Neither a package digest nor a local broker endpoint authenticates a remote recipient.

## 3. Canonical boundary

The Curator-owned envelope is `curator-provider-envelope/2`. The closed [provider requests](../schemas/curator-provider-ops.schema.json) carry the profile selector, operation identity and fenced endpoint reference. The external invocation, grant, receipt and guardian approval names belong to [the external registry](../registry/object-types.json). Their payloads never enter Curator's type dispatch.

## 4. Compatibility verification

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

## 5. Refusal precedence

Malformed input fails wire parsing. A disabled capability refuses `MODULE_UNSUPPORTED` with `reason: "module_disabled"`. Unavailable configured services use the owning role’s unavailable code. Check caller authorization before using any signing handle. A missing, expired, revoked or invalid grant, failed transport or receipt verification, disallowed ward or replayed settlement MUST refuse `DELEGATION_VERIFICATION_FAILED` with the corresponding registered reason. No delegated effect is permitted on refusal.

## 6. Conformance

Run `--module seallink-authority-v1` alongside the claimed Core class. The `seallink_interop` cases in [RUNNERS](../vectors/RUNNERS.md) check local composition of supplied facts. They cannot establish a live exchange. The [compute and wallet proposals](drafts/seallink-examples.md) remain non-normative.
