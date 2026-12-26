# SealLink delegated invocation authority

- **Version:** `2.0.0-draft.15`
- **Status:** `decided`
- **Module ID:** `seallink-authority-v1`
- **Unconditional dependencies:** none

## 1. Invocation and guardian boundary

Only this module evaluates invocation grants, recipient proofs, receipts and guardian intake. It requires neither `registry-service-v1` nor HTTPS witnesses. A valid artifact, publisher key or registry checkpoint grants no invocation rights. Neither a broker receipt nor an approved delegation establishes package trust. A call through `service-broker/1` requires the broker itself and, precisely at `acquire-endpoint` with `broker_kind == "seallink_invocation_broker"`, both this module and `custody-signer-v1`. The comparison and grant checks below apply even with all three available.

Select classical `seallink_v1` explicitly for draft.27 compatibility or `seallink_v2` for draft.29. Neither profile can authorize package trust. A disabled module refuses before acquiring a handle, writing an operation or dispatching. Never downgrade a failed v2 request.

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

## 5. Policy-bound authority and recovery

- `PR-SLNK-008` (`decided`) **SealLink v2 authority.** Use the explicit `seallink_v2` profile. Require a current authenticated controller proof and local authorization before a new use. A successful lookup establishes a candidate binding only. Preserve the separate transport and peer checks in §4. The [service broker](PROFILE-service-broker-v1.md) owns dispatch. The [signer](PROFILE-custody-signer-v1.md) owns private keys.

### 5.1 Names, epochs and affiliations

Parse the original UTF-8 name value once, including unrelated owner fields in the 520-byte limit. The nested form is `{"link":{"v":2,"c":"r","ctrl":"<64hex>"},"m":{"h":"<64hex>","s":1}}`. Require a positive manifest sequence, reject the flat v1 form and reject duplicate keys and case-fold aliases of `link`, `m` and `nostr`. Apply Restricted JCS to the entire document, including nested owner-defined members. For raw input require exact compact canonical bytes. A prohibited character in owner data refuses `WIRE_STRING` and noncanonical encoding refuses `WIRE_NOT_CANONICAL`. Ignore unrelated owner fields for authority only after validation.

The [state definitions](../schemas/curator-state-internal.schema.json) distinguish three immutable projections.

| Projection | Bound members | Use |
| --- | --- | --- |
| `CuratorActorBinding` | `actor_id`, `controller_epoch` | Local continuity of the caller |
| `SealLinkActorRefV2` | `actor_id`, `controller_epoch`, `role_policy_sha256` | Pin the original executor policy for receipt verification |
| `SealLinkAffiliationRefV2` | `org_actor_id`, `org_controller_epoch`, `member_entry_id`, `reciprocal_statement_id`, `required_roles` | Exact bilateral membership, with one to sixteen distinct roles |

A rolling lease or planned role policy rotation (row 4) preserves the local binding at the same actor and epoch. Never replace a reserved operation's executor pin during rotation. A new epoch (rows 7a, 7b and 8), a retired controller or another actor requires fresh authorization. A scoped `0x0b` break closes the matching actor, role and broken policy without incrementing the epoch. It leaves other roles usable. Apply known permanent closures before evaluating a new proof gap.

For an affiliated use, verify the current organizational member entry and the reciprocal statement independently. Require the pinned IDs, both actor/epoch pairs, active status and all required roles on both sides. Replacement or re-enrollment under another ID cannot revive the original grant.

Use `DELEGATION_VERIFICATION_FAILED` with `epoch_changed_reauth_required`, `scoped_role_broken` or `affiliation_revoked_or_invalid` as applicable. Missing off-chain proof returns this same code with `controller_proof_unavailable` and observation `unavailable`. It grants no use and never erases an established closure.

### 5.2 Two-phase invocation and durable F7 exchange

The broker owns one unsigned `curator-seallink-invocation-state/2` file per authenticated `(network, genesis, journal_id)`. Use compact Restricted JCS with no trailing LF, at most 524288 bytes. Its [closed schema](../schemas/curator-state-internal.schema.json#/$defs/SealLinkInvocationState) belongs to `seallink-authority-v1`. Sort operations by strictly increasing `operation_id` and closed grants by strictly increasing `grant_id`. Reject duplicate invocation identities. Preserve unrelated rows, closed grants and controller closures during every rewrite. Serialize writers and durably replace the complete file before acknowledging a transition. An uncertain write returns `OUTCOME_UNKNOWN` and requires reconciliation.

Bind the operation to the exact signed `seallink-invocation/2`. `invocation_id` is SHA-256 of the canonical payload. `invocation_content_addr` is SHA-256 of the complete canonical signed bytes. Persist both, together with the grant, caller binding, executor reference, optional affiliation and original recording time. A different valid signing subset still has a different content address. No private key, bearer credential, lease token or substitute quota bucket belongs in this file.

| State | Dispatch / effect / terminal settlement | Receipt binding |
| --- | --- | --- |
| `pending_dispatch` | 0 / 0 / 0 | Omitted |
| `reserved_or_unknown` | 1 / 0 or 1 / 0 | Omitted |
| `uncertain_held` | 1 / 0 or 1 / 0 | Signed `UNCERTAIN` and its exact address |
| `settled_admit` | 1 / 0 or 1 / 1 | Signed `ADMIT` and its exact address |
| `settled_refuse` | 1 / 0 or 1 / 1 | Signed `REFUSE`, exact address and the external refusal code |
| `closed_blocked` | 0 / 0 / 0, 1 / 0 / 0 or 1 / 1 / 0 | Omitted, no further dispatch |

Every counter is an integer in `0..1`. An effect requires a dispatch. Only `settled_refuse` carries `receipt_refusal_code`. Apply the same validation on wire ingress, before using a recovered journal and before publishing the next state. Check Restricted JCS string rules across the entire file, including extensions and escaped characters. An escaped final LF is invalid even if a regular expression accepts it. In addition to schema validation, check the strict ordering above and uniqueness of `invocation_id` across distinct operation IDs. A malformed journal cannot authorize a session close, dispatch or settlement. Leave the original bytes intact.

1. Before preparing or dispatching, enforce the signed invocation's validity interval `issued_at <= now_utc < expires_at`. Reserve sufficient space within the file cap for each unfinished operation to reach `settled_refuse` with a 64-character refusal code. This check only measures prospective bytes. If space is insufficient, return `RESOURCE_LIMIT_EXCEEDED` without writing or dispatching. Persist `pending_dispatch` after authorization. Fence the single submission by publishing `reserved_or_unknown` and dispatch count one before handing the signed invocation to `admit_and_reserve_v2`. This phase commits a reservation in the external journal without issuing a receipt. At loss point L1 the reservation exists and there is no observed effect.
2. Record any executor effect under the same operation ID. The executor signs `seallink-receipt/2` separately. At L2 one effect exists and Curator has no acknowledgement. Neither timeout supplies a receipt, proves execution, establishes `UNCERTAIN` or permits another submission.
3. The recovery reader authenticates the journal prefix, write-ahead log, compare-and-swap witness and original reservation independently. Match the journal, operation, both invocation hashes, actors, grant, affiliation and observed effect. Reject missing or inconsistent state with `DELEGATION_VERIFICATION_FAILED` and `f7_recovery_incomplete`. A recovered effect may advance the effect count once. Recovery never dispatches.
4. On `settle_invocation_v2` verify the receipt signature and exact network, genesis, invocation, mandatory grant ID, executor actor, epoch and executor policy digest. The digest of the actual signing policy MUST match `executor_ref.role_policy_sha256`. A different executor refuses with `receipt_executor_mismatch`. Invalid signatures retain the cryptographic refusal. A missing grant ID or missing live refusal code makes recovery incomplete. A conflicting signed grant ID is a replay. Match the complete set of distinct settlement keys to the authenticated original debits independently of receipt order. Retain account, scope, meter kind, unit, resource, quota window and each row or session identifier. Use the original `bucket_id` for every release. Never derive the bucket from the receipt time or current chain tip. Require `settled + released == reserved` per line. Authenticated `UNCERTAIN` holds the entire reservation with `released = "0"`.
5. Apply a matching terminal receipt once, including after a window, grant or affiliation change. Preserve the original buckets. An identical retry succeeds with zero writes and no second release. A conflicting terminal receipt or repeated dispatch refuses with `settlement_replay_or_orphan` and zero writes. The settlement operation can succeed when the recorded executor outcome is `REFUSE`. A revoked grant or affiliation bars new uses while an authenticated session close remains allowed.

The [runner ABI](../vectors/RUNNERS.md) exposes deterministic transitions and the on-disk exchange. Independent recovery consumers share the bytes and authenticated input contracts only.

## 6. Refusal precedence

Malformed input fails wire parsing. A disabled capability refuses `MODULE_UNSUPPORTED` with `reason: "module_disabled"`. Unavailable configured services use the owning role’s unavailable code. Check caller authorization before using any signing handle. A missing, expired, revoked or invalid grant, failed transport or receipt verification, disallowed ward or replayed settlement MUST refuse `DELEGATION_VERIFICATION_FAILED` with the corresponding registered reason. No delegated effect is permitted on refusal.

## 7. Conformance

Run the `seallink-authority-v1` cases alongside the claimed Core class. The name, continuity, authenticated settlement and recovery cases in [RUNNERS](../vectors/RUNNERS.md) qualify the Curator boundary. Cross-implementation recovery and live joint qualification remain separate. [Compute and wallet examples](drafts/seallink-examples.md) remain non-normative.
