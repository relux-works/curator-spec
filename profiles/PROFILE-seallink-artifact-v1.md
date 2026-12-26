# SealLink artifact verification

- **Version:** `2.0.0-draft.15`
- **Status:** `decided`
- **Module ID:** `seallink-artifact-v1`
- **Unconditional dependencies:** none

## 1. Scope and ownership

- `PR-SLNK-001` (`decided`) Core uses only `trust-verifier/1 verify-artifact` for this optional artifact boundary. It needs no service broker, signing service, registry service or Namecoin client. A verifier may implement its own ledger and proof machinery. No invocation grant, receipt, signing handle or broker supplies artifact trust. Conversely, an artifact decision cannot authorize an invocation. If the module is disabled, an otherwise supported module request MUST refuse `MODULE_UNSUPPORTED` with `reason: "module_disabled"` before any effect.
- Core hashes the local tree, pins the verifier and its trust anchors, checks its request binding and result, then enforces policy under [SPEC-04](../spec/SPEC-04-config-policy-and-trust.md). It owns admission, consent and durable closures. No network observation clears a local high-water mark or an independent permanent closure.

## 2. Threat model

An untrusted mirror may replay a previously admitted artifact, omit a veto or present a valid identifier with unrelated evidence. A pinned verifier does not establish freshness on its own. A single source provides no cross-client split-view guarantee.

## 3. Canonical identity and local reference

- `PR-SLNK-002` (`decided`) Joint ADR 1 uses the exact two-key compact JCS object `{"digest":digest,"scheme":scheme}`. Recompute `target_sha256 = hex(H_tag("seallink-artifact-id/1", JCS(pair)))` per SPEC-01. The digest is raw lowercase hex without a hash prefix. Validate all registered parameters before excluding them from the pair. The v2 publication and evidence pair accepts `sha256`, `fsverity-sha256` and `works.relux.curator/dir-tree-sha256` with 64 lowercase hex digits. The local request MUST match the scheme's fixed parameters exactly, or carry only its allowed optional parameter names from [the scheme registry](../registry/artifact-schemes.json). A directory's `dir` parameter is valid. A `filename` parameter for that scheme is invalid. Neither the signed pair nor its tagged target includes local parameters.
- For `tree-digest-sha256-ignores-ds-store`, scheme `works.relux.curator/dir-tree-sha256` and digest `82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d` yield target `3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105`. A 128-hex `works.relux.curator/dir-tree-sha512` identity remains valid locally. At interchange refuse `WIRE_MEMBER`. Never relabel or truncate it.
- `PR-SLNK-003` (`decided`) `curator-trust-ticket-ref/2` is a compact, unsigned Curator reference (`TrustTicketRef`). The request member `seallink_ticket` holds this reference only. Verify its target against the locally recomputed ID and its ticket digest against the exact referenced evidence bytes. Missing evidence cannot be treated as verified. It supplies neither a full external ticket nor a package signature. The four signed registry records are owned exclusively by [the registry profile](PROFILE-registry-service-v1.md). Preserve their signed zero-null and context checks even when exchanging the same artifact target. Never transfer a signature after rewriting a type, member, context or preimage.

## 4. Verification and Safe Absence

- `PR-SLNK-004` (`decided`) The verifier distinguishes a pinned ChainView (`tier1_chainview`) from header and proof validation (`tier2_spv`). Validate the chain source, required comparison peers, finality and `anchor_height`. A weaker tier than locally required refuses `ARTIFACT_POLICY_DENIED`. A missing or stale required source refuses `TRUST_VERIFICATION_UNAVAILABLE`. A verified equivocation or permanent denial remains a closure obligation, reported as `pending_close` on a read-only path.
- The [provider contract](../spec/SPEC-05-providers-and-drivers.md) defines the shared result shape. Only present ledger artifact evidence can distinguish direct releases from transparency evidence. A direct release carries no checkpoint or log fields. Its publisher can establish only the acts presented. It cannot establish complete veto coverage or satisfy a required independent notary. A rank increase never substitutes for missing authority evidence. Local gates evaluate all required authorities and all applicable vetoes.

### 4.1 Provider evidence and diagnostics

Use `trust-verifier/1 verify-artifact` with `seallink_direct_release` or `seallink_transparency`. Disabling `seallink-artifact-v1` yields `MODULE_UNSUPPORTED` with `module_disabled` before I/O. Authenticate the provider, operation ID and request digest. Reject a complete compact UTF-8 `curator-provider-envelope/2` above **4,194,304 bytes** with `WIRE_SIZE` including wrappers, binding and extensions. Never truncate a list or discard a proof to fit.

Only an authenticated producer `ADMIT` maps to present `seallink-ledger` evidence. Bind `subject_mapping_version = "seallink-payload-sha256"`. Recompute the tagged target from the local two-field artifact identity. Keep the payload ID `SHA256(JCS(payload))` separate from the content address `SHA256(JCS(envelope))`. Preserve issuer, observations at evaluation height E and confirmation height H, product, version, sequence, release and every presented act. Use the authenticated issuance height for `anchor_height`. The pinned producer supplies `tier1_chainview`. A stronger tier requires independent proof validation.

- **Direct publication** requires a `0x09` release anchor. Omit all log fields, the release checkpoint, publisher head and authority array. Set `witness_verified` to false and `witness_key_ids` to an empty array. Empty presentations have coverage `none`. Nonempty presentations have `presented_only`. Neither can satisfy a complete veto requirement.
- **Transparency** requires `release_checkpoint`, `publisher_head` and one to 96 authority rows ordered by `(authority_actor_id, role, log_id)`. Exactly one release row binds the publisher and selected head. Preserve each row's verified lineage, full keys, checkpoint proofs, freshness and statuses. Only authenticated prefixes enter `coverage`. A missing act proof cannot erase a verified target veto or attest to the missing act. Names such as `id/notary-a` use SealLink name syntax. Omit `release_anchor`.
- **Refusal** carries the producer refusal code with conditional `CuratorDiagnosticsV2`. Omit unavailable diagnostics entirely. Reject explicit null diagnostics and any refusal carrying `evidence` or `evidence_mode`. At the Curator boundary translate the outer code to a registered non-closing refusal. Preserve the original code and the authenticated facts for local composition. Never advance provisional heads when admission fails.

### 4.2 Transparency provenance

| Curator member | Authenticated source and invariant |
| --- | --- |
| `tree_size` | `publisher_head.seq - 1`, the prior-checkpoint leaf count. At sequence one the value is zero. The independent cumulative entry total can stay at two while a heartbeat advances history from zero to one. |
| `revocation_state_seq` | Omit the global counter. Each proved denial has its own positive `denial_state_seq`. Omit it on absence or a gap. Never synthesize zero, null or a checkpoint sequence. |
| `checkpoint_digest` | `"sha256:"` followed by `publisher_head.content_addr`. Preserve the distinct `checkpoint_state_id`. |
| `checkpoint_age_seconds` | Omit unless the header or median-time-past timestamp is authenticated for that exact block height and hash. When available use `max(0, now_utc - timestamp)`. Reject timestamps more than 300 seconds ahead of the trusted request clock. A block delta cannot supply seconds. |
| `witness_verified` | A true value requires an independent witness proof and nonempty pinned key IDs. Ledger confirmation, the number of authorities and complete veto coverage confer no witness status. |

Bind `log_id`, `checkpoint_seq`, `checkpoints_root`, `batch_root` and `denials_root` to the same publisher head. Key local marks by log and retain the cumulative entry count and checkpoint state ID. Keep registry counters separate under `curator-registry-id-v2`.

For every presented act with `status_proof.kind = "log"`, bind the same log ID across the act anchor, subject issuance and selected head. The head's block height MUST be at or below the evaluation height E. The last checkpoint in its lineage MUST be its own checkpoint ID. Bind the status to that checkpoint and the issuance to the anchored act. A mismatch refuses `TICKET_PROOF_INVALID` before any write.

Compare each selected head with its log's local high-water mark, including the notary heads carried by a direct release. A direct release supplies no independent freshness assertion for those heads. Checking them MUST NOT advance a mark, synthesize a publisher log or grant complete veto coverage. Transparency binds each presented log proof to its matching authority row. Only a fresh row in an admitted live observation may advance a mark.

A fork at an equal sequence, reuse of a history root at another sequence or inconsistent cumulative growth closes the log with `TRUST_LOG_COMPROMISED`. In particular, an earlier sequence with a larger cumulative count proves a fork in either observation order. Equal totals across an empty batch are valid. A consistent older checkpoint refuses `REVOCATION_STATE_ROLLBACK` on live use. A historical query may inspect that consistent checkpoint without changing the mark. A proven fork still requires `pending_close` and zero writes on a historical or read-only path. An equal mark is idempotent.

### 4.3 Local policy and durable facts

Apply local tier, claim quorum, required notaries, veto authorities and explicit consent under SPEC-04. Only live `artifact-review` acts for this target count. Deduplicate actor and role policy, exclude the publisher and withdrawn or locally closed acts, and require all requested claims. An unavailable required authority refuses `TRUST_VERIFICATION_UNAVAILABLE`. Insufficient positive claims or a valid veto refuse `ARTIFACT_POLICY_DENIED`. Producer acceptance alone grants no installation or invocation.

Every referenced notary log is in scope for local closure and freeze checks, even when the publisher uses a direct anchor. Match the freeze to the notary actor, role and log at the selected head's own height. An affected endorsement contributes no quorum or required-notary credit. A retained log closure, applicable freeze or verified fork takes precedence over the ordinary policy verdict. Report the obligation against that log.

`break_status` is `none`, `compromised_at_cutoff` or `unavailable`. Omit `break_details` exactly for `none`. Compromise requires a matching detail and unavailable status permits only unavailable details. Independently preserve `log_failures`. For each authenticated freeze keep `(log_id, break_id, actor_id, affected_role, cutoff_height, confirmation_height)` together. A freeze applies only to its affected lineage and issuance at or above its cutoff, when H includes that same freeze's confirmation. Within one ID preserve the actor, affected role and cutoff. Retain the earliest authenticated confirmation and prefer the lower transaction ID on a standalone tie. Never combine heights from different IDs. For `(105,108)` and `(104,109)`, a checkpoint at 104 is unaffected at H=108 and frozen at H=109.

Evaluate a scoped controller break only against the matching actor, role and policy at that release or act's own issuance height. Evaluate log freezes at the affected checkpoint height. The observation horizon must include that break's confirmation. Assess withdrawals at the requested evaluation height. Explicit evaluation or horizon heights always select historical reads, including when both heights equal the observed tip.

Persist independently verified adverse facts even alongside a refusal or proof gap. An authenticated plain spend records `SEAL_SPENT` for that act. A matching `0x05` cause can upgrade it once to `CRED_REVOKED_FOR_CAUSE`. Mismatch, retry and historical lookup write nothing new. A single notary withdrawal disqualifies the act without a global package ban. An external `0x14` reinstatement cannot clear an existing local permanent closure. Keep scoped controller breaks, log freezes, fraud and item withdrawals separate. Report blocking facts via SPEC-01 §4 obligations. Read-only and historical evaluation never write, and report pending closures as `pending_close`.

The producer journal and local store are separate. A decisive break detail can represent one of several controller records retained by the producer. Store only the authenticated details that crossed the provider boundary. Coalesce repeated details by break ID and a spend plus its authenticated cause by act ID. Keep every independently identified log freeze. A refusal cannot publish a provisional head.

The normative consumer definitions match the projection of `conformance/joint-interop-v2-evidence.json` (SHA-256 `97348b97a69a1a801d3172ce01b68287c754d80c69df5c9843329a23823598e9`) and `schemas/notarization-v2.schema.json` (SHA-256 `61e216a86a23d909a9fe3d930ca363a88904ff8ef3c918ffa1ca22bdddffe0da`) at the [pinned revision](../OPEN-QUESTIONS.md).

## 5. Refusal precedence

Apply SPEC-01 wire ordering and module checks, then validate identity and binding and apply SPEC-04 §4.4. Preserve unavailable observations and all independently verified closure obligations.

## 6. Conformance

Use the `seallink-artifact-v1` cases alongside the claimed Core class. The [runner contract](../vectors/RUNNERS.md) includes projection, actual frame limits, separate batch and veto controls, sequenced withdrawal upgrades and cross-height freeze observations.
