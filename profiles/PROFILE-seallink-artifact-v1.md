# SealLink artifact verification

- **Version:** `2.0.0-draft.14`
- **Status:** `decided`
- **Module ID:** `seallink-artifact-v1`
- **Unconditional dependencies:** none

## 1. Scope and ownership

- `PR-SLNK-001` (`decided`) Core uses only `trust-verifier/1 verify-artifact` for this optional artifact boundary. It needs no service broker, signing service, registry service or Namecoin client. A verifier may implement its own ledger and proof machinery. No invocation grant, receipt, signing handle or broker supplies artifact trust. Conversely, an artifact decision cannot authorize an invocation. If the module is disabled, an otherwise supported module request MUST refuse `MODULE_UNSUPPORTED` with `reason: "module_disabled"` before any effect.
- Core hashes the local tree, pins the verifier and its trust anchors, checks its request binding and result, then enforces policy under [SPEC-04](../spec/SPEC-04-config-policy-and-trust.md). It owns admission, consent and durable closures. No network observation clears a local high-water mark or an independent permanent closure.

## 2. Threat model

An untrusted mirror may replay a previously admitted artifact, omit a veto or present a valid identifier with unrelated evidence. A pinned verifier does not establish freshness on its own. A single source provides no cross-client split-view guarantee.

## 3. Canonical identity and local reference

- `PR-SLNK-002` (`decided`) Joint ADR 1 uses the exact two-key compact JCS object `{"digest":digest,"scheme":scheme}`. Recompute `target_sha256 = hex(H_tag("seallink-artifact-id/1", JCS(pair)))` per SPEC-01. The digest is raw lowercase hex without a hash prefix. Validate all registered parameters before excluding them from the pair. The interchange accepts only schemes marked `seallink_v1_compatible: true` in [the scheme registry](../registry/artifact-schemes.json).
- For `tree-digest-sha256-ignores-ds-store`, scheme `works.relux.curator/dir-tree-sha256` and digest `82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d` yield target `3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105`. A 128-hex `works.relux.curator/dir-tree-sha512` identity remains valid locally. At interchange refuse `WIRE_MEMBER`. Never relabel or truncate it.
- `PR-SLNK-003` (`decided`) `curator-trust-ticket-ref/2` is a compact, unsigned Curator reference (`TrustTicketRef`). The request member `seallink_ticket` holds this reference only. Verify its target against the locally recomputed ID and its ticket digest against the exact referenced evidence bytes. Missing evidence cannot be treated as verified. It supplies neither a full external ticket nor a package signature. The four signed registry records are owned exclusively by [the registry profile](PROFILE-registry-service-v1.md). Preserve their signed zero-null and context checks even when exchanging the same artifact target. Never transfer a signature after rewriting a type, member, context or preimage.

## 4. Verification and Safe Absence

- `PR-SLNK-004` (`decided`) The verifier distinguishes a pinned ChainView (`tier1_chainview`) from header and proof validation (`tier2_spv`). Validate the chain source, required comparison peers, finality and `anchor_height`. A weaker tier than locally required refuses `ARTIFACT_POLICY_DENIED`. A missing or stale required source refuses `TRUST_VERIFICATION_UNAVAILABLE`. A verified equivocation or permanent denial remains a closure obligation, reported as `pending_close` on a read-only path.
- The [provider contract](../spec/SPEC-05-providers-and-drivers.md) defines the shared result shape. Only present ledger artifact evidence can distinguish direct releases from transparency evidence. A direct release carries no checkpoint or log fields. Its publisher can establish only the acts presented. It cannot establish complete veto coverage or satisfy a required independent notary. A rank increase never substitutes for missing authority evidence. Local gates evaluate all required authorities and all applicable vetoes.
- Wave 14A reserves both `seallink_direct_release` and `seallink_transparency`. A recognized well-formed request for either MUST refuse `MODULE_UNSUPPORTED` with `reason: "module_unimplemented"` before opening a service, acquiring a lease, writing any state or trying a different profile. The response shapes specify a future boundary and confer no live capability. See [Wave 14B](../OPEN-QUESTIONS.md).

## 5. Refusal precedence

Apply SPEC-01 wire ordering, including the reserved capability gate. For active operations validate identity and binding, then enforce the local precedence in SPEC-04 §4.4. An unavailable observation never becomes absence. Keep all independently verified closure obligations.

## 6. Conformance

Run `--module seallink-artifact-v1` alongside the claimed Core class. The shared target, SHA-512 interchange refusal, unsigned reference, wrong-target control and reserved-mode refusals are separate cases in [the runner contract](../vectors/RUNNERS.md).
