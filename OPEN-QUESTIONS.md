# Curator Specification v2 — Open Questions

Every normative rule tagged `open` across `spec/` and decided `profiles/` MUST have a corresponding entry here. `tools/speclint.py` enforces 1-to-1 synchronization between `open` rules and this file.

**Release Gate:** This file MUST contain zero unresolved Core `open` items prior to tagging `v2.0.0-rc.1`.

---

| ID | Rule ID | Scope | Status | Question & Current Placeholder |
| --- | --- | --- | --- | --- |
| `OQ-001` | `CR-WIRE-001` | Core (`spec-config.json`, `schemas/`) | `open` | Final canonical public domain and base URL for Draft 2020-12 JSON Schema `$id` URIs and the static web edition. Release status remains `status: "draft"`. The placeholder remains `spec_base_url: "https://curator.example/spec/v2"` (`domain_status: "placeholder-pending-oq-001"`). Update atomically via `python3 tools/speclint.py --set-base-url <url>` once domain is finalized. |
| `OQ-002` | `PR-SLNK-006` | [Exploratory compute](profiles/drafts/seallink-examples.md) | `open` | The 32 bearer-session examples remain outside normative qualification pending upstream stabilization. |
| `OQ-003` | `PR-SLNK-007` | [Exploratory wallet](profiles/drafts/seallink-examples.md) | `open` | Three sovereign wallet examples remain outside normative qualification. |

## Wave 14B roadmap

After ADR-039, Wave 14B follows the SealLink draft.29 deliverables. PR 2 covers signatures, the signer and signed wire fixtures. PR 3 covers controller continuity. PR 4 supplies membership and artifact evidence. PR 5 qualifies the seven shared fixture families across both projects. Each capability requires its own upstream contract and matching fixtures before activation. Wave 14A assumes no upstream publication, implementation or SDK. It reserves selectors and describes boundaries only. No live signed SealLink v2 schema, exchange fixture, runtime enrollment enforcement or live direct/transparency vector is included.

- **Joint ADR 1** fixes the shared artifact target in [the artifact profile](profiles/PROFILE-seallink-artifact-v1.md).
- **Joint ADR 2** reserves the nested name discriminator `{"link":{"c":"r","ctrl":"<64hex>","v":2},"m":{"h":"<64hex>","s":1}}`.
- **Joint ADR 3** reserves `H_tag512(payload.type, JCS(payload))` with `ctx = ASCII("seallink-v2:" || alg)`. Never downgrade to the draft.27 compatibility profile.
- **Joint ADR 4** reserves `actor_ref` with `actor_id` and `controller_epoch`, and `affiliation_ref` with `org_actor_id`, `org_controller_epoch`, `member_entry_id`, `reciprocal_statement_id` and `required_roles[]`. A scoped `0x0b` single-role break does not increment `controller_epoch`.
- **Joint ADR 5** distinguishes direct release from transparency evidence. Before activation, PR 4 must align `presented_acts[]` (claims and revocation status), `per_authority_status[]` (evidence for each authority), `break_status` (including `compromised_at_cutoff` and `unavailable`) and the shared formula identifier in `subject_mapping_version`. Activation requires upstream agreement and live signed fixtures. In 14A both selectors and the v2 signing profile refuse `MODULE_UNSUPPORTED` with `reason: "module_unimplemented"` and zero effects.
