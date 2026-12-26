# Curator Specification v2 — Open Questions

Every normative rule tagged `open` across `spec/` and decided `profiles/` MUST have a corresponding entry here. `tools/speclint.py` enforces 1-to-1 synchronization between `open` rules and this file.

**Release Gate:** This file MUST contain zero unresolved Core `open` items prior to tagging `v2.0.0-rc.1`.

---

| ID | Rule ID | Scope | Status | Question & Current Placeholder |
| --- | --- | --- | --- | --- |
| `OQ-001` | `CR-WIRE-001` | Core (`spec-config.json`, `schemas/`) | `open` | Final canonical public domain and base URL for Draft 2020-12 JSON Schema `$id` URIs and the static web edition. Release status remains `status: "draft"`. The placeholder remains `spec_base_url: "https://curator.example/spec/v2"` (`domain_status: "placeholder-pending-oq-001"`). Update atomically via `python3 tools/speclint.py --set-base-url <url>` once domain is finalized. |
| `OQ-002` | `PR-SLNK-006` | [Exploratory compute](profiles/drafts/seallink-examples.md) | `open` | The 32 bearer-session examples remain outside normative qualification pending upstream stabilization. |
| `OQ-003` | `PR-SLNK-007` | [Exploratory wallet](profiles/drafts/seallink-examples.md) | `open` | Three sovereign wallet examples remain outside normative qualification. |

## Wave 14B Part A

`2.0.0-draft.15` activates external signing, artifact consumption, authority and the broker recovery format against [SealLink draft.29 at 5f3f26d5](https://github.com/relux-works/seallink-spec/tree/5f3f26d5740131b34a66f108711449ffa05bf98a). The [adapter ABI](vectors/RUNNERS.md#seallink-v2-adapter-abi) and [F7 contract](profiles/PROFILE-seallink-authority-v1.md) define the exchange. Stream C separately implements the independent recovery reader. PR 5B qualifies both sides live. Offline qualification does not complete those steps or authorize a release candidate.

### Edition and migration notes

Wave 14C (`2.0.0-draft.16`) remains independent. The tool provisioning and sandbox runtime profiles and the trust tier and knob registries retain their published `2.0.0-draft.14` component headers. The lock schema remains unchanged. The linter pins all five files byte-for-byte. The version in `spec-config.json` identifies the composed specification.
