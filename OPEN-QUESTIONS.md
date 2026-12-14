# Curator Specification v2 — Open Questions

Every normative rule tagged `open` across `spec/` and decided `profiles/` MUST have a corresponding entry here. `tools/speclint.py` enforces 1-to-1 synchronization between `open` rules and this file.

**Release Gate:** This file MUST contain zero unresolved Core `open` items prior to tagging `v2.0.0-rc.1`.

---

| ID | Rule ID | Scope | Status | Question & Current Placeholder |
| --- | --- | --- | --- | --- |
| `OQ-001` | `CR-WIRE-001` | Core (`spec-config.json`, `schemas/`) | `open` | Final canonical public domain and base URL for Draft 2020-12 JSON Schema `$id` URIs and the static web edition. Current placeholder in `spec-config.json`: `https://curator.example/spec/v2` (`domain_status: "placeholder-pending-oq-001"`). Update atomically via `python3 tools/speclint.py --set-base-url <url>` once domain is finalized. |
| `OQ-002` | `PR-SLNK-006` | Profile (`PROFILE-seallink-trust-v1`) | `open` | Pattern 2b `seallink-session-open/1` exploratory `compute` bearer-session alignment (`open`/`extend`/`close`, quota-tuple preservation and non-widening, historical `token_sha256` non-reuse) pending upstream SealLink stabilization. |
| `OQ-003` | `PR-SLNK-007` | Profile (`PROFILE-seallink-trust-v1`) | `open` | Sovereign local `wallet` exploratory execution (`status: "open"`, forbidding bearer sessions and executing all 12 verification steps independently) pending upstream SealLink stabilization. |
