# Curator v2 Normative Baseline Data (`data/`)

Machine-readable normative baseline datasets hashed into `normative_tree_sha256` ([`spec-config.json`](../spec-config.json)):

- [`protected-commands.json`](protected-commands.json) — Authoritative protected-command baseline inventory, reserved prefixes, and Windows executable suffixes enforced by `SPEC-03` (`CR-LOCK-007`, `PROTECTED_CMD_COLLISION`).
- [`go-audited-vendor-asm.json`](go-audited-vendor-asm.json) — Exact `(module_path, module_version, rel_path, file_sha256)` pin inventory for audited vendored Go assembly admitted by `PROFILE-build-go-v1` (`PR-BLDG-003`, closes `G12-C01` and `CRIT-08`).
