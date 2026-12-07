# Curator v2 Normative Baseline Data (`data/`)

Machine-readable normative baseline datasets hashed into `normative_tree_sha256` ([`spec-config.json`](../spec-config.json)):

- [`protected-commands.json`](protected-commands.json) — Authoritative protected-command baseline inventory, reserved prefixes (including CLI plugin prefixes `cargo-`, `docker-`, `gh-`, `kubectl-`), and Windows executable suffixes enforced by `SPEC-03` (`CR-LOCK-007`, `PROTECTED_CMD_COLLISION`).
- [`go-audited-vendor-asm.json`](go-audited-vendor-asm.json) — Authoritative whole-package `packages[]` `package_tree_sha256` pin inventory for audited vendored Go assembly admitted by `PROFILE-build-go-v1` (`PR-BLDG-003`, closes `G12-C01` and `CRIT-08`).
- [`unicode-15.1-fold.json`](unicode-15.1-fold.json) — Pinned Unicode 15.1.0 dataset (`assigned_ranges`, `default_ignorable_ranges`, `format_cf_ranges`, `full_case_folding`, `simple_uppercase`, and pinned NFC tables `ccc`, `canonical_decomp`, `canonical_comp`) enforced by `SPEC-01` (`CR-WIRE-005` §3.4.4) so Go, Python, and Rust compute byte-identical `curator-dir-tree-*` digests independent of runtime UCD version.
