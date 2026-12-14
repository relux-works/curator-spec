# Curator v2 Core Specification (`spec/`)

All 8 Core normative chapters (`SPEC-00`..`SPEC-07`):

- [`SPEC-00-architecture.md`](SPEC-00-architecture.md) — Principles (`CR-ARCH-001..013`), Ontology, Honest Threat Model & Governance
- [`SPEC-01-wire-and-crypto.md`](SPEC-01-wire-and-crypto.md) — Restricted RFC 8785 JCS, Platform Matrix, `F`/`D` Tree Digests, PQC-First Cryptography & Separated Observation/Admission/Obligations
- [`SPEC-02-manifests-and-scopes.md`](SPEC-02-manifests-and-scopes.md) — Unified 2-Scope Model (`project` + `profile` with reserved `"default"`), `EffectiveContext`, Manifests, System Commands, Optional `v1-compat-v1` & Hardened Git/HTTP Transport
- [`SPEC-03-state-locks-and-store.md`](SPEC-03-state-locks-and-store.md) — Unified Locks, Ownership Markers, Entry Ownership, L1–L4 Store Verification, Protected Commands, 3-Layer Bytecode Defense, Safe GC & `CP-1..CP-10` Recovery
- [`SPEC-04-config-policy-and-trust.md`](SPEC-04-config-policy-and-trust.md) — Typed `KnobAddress`, System Policy Floor, Two-Axis Permissions, Network Egress, Continuous PQC Trust Authority Matrix, Workspace Trust & Digest-Bound Consent
- [`SPEC-05-providers-and-drivers.md`](SPEC-05-providers-and-drivers.md) — Bundled vs. External Custody, Uniform `curator-provider-envelope/2`, Core ↔ Provider Authority Matrix & All 12 Provider Roles
- [`SPEC-06-homes-generations-and-run.md`](SPEC-06-homes-generations-and-run.md) — Managed Homes, Immutable Generations, Core `env materialize`, CoW Worktrees, Credentials, Gateway Contract A, Two-Phase Leases & `plan`/`exec`/`run`/`resume`
- [`SPEC-07-cli-contract.md`](SPEC-07-cli-contract.md) — Canonical Verb Grammar, `--json` Envelope, Claims Registry, Non-Interactive Contract, Tab Completion, Child Exit Propagation & Zero-Write Read-Only Laws

The [launcher portability contract](PORTABILITY-launchers.md) specifies the exact qualified POSIX and Windows templates for project exports and immutable generations.
