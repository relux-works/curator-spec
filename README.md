# Curator Protocol Specification (v2.0)

**Curator** is an open, implementation-neutral protocol for deterministic, security-gated management of AI coding agent environments across macOS, Linux, and Windows. It defines a single verifiable wire and state contract covering portable skills, CLI tools, project MCP declarations, isolated role profiles, team Git catalogs, zero-token network gateways, shared local models, OS sandboxes, and post-quantum artifact authenticity.

| Property | Value |
| --- | --- |
| **Version & Status** | `2.0.0-draft.15` · `draft` ([`OQ-001`](OPEN-QUESTIONS.md) open) · Wave 14B Part A |
| **Conformance Scope** | Core classes `core-store` and `core-launch` (+ `standard-manager`, `trust-verifier`, `registry-service`, `provider`) · `21` Standard Profiles (`22` optional modules incl. `v1-compat-v1`) |
| **Verification Corpus** | `7,294` executable vectors across `9` suites · `91/91` refusal codes (`73` core + `18` optional) · `33` closed RE2-safe Draft 2020-12 schemas (`55/55` wire types, `35` Core) · `17` SSOT registries · `183` rules · 5-mode AST mutation audit |
| **Cryptography** | `7` Core MTI Post-Quantum signature suites (`ml-dsa-44/65/87`, `slh-dsa-sha2-128s/192s`, `p256+ml-dsa-65`, `ssh-mldsa44-ed25519`) over 64-byte `H_tag512` (`signing_digest_512`) |
| **Authors & License** | Ivan Oparin, Alexey Grigorev · MIT ([`LICENSE`](LICENSE)) |
| **Legacy v1 Archive** | Frozen on branch `v1-legacy` (`v1.0.0-rc.14` / `015993d`) |

---

## Why Curator Exists

Operating AI coding agents across real engineering teams exposes six recurring failure modes that ad-hoc dotfiles and harness plugins do not solve:

1. **Environment drift across machines** -> Unified declarative manifests (`curator-skillfile/2`) and Canonical Pretty JCS lockfiles (`curator-lock/2`) keep `.agents/` portable and byte-reproducible across macOS, Linux, and Windows, backed by crash-safe transaction journals (`curator-journal/2`) and a read-only content-addressed store.
2. **Model context pollution and supply-chain risk** -> Skills are inert by default: reading or installing a skill never executes repository code. Only allowlisted package roots (`SKILL.md`, `agents/`, `references/`, `.skill_triggers/`, `assets/`, `templates/`, `examples/`, `data/`) enter agent context, `runtime`-mode dependencies export commands without leaking prose, and executable scripts or source builds require explicit opt-in modules under OS containment.
3. **Fragmented agent harness formats** -> Teams declare skills, contexts, tools, and MCP servers once. Read-only `runtime-provider/1` adapters translate the pinned generation into harness-specific `ProjectionPlan` and `LaunchSpec` documents while Core owns every filesystem write, ownership ledger, and child environment.
4. **Cross-role and cross-project state contamination** -> Named role profiles, deterministic four-layer overlays, isolated managed homes, Depth-1 `HomeSlot` clones, and Copy-on-Write Git worktrees separate roles and parallel tasks cleanly. Typed permissions separate `prompt`, Tier-2 OS-sandboxed `sandboxed_bypass`, and `bypass` execution without letting repository files widen policy.
5. **Token leakage into agent processes** -> Managed egress gateways (`network-gateway/1`), multi-hop proxy chains, non-exporting key custodians (`custody-signer/1`), and out-of-sandbox service brokers (`service-broker/1`) keep real API keys, corporate OAuth tokens, and signing keys strictly outside agent environments and Tier-2 sandboxes.
6. **Duplicated local model VRAM and unverified weights** -> Offline hardware sizing (`curator local-model recommend`), zero-trust content-addressed weight fetching (`model-fetcher/1`), and reference-counted `managed_shared` local inference backends let concurrent agent sessions share verified weights with explicit no-cloud-fallback enforcement.

---

## How Curator Differs from Ad-Hoc Approaches

| Approach | Where It Breaks | Curator Protocol Boundary |
| --- | --- | --- |
| **Manual folder copies & symlinks** | Silent drift, accidental overwrites of user files, symlink escapes, broken cross-OS paths. | Content-addressed read-only store (`L1..L4`), unified `curator-ownership/2` (`whole_file`, `seed_once`, `entry_owned`, `tree_copy`), and zero symlinks in generations or `.agents/`. |
| **Git submodules & subtrees** | No version/dependency closure, no skill-context isolation, `.git` hooks/filters execute on checkout, no managed runtime projection. | Direct Git object-DB extraction (`--no-replace-objects`, hooks/filters neutralized), deterministic greedy SemVer/tag/revision resolver, and inert-by-default skill roots. |
| **Vendor-locked plugin marketplaces** | Tied to one IDE or harness, opaque auto-updates, ambient credential exposure, no fleet-wide policy ceiling. | Implementation-neutral open protocol, read-only `runtime-provider/1` adapters, compile-time System Policy floor (`/etc/curator/config.json`), and PQC-verified registries. |
| **Ad-hoc sync scripts** | Race conditions on concurrent sessions, partial writes on crash, secret leaks in argv/env, unverified `npx`/shell MCP servers. | Six-level lock hierarchy, preimage-checked `curator-journal/2` recovery (`CP-1..CP-10`), two-phase leases, secret-free `LaunchSpec`, and closed `package`/`endpoint` MCP pins. |

**Explicit Protocol Boundaries.** Curator governs declarative resolution, cryptographic verification, atomic materialization, isolated harness launches, and custody/proxy provider contracts. Curator is **not** a hosted public marketplace, a vendor chat UI, a general OS package manager, a hypervisor, or a multi-agent task board. It never stores plaintext long-lived credentials in manifests, locks, ownership records, or `LaunchSpec` documents, and no single implementation ever serves as the normative oracle.

---

## Architecture at a Glance

```text
+------------------------------------------------------------------------------+
| Layer 1: core-store (SPEC-00..04)                                            |
|   Manifests (project + profile) -> Hardened Git/HTTP -> CAS Store (L1..L4)   |
|   Canonical Pretty JCS Locks · Unified Ownership · Crash Journals (CP-1..10) |
|   Typed Monotone Policy (48 knobs) · Local Gatekeeper & 7 MTI PQC Suites     |
+--------------------------------------+---------------------------------------+
                                       |
                                       v
+------------------------------------------------------------------------------+
| Layer 2: core-launch (SPEC-06..07)                                           |
|   Immutable Generations · Managed Homes & Depth-1 HomeSlots · CoW Worktrees  |
|   Two-Phase Leases · plan / exec --plan-fd / run / resume · Canonical CLI    |
|   Diagnostic Envelopes: Requested Policy / Available Caps / Realized Tiers   |
+--------------------------------------+---------------------------------------+
                                       |  Restricted JCS curator-provider-envelope/2
                                       v  (stdio-json | uds-ndjson | named-pipe-ndjson)
+------------------------------------------------------------------------------+
| Layer 3: 12 Out-of-Process Provider Roles · 70 Typed Operations (SPEC-05)    |
|   Execution & Builds : runtime-provider/1 · build-driver/1 · tool-provider/1 |
|   Sessions & Secrets : session-host/1 · session-converter/1 ·                |
|                        credential-broker/1                                   |
|   Trust & Custody    : trust-verifier/1 · custody-signer/1                   |
|   Network & Sandbox  : network-gateway/1 · model-fetcher/1 ·                 |
|                        sandbox-runtime/1 · service-broker/1                  |
+------------------------------------------------------------------------------+
```

> **Artifact Identity vs. Invocation Authority.** Artifact identity and invocation authority are strictly independent optional boundaries. [`PROFILE-registry-service-v1.md`](profiles/PROFILE-registry-service-v1.md) owns signed Curator transparency and revocation records under `curator-v2`. [`PROFILE-seallink-artifact-v1.md`](profiles/PROFILE-seallink-artifact-v1.md) (external artifact evidence) and [`PROFILE-seallink-authority-v1.md`](profiles/PROFILE-seallink-authority-v1.md) (delegated invocation using `seallink_v2` or the explicit draft.27 compatibility profile) are separate opt-in modules with zero runtime dependency on an external SealLink SDK. The [offline adapter](vectors/RUNNERS.md#seallink-v2-adapter-abi) signs and verifies SealLink v2 envelopes, translates provider observations and evaluates authority and recovery. The local F7 file belongs to the optional authority module. Independent recovery and joint qualification remain separate.

---

## Core Workflows

Every CLI invocation below uses canonical verbs from [`registry/commands.json`](registry/commands.json) and exact field names from [`schemas/`](schemas/).

### 1. Project & Profile Skills with Portable Locks

Author a skill manifest (`agent-skill.json`, or omit it for a first-class manifestless skill containing only `SKILL.md`) and declare it in a project `Skillfile.json`:

```json
{
  "type": "curator-skill/2",
  "name": "code-review",
  "version": "1.2.0",
  "description": "Structured pull-request review checklist",
  "entrypoints": {
    "skill_doc": "SKILL.md",
    "references": ["references/checklist.md"]
  }
}
```

```json
{
  "type": "curator-skillfile/2",
  "sources": {
    "team": { "kind": "git", "url": "https://git.example.com/team/skills.git" }
  },
  "skills": [
    { "name": "code-review", "source": "team", "dir": "skills/code-review", "range": "^1.0.0", "mode": "full" }
  ]
}
```

Validate offline, lock explicitly, replay deterministically on another machine, and verify currentness without writes:

```bash
curator skill check ./skills/code-review
curator project update          # resolves, verifies, and writes .agents/curator-lock.json
curator install                 # replays strictly from lock; never rewrites curator-lock.json
curator project status --check  # read-only drift and lock verification
```

### 2. Project MCP Declarations & Approval Boundaries

Optional module `mcp-v1` folds pinned MCP declarations into `curator-lock/2` and guards co-owned config files via `curator-ownership/2` (`entry_owned`). Inline shell commands and ephemeral `npx`/`uvx` runners are unconditionally forbidden; only pinned `package` servers or `https://` `endpoint` servers are admitted after subject-scoped `mcp_delta` consent:

```json
{
  "name": "docs-search",
  "exposure_class": "read_only",
  "server": { "kind": "endpoint", "endpoint": "https://mcp.example.com/docs" },
  "auth": { "mode": "broker_ref", "credential_ref_id": "docs-mcp-token" }
}
```

```bash
curator mcp status
curator mcp restore
```

### 3. Isolated Role Profiles, Overlays & `HomeSlot` Forks

Role profiles compose instruction modules via `curator-context-manifest/2` (`weight` controls deterministic merge order; `"source": "self"` pins intra-monorepo modules without network re-resolution) and materialize into immutable trees under `<manager-home>/generations/<alg>/<hex>/`:

```json
{
  "type": "curator-context-manifest/2",
  "name": "reviewer",
  "version": "1.0.0",
  "weight": 100,
  "modules": [{ "id": "review-policy", "path": "CONTEXT.md", "pinned": true }],
  "requires": {
    "contexts": [{ "name": "org-baseline", "source": "self", "dir": "contexts/baseline", "weight": 10 }]
  }
}
```

When parallel sessions need the same role profile with isolated state, fork a Depth-1 `HomeSlot`, preview the plan, or launch directly inside a Copy-on-Write worktree:

```bash
curator profile install reviewer
curator profile fork reviewer pr-42 --slot-auth-mode brokered_placeholder
curator plan --project api --profile reviewer --slot pr-42 --sandbox --harness claude-code --json
curator run api --profile reviewer --slot pr-42 --sandbox --harness claude-code --worktree --branch feat/review
curator resume api --last
```

### 4. Team Git Catalogs

A unified Git catalog (`catalog.json`, `curator-catalog/2`) indexes team skills, profiles, overlays (`<catalog>/<overlay>`), narrow non-privileged gateway templates, and local model presets without ever supplying executables or shell flags:

```json
{
  "type": "curator-catalog/2",
  "schema_version": 2,
  "catalog_id": "team",
  "profiles": {
    "reviewer": {
      "display_name": "Code Reviewer",
      "source": "https://git.example.com/team/profiles.git",
      "dir": "profiles/reviewer",
      "recommended_overlays": ["team/security-baseline"],
      "gateway_slot": "corp-llm",
      "gateway_mode": "required"
    }
  }
}
```

```bash
curator catalog add team
curator catalog list
curator catalog status team
curator catalog install team --bind-gateway corp-llm=my-gateway
curator catalog update team
```

### 5. Network Gateways, Proxy Chains & Brokered Services

`network-gateway/1` keeps real upstream tokens out of agent environments across five drivers (`oauth2-device-gateway`, `static-secret-gateway`, `external-uds-gateway`, `local-loopback-backend`, `policy-proxy`), supports `1..4`-hop proxy chains and `shared_pool` sidecars, and pairs with `service-broker/1` and `custody-signer/1` for sandboxed tool/API mediation:

```json
{
  "type": "curator-gateway-profile/2",
  "schema_version": 2,
  "gateway_id": "corp-llm",
  "driver": "oauth2-device-gateway",
  "upstream_base_url": "https://gateway.example.com",
  "auth": {
    "mode": "oauth2_device_public",
    "swap_mode": "brokered_placeholder",
    "issuer": "https://idp.example.com",
    "client_id": "curator-cli",
    "inject_header": "X-Corp-Gateway-Token"
  },
  "provider_prefixes": { "anthropic": "/v1/anthropic", "openai": "/v1/openai" },
  "local_transport": { "mode": "per_session_ephemeral", "bind_host": "127.0.0.1" }
}
```

```bash
curator gateway add corp-llm
curator gateway login corp-llm
curator gateway status corp-llm --json
curator run api --profile reviewer --gateway corp-llm --harness codex-cli
```

### 6. Local Models, Shared VRAM & Machine-Readable CLI Contracts

Size local quantizations offline, pull digest-verified weights into the content-addressed model store (`model-fetcher/1`), and share one VRAM resident engine across sessions:

```bash
curator local-model recommend --json
curator local-model pull qwen-coder-32b
curator local-model start qwen-coder-32b
```

Every operational verb supports `--json`, emitting a single closed `curator-cli-envelope/2` paired with deterministic CLI exit codes ([`SPEC-07 §5.1`](spec/SPEC-07-cli-contract.md)):

| Exit Code | Meaning |
| ---: | --- |
| `0` | Success (`admit`, including GC `complete` and `complete-with-retention`) |
| `1` | Runtime, I/O, transport unavailability, provider protocol error, or GC `incomplete` |
| `2` | CLI syntax or flag usage error (zero side effects) |
| `3` | Policy, trust, schema, wire, cryptographic, qualification, consent, or permanent closure refusal |
| `4` | Lock, lease, or fencing contention (`LOCK_TIMEOUT`, `STATE_CONTENTION`, `LEASE_CONFLICT`) |
| `5` | Drift, stale state, legacy v1 state, or explicit repair/recovery required |
| `6` | `OUTCOME_UNKNOWN` or `SESSION_LIVENESS_UNKNOWN` (never auto-launch a replacement) |

---

## Specification Map

| Area | Path | Purpose |
| --- | --- | --- |
| **Core Chapters** | [`spec/`](spec/) | Eight normative chapters ([`SPEC-00`](spec/SPEC-00-architecture.md) through [`SPEC-07`](spec/SPEC-07-cli-contract.md)) plus [`PORTABILITY-launchers.md`](spec/PORTABILITY-launchers.md) |
| **Standard Profiles** | [`profiles/`](profiles/) | `21` decided domain profiles mapped 1-to-1 to Optional Conformance Modules ([`profiles/README.md`](profiles/README.md)) |
| **Exploratory Drafts** | [`profiles/drafts/`](profiles/drafts/) | Strictly non-normative working drafts, mechanically quarantined from `registry/` |
| **SSOT Registries** | [`registry/`](registry/) | `17` authoritative JSON registries: commands, refusal codes, knobs, crypto algorithms, object types, modules, provider roles, limits, scopes, env allowlist, capabilities, trust tiers, toolchains, OS files |
| **Closed Schemas** | [`schemas/`](schemas/) | `33` Draft 2020-12 JSON Schemas (`additionalProperties: false`, RE2-safe regex subset; [`schemas/README.md`](schemas/README.md)) |
| **Executable Vectors** | [`vectors/`](vectors/) | `9` deterministic test suites (`7,294` cases) and pure-function runner contract ([`vectors/RUNNERS.md`](vectors/RUNNERS.md)) |
| **Conformance** | [`CONFORMANCE.md`](CONFORMANCE.md) & [`conformance/`](conformance/) | Conformance classes, monotonic [`floor.json`](conformance/floor.json), `19/19` legacy P1 tracker, `spec-graph.json`, and 18-scenario differential catalog |
| **Governance & Security** | [`GOVERNANCE.md`](GOVERNANCE.md), [`CIP-TEMPLATE.md`](CIP-TEMPLATE.md), [`SECURITY.md`](SECURITY.md) | `One Fact, One Home` policy, 3-tier post-freeze governance, PQC release signing, and security disclosure |
| **Open Questions & ADRs** | [`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md), [`decisions/`](decisions/) | Tracked open normative items (`OQ-001`..`OQ-003`), Wave `14B` roadmap, and informative ADRs |
| **Practical Guides** | [`guides/`](guides/) | Non-normative operator, author, trust, and migration guides ([`guides/README.md`](guides/README.md)) |

---

## Practical Guides

Start with the structured hub in [`guides/README.md`](guides/README.md):

- **Operator & Workflow Guides**
  - [`GUIDE-04: Profiles, Managed Homes, Slots & Launch Control`](guides/GUIDE-04-profiles-and-managed-homes.md) — role composition, immutable generations, `HomeSlot` forks, `plan`/`exec`/`run`, and `sandboxed_bypass`
  - [`GUIDE-05: Team Git Catalogs & Replayable Locks`](guides/GUIDE-05-catalogs-and-registries.md) — unified `catalog.json`, onboarding, `<catalog>/<item>` qualification, conflict safety, and lock replay
  - [`GUIDE-06: Network Gateways, Proxy Chains, Brokers & Key Custody`](guides/GUIDE-06-network-gateways-and-brokers.md) — 5 gateway drivers, phase-split CONNECT, proxy chains, `service-broker/1`, `custody-signer/1`, and GUI host gateways
  - [`GUIDE-07: Local Models & Shared VRAM`](guides/GUIDE-07-local-models.md) — hardware recommendations, zero-trust `model-fetcher/1`, CAS blobs, closed engine presets, and no-cloud containment
- **Implementer, Trust & Migration Guides**
  - [`GUIDE-01: Clean-Break Migration from Curator v1 to Curator v2`](guides/GUIDE-01-migration-v1-to-v2.md) — v1 state detection, CLI/exit-code migration, shell helpers, and adopting native sessions
  - [`GUIDE-02: Authoring Out-of-Process Curator v2 Providers`](guides/GUIDE-02-authoring-providers.md) — all 12 provider roles (70 typed operations) and hard provider invariants
  - [`GUIDE-03: Operating PQC-First Registries & Migrating to SealLink`](guides/GUIDE-03-pqc-and-seallink-trust.md) — PQC suites, artifact vs. authority boundaries, and air-gapped offline bundles

---

## Local Verification & Conformance Toolchain

Requires Python 3.11+ with the pinned development dependencies installed. The verifier uses checked-in known answers. Tests run offline without an external SealLink checkout. Live signing uses OpenSSL 3.5 or newer. Envelope verification uses the bundled pure-Python verifier. See the [adapter inputs, outputs and recovery examples](vectors/RUNNERS.md#seallink-v2-adapter-abi).

```bash
python3 -m pip install -r requirements-dev.txt
make lint                 # validate registries, schemas, Rule IDs, links, and prose hygiene
make check                # verify spec-graph.json, all 7,294 vectors, delegation, mutation audit, and gate self-tests
make determinism-check    # regenerate across two pinned hash seeds and confirm zero byte diff
```

| Verification Entry Point | Purpose |
| --- | --- |
| `python3 tools/generate_vectors.py [--check]` | Regenerate or byte-compare all `9` canonical vector suites under `vectors/`. |
| `python3 tools/speclint.py [--emit-graph \| --check-graph]` | Validate all `17` registries, `33` closed RE2-safe schemas, `183` Rule IDs, links, drafts quarantine, and `conformance/spec-graph.json`. |
| `python3 tools/curator_verifier.py [--class core-store \| core-launch] [--emit-ndjson]` | Execute the pure-function reference verifier (`--self-test-delegation` checks subprocess `trust-verifier/1` parity over stdio). |
| `python3 tools/verify_rc1_gate.py --self-test` | Exercise the `curator-rc1-evidence/2` schema and signature gate (live candidates require `--evidence` and `--pinned-signers`). |
| `python3 tools/differential_gate.py --self-test` | Exercise the differential comparator (`--compare-matrix A.json B.json` compares captured multi-implementation runs). |
| `python3 tools/mutation_audit.py --show-survivors` | Run the 5-mode AST mutation audit against the reference verifier, PQ primitives and v2 adapter and verify thresholds in [`conformance/floor.json`](conformance/floor.json). |
| `python3 tools/seallink_v2_adapter.py sign-v2 --input request.json --key-pem key.pem` | Sign an authorized payload with OpenSSL 3.5+ and verify before emitting its compact envelope on stdout. |
| `python3 tools/seallink_v2_adapter.py verify-v2 --input signed.json` | Verify the envelope with pure Python and emit the three identifiers. |
| `python3 tools/seallink_v2_adapter.py consume-artifact-v2 --input observation.json` | Project verified facts and emit the local decision and store delta. |
| `python3 tools/seallink_v2_adapter.py eval-authority-v2 --input action.json` | Evaluate identity, membership or invocation state. Optional `--state-file FILE` durably updates an existing F7 journal. |
| `make determinism-check` | Confirm zero byte diff across vector suites, `spec-graph.json`, and all three canonical NDJSON transcripts under independent hash seeds. |

> **Draft Status & Open Base URL (`OQ-001`).** `spec-config.json` currently uses the placeholder `spec_base_url` `https://curator.example/spec/v2`. Once the canonical public domain is chosen, update all schema `$id` URIs atomically via:
> ```bash
> python3 tools/speclint.py --set-base-url https://<chosen-domain>/spec/v2
> ```
> See [`vectors/RUNNERS.md#appendix-a-predecessor-to-successor-fixture-migration-map`](vectors/RUNNERS.md#appendix-a-predecessor-to-successor-fixture-migration-map) for the signed parent's fixture migration map. Passing comparator or gate self-tests does **not** qualify a live implementation for `2.0.0-rc.1`.

---

## Implementations

- **[Curator](https://github.com/relux-works/curator)** — Go implementation (`curator`, targeting `core-launch` / `standard-manager`)
- **Curator Python** *(planned)* — Python `core-store` implementation
- **Curator Rust Core** *(planned)* — clean-room Rust `core-store` / `core-launch` implementation

Implementations serve as evidence of independent implementability; they are **never** the normative oracle.
