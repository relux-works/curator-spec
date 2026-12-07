# Curator Protocol Specification (v2.0)

- **Version:** `2.0.0-draft.3`
- **Status:** `draft` (normative rules tagged `decided` or `open`; open items tracked in [`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md))
- **Evidence / Maturity:** `vectors` (All 8 Core chapters `SPEC-00..07`, 15 Standard Profiles + optional `v1-compat-v1`, 16 SSOT registries, 17 conformance modules, 6 Core MTI PQC/hybrid signature algorithms, 41 object types, 31 knobs, 26 closed Draft 2020-12 schemas, 153 decided rules, 19/19 legacy P1s vectored, 722 executable cases across 9 suites with `outputs_sha256` + `--class` NDJSON parity, 100% refusal coverage across 75/75 orthogonal codes, 99.49% 4-mode AST mutation kill rate including all 19 security helpers)
- **Authors:** Ivan Oparin, Alexey Grigorev
- **License:** MIT ([`LICENSE`](LICENSE))
- **Legacy v1 Archive:** Frozen on branch `v1-legacy` (`v1.0.0-rc.14` / `015993d`)
- **SealLink Interop Pin:** `relux-works/seallink-spec` `v1.0.0-draft.23` ([`spec-config.json`](spec-config.json))

---

## What Curator v2 Is

**Curator** is an open, implementation-neutral protocol for declarative, reproducible, security-gated management of AI agent skills, CLI tools, managed homes, and harness launches.

Curator v2 is a clean-sheet architecture built on five pillars:

1. **Layered Deterministic Core (`spec/SPEC-00..07`, `core-store` + `core-launch`):** Unified 2-scope algebra (`project` and `profile` with reserved `"default"`), inert-by-default skills, portable Canonical Pretty JCS locks (`curator-lock/2`, zero machine-local `project_id`), unified ownership (`curator-ownership/2`), multi-step crash-recovery journals (`curator-journal/2`, `CP-1..CP-10`) shared identically across Go `curator`, Python `cocoaskills`, and Rust Core, immutable generation-digest generations + `leased-live` runtime homes + CoW worktrees + Core `env materialize --into`, typed unconditional monotone configuration (`SPEC-04`), and project-first `plan` / `exec --plan-fd` / `run` / `resume`.
2. **Seven Uniform Out-of-Process Provider Contracts (`spec/SPEC-05`, `schemas/curator-provider-ops.schema.json`):** Read-only vendor harness adapters (`runtime-provider/1` emitting declarative `LaunchSpec` & `ProjectionPlan`), language build drivers (`build-driver/1`), availability-only tool catalogs (`tool-provider/1`), cryptographic trust verifiers (`trust-verifier/1`, allowing Core managers to delegate MTI PQC verification without hand-rolled crypto), persistent session hosts (`session-host/1`, incl. `gui_host` capability), UDS/Named-Pipe secret brokers (`credential-broker/1`), and offline staging-only session converters (`session-converter/1`).
3. **Algorithm-Agile PQC-by-Default L2 Authenticity (`SPEC-01`, `registry/crypto-algorithms.json`):** Six Day-1 MTI Core PQC & `>256-bit` hybrid signature algorithms (`ml-dsa-87`, `ml-dsa-65`, `slh-dsa-shake-256s`, `slh-dsa-sha2-128s`, `p384+ml-dsa-87`, and OpenSSH `>= 10.6` `ssh-mldsa44-ed25519`), preferred `ML-KEM-768` TLS 1.3 / Tailscale transport, YubiKey PQC ML-DSA (`sk-ssh-mldsa44-ed25519`) hardware path, Namecoin L1 `{"p": "<sha256>"}` role-key commitments with `secp256k1` isolated strictly inside L1 `name_owner` + UTXO seals, emergency `crypto.denied_algorithms`, and monotonic `crypto.min_suite` blocking standalone 256-bit classical curves (`bip340` / `ssh-ed25519` are never target standards).
4. **Day-1 SealLink `v1.0.0-draft.23` Byte-Compatible Dual Trust (`PROFILE-registry-service-v1` & `PROFILE-seallink-trust-v1`):** Centralized/federated HTTPS transparency registries (`https-witness`, 5 typed HTTP routes + offline bundles) and decentralized SealLink verification (`seallink-ledger`) share byte-identical `ArtifactIdentity`, `ReleaseRecord`, `ArtifactNotarization`, `LogRevocation`/`LogReinstatement`, RFC 9162 logs, Fixed-Depth-256 SMT256 (`k = SHA256(UTF8(denial_key))` with `|*`), and `GatekeeperPolicy` behind `trust-verifier/1` from Day 1.
5. **3-Way Executable Cross-Implementation Verification:** Pure-function Reference Verifier (`--emit-ndjson` with `outputs_sha256`) + 3-way black-box differential & cross-over relay gate across Go `curator`, Python `cocoaskills`, and Rust Core, paired positive controls for every refusal, and RE2-safe closed Draft 2020-12 schemas.

---

## Specification Set

| Layer | Path | Role |
| --- | --- | --- |
| **Core Specification** | [`spec/`](spec/) | Eight orthogonal normative chapters (`SPEC-00`..`SPEC-07`) with unique `CR-<AREA>-<NNN>` Rule IDs |
| **Standard Profiles** | [`profiles/`](profiles/) | Opt-in normative profiles mapped 1-to-1 to Optional Conformance Modules (`CONFORMANCE.md §1.1`) |
| **Exploratory Drafts** | [`profiles/drafts/`](profiles/drafts/) | Strictly non-normative working drafts (mechanically quarantined from `registry/`) |
| **SSOT Registries** | [`registry/`](registry/) | 16 machine-readable authoritative registries (crypto, refusal codes, object types, knobs, limits, env allowlist, OS files, toolchains, providers, modules) |
| **Closed Schemas** | [`schemas/`](schemas/) | Closed Draft 2020-12 JSON Schemas (`additionalProperties: false`, RE2-safe regex subset) |
| **Executable Vectors** | [`vectors/`](vectors/) | Clean-room pure-function test vectors & [`vectors/RUNNERS.md`](vectors/RUNNERS.md) canonical NDJSON contract |
| **Conformance** | [`CONFORMANCE.md`](CONFORMANCE.md) & [`conformance/`](conformance/) | Conformance classes, monotonic [`conformance/floor.json`](conformance/floor.json), [`conformance/legacy-p1-tracker.json`](conformance/legacy-p1-tracker.json), `spec-graph.json`, and Go ↔ Python live differential gates |
| **Governance** | [`GOVERNANCE.md`](GOVERNANCE.md), [`CIP-TEMPLATE.md`](CIP-TEMPLATE.md) | `One Fact, One Home` policy, 3-tier post-freeze governance, and PQC-ready signed release gates |
| **Decisions & Guides** | [`decisions/`](decisions/), [`guides/`](guides/) | Informative ADRs, v1-to-v2 migration guide, and provider authoring guides |

---

## Local Verification

```bash
# 1. Lint all 16 registries, Rule IDs, RE2-safe schemas, links, drafts quarantine, and build spec-graph.json
make lint

# 2. Verify spec-graph.json and hash-seed determinism (PYTHONHASHSEED=1 vs 42)
make check && make determinism-check
```

> **Canonical Schema `$id` Base URL (`OQ-001`):** `spec-config.json` currently carries a placeholder `spec_base_url` (`https://curator.example/spec/v2`). Once the final public domain is selected, run:
> ```bash
> python3 tools/speclint.py --set-base-url https://<chosen-domain>/spec/v2
> ```

---

## Implementations

- **[Curator](https://github.com/relux-works/curator)** — Go implementation (`curator`)
- **[CocoaSkills](https://github.com/ivanopcode/cocoaskills)** — Python implementation (`csk`)
- **Curator Rust Core** *(planned)* — lightweight clean-room Rust implementation

Implementations are evidence of independent implementability; they are **never** the normative oracle.
