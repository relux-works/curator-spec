# Curator Protocol Specification (v2.0)

- **Version:** `2.0.0-draft.14`
- **Status:** `draft` (normative rules tagged `decided` or `open`; open items tracked in [`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md))
- **Evidence / Maturity:** `vectors` (All 8 Core chapters `SPEC-00..07`, 21 Standard Profiles + optional `v1-compat-v1`, 17 SSOT registries, 23 conformance modules, 7 Core MTI Post-Quantum signature algorithms with self-contained Curator PQC v4 `H_tag512` parity per `DEC-28`, 54 object types, 53 reserved internal digest domains, 48 knobs, 33 closed Draft 2020-12 schemas with 70/70 typed provider operations across 12 roles, 22 pure-function runners, executable vectors with 100% exact `expected.outputs` equality, 5-mode AST mutation audit (incl. `ast.BoolOp` `and`/`or`) across all 22 runners & security helpers, 19/19 legacy P1s vectored, real OpenSSL 3.5+ & OpenSSH 10.6+ PQC + Git SSHSIG + 5/5 `legacy-ecc-v1` + end-to-end re-signed ML-DSA-65 `verify_trust_ticket` KAT vectors, 100% refusal coverage across 91/91 orthogonal codes [73 core + 18 optional])
- **Authors:** Ivan Oparin, Alexey Grigorev
- **License:** MIT ([`LICENSE`](LICENSE))
- **Legacy v1 Archive:** Frozen on branch `v1-legacy` (`v1.0.0-rc.14` / `015993d`)
- **PQC Cryptography Posture (`DEC-28`):** Self-contained Curator PQC v4 (`H_tag512` 64-byte `signing_digest_512`, 7 Core MTI PQC algorithms, zero external SealLink Git tag pin; optional decentralized ledger interop via [`profiles/PROFILE-seallink-artifact-v1.md`](profiles/PROFILE-seallink-artifact-v1.md))

---

## What Curator v2 Is

**Curator** is an open, implementation-neutral protocol for declarative, reproducible, security-gated management of AI agent skills, CLI tools, managed homes, and harness launches.

Curator v2 is a clean-sheet architecture built on five pillars:

1. **Layered Deterministic Core (`spec/SPEC-00..07`, `core-store` + `core-launch`):** Unified 2-scope algebra (`project` and `profile` with reserved `"default"`, intra-repo monorepo `"source": "self"`, and `requires.contexts[]` with `weight`), inert-by-default skills, 100% portable `.agents/` with Canonical Pretty JCS locks (`curator-lock/2`, zero machine-local `project_id`, zero local lock/ownership files in `.agents/`), unified ownership (`curator-ownership/2`), multi-step crash-recovery journals (`curator-journal/2`, `CP-1..CP-10`) shared identically across conforming implementations, immutable symlink-free generations + `leased-live` runtime homes + CoW worktrees + Core `env materialize --into`, typed unconditional monotone configuration (`SPEC-04`), and structured `plan` / `exec --plan-fd` / `run` / `resume`.
2. **Twelve Uniform Out-of-Process Provider Contracts (`spec/SPEC-05`, `schemas/curator-provider-ops.schema.json`):** 70/70 closed typed operations across read-only vendor harness adapters (`runtime-provider/1` emitting declarative `LaunchSpec` & `ProjectionPlan`), language build drivers (`build-driver/1`), availability-only tool catalogs (`tool-provider/1`), cryptographic trust verifiers (`trust-verifier/1`, allowing Core managers to delegate MTI PQC verification without hand-rolled crypto), persistent session hosts (`session-host/1`, incl. `gui_host` capability), Core-mediated launch-time secret lease brokers (`credential-broker/1`), offline staging-only session converters (`session-converter/1`), local egress proxy-chain & loopback model gateways (`network-gateway/1`), zero-trust model weight fetchers (`model-fetcher/1`), orthogonal Tier 2 OS sandbox runtimes (`sandbox-runtime/1`), non-exporting local signing custodians (`custody-signer/1`), and sandbox-reachable outbound/invocation service brokers (`service-broker/1`).
3. **Post-Quantum Native L2 Authenticity (`SPEC-01`, `registry/crypto-algorithms.json`):** All **7** Day-1 Core MTI Post-Quantum signature algorithms (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, and OpenSSH `>= 10.6` `ssh-mldsa44-ed25519`) encoded in strict unpadded RFC 4648 §5 `base64url`, preferred `X25519MLKEM768` (`ml-kem-768`) TLS 1.3 / Tailscale transport, Namecoin L1 `rolling_owner` + `{"p": SHA256(JCS(ThresholdPolicy))}` role commitments with `secp256k1` isolated strictly inside L1 UTXO seals, zero `bip340` in L2, emergency `crypto.denied_algorithms`, and monotonic `crypto.min_suite`.
4. **Artifact identity and invocation authority** are independent. The [registry](profiles/PROFILE-registry-service-v1.md) owns signed Curator records. The [artifact](profiles/PROFILE-seallink-artifact-v1.md) and [authority](profiles/PROFILE-seallink-authority-v1.md) profiles define separate opt-ins. The draft.27 invocation compatibility profile is versioned. Live 14B exchanges remain reserved.
5. **Multi-Implementation Executable Verification:** Pure-function Reference Verifier (`--emit-ndjson` with `outputs_sha256`) + implementation-neutral black-box differential & cross-over relay gate across conforming implementations, paired positive controls for every refusal, and RE2-safe closed Draft 2020-12 schemas.

---

## Specification Set

| Layer | Path | Role |
| --- | --- | --- |
| **Core Specification** | [`spec/`](spec/) | Eight orthogonal normative chapters (`SPEC-00`..`SPEC-07`) with unique `CR-<AREA>-<NNN>` Rule IDs |
| **Standard Profiles** | [`profiles/`](profiles/) | Opt-in normative profiles mapped 1-to-1 to Optional Conformance Modules (`CONFORMANCE.md §1.1`) |
| **Exploratory Drafts** | [`profiles/drafts/`](profiles/drafts/) | Strictly non-normative working drafts (mechanically quarantined from `registry/`) |
| **SSOT Registries** | [`registry/`](registry/) | 17 machine-readable authoritative registries ([commands](registry/commands.json), crypto, refusal codes, object types, knobs, limits, env allowlist, OS files, toolchains, providers, modules) |
| **Closed Schemas** | [`schemas/`](schemas/) | Closed Draft 2020-12 JSON Schemas (`additionalProperties: false`, RE2-safe regex subset) |
| **Executable Vectors** | [`vectors/`](vectors/) | Clean-room pure-function test vectors & [`vectors/RUNNERS.md`](vectors/RUNNERS.md) canonical NDJSON contract |
| **Conformance** | [`CONFORMANCE.md`](CONFORMANCE.md) & [`conformance/`](conformance/) | Conformance classes, monotonic [`conformance/floor.json`](conformance/floor.json), [`conformance/legacy-p1-tracker.json`](conformance/legacy-p1-tracker.json), `spec-graph.json`, and implementation-neutral live differential gates |
| **Governance** | [`GOVERNANCE.md`](GOVERNANCE.md), [`CIP-TEMPLATE.md`](CIP-TEMPLATE.md) | `One Fact, One Home` policy, 3-tier post-freeze governance, and PQC-ready signed release gates |
| **Decisions & Guides** | [`decisions/`](decisions/), [`guides/`](guides/) | Informative ADRs, v1-to-v2 migration guide, and provider authoring guides |

---

## Local Verification

```bash
# 1. Lint all 17 registries, Rule IDs, RE2-safe schemas, links, drafts quarantine, and build spec-graph.json
make lint

# 2. Verify spec-graph.json and hash-seed determinism (seeds 1 and 42)
make check && make determinism-check
```

> **Canonical Schema `$id` Base URL (`OQ-001`):** `spec-config.json` currently carries a placeholder `spec_base_url` (`https://curator.example/spec/v2`). Once the final public domain is selected, run:
> ```bash
> python3 tools/speclint.py --set-base-url https://<chosen-domain>/spec/v2
> ```

---

## Verification tools

Use Python 3.11 or later with `python3 -m pip install -r requirements-dev.txt`. The verifier uses the checked-in public known-answer tests. There is no runtime dependency on an external SealLink SDK.

| Entry point | Purpose and output |
| --- | --- |
| `python3 tools/generate_vectors.py` | Regenerate the nine canonical suites under `vectors/`. Add `--check` to compare without writing. |
| `python3 tools/speclint.py --emit-graph` | Check registries, schema coverage, command views and the migration appendix, then write `conformance/spec-graph.json`. Use `--check-graph` for a byte check. |
| `python3 tools/curator_verifier.py` | Verify the full corpus. Use `--class core-store`, `--class core-launch` or `--module registry-service-v1` for a separate slice. `--emit-ndjson` writes the canonical transcript to stdout. |
| `python3 tools/curator_verifier.py --self-test-delegation` | Compare the Core crypto fixtures in process and through the test verifier over stdio. |
| `python3 tools/verify_rc1_gate.py --self-test` | Verify the synthetic signed matrix and refusal controls. A real candidate requires `--evidence bundle.json --pinned-signers conformance/implementer-signers`. |
| `python3 tools/differential_gate.py --self-test` | Exercise the comparator. Use `--compare-matrix A.json B.json` for captured pair observations. |
| `python3 tools/mutation_audit.py --show-survivors` | Print per-mode and module statistics, survivors and timeouts. |
| `make determinism-check` | Regenerate with both pinned hash seeds and compare all suites, the graph and the three transcripts in disposable directories. |

The [migration appendix](vectors/RUNNERS.md#appendix-a-predecessor-to-successor-fixture-migration-map) records the signed parent's affected cases. This remains a draft with [OQ-001 open](OPEN-QUESTIONS.md). Passing a comparator self-test does not qualify a live implementation.

## Implementations

- **[Curator](https://github.com/relux-works/curator)** — Go implementation (`curator`)
- **Curator Python** *(planned)* — Python `core-store` implementation
- **Curator Rust Core** *(planned)* — lightweight clean-room Rust implementation

Implementations are evidence of independent implementability; they are **never** the normative oracle.
