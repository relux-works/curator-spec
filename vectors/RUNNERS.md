# Curator v2 Conformance Vector Runner Contract (`2.0.0-draft.1`)

- **Version:** `2.0.0-draft.1`
- **Status:** `decided` (All 17 pure-function runners & all 9 vector suites live, 100% refusal coverage across 95/95 codes)
- **Companion Schema:** [`schemas/runner-contract.schema.json`](../schemas/runner-contract.schema.json)
- **Normative Language:** RFC 2119 and RFC 8174

---

## 1. Purpose

This document defines the language-independent execution contract for all pure-function conformance suites under `vectors/*.json` so that independent clean-room implementations (Go `curator`, Python `cocoaskills`, Rust Core, or any third-party verifier) execute 100% of vectors strictly from the normative corpus (`spec/`, decided `profiles/PROFILE-*.md`, `registry/`, `schemas/`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, and this document) without reading `tools/`.

---

## 2. Canonical NDJSON Output Contract (`--emit-ndjson`)

Every conforming runner MUST support an `--emit-ndjson` mode writing one Restricted RFC 8785 JCS JSON object per line, sorted lexicographically by `(suite, case_id)`:

```json
{"case_id":"...","module":"core","refusal_code":"WIRE_MEMBER","suite":"wire-jcs-and-hashes","verdict":"refuse"}
```

- On `Admit`: `"verdict":"admit"`, `"refusal_code":null`.
- On `Refuse`, `Close`, or `PendingClose`: `"verdict":"refuse"|"close"|"pending_close"`, `"refusal_code":"<CODE>"` matching [`registry/refusal-codes.json`](../registry/refusal-codes.json).
- `canonical_ndjson_sha256` is the lowercase hex SHA-256 of the UTF-8 LF-terminated NDJSON byte stream and MUST be byte-identical across Go, Python, and Rust implementations (`CONFORMANCE.md §3`).

---

## 3. Explicit Runner Defaults (Zero Hidden Implicit Behavior)

Unless overridden inside `case.inputs`, every runner instantiates with these exact defaults:

| Parameter | Input Key | Default Value |
| --- | --- | --- |
| Enabled modules | `enabled_modules` | `["core"]` |
| Require canonical JCS | `require_canonical` | `false` |
| Minimum signature suite | `min_suite` | `"pqc-or-hybrid"` |
| Denied algorithms | `denied_algorithms` | `[]` |
| Read-only mode | `read_only` | `false` |
| Tree hash algorithm | `alg` | `"sha256"` |
| HTTP max redirects | `max_redirects` | `9` (`registry/limits.json`) |
| HTTP stall / overall timeout | `stall_ms` / `overall_ms` | `30000` / `300000` (`0` refused `CONFIG_KNOB_UNKNOWN`) |
| Platform | `platform` | `"darwin"` (overridden per platform vector) |

---

## 4. Pure-Function Runner Kinds (`schemas/runner-contract.schema.json`)

| Runner | Owning Spec / Profile | Scope |
| --- | --- | --- |
| `wire_validate` | `SPEC-01` | Exact 8-step wire pipeline (`WIRE_*`, exact `#/$defs/...` schema fragments, `LEGACY_STATE_MIGRATION_REQUIRED`, `MODULE_UNSUPPORTED`, `extensions.critical`, zero-`null` SealLink payloads, `min_spec_version`) |
| `jcs_canonical` | `SPEC-01` | Restricted RFC 8785 JCS encoding & SHA-256 |
| `artifact_target_id` | `SPEC-01` | SealLink `SL-ARTF-002` `H_tag("seallink-artifact-id/1", JCS({"digest","scheme"}))` strictly excluding `params` |
| `repo_cache_key` | `SPEC-01` | `SHA256("curator-repo-cache-key/2" \|\| 0x00 \|\| canonical_endpoint)` |
| `dir_tree_digest` | `SPEC-01`, `SPEC-03` | `curator-dir-tree-sha256/2` & `sha512`, `F`/`D` empty-dir framing, adversary checks (`TREE_UNSAFE`, `.DS_Store`, `._*`, `RESOURCE_LIMIT_EXCEEDED`) |
| `crypto_policy` | `SPEC-01`, `SPEC-04` | PQC-first `min_suite`, `denied_algorithms`, OpenSSH `>= 10.6` floor, `reserved_open`, `legacy-ecc-v1`, `pending_close` |
| `http_redirects` | `SPEC-02` | Original-origin credential stripping, IDNA A-label / trailing-dot rules, `https->http` downgrade, 307/308 body guard, 9-hop cap, non-zero timeouts |
| `git_resolve_and_delta` | `SPEC-02` | Source/dir precedence, URL userinfo, `ext::`, tag-to-commit binding, tagless repos, manifestless skills, `dir` delta (`G02-C01`), `HOST_PREREQUISITE_MISSING`, timeouts |
| `ownership_and_commands` | `SPEC-03` | Marker v2, entry-level ownership, protected command inventory + Windows suffix normalization, single command owner, `install` activation, `evaluate_currentness`, `LOCK_TIMEOUT` |
| `crash_recover` | `SPEC-03` | Deterministic `CP-1..CP-8` journal & `store_publish` crash recovery |
| `verdict_compose` | `SPEC-01` | Observation + Admission + Mandatory Obligation composition (`Close` surviving concurrent `Refuse`, `commit_failed`) |
| `policy_eval` | `SPEC-04` | Strict booleans, System Policy monotone narrowing, two-axis permissions (`G01-C51`), `implicit_bind` (`G11-C28`), consent, rollback, `session_import.cross_vendor`, `worktree_derived` trust |
| `provider_gate` | `SPEC-05` | Provider custody & anti-shadowing, `session-host/1` 64 KiB cap / idempotency / `fencing_token` / exact `argv`, line secret encoder (`SEC-3`), `session-converter/1` offline boundary |
| `home_launch_gate` | `SPEC-06` | `provisioning_origin`, single credential domain, Gateway Contract A, passthrough bans, durable leases, `rebind_reference`, CoW worktree claims, `exclusive_claims[]`, deterministic LF root context |
| `cli_contract_gate` | `SPEC-07` | Headless predicate, TTY confirmation, enumeration completeness, child exit propagation (`H1`/`H2`), multi-target exit precedence, claims checks, project-first alias/path & `resume` parsing |
| `profile_gate` | `PROFILE-*` | Tool provisioning (`G12-C35`), script worker, Go/SwiftPM/Rust builds (`G12-C01`/`G12-C17`), MCP owned-entry lifecycle (`G07-C05`/`G07-C13`), project context, `OSC 7501`/`7577` HMAC, GUI host, harness qualification + `D-RESUME`, attended SSH |
| `trust_proof_gate` | `PROFILE-registry-service-v1`, `PROFILE-seallink-trust-v1` | RFC 9162 Merkle inclusion, Fixed-Depth-256 SMT denial/revocation proofs, offline bundle key pinning, Gatekeeper `"fail"` veto, SealLink Tier-2 SPV finality |

---

## 5. Suite Inventory (9 Live Suites — 100% Refusal Coverage, 19/19 Legacy P1s)

| Suite | Scope |
| --- | --- |
| `wire-jcs-and-hashes.json` | 8-step wire pipeline, JCS goldens, SealLink `SL-ARTF-002` parity, `curator-dir-tree-*`, adversary checks, PQC policy, mandatory obligations |
| `manifests-scopes-and-transport.json` | `curator-skillfile/2`, `dependencies.system_commands[]`, extensions, module gates, `G06-C16`, `G02-C01`, `G06-C24`, Git hardening, HTTP redirect stripping |
| `locks-markers-and-leases.json` | `G06-C12` legacy Clean Break, `LockEntry.requested`, v2 markers, entry-level ownership, protected commands + Windows suffixes, `G06-C43`, `CP-1..CP-8` |
| `config-policy-and-trust.json` | Typed `KnobAddress`, System Policy monotonic floor, two-axis permissions (`G01-C51`), `implicit_bind` (`G11-C28`), consent, rollback, `session_import.cross_vendor`, `worktree_derived` trust |
| `providers-and-envelopes.json` | Provider envelopes, `ProjectionPlan`, `LaunchSpec`, `session-host/1` 64 KiB / idempotency / `fencing_token`, `SEC-3` secret encoder, `session-converter/1` & `ImportReceipt` |
| `homes-leases-and-run.json` | Unified `curator-home-marker/2` (`G03-C67`, `G09-C01/02`), credentials (`G03-C03`), Gateway Contract A, durable leases (`G01-C22`, `G04-C01`), `SessionRecord`, `rebind_reference`, CoW worktree & `exclusive_claims[]` |
| `cli-and-exit-contracts.json` | `curator-cli-envelope/2`, headless/TTY confirm, enumeration completeness, child exit `H1`/`H2`, multi-target exit precedence, claims, project-first alias/path & `resume` |
| `security-conformance.json` | All 15 Standard Profiles, `G12-C35`, `G12-C01`, `G12-C17`, `G07-C05`, `G07-C13`, RFC 9162 + SMT256 proofs, `OSC 7501`/`7577` MACs, GUI host, attended SSH, operational refusals |
| `refusal-coverage-matrix.json` | **100.0% (95/95 codes)** executable coverage of every refusal code in `registry/refusal-codes.json` with paired `positive_control_id` |
