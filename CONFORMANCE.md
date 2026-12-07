# Curator Specification v2 Conformance Contract

- **Version:** `2.0.0-draft.4`
- **Status:** `decided`
- **Normative Language:** RFC 2119 and RFC 8174

---

## 1. Conformance Classes

Implementations claim conformance strictly by named class and explicit list of enabled Optional Conformance Modules:

| Class | Normative Requirements |
| --- | --- |
| **`core-store`** | Full conformance to `SPEC-00` through `SPEC-04`, `SPEC-05` client contract for `trust-verifier/1` (when delegating PQC verification), and store/scope CLI verbs of `SPEC-07` (`config`, `profile` except `rollback`/`exec`, `project`, `mcp` when `mcp-v1` enabled, `trust`, `tool` when `tool-provisioning-v1` enabled, `provider`, `skill check`, `gc`, `recover`, `audit`, `doctor`, `migrate` of store/lock/config, `completion`, `schema`); Core store/lock/ownership/journal/policy schemas; `vectors/*.json` filtered via `--class core-store` using each case's explicit `conformance_class` field (`core-store` cases across `SPEC-01..04`); read-only inspection of `homes/*/active-generation.json`, `homes/*/leases/*.json`, `generations/`, `sessions/*.json`, and `sessions/imports/*.json` as GC reachability roots (`N5`) plus opaque preservation of disabled-module lock fields (`tool_receipt`, `build_receipt`, `mcp_pin`) as GC roots so `core-store` can safely run `gc` and profile updates on a `<manager-home>` shared with `core-launch`; and shared `<manager-home>` / `.agents/` byte-compatible differential + crash-recovery relay scenarios (target class for stdlib Python `cocoaskills` and minimal Rust Core). |
| **`core-launch`** | `core-store` plus full conformance to `SPEC-05` (all 7 Core provider contracts, 45/45 typed operations) and `SPEC-06` (managed homes, immutable generations, leases, CoW worktrees, `profile rollback`/`exec`, `env`, `runtime`, `plan`, `exec`, `run`, `resume`, `session`, managed-home `migrate`), full `SPEC-07` CLI contract, and `vectors/*.json` filtered via `--class core-launch` (target class for Go `curator` and full Rust Core). |
| **`standard-manager`** | `core-launch` plus the standard interactive/agent module bundle: `v1-compat-v1`, `tool-provisioning-v1`, `script-worker-v1`, `mcp-v1`, `session-host-v1`, `harness-qualification-v1`, and `attended-ssh-v1`. |
| **`trust-verifier`** | Full conformance to `SPEC-01`, `SPEC-05` (`trust-verifier/1`), plus one or more trust profiles (`PROFILE-registry-service-v1`, `PROFILE-seallink-trust-v1`, or `PROFILE-tool-provisioning-v1`). |
| **`registry-service`** | Full conformance to `SPEC-01` and `PROFILE-registry-service-v1` (SealLink-typed PQC transparency & revocation HTTPS service + offline bundles). |
| **`provider`** | Full conformance to `SPEC-01` and the claimed role contract in `SPEC-05` (`runtime-provider/1`, `build-driver/1`, `tool-provider/1`, `trust-verifier/1`, `session-host/1`, `credential-broker/1`, or `session-converter/1`). |

### 1.1 Fail-Closed Optional Conformance Modules & Safe Absence

Every Optional Conformance Module is registered in [`registry/modules.json`](registry/modules.json).

1. Every test vector in `vectors/refusal-coverage-matrix.json` and `vectors/security-conformance.json` MUST carry `"module": "core" | "<module-id>"`, explicit `"platforms"` tags, and (for every refusal entry in `refusal-coverage-matrix.json`) a paired `"positive_control_id"` (`tools/speclint.py` enforces this pairing).
2. An implementation claiming a class MAY disable or omit any optional module (`module != "core"`).
3. When an operation, wire object, manifest field, or provider action belonging to a disabled optional module is presented, the implementation **MUST** fail closed with **`MODULE_UNSUPPORTED`** and **ZERO** filesystem, lock, marker, journal, or lease mutations.
4. **Safe Absence:** Disabling a module (such as `mcp-v1` or `project-context-v1`) MUST NEVER cause a managed harness launch to silently load unapproved workspace MCP configs or hooks natively. Core (`SPEC-06`) MUST instruct the runtime provider to neutralize or refuse unapproved native workspace config surfaces.
5. Enabling an optional module is all-or-nothing: an implementation MUST pass 100% of vectors tagged with that module ID AND MUST enforce the transitive closure of `registry/modules.json#requires[]` (if an enabled module requires another disabled module, Core MUST refuse `MODULE_UNSUPPORTED`).

---

## 2. Mandatory Behavioral Requirements

1. **Deterministic Refusal Ordering:** For every vector, conforming implementations MUST emit the exact first refusal code defined by `SPEC-01` (8-step wire pipeline) and the owning `SPEC-*` / `PROFILE-*` refusal precedence table.
2. **Fail-Closed Unknown Handling:** Implementations MUST refuse unregistered `type` values (`WIRE_TYPE`), unknown JSON members (`WIRE_MEMBER`) except explicitly declared non-critical extensions on authored manifests (`SPEC-02`), malformed/non-canonical JCS (`WIRE_NOT_CANONICAL`), unsupported optional modules (`MODULE_UNSUPPORTED`), legacy v1 machine state (`LEGACY_STATE_MIGRATION_REQUIRED`), denied algorithms (`CRYPTO_ALG_DENIED`), and disallowed signature suites (`CRYPTO_SUITE_POLICY_DENIED`).
3. **Separated Observation, Admission & Mandatory Obligations (`SPEC-01 CR-WIRE-008`):** Every gate returns orthogonal `ObservationKind ::= Present | Absent | Unavailable`, `Admission ::= admit | refuse`, and unioned `obligations[]` (never a flat `Admit < Close < Refuse` total order that could mask a mandatory `Close` obligation behind a concurrent `Refuse`/`Unavailable`!). Unreadable, unreachable, or ambiguous state MUST NEVER degrade to `Admit` or `Absent`. In mutating operations, `Close` commits durable closure before returning (and if persisting `Close` fails, returns `verdict: "refuse"` with `OUTCOME_UNKNOWN` exit `6` — never claiming closure succeeded); in read-only operations (`status`, `doctor`, `--dry-run`), `Close` reports `pending_close` with ZERO filesystem writes.
4. **Read-Only & Environment Purity:** Read-only verbs and `--dry-run` MUST write zero bytes anywhere — including child processes (`git`, `ssh`, `go`, harness probes), which MUST receive Core-controlled throwaway `HOME`/`XDG_*`/`APPDATA` and filtered environments per `registry/env-allowlist.json` (never inheriting CA root vars or dynamic linker/interpreter vars) + closed inherited file descriptors (`FD_CLOEXEC`).
5. **Byte-Compatible Shared Homes:** Conforming `core-store` and `core-launch` implementations (Go `curator`, Python `cocoaskills`, and Rust Core) MUST use byte-compatible `curator-lock/2`, `curator-ownership/2`, `curator-home-marker/2`, `curator-home-lease/2`, `curator-session-record/2`, `curator-session-liveness/2`, `curator-session-operation/2`, `curator-workspace-trust/2`, `curator-qualification-record/2`, `curator-journal/2`, `curator-consumer-registry/2`, `curator-generation-manifest/2`, internal state records (`curator-store-meta/2`, `curator-trust-state/2`, `curator-generation-pointer/2`, `curator-lock-holder/2`, `curator-consumed-launches/2`, `curator-claims-index/2`), canonical `<manager-home>` layout (`registry/scopes.json`, keeping `.agents/` 100% free of local lock/ownership files), and 6-level global lock acquisition ordering (`claims -> trust -> scope -> store -> generation -> home`) so all three implementations can safely share both project roots and local machine manager homes.
6. **Non-Interactive Guarantee:** Agent-facing and headless commands MUST NEVER block on a TTY prompt and MUST NEVER read confirmations from piped stdin; missing interactive confirmation fails immediately with `INTERACTION_REQUIRED`.
7. **Post-Quantum Native Cryptographic Discipline (`seallink-spec` `1.0.0-draft.25` Parity, `A2` / `A-02`):** Every Core implementation (`core-store` / `core-launch`) MUST enforce all **7** Day-1 MTI Post-Quantum verification algorithms (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, and OpenSSH `>= 10.6` `ssh-mldsa44-ed25519` — NEVER ambient `PATH`), enforcing strict unpadded RFC 4648 §5 `base64url` with canonical zero trailing bits, `crypto.min_suite` monotonically in ascending strictness (`transitional < pqc-or-hybrid < pqc-only`; default `pqc-or-hybrid` rejects all standalone classical curves; `bip340` is 100% removed from L2) strictly on L2 artifact/qualification/registry authenticity, and honoring `crypto.denied_algorithms`. A Core implementation MAY satisfy PQC signature math **EITHER** via an in-process vetted FIPS 204/205 library **OR** by delegating signature/proof verification to a bundled or `executable_sha256`-pinned `trust-verifier/1` binary (Core still owns digests, policy enforcement, anti-rollback HWM, and `durable_close` commits — zero hand-rolled pure-Python PQC in production!).

---

## 3. Pure Reference Verifier vs. Live Differential Conformance

To avoid creating a fourth stateful implementation inside `tools/`:
- **`tools/curator_verifier.py` + `tools/curator_pqc.py` (Pure-Function Reference Verifier):** Verifies strictly pure protocol functions — Restricted RFC 8785 JCS, digests (`curator-dir-tree-*` using pinned `data/unicode-15.1-fold.json`, `seallink-artifact-id/1`, `digest_compute`), real SHA-256/SHA-512/HMAC-SHA256, real cryptographic verification across all **7** Core MTI Post-Quantum algorithms (`ml-dsa-44/65/87`, `slh-dsa-sha2-128s/192s`, `p256+ml-dsa-65`, `ssh-mldsa44-ed25519`, cross-verified bit-for-bit against OpenSSL 4.0.3 and OpenSSH 10.6+), RFC 9162 Merkle inclusion & consistency proofs, SealLink `v1.0.0-draft.25` Fixed-Depth-256 SMT256 proofs, deterministic `v1-compat-v1` manifest translation (`v1_translate`), closed Draft 2020-12 schemas (including all 45/45 `curator-provider-ops.schema.json` operation payloads), path/name adversary rules, unconditional monotone policy narrowing across all 31 knobs, SemVer 2.0.0 §11 version resolution, `LaunchSpec`/`ProjectionPlan` validation, `OSC 7501`/`7577` wire & HMAC parsing, and Gatekeeper checks — emitting canonical single-line JCS NDJSON (`--emit-ndjson`, filterable by `--class core-store | core-launch` via each case's explicit `conformance_class` for per-class `canonical_ndjson_sha256` parity) including `outputs_sha256` (`SHA-256(JCS(outputs))`) so divergent computed digests are caught automatically (`B-09`, `D2-W23`).
- **`tools/differential_gate.py` (3-Way Live Stateful & Cross-Over Relay Gate):** Implementation-agnostic black-box runner targeting **Go `curator`, Python `cocoaskills`, AND Rust Core** with injected `--test-mode` clocks/IDs/crash-point hooks and deterministic token-free test doubles (**`curator-fake-harness/1`** and **`curator-fake-host/1`**) over the normative state surface (locks, markers, journals, leases, sessions, generations, materialized trees), hashing the **entire isolated `HOME`** to enforce read-only purity, running **cross-over relay scenarios** where Implementation A writes state or crashes at `CP-1..CP-10` and Implementation B/C reads or recovers it, and exercising host-plane edge cases.

---

## 4. Interoperability Bar & Release Gates

1. **`prose` -> `vectors`:**
   - 100% of codes in `registry/refusal-codes.json` covered by `vectors/refusal-coverage-matrix.json` with paired `positive_control_id`, plus all 19 legacy P1 obligations in `conformance/legacy-p1-tracker.json` closed by real v2 rules and vectors.
   - `PYTHONHASHSEED=1` vs `PYTHONHASHSEED=42` deterministic regeneration produces zero byte diff.
   - 4-mode AST mutation audit (`refusal-return`, `wrong-code`, `boundary`, `logic`) on `tools/curator_verifier.py` meets or exceeds every threshold in [`conformance/floor.json`](conformance/floor.json).
2. **`vectors` -> `multi-impl` (`v2.0.0-rc1` Gate):**
   - Independent implementations (**Go `curator`, Python `cocoaskills`, and Rust Core**) pass 100% of their claimed conformance class vectors (`vectors/*.json`) with byte-identical `canonical_ndjson_sha256` AND pass 100% of executable live differential + cross-over relay scenarios in `tools/differential_gate.py` across supported platforms (with any platform skip drawn from a closed skip-class registry).
   - `tools/verify_rc1_gate.py` binds authoritative `normative_tree_sha256` (excluding `profiles/drafts/`), `vectors_tree_sha256`, `canonical_ndjson_sha256`, `differential_digest_sha256` (treating SHA-1 `repo_commit` strictly as a locator, never a security root!), and detached PQC + SSH attestations in `conformance/implementer-signers`.

---

## 5. Implementation Scope & `v2.0.0-rc1` Roadmap *(Informative)*

- **`v2.0.0-rc1` Target Scope:**
  - Three independent implementations: Python `cocoaskills` (`core-store`), Go `curator` (`core-launch` / `standard-manager`), and Rust Core (`core-store` / `core-launch` + shared `trust-verifier/1`).
  - Standard modules active for `rc1`: `build-go-v1`, `script-worker-v1` (`python3-v1`), `tool-provisioning-v1` (prebuilt archives + symlink-free sealed `site-packages` tool libs), `mcp-v1`, `session-host-v1`, `harness-qualification-v1`, `attended-ssh-v1`, and `registry-service-v1` (all 5 HTTP routes + offline bundles, 100% SealLink `v1.0.0-draft.25` wire/proof compatible from Day 1).
  - Pre-`rc1` conformance deliverable (`C-01`/`C-03`): wire `tools/differential_gate.py` from its 15-scenario catalog to an executable 3-way (`Go ↔ Python ↔ Rust`) black-box adapter harness with `--test-mode` clock, ID-seed, and `CP-1..CP-10` crash injection as soon as first prototypes build.
- **Post-`rc1` Optional Modules** *(normatively specified in `profiles/`, not blocking `v2.0.0-rc1`)*: `build-rust-v1`, `build-swiftpm-v1`, and live ledger activation of `seallink-trust-v1` (with 100% PQ-only L2 roles across all 7 `mti_pq` algorithms, Namecoin L1 `rolling_owner` `"c":"r"` + `{"p": SHA256(JCS(ThresholdPolicy))}` role commitments, and `secp256k1` isolated strictly to L1 UTXO seals; Day-1 wire and proof compatibility with SealLink `v1.0.0-draft.25` is already enforced via `registry-service-v1` and `SPEC-01`).
