# Curator Specification v2 Conformance Contract

- **Version:** `2.0.0-draft.1`
- **Status:** `decided`
- **Normative Language:** RFC 2119 and RFC 8174

---

## 1. Conformance Classes

Implementations claim conformance strictly by named class and explicit list of enabled Optional Conformance Modules:

| Class | Normative Requirements |
| --- | --- |
| **`core-manager`** | Full conformance to `SPEC-00` through `SPEC-07`, `registry/*.json` (all `module == "core"` entries), Core schemas, `vectors/*.json` (`module == "core"`), and Core live differential + cross-over relay scenarios. |
| **`standard-manager`** | `core-manager` plus the standard interactive/agent module bundle: `tool-provisioning-v1`, `script-worker-v1`, `mcp-v1`, `session-host-v1`, `harness-qualification-v1`, and `attended-ssh-v1`. |
| **`trust-verifier`** | Full conformance to `SPEC-01`, `SPEC-05` (`trust-verifier/1`), plus one or more trust profiles (`PROFILE-registry-service-v1`, `PROFILE-seallink-trust-v1`, or `PROFILE-tool-provisioning-v1`). |
| **`registry-service`** | Full conformance to `SPEC-01` and `PROFILE-registry-service-v1` (SealLink-typed PQC transparency & revocation HTTPS service + offline bundles). |
| **`provider`** | Full conformance to `SPEC-01` and the claimed role contract in `SPEC-05` (`runtime-provider/1`, `build-driver/1`, `tool-provider/1`, `trust-verifier/1`, `session-host/1`, `credential-broker/1`, or `session-converter/1`). |

### 1.1 Fail-Closed Optional Conformance Modules & Safe Absence

Every Optional Conformance Module is registered in [`registry/modules.json`](registry/modules.json).

1. Every test vector in `vectors/refusal-coverage-matrix.json` and `vectors/security-conformance.json` MUST carry `"module": "core" | "<module-id>"`, explicit `"platforms"` tags, and (for every refusal entry in `refusal-coverage-matrix.json`) a paired `"positive_control_id"` (`tools/speclint.py` enforces this pairing).
2. An implementation claiming a class MAY disable or omit any optional module (`module != "core"`).
3. When an operation, wire object, manifest field, or provider action belonging to a disabled optional module is presented, the implementation **MUST** fail closed with **`MODULE_UNSUPPORTED`** and **ZERO** filesystem, lock, marker, journal, or lease mutations.
4. **Safe Absence:** Disabling a module (such as `mcp-v1` or `project-context-v1`) MUST NEVER cause a managed harness launch to silently load unapproved workspace MCP configs or hooks natively. Core (`SPEC-06`) MUST instruct the runtime provider to neutralize or refuse unapproved native workspace config surfaces.
5. Enabling an optional module is all-or-nothing: an implementation MUST pass 100% of vectors tagged with that module ID.

---

## 2. Mandatory Behavioral Requirements

1. **Deterministic Refusal Ordering:** For every vector, conforming implementations MUST emit the exact first refusal code defined by `SPEC-01` (8-step wire pipeline) and the owning `SPEC-*` / `PROFILE-*` refusal precedence table.
2. **Fail-Closed Unknown Handling:** Implementations MUST refuse unregistered `type` values (`WIRE_TYPE`), unknown JSON members (`WIRE_MEMBER`) except explicitly declared non-critical extensions on authored manifests (`SPEC-02`), malformed/non-canonical JCS (`WIRE_NOT_CANONICAL`), unsupported optional modules (`MODULE_UNSUPPORTED`), legacy v1 machine state (`LEGACY_STATE_MIGRATION_REQUIRED`), denied algorithms (`CRYPTO_ALG_DENIED`), and disallowed signature suites (`CRYPTO_SUITE_POLICY_DENIED`).
3. **Three-Valued Verdict & Observation Discipline:** `Admit < Close < Refuse` and `ObservationKind ::= Present | Absent | Unavailable`. Unreadable, unreachable, or ambiguous state MUST NEVER degrade to `Admit` or `Absent`. In mutating operations, `Close` commits durable closure before returning; in read-only operations (`status`, `doctor`, `--dry-run`), `Close` reports `pending_close` with ZERO filesystem writes.
4. **Read-Only & Environment Purity:** Read-only verbs and `--dry-run` MUST write zero bytes anywhere — including child processes (`git`, `ssh`, `go`, harness probes), which MUST receive Core-controlled throwaway `HOME`/`XDG_*`/`APPDATA` and filtered environments per `registry/env-allowlist.json` + closed inherited file descriptors (`FD_CLOEXEC`).
5. **Byte-Compatible Shared Homes:** Conforming `core-manager` implementations (Go `curator`, Python `cocoaskills`, future Rust Core) MUST use byte-compatible `curator-lock/2`, `curator-install-marker/2`, `curator-entry-ownership/2`, `curator-home-marker/2`, `curator-home-lease/2`, `curator-journal/2`, `curator-consumer-registry/2`, `curator-generation-manifest/2`, and lock acquisition ordering so two implementations can safely share both project roots and machine manager homes.
6. **Non-Interactive Guarantee:** Agent-facing and headless commands MUST NEVER block on a TTY prompt and MUST NEVER read confirmations from piped stdin; missing interactive confirmation fails immediately with `INTERACTION_REQUIRED`.
7. **PQC-First Cryptographic Discipline:** Every Core implementation MUST verify `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-shake-256s`, and `ssh-mldsa44-ed25519` (with qualified OpenSSH `>= 10.6` or native verifier — never ambient `PATH`), enforcing `crypto.min_suite` monotonically in ascending strictness (`transitional < pqc-or-hybrid < pqc-only`) strictly on artifact/registry authenticity and honoring `crypto.denied_algorithms`.

---

## 3. Pure Reference Verifier vs. Live Differential Conformance

To avoid creating a third stateful implementation inside `tools/`:
- **`tools/curator_verifier.py` (Pure-Function Reference Verifier):** Verifies strictly pure protocol functions — Restricted RFC 8785 JCS, digests (`curator-dir-tree-*`, `seallink-artifact-id/1`), PQC/hybrid signature verification (verified against NIST ACVP vectors in test tooling only; production managers use vetted crypto libraries), closed Draft 2020-12 schemas, path/name adversary rules, policy narrowing, version resolution, `LaunchSpec`/`ProjectionPlan` validation, `OSC 7501`/`7577` parsing, and Gatekeeper/RFC 9162/SMT256 verification — emitting canonical single-line JCS NDJSON (`--emit-ndjson`).
- **`tools/differential_gate.py` (Live Stateful & Cross-Over Relay Gate):** Runs black-box end-to-end scenarios against independent implementations (Go `curator` and Python `cocoaskills`) with injected clocks/IDs over a strictly defined **normative state surface** (locks, markers, journals, leases, generations, materialized trees), hashing the **entire isolated `HOME`** to enforce read-only purity, AND running **cross-over relay scenarios** where Implementation A writes state or crashes at a crash point and Implementation B reads or recovers it.

---

## 4. Interoperability Bar & Release Gates

1. **`prose` -> `vectors`:**
   - 100% of codes in `registry/refusal-codes.json` covered by `vectors/refusal-coverage-matrix.json` with paired `positive_control_id`, plus all 19 legacy P1 obligations in `conformance/legacy-p1-tracker.json` closed by real v2 rules and vectors.
   - `PYTHONHASHSEED=1` vs `PYTHONHASHSEED=42` deterministic regeneration produces zero byte diff.
   - 4-mode AST mutation audit (`refusal-return`, `wrong-code`, `boundary`, `logic`) on `tools/curator_verifier.py` meets or exceeds every threshold in [`conformance/floor.json`](conformance/floor.json).
2. **`vectors` -> `dual-impl` (`v2.0.0-rc1` Gate):**
   - **Both** independent implementations (Go `curator` and Python `cocoaskills`) pass 100% of `vectors/*.json` with byte-identical `canonical_ndjson_sha256` AND pass 100% of live differential + cross-over relay scenarios across supported platforms (with any platform skip drawn from a closed skip-class registry).
   - `tools/verify_rc1_gate.py` binds authoritative `normative_tree_sha256` (excluding `profiles/drafts/`), `vectors_tree_sha256`, `canonical_ndjson_sha256`, `differential_digest_sha256` (treating SHA-1 `repo_commit` strictly as a locator, never a security root!), and detached PQC + SSH attestations in `conformance/implementer-signers`.
