# SPEC-00: Curator v2 Architecture, Ontology, Threat Model, and Governance

- **Version:** `2.0.0-draft.1`
- **Status:** `draft` (normative rules tagged `decided` or `open`; open items tracked in [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md))
- **Evidence / Maturity:** `prose`
- **Authors:** Ivan Oparin, Alexey Grigorev
- **Normative Language:** RFC 2119 and RFC 8174 (`MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `MAY`)
- **Conformance:** [`CONFORMANCE.md`](../CONFORMANCE.md)
- **SealLink Interop Pin:** `relux-works/seallink-spec` `1.0.0-draft.22` ([`spec-config.json`](../spec-config.json))

---

## 1. Scope, Positioning, and Explicit Non-Goals

**Curator** is an open, implementation-neutral protocol for declarative, reproducible, security-gated management of AI agent skills, context overlays, CLI tools, managed homes, and harness launches across macOS, Linux, and Windows.

Curator v2 is factored into three strictly bounded layers:
1. **Curator Core (`SPEC-00`..`SPEC-07`):** Canonical wire encoding, digests, algorithm-agile cryptography, unified 3-scope manifests (`project`, `global`, `profile`), byte-compatible store/locks/markers/journals/GC, entry-level ownership, typed monotone configuration, six uniform out-of-process provider contracts, immutable lock-digest generations + `leased-live` managed homes + `env materialize`, built-in `plan`/`exec`/`run`, and a canonical CLI contract.
2. **Standard Profiles (`profiles/PROFILE-*.md`):** Opt-in domain extensions mapped 1-to-1 to fail-closed Optional Conformance Modules in [`registry/modules.json`](../registry/modules.json).
3. **Out-of-Process Providers (`SPEC-05`):** Read-only vendor harness adapters, isolated language build drivers, availability-only tool catalog fetchers, cryptographic trust verifiers, persistent session hosts, and local-IPC credential brokers.

### 1.1 Explicit Non-Goals (`CR-ARCH-011`, `decided`)

Curator Core **explicitly does NOT**:
- **Provide a kernel sandbox or hypervisor.** Full OS-user isolation, firewalling (`seatfirewall`), and multi-tenant station orchestration belong to sibling specifications (e.g., `agent-stations`). Legacy `AssuranceVerified` (`host-execution-provider-v1`) is permanently removed from Core v2.
- **Act as a general OS package manager** (replacing Homebrew, apt, or Nix).
- **Act as an agent task board, LLM router, or multi-agent orchestrator.**
- **Store raw long-lived secrets in manifests, locks, markers, plans, or Core logs.** Secret custody and scoped HTTP/Git/CLI credential injection live strictly behind `credential-broker/1`.
- **Replace vendor harness security models inside subshells that reload interactive user rc files** (see §2).

---

## 2. Honest Threat Model and Security Premises

Every conforming implementation and operator deployment MUST respect these explicit security boundaries (`CR-ARCH-012`, `decided`):

1. **Trusted Machine Administrator:** The host OS administrator (`root` on Unix, `BUILTIN\Administrators` on Windows) is trusted. Compromise of the administrator account is outside the protocol's threat model.
2. **Installer Trust vs. Artifact Authenticity:** Trusting a Curator binary (`curator` / `csk`) is a separate operational premise from cryptographic artifact authenticity. An audit or notarization record binds strictly to a canonical content digest (`ArtifactIdentity` / `curator-dir-tree-*`), never to a package name, Git branch, or directory path.
3. **Providers Are Inside the Trusted Computing Base (TCB):** Core cannot semantically verify arbitrary vendor CLI flags it does not understand.
   - **Bundled providers** ship with the manager release and share Core's trust boundary (enabling zero-config first run).
   - **External providers** MUST be pinned by `executable_sha256` (mandatory in `hardened`) and run strictly read-only with respect to Core state.
   - In `hardened` posture, permission and network-route flag mappings MUST derive from signed/verified exact-build qualification records (`PROFILE-harness-qualification-v1`), never from unverified live provider guesses.
4. **Honest Build-Driver Code Execution Limit:** Source-build profiles (`build-go-v1`, `build-swiftpm-v1`, `build-rust-v1`) execute source-controlled build definitions (`Package.swift`, `build.rs`, proc macros, toolchains). Offline flags (`--locked --offline`) prevent network egress, NOT local code execution. Build profiles MUST therefore require explicit opt-in and OS-level containment (`CONTAINMENT_UNAVAILABLE` if absent).
5. **Honest Subshell / Interactive Shell-Snapshot Limit:** `env_clear()` and `D-PATH` govern the **launched harness process**. Some vendor harnesses (notably interactive shells or harness Bash tools that source a captured user shell snapshot such as `~/.claude/shell-snapshots/snapshot-*.sh`) overwrite `PATH` and restore user shell functions inside tool subshells. Runtime providers MUST declare how their tool shells are constructed; Core does NOT claim `D-PATH` enforcement inside user-rc-reloaded tool subshells unless the harness build is explicitly qualified to suppress shell snapshots.
6. **Honest Platform Exec-Race Limit (macOS):** Because macOS lacks Linux `fexecve(2)`, digest checks performed on a harness or provider pathname prior to `posix_spawn`/`execve` remain subject to a narrow local filesystem TOCTOU race if an attacker already controls the target binary's directory. Directory ownership checks mitigate unprivileged tampering but do not eliminate root/same-UID races.
7. **Git SHA-1 Locator Limit:** Git object IDs on current public forges remain SHA-1. Curator treats Git commit OIDs strictly as **availability locators**, never as cryptographic authenticity roots; cryptographic trust binds strictly to Curator's SHA-256/SHA-512 content tree digests (`SPEC-01`).
8. **Side-Channel Egress Limit:** Stripping model API tokens behind a gateway does not stop a vendor harness build from contacting auxiliary endpoints (e.g., model catalogs or plugin marketplaces) unless the pair `(harness_build_digest, network.route)` is qualified with required env closures (`SPEC-06`).
9. **Worktree Non-Isolation Limit (`Q2-4`):** A Git worktree shares its parent repository's `.git` common directory (objects, refs, hooks, and config). Core-managed CoW worktrees provide workspace concurrency and clean branch separation, NOT a security sandbox between sessions and the parent repository.

---

## 3. The Ten Core Principles (`CR-ARCH-001`..`CR-ARCH-010`)

Every conforming Core implementation and Standard Profile **MUST** uphold these ten invariants:

| Rule ID | State | Principle |
| --- | --- | --- |
| `CR-ARCH-001` | `decided` | **Inert Skills by Default; Explicit Opt-In for Code Execution.** Reading, resolving, or installing an inert skill MUST NEVER execute skill-controlled code. Executable capabilities enter strictly via opted-in profiles: white-box script workers (`script-worker-v1`), trust-verified prebuilt binaries (`tool-provisioning-v1`), or opted-in source builds (`build-*-v1`) running under declared OS-level containment (refusing `CONTAINMENT_UNAVAILABLE` if absent). |
| `CR-ARCH-002` | `decided` | **Separated Observation, Admission Decision & Mandatory Obligations.** Every admission, trust, or policy gate evaluates three distinct outputs: (1) `ObservationKind ::= Present | Absent | Unavailable` (with closed `reason`, `subject`, `component`; `Unavailable` MUST NEVER degrade to `Admit` or `Absent`), (2) `Admission ::= admit | refuse` (with deterministic primary refusal code), and (3) `Mandatory Obligations` (e.g., durable `Close` on verified revocation/compromise). A concurrent `Refuse`/`Unavailable` MUST NOT suppress a mandatory `Close` obligation: in mutating verbs, `Close` MUST durably commit before returning (and if persisting `Close` itself fails, MUST refuse and MUST NOT claim closure succeeded); in read-only verbs (`status`, `doctor`, `--dry-run`), `Close` reports `verdict: "pending_close"` and `obligation.status: "pending_readonly"` with zero disk writes. |
| `CR-ARCH-003` | `decided` | **Single Canonical Wire Format & Zero Silent Repair.** Signed/hashed payloads MUST use Restricted RFC 8785 JCS with ASCII member keys (pinned to `seallink-spec` `1.0.0-draft.22`), strict no-sniff JSON decoding, and closed Draft 2020-12 schemas (RE2-safe regex subset). Parsers MUST refuse malformed input, unknown critical extensions, and legacy v1 machine state rather than silently repairing or coercing. |
| `CR-ARCH-004` | `decided` | **Unified 3-Scope Algebra (`project` / `global` / `profile`).** All three scopes share ONE canonical 5-part `ResourceID = (scope, kind, source_id, dir, name)`, ONE hash-agile lock (`curator-lock/2`), ONE ownership marker (`curator-install-marker/2`), ONE entry-level ownership contract (`curator-entry-ownership/2`), ONE transaction journal (`curator-journal/2`), and ONE hardened Git/HTTP transport policy. |
| `CR-ARCH-005` | `decided` | **Core Owns State, Policy & Execution; Providers Are Read-Only Adapters.** Core owns all filesystem writes (under whole-file and entry-level ownership), `env_clear()`, `FD_CLOEXEC`, `D-PATH`, leases, and `plan`/`exec`/`run`. Runtime providers return declarative `ProjectionPlan` and `LaunchSpec` documents without writing Core state directly. |
| `CR-ARCH-006` | `decided` | **Separate Transactional Commit & Two-Phase Lease Durability.** Filesystem state mutations use preimage-checked atomic RMW with `curator-journal/2` and durable flush (`F_FULLFSYNC` on macOS, `fsync` + dir `fsync` on Linux, `FlushFileBuffers` on Windows). Managed-home launches use a separate two-phase durable lease (`prepared -> start_requested -> bound(kernel_identity) -> releasing -> released`) with explicit crash-point reconciliation. |
| `CR-ARCH-007` | `decided` | **Typed Monotone Configuration & Compile-Time System Floor.** Every knob is addressed structurally via `[namespace, key]` in [`registry/knobs.json`](../registry/knobs.json). System Policy lives at a compile-time fixed privileged path (`/etc/curator/config.json` on Unix, `%ProgramData%\Curator\config.json` on Windows). Lower layers MAY only move policy in each knob's registered `monotone_direction`, and package/repo content NEVER selects machine policy. Under an engaged lock, a per-invocation CLI/launcher request for a weaker value MUST refuse (`POLICY_WIDENING_FORBIDDEN`), while a weaker value stored in a lower config file is overridden to the locked value and reported with its source layer in `doctor` and launch reports. |
| `CR-ARCH-008` | `decided` | **Availability-Only Transport & Algorithm-Agile PQC-First Trust.** Git remotes, mirrors, HTTP servers, and tool catalogs are trusted for availability only. Artifact and registry authenticity uses content digests (`SPEC-01`) and algorithm-agile PQC-first verification (`trust-verifier/1`) supporting `crypto.denied_algorithms` rollover and unified SealLink-typed records across centralized HTTPS and decentralized ledger anchors. |
| `CR-ARCH-009` | `decided` | **Strict Secret Isolation & Environment Purity.** Raw secrets MUST NEVER appear in manifests, locks, markers, `LaunchSpec` JSON, provider arguments, or CLI diagnostics; exec-time credentials use opaque `credential_ref` handles delivered over inherited FD, `0600` channel files, or `credential-broker/1` local IPC. Read-only verbs and `--dry-run` MUST write zero bytes anywhere, including inside child processes. |
| `CR-ARCH-010` | `decided` | **Implementation-Neutral SSOT & Byte-Compatible Interoperability.** Normative prose, `registry/*.json`, `schemas/*.schema.json`, and executable conformance suites are the sole authority. Any disagreement between prose, schema, registries, and vectors is a blocking specification defect (no source silently wins; no implementation is the oracle). Every reader (including `status` and GC) MUST handle every object version the release admits rather than keying solely on what it writes, and readable-but-invalid objects MUST emit validation errors rather than "newer version" diagnostics. Conforming `core-manager` implementations share byte-compatible project and machine home formats, proved via pure-function canonical NDJSON parity AND live differential + cross-over relay tests. |

---

## 4. Canonical Entity and Layer Ontology (`CR-ARCH-013`, `decided`)

| Term | Canonical Definition |
| --- | --- |
| **Scope** | One of `project`, `global`, or `profile` ([`registry/scopes.json`](../registry/scopes.json)). |
| **Resource** | An addressable unit identified by 5-tuple `ResourceID = (scope, kind, source_id, dir, name)` where `kind` is registered in [`registry/resource-kinds.json`](../registry/resource-kinds.json). |
| **Generation** | An immutable, lock-digest-keyed materialized tree `<manager-home>/generations/<lock_digest>/` referencing read-only content-addressed store objects and an immutable `protected_tool_dir`. Pinned by live leases so updates never break running sessions or cause `D-PATH` fallthrough. |
| **Managed Home** | A Curator-provisioned runtime home directory partitioning `curator_owned_paths[]`, declared `third_party_hook_paths[]`, and `harness_owned_paths[]` (login, transcripts, caches). |
| **Lease** | A durable two-phase record (`curator-home-lease/2`) binding a managed home (`shared` or `exclusive`), an exclusive workspace claim (by workspace `KernelFileID`), opaque cross-runtime `exclusive_claims[]`, and logical `session_id` to an OS kernel process identity `{boot_id, pid, start_time, uid}` and pinned generation digest. |
| **Session** | A durable logical conversation identified by a Core-minted cross-runtime `session_id` (`curator-session-record/2`, one private file per session), tracking physical incarnations (`launch_id`), attested `native_session_ids[]`, `owner ∈ {"operator", "station:<id>"}`, and `resume_policy`. |
| **ProjectionPlan** | A declarative `curator-projection-plan/2` emitted by `runtime-provider/1 plan-projection` and applied exclusively by Core under whole-file and entry-level ownership. |
| **LaunchSpec** | A first-class, digest-bound, secret-free `curator-launch-spec/2` binding profile lock digest, pinned generation, final `D-PATH`, argv, effective permission level, network route, env allowlist, and opaque `credential_ref`. Produced by `curator plan` and verified/executed verbatim by `curator exec --plan-fd` and `session-host/1 spawn`. |
| **Provider** | A `bundled` or `external` component implementing one of the six role protocols in [`registry/provider-roles.json`](../registry/provider-roles.json). |

### 4.1 Core Specification Layer Map

| Chapter | Layer | Owns |
| --- | --- | --- |
| **`SPEC-00`** | Foundation | Principles `CR-ARCH-001..013`, ontology, honest threat model, governance. |
| **`SPEC-01`** | Wire & Crypto | Restricted JCS, no-sniff JSON, `(st_dev, st_ino)` path identity, platform matrix, canonical digests, PQC-first algorithm agility, 3-valued verdicts, 8-step wire pipeline. |
| **`SPEC-02`** | Manifests & Scopes | Unified 3 scopes, `curator-skill/2` (incl. `locale` & manifestless), `curator-skillfile/2`, `curator-context-manifest/2`, critical/non-critical extensions, legacy v1 input translation, hardened Git/HTTP & attended FIDO SSH transport. |
| **`SPEC-03`** | State, Store & GC | `curator-lock/2`, `curator-install-marker/2`, `curator-entry-ownership/2`, `curator-journal/2`, `curator-consumer-registry/2`, store L1–L4, filesystem adversary rules, protected commands, bounded FIFO locks, store GC & crash recovery. |
| **`SPEC-04`** | Config, Policy & Trust | Typed `KnobAddress`, compile-time System Policy floor, two-axis permissions (`level` + `mapping`), `network.route`, `crypto.min_suite` & `denied_algorithms`, workspace trust ledger, digest-bound consent, 4-tier trust ladder. |
| **`SPEC-05`** | Providers & Drivers | Uniform `curator-provider-envelope/2`, bundled vs external TCB, all 6 provider role contracts (`runtime-provider/1` incl. `plan-projection`, `build-driver/1`, `tool-provider/1`, `trust-verifier/1`, `session-host/1`, `credential-broker/1`). |
| **`SPEC-06`** | Homes, Generations & Run | Managed homes, immutable generations, Core `env materialize --into`, 3-decision credential model & readiness (`present|absent|unknown`), `D-PATH`, two-phase leases (`prepared -> start_requested -> bound`), `plan`/`exec`/`run` pipeline, safe module absence, v1/v2 coexistence migration. |
| **`SPEC-07`** | CLI Contract | Canonical verb grammar (`config`, `profile`, `project`, `env`, `tool`, `runtime`, `provider`, `plan`, `exec`, `run`, `session`, `skill check`, `gc`, `recover`, `audit`, `doctor`, `schema`), `--json` envelope, evidence vocabulary, non-interactive contract, exit codes & child propagation. |

---

## 5. Refusal Precedence and Governance Summary

Refusal precedence across all Core operations follows `SPEC-01 §5` (8-step wire ingress) before semantic chapter checks. Governance, 3-tier post-freeze evolution, `One Fact, One Home`, and release gates are defined normatively in [`GOVERNANCE.md`](../GOVERNANCE.md).

---

## 6. Conformance and References

- **Conformance:** [`CONFORMANCE.md`](../CONFORMANCE.md), [`conformance/floor.json`](../conformance/floor.json), [`conformance/legacy-p1-tracker.json`](../conformance/legacy-p1-tracker.json).
- **Normative References:** RFC 2119, RFC 8174, RFC 8259 (JSON), RFC 8785 (JCS), JSON Schema Draft 2020-12, FIPS 180-4 (SHA-2), FIPS 202 (SHAKE256), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), RFC 9162 (Certificate Transparency Merkle Trees), `seallink-spec` `1.0.0-draft.22`.
