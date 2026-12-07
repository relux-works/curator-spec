# SPEC-00: Curator v2 Architecture, Ontology, Threat Model, and Governance

- **Version:** `2.0.0-draft.3`
- **Status:** `draft` (normative rules tagged `decided` or `open`; open items tracked in [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md))
- **Evidence / Maturity:** `prose`
- **Authors:** Ivan Oparin, Alexey Grigorev
- **Normative Language:** RFC 2119 and RFC 8174 (`MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `MAY`)
- **Conformance:** [`CONFORMANCE.md`](../CONFORMANCE.md)
- **SealLink Interop Pin:** `relux-works/seallink-spec` `1.0.0-draft.23` ([`spec-config.json`](../spec-config.json))

---

## 1. Scope, Positioning, and Explicit Non-Goals

**Curator** is an open, implementation-neutral protocol for declarative, reproducible, security-gated management of AI agent skills, context overlays, CLI tools, managed homes, and harness launches across macOS, Linux, and Windows.

Curator v2 is factored into three strictly bounded layers:
1. **Curator Core (`SPEC-00`..`SPEC-07`):** Canonical wire encoding, digests, algorithm-agile cryptography, unified 2-scope manifests (`project`, `profile` with reserved `"default"`), byte-compatible store/locks/ownership/journals/GC, typed monotone configuration, seven uniform out-of-process provider contracts, immutable lock-digest generations + `leased-live` managed homes + `env materialize`, built-in `plan`/`exec`/`run`, and a canonical CLI contract.
2. **Standard Profiles (`profiles/PROFILE-*.md`):** Opt-in domain extensions mapped 1-to-1 to fail-closed Optional Conformance Modules in [`registry/modules.json`](../registry/modules.json).
3. **Out-of-Process Providers (`SPEC-05`):** Read-only vendor harness adapters, isolated language build drivers, availability-only tool catalog fetchers, cryptographic trust verifiers, persistent session hosts (including GUI hosts via `gui_host` capability), local-IPC credential brokers, and cross-vendor session converters.

### 1.1 Explicit Non-Goals (`CR-ARCH-011`, `decided`)

Curator Core **explicitly does NOT**:
- **Provide a kernel sandbox or hypervisor.** Full OS-user isolation, firewalling (`seatfirewall`), and multi-tenant station orchestration belong to sibling specifications (e.g., `agent-stations`). Legacy `AssuranceVerified` (`host-execution-provider-v1`) is permanently removed from Core v2.
- **Support remote/network-mounted `<manager-home>` filesystems.** Curator Core requires a local filesystem supporting atomic rename, durable flush (`F_FULLFSYNC`/`fsync`/`FlushFileBuffers`), and POSIX/Windows local locking. NFS, SMB/CIFS, SSHFS, and FUSE mounts for `<manager-home>` are unsupported and MUST refuse `PLATFORM_UNSUPPORTED` (`remote_home_mount_unsupported`).
- **Act as a general OS package manager** (replacing Homebrew, apt, or Nix).
- **Act as an agent task board, LLM router, or multi-agent orchestrator.**
- **Store raw long-lived secrets in manifests, locks, ownership records, plans, or Core logs.** Secret custody and scoped HTTP/Git/CLI credential injection live strictly behind `credential-broker/1`.
- **Replace vendor harness security models inside subshells that reload interactive user rc files** (see §2).

---

## 2. Honest Threat Model and Security Premises

Every conforming implementation and operator deployment MUST respect these explicit security boundaries (`CR-ARCH-012`, `decided`):

1. **Trusted Machine Administrator:** The host OS administrator (`root` on Unix, `BUILTIN\Administrators` on Windows) is trusted. Compromise of the administrator account is outside the protocol's threat model.
2. **Installer Trust vs. Artifact Authenticity:** Trusting a Curator binary (`curator` / `csk`) is a separate operational premise from cryptographic artifact authenticity. An audit or notarization record binds strictly to a canonical content digest (`ArtifactIdentity` / `curator-dir-tree-*`), never to a package name, Git branch, or directory path.
3. **Providers Are Inside the Trusted Computing Base (TCB):** Core cannot semantically verify arbitrary vendor CLI flags it does not understand.
   - **Bundled providers** ship with the manager release and share Core's trust boundary (enabling zero-config first run).
   - **External providers** MUST be pinned by `executable_sha256` (mandatory in `hardened`) and run strictly read-only with respect to Core state.
   - In `hardened` posture, permission, network-route, MCP-suppression, GUI bundle, and attended-SSH mappings MUST derive from signed/verified exact-build `curator-qualification-record/2` records (`PROFILE-harness-qualification-v1`), never from unverified live provider guesses.
4. **Honest Build-Driver Code Execution Limit (`A-06`):** Source-build profiles (`build-swiftpm-v1`, `build-rust-v1`) execute arbitrary source-controlled build definitions (`Package.swift`, `build.rs`, proc macros) and therefore REQUIRE explicit opt-in and OS-level containment in **every** posture (`CONTAINMENT_UNAVAILABLE` if absent). For `build-go-v1` (where `CGO_ENABLED=0`, `GOPROXY=off`, `GOSUMDB=off`, `GOWORK=off` prevent build-script code execution), OS-level containment is **MANDATORY in `hardened`** (`CONTAINMENT_UNAVAILABLE` if absent) and best-effort in `standard` (emitting `"os-contained"` ONLY when live-probed and enforced).
5. **Honest Subshell / Interactive Shell-Snapshot Limit:** `env_clear()` and `D-PATH` govern the **launched harness process**. Some vendor harnesses (notably interactive shells or harness Bash tools that source a captured user shell snapshot such as `~/.claude/shell-snapshots/snapshot-*.sh`) overwrite `PATH` and restore user shell functions inside tool subshells. Runtime providers MUST declare how their tool shells are constructed; Core does NOT claim `D-PATH` enforcement inside user-rc-reloaded tool subshells unless the harness build is explicitly qualified to suppress shell snapshots.
6. **Honest Platform Exec-Race Limit (macOS):** Because macOS lacks Linux `fexecve(2)`, digest checks performed on a harness or provider pathname prior to `posix_spawn`/`execve` remain subject to a narrow local filesystem TOCTOU race if an attacker already controls the target binary's directory. Directory ownership checks mitigate unprivileged tampering but do not eliminate root/same-UID races.
7. **Git SHA-1 Locator Limit:** Git object IDs on current public forges remain SHA-1. Curator treats Git commit OIDs strictly as **availability locators**, never as cryptographic authenticity roots; cryptographic trust binds strictly to Curator's SHA-256/SHA-512 content tree digests (`SPEC-01`).
8. **Gateway Contract A & Side-Channel Egress Limit:** Stripping model API tokens behind `network.route == "gateway"` governs HTTP/HTTPS model and API clients that honor proxy/base-URL routing (Contract A). It does NOT prevent a harness build from contacting auxiliary endpoints unless `(harness_build_digest, network.route)` is qualified with required env closures (`SPEC-06`), nor does it block raw TCP/UDP/DNS exfiltration by agent-executed commands (which requires OS firewalling / `agent-stations`).
9. **Worktree Non-Isolation Limit (`Q2-4`):** A Git worktree shares its parent repository's `.git` common directory (objects, refs, hooks, and config). Core-managed CoW worktrees provide workspace concurrency and clean branch separation, NOT a security sandbox between sessions and the parent repository.
10. **Indirect Prompt-Injection Limit on `rebind_reference`:** Under `session.resume_policy == "rebind_reference"` (the `standard` posture default), edits to natural-language skill prose (`SKILL.md`, reference files) silently rebind to the new generation without disrupting workflow continuity. Because natural-language instructions can carry indirect prompt injections, `rebind_reference` is NOT a prompt-injection barrier; `hardened` posture therefore defaults `session.resume_policy` to **`confirm_all`**, requiring explicit `--rebind-generation` + digest confirmation on ANY generation change (or `pinned` / `--pin-generation` to remain bound to the original immutable generation).
11. **Single-Client Registry Split-View Limit:** Persisted checkpoint high-water marks and RFC 9162 consistency proofs (`PROFILE-registry-service-v1`) protect an individual client against silent rollback and post-observation equivocation, but cannot by themselves detect a targeted split-view served by a compromised registry operator to two clients that never communicate. Cross-client split-view detection requires multi-witness quorum or external gossip outside Core v2.
12. **macOS Whole-Tree Kill & Linux Subreaper Limit (`H-16`, `MED-06`):** Because macOS lacks Linux cgroups and `PR_SET_CHILD_SUBREAPER`, process-group termination (`kill(-pgid, SIGKILL)`) cannot guarantee termination of grandchild processes that intentionally call `setsid()` to leave the process group. On Linux, `PR_SET_CHILD_SUBREAPER` reparents orphans only after their parent exits; strictly race-free whole-tree termination requires cgroup v2 (`cgroup.kill`) on Linux or Job Objects on Windows.
13. **macOS GUI Direct Spawn & Bundle-ID TCC Scope (`HIGH-07`, `MED-06`):** `gui-host-v1` spawns macOS GUI bundles directly via `posix_spawn` of `Contents/MacOS/<exec>` under `env_clear()` (NEVER `open(1)` / LaunchServices, `PR-GUIH-002`). However, macOS TCC permissions (Full Disk Access, screen/mic), Electron `safeStorage` Keychain keys, and Helper.app / updater daemons remain scoped by OS Bundle ID rather than `--user-data-dir`.
14. **Exec-Time Env Secret Visibility, `config_dir_env` `$HOME`, Same-UID Mutability & Raw `tmux` Limit (`B-08`, `H-10`, `M-08`, `MED-06`):**
    - When `LaunchSpec.env_secret_bindings[]` injects an exec-time secret into a harness's environment, POSIX/Windows process inheritance exposes that variable to child processes (including stdio MCP servers) spawned by the harness unless the harness build is certified `mcp_child_env_scrubbing_qualified == true`.
    - When a runtime uses `config_dir_env` (retaining the user's real OS `HOME` so operator `git`/`ssh`/`gh` work), child tools spawned by the agent can read `~/.ssh/`, `~/.netrc`, `~/.aws/`, and `~/.kube/config` outside the harness config directory.
    - Without OS-user separation (`agent-stations`), same-UID `<manager-home>` protections (`0555`/`0444` store, `trust-state.json`, `workspace-trust.json`, user-owned `/opt/homebrew/bin`) resist untrusted inputs and accidental corruption, NOT an already-executing compromised same-UID agent.
    - Likewise, `OSC 7577` MACs and hook-based `turn-observation/1` provide anti-echo/integrity framing rather than a same-UID security boundary, and raw client access to a private `tmux -L` socket cannot enforce per-client read-only attach isolation (true attach/control separation requires a brokered PTY host such as `herdr-core` / `Rex`).

---

## 3. The Ten Core Principles (`CR-ARCH-001`..`CR-ARCH-010`)

Every conforming Core implementation and Standard Profile **MUST** uphold these ten invariants:

| Rule ID | State | Principle |
| --- | --- | --- |
| `CR-ARCH-001` | `decided` | **Inert Skills by Default; Explicit Opt-In for Code Execution.** Reading, resolving, or installing an inert skill MUST NEVER execute skill-controlled code. Executable capabilities enter strictly via opted-in profiles: white-box script workers (`script-worker-v1`), trust-verified prebuilt binaries (`tool-provisioning-v1`), or opted-in source builds (`build-*-v1`, with mandatory OS containment for `build-rust-v1`/`build-swiftpm-v1` in every posture and for `build-go-v1` in `hardened` per `CR-ARCH-012` / `A-06`). |
| `CR-ARCH-002` | `decided` | **Separated Observation, Admission Decision & Mandatory Obligations.** Every admission, trust, or policy gate evaluates three distinct outputs: (1) `ObservationKind ::= Present | Absent | Unavailable` (with closed `reason`, `subject`, `component`; `Unavailable` MUST NEVER degrade to `Admit` or `Absent`), (2) `Admission ::= admit | refuse` (with deterministic primary refusal code), and (3) `Mandatory Obligations` (e.g., durable `Close` on verified revocation/compromise). A concurrent `Refuse`/`Unavailable` MUST NOT suppress a mandatory `Close` obligation: in mutating verbs, `Close` MUST durably commit before returning (and if persisting `Close` itself fails, MUST return `verdict: "refuse"` with `OUTCOME_UNKNOWN` exit `6` and MUST NOT claim closure succeeded); in read-only verbs (`status`, `doctor`, `--dry-run`), `Close` reports `verdict: "pending_close"` and `obligation.status: "pending_readonly"` with zero disk writes. |
| `CR-ARCH-003` | `decided` | **Single Canonical Wire Format & Zero Silent Repair.** Signed/hashed payloads MUST use Restricted RFC 8785 JCS with ASCII member keys (pinned to `seallink-spec` `1.0.0-draft.23`), strict no-sniff JSON decoding, and closed Draft 2020-12 schemas (RE2-safe regex subset). Parsers MUST refuse malformed input, unknown critical extensions, and legacy v1 machine state rather than silently repairing or coercing. |
| `CR-ARCH-004` | `decided` | **Unified 2-Scope Algebra (`project` / `profile`).** Both scopes (`project` and `profile`, where `profile` includes the reserved implicit `"default"` profile replacing legacy global state) share ONE canonical 5-part `ResourceID = (scope, kind, source_id, dir, name)`, ONE hash-agile lock (`curator-lock/2`, including optional MCP pins), ONE unified ownership record (`curator-ownership/2` covering `whole_file`, `seed_once`, and `entry_owned`), ONE transaction journal (`curator-journal/2`), and ONE hardened Git/HTTP transport policy. |
| `CR-ARCH-005` | `decided` | **Core Owns State, Policy & Execution; Providers Are Read-Only Adapters.** Core owns all filesystem writes (under unified `curator-ownership/2`), `env_clear()`, `FD_CLOEXEC`, `D-PATH`, leases, and `plan`/`exec`/`run`. Runtime providers return declarative `ProjectionPlan` and `LaunchSpec` documents without writing Core state directly. |
| `CR-ARCH-006` | `decided` | **Separate Transactional Commit & Two-Phase Lease Durability.** Filesystem state mutations use preimage-checked atomic RMW with `curator-journal/2` (binding `parent_dir_file_id` and `staging_file_id`) and durable flush (`F_FULLFSYNC` on macOS, `fsync` + dir `fsync` on Linux, `FlushFileBuffers` on Windows). Managed-home launches use a separate two-phase durable lease (`prepared -> start_requested -> bound(kernel_identity) -> releasing -> released`) with monotonic `fencing_token` and explicit crash-point reconciliation. |
| `CR-ARCH-007` | `decided` | **Typed Monotone Configuration & Compile-Time System Floor.** Every knob is addressed structurally via `[namespace, key]` in [`registry/knobs.json`](../registry/knobs.json). System Policy lives at a compile-time fixed privileged path (`/etc/curator/config.json` on Unix, `SHGetKnownFolderPath(FOLDERID_ProgramData)\Curator\config.json` on Windows — never `%ProgramData%`). Lower layers MAY ONLY move policy in each knob's registered `monotone_direction`, unconditionally — regardless of whether the knob is also listed in `locks[]` — and package/repo content NEVER selects machine policy. A per-invocation CLI/launcher request for a weaker value than the effective System floor MUST refuse (`POLICY_WIDENING_FORBIDDEN`), while a weaker value stored in a lower config file is overridden to the System floor and reported with its source layer in `doctor` and launch reports. |
| `CR-ARCH-008` | `decided` | **Availability-Only Transport & Algorithm-Agile PQC-First Trust.** Git remotes, mirrors, HTTP servers, and tool catalogs are trusted for availability only. Artifact and registry authenticity uses content digests (`SPEC-01`) and algorithm-agile PQC-first verification (`trust-verifier/1`) supporting `crypto.denied_algorithms` rollover and unified SealLink-typed records across centralized HTTPS and decentralized ledger anchors. |
| `CR-ARCH-009` | `decided` | **Strict Secret Isolation & Environment Purity.** Raw secrets MUST NEVER appear in manifests, locks, ownership records, `LaunchSpec` JSON, provider arguments, or CLI diagnostics; exec-time credentials use opaque `credential_ref` handles delivered over inherited FD, `0600` channel files, or `credential-broker/1` local IPC. Read-only verbs and `--dry-run` MUST write zero bytes anywhere, including inside child processes. |
| `CR-ARCH-010` | `decided` | **Implementation-Neutral SSOT & Byte-Compatible Interoperability.** Normative prose, `registry/*.json`, `schemas/*.schema.json`, and executable conformance suites are the sole authority. Any disagreement between prose, schema, registries, and vectors is a blocking specification defect (no source silently wins; no implementation is the oracle). Every reader (including `status` and GC) MUST handle every object version the release admits rather than keying solely on what it writes, and readable-but-invalid objects MUST emit validation errors rather than "newer version" diagnostics. Conforming `core-store` and `core-launch` implementations (Go, Python, Rust) share byte-compatible project and machine home formats, proved via pure-function canonical NDJSON parity AND 3-way live differential + cross-over relay tests. |

---

## 4. Canonical Entity and Layer Ontology (`CR-ARCH-013`, `decided`)

| Term | Canonical Definition |
| --- | --- |
| **Scope** | One of `project` or `profile` (with reserved `"default"` profile replacing legacy global state; [`registry/scopes.json`](../registry/scopes.json)). |
| **Resource** | An addressable unit identified by 5-tuple `ResourceID = (scope, kind, source_id, dir, name)` where `kind` is registered in [`registry/resource-kinds.json`](../registry/resource-kinds.json). |
| **Generation** | An immutable, lock-digest-keyed materialized tree `<manager-home>/generations/<alg>/<hex>/` referencing read-only content-addressed store objects and an immutable `protected_tool_dir`. Pinned by live leases so updates never break running sessions or cause `D-PATH` fallthrough. |
| **Managed Home** | A Curator-provisioned runtime home directory governed by `curator-home-marker/2` and `curator-ownership/2` (`whole_file`, `seed_once`, `entry_owned`), partitioning Core-owned paths, declared `third_party_hook_paths[]`, and `harness_owned_paths[]` (login, transcripts, caches). |
| **Lease** | A durable two-phase record (`curator-home-lease/2`) binding a managed home (`shared` or `exclusive`), an exclusive workspace claim (by workspace `KernelFileID`), opaque cross-runtime `exclusive_claims[]`, monotonic `fencing_token`, and logical `session_id` to an OS kernel process identity `{boot_id, pid, start_time, uid}` and pinned generation digest. |
| **Session** | A durable logical conversation identified by a Core-minted cross-runtime `session_id` (`curator-session-record/2`, one private file per session), tracking physical incarnations (`launch_id`), attested `native_session_ids[]`, `owner` (`operator`, `station:<id>`, or reverse-DNS namespace), `last_fencing_token`, and `resume_policy`. |
| **ProjectionPlan** | A declarative `curator-projection-plan/2` emitted by `runtime-provider/1 plan-projection` (carrying explicit `content_utf8`, `content_base64`, `entry_value`, or `store_ref` payloads) and applied exclusively by Core under unified `curator-ownership/2`. |
| **LaunchSpec** | A first-class, digest-bound, secret-free `curator-launch-spec/2` binding profile lock digest, pinned generation, `project_id`, `workspace_file_id`, final `D-PATH`, argv, effective permission level, network route, containment, env allowlist, `dependency_pins[]`, and opaque `credential_ref`. Produced by `curator plan` and verified/executed verbatim by `curator exec --plan-fd` and `session-host/1 spawn`. |
| **Provider** | A `bundled` or `external` component implementing one of the seven role protocols in [`registry/provider-roles.json`](../registry/provider-roles.json). |

### 4.1 Core Specification Layer Map

| Chapter | Layer | Owns |
| --- | --- | --- |
| **`SPEC-00`** | Foundation | Principles `CR-ARCH-001..013`, ontology, honest threat model, governance. |
| **`SPEC-01`** | Wire & Crypto | Restricted JCS, no-sniff JSON, per-OS `KernelFileID` & `KernelProcessIdentity` encoding, platform matrix, canonical digest & signing preimages, PQC-first algorithm agility, 3-valued verdicts, 8-step wire pipeline. |
| **`SPEC-02`** | Manifests & Scopes | Unified 2 scopes (`project` / `profile`), `curator-skill/2` (local `sources`, manifestless, no Core `locale`), `curator-skillfile/2`, `curator-context-manifest/2`, critical/non-critical extensions, mandatory legacy v1 input translation, hardened Git/HTTP & attended FIDO SSH transport. |
| **`SPEC-03`** | State, Store & GC | Canonical `<manager-home>` path layout, `curator-lock/2`, unified `curator-ownership/2`, `curator-journal/2` (CP-1..CP-8), `curator-consumer-registry/2`, internal state records (`curator-store-meta/2`, `curator-trust-state/2`, `curator-generation-pointer/2`, `curator-lock-holder/2`), store L1–L4, filesystem adversary rules, protected commands, 5-level global lock hierarchy, store GC & crash recovery. |
| **`SPEC-04`** | Config, Policy & Trust | Typed `KnobAddress` (30 knobs), unconditional monotone compile-time System Policy floor, `TrustAnchor[]` with roles & expiry, two-axis permissions (`level` + `mapping`), `network.route`, `crypto.min_suite` & `denied_algorithms`, workspace trust ledger, subject-scoped digest-bound consent, 4-tier trust ladder. |
| **`SPEC-05`** | Providers & Drivers | Uniform `curator-provider-envelope/2`, bundled vs external TCB, per-op wire contracts for all 7 provider roles (`runtime-provider/1`, `build-driver/1`, `tool-provider/1`, `trust-verifier/1`, `session-host/1`, `credential-broker/1`, `session-converter/1`), `fd-4` framing, binary-safe `SEC-3` line encoding. |
| **`SPEC-06`** | Homes, Generations & Run | Managed homes, immutable generations, `concurrent_home_safe` / `generation_addressed_projection`, Core `env materialize --into`, 3-decision credential model & readiness (`present|absent|unknown`), `D-PATH`, two-phase leases (`prepared -> start_requested -> bound`), `plan`/`exec`/`run` pipeline, 4-level `session.resume_policy`, safe module absence, v1/v2 coexistence migration. |
| **`SPEC-07`** | CLI Contract | Canonical verb grammar (`config`, `profile`, `project`, `mcp`, `env`, `tool`, `runtime`, `provider`, `plan`, `exec`, `run`, `session`, `skill check`, `trust`, `gc`, `recover`, `audit`, `doctor`, `schema`), `--json` envelope with 3-valued `recovery_class`, evidence vocabulary, non-interactive contract, exit codes & child propagation. |

---

## 5. Refusal Precedence and Governance Summary

Refusal precedence across all Core operations follows `SPEC-01 §5` (8-step wire ingress) before semantic chapter checks. Governance, 3-tier post-freeze evolution, `One Fact, One Home`, and release gates are defined normatively in [`GOVERNANCE.md`](../GOVERNANCE.md).

---

## 6. Conformance and References

- **Conformance:** [`CONFORMANCE.md`](../CONFORMANCE.md), [`conformance/floor.json`](../conformance/floor.json), [`conformance/legacy-p1-tracker.json`](../conformance/legacy-p1-tracker.json).
- **Normative References:** RFC 2119, RFC 8174, RFC 8259 (JSON), RFC 8785 (JCS), JSON Schema Draft 2020-12, FIPS 180-4 (SHA-2), FIPS 202 (SHAKE256), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), RFC 9162 (Certificate Transparency Merkle Trees), `seallink-spec` `1.0.0-draft.23`.
