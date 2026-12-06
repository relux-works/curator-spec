# SPEC-04: Typed Configuration, Monotone Policy, Workspace Trust, and Artifact Gatekeeper

- **Version:** `2.0.0-draft.1`
- **Status:** `draft` (all normative rules tagged `decided`)
- **Evidence / Maturity:** `prose`
- **Normative Language:** RFC 2119 and RFC 8174
- **Registries:** [`registry/knobs.json`](../registry/knobs.json), [`registry/trust-tiers.json`](../registry/trust-tiers.json), [`registry/crypto-algorithms.json`](../registry/crypto-algorithms.json), [`registry/refusal-codes.json`](../registry/refusal-codes.json), [`registry/env-allowlist.json`](../registry/env-allowlist.json)
- **Schemas:** [`schemas/curator-config-system.schema.json`](../schemas/curator-config-system.schema.json), [`schemas/curator-config-machine.schema.json`](../schemas/curator-config-machine.schema.json), [`schemas/curator-workspace-trust.schema.json`](../schemas/curator-workspace-trust.schema.json)

---

## 1. Scope and Explicit Non-Goals

`SPEC-04` defines Curator v2's typed configuration grammar, compile-time privileged System Policy floor, zero-config optional machine configuration, monotone layer intersection, two-axis permission policy, typed network egress policy, continuous PQC-first trust authority matrix, four-tier artifact Gatekeeper ladder, exact-path workspace trust ledger, and digest-bound operator consent.

### 1.1 Explicit Non-Goals
- Does NOT define out-of-process provider wire framing (`SPEC-05`) or managed-home launch leases (`SPEC-06`).
- Does NOT govern availability-only Git/HTTP transport encryption via `crypto.min_suite` (`SPEC-02`, `CR-ARCH-008`).
- Does NOT permit repository, skill, or overlay content to choose machine/system policy (`CR-MNFT-001`).

---

## 2. Honest Threat Model

- **Unprivileged Tampering With System Floor:** If `/etc/curator/config.json` (Unix) or `%ProgramData%\Curator\config.json` (Windows) — or any ancestor directory — is writable by a non-privileged user, or if a production binary honors an environment variable redirecting the System Policy path, a local process could relax `hardened` posture or disable `crypto.denied_algorithms`. `CR-PLCY-002` forbids environment overrides in production builds and enforces privileged ownership across the entire ancestor chain.
- **Fail-Open Empty Defaults (`M20`):** Combining advisory trust with empty allowlists silently admits hostile sources. Every list-valued knob declares its exact `empty_list_meaning` in [`registry/knobs.json`](../registry/knobs.json), and in `hardened` posture an empty `allowed_endpoints` list admits nothing (`ARTIFACT_POLICY_DENIED` / `TRANSPORT_ENDPOINT_DENIED`).
- **Outage vs. Security Failure (`R8`):** An unreachable trust registry or expired cache is `ObservationKind = Unavailable` (`TRUST_VERIFICATION_UNAVAILABLE`), NEVER a permanent revocation and NEVER `Admit`. Conversely, a verified revocation or compromised log is a mandatory `durable_close` obligation (`CR-ARCH-002`) that survives concurrent availability errors.

---

## 3. Typed Configuration and Monotone Policy Layering

### 3.1 Typed `KnobAddress`, Strict Booleans, and List Semantics (`CR-PLCY-001`, `decided`)
1. Every configuration knob MUST be addressed structurally as a two-element `KnobAddress = [namespace, key]` registered in [`registry/knobs.json`](../registry/knobs.json). Dotted-string splitting is FORBIDDEN; unregistered addresses or invalid values MUST refuse `CONFIG_KNOB_UNKNOWN`.
2. **Strict Boolean Grammar (`ENV-6`):** Across config files, CLI flags, and admitted environment overrides (which may ONLY narrow policy), boolean strings use ONE closed case-insensitive grammar: `true ∈ {"1", "true", "yes", "on"}`, `false ∈ {"0", "false", "no", "off", ""}`. Any other spelling (e.g., `"y"`, `"enable"`, trailing whitespace) MUST refuse `CONFIG_KNOB_UNKNOWN` naming the input.
3. **Positive Bounded Durations (`XP-7`):** Every duration knob (`timeouts.stall_ms`, `timeouts.overall_ms`) MUST lie within its registered `[min, max]` bounds with `min > 0`; `0` and negative values MUST refuse `CONFIG_KNOB_UNKNOWN` before any network or provider call.
4. **Registered Empty-List Meaning (`M20`):** Every `string_set` knob obeys its `empty_list_meaning` in [`registry/knobs.json`](../registry/knobs.json) (`crypto.denied_algorithms`: `denies_nothing`; `env.integration_allowlist`: `admits_nothing`). In `hardened` posture, an empty `allowed_endpoints` admits nothing.

### 3.2 Compile-Time System Policy Ceiling & Optional Machine Config (`CR-PLCY-002`, `decided`)
1. **Fixed Privileged Path:** System Policy (`curator-config-system/2`) lives at a compile-time constant path (`/etc/curator/config.json` on Unix; `%ProgramData%\Curator\config.json` on Windows). If present, the file and every ancestor component MUST pass privileged owner/ACL checks (`SPEC-01 CR-WIRE-004`); any failure refuses **`CONFIG_SYSTEM_UNTRUSTED`**. If the file exists but is unreadable or malformed, Core MUST refuse (`CONFIG_SYSTEM_UNTRUSTED` / `WIRE_*`) — NEVER treat an unreadable System Policy as absent!
2. **No Environment Override in Production; Explicit Test-Mode Flag (`X14`):** Production binaries MUST NEVER read any environment variable to relocate System Policy. Dedicated `test-mode` builds (for rootless cross-OS differential CI) MAY accept an explicit `--test-system-config <path>` flag; every `--json` output envelope emitted by a `test-mode` build MUST carry `"test_mode": true`.
3. **Zero-Config Optional Machine Config (`CF-1`, `CF-2`, `D-63`):** User machine configuration (`curator-config-machine/2` at `<manager-home>/config.json`) is **OPTIONAL** with ZERO required fields beyond `"type"` so zero-config first run works out of the box. Validation diagnostics MUST name every contributing file. Every config-writing verb MUST validate candidate bytes with the exact same parser before atomic preimage-checked replacement (`SPEC-03 CR-LOCK-009`), MUST preserve unknown newer fields during single-knob edits, and MUST permit removing an invalid entry.
4. **Provenance Reporting (`CF-3`, `D-36`):** `curator config effective` and every launch report MUST attach an exact origin token (`builtin | system | system-locked | machine | profile | cli`) to every effective knob and report any overridden lower-layer widening attempt.

### 3.3 Monotone Layer Precedence & Locked-Knob Outcomes (`CR-PLCY-003`, `decided`)
Layers compose strictly from highest to lowest authority: **`System Policy -> Machine Config -> Profile -> CLI Flags`**.

| `monotone_direction` | Composition Operator (System / Higher `H`, Lower `L`) |
| --- | --- |
| `ascending` | Higher enum/integer index is stricter (`max(H, L)`). |
| `descending` | Smaller duration bound is stricter (`min(H, L)`). |
| `true_wins` | `H OR L` (once `true`, lower layers cannot set `false`). |
| `false_wins` | `H AND L` (once `false`, lower layers cannot set `true`). |
| `superset_only` | `H ∪ L` (lower layers may add to `crypto.denied_algorithms`, never remove). |
| `subset_of_system_patterns` | Only elements matching System `integration_env_patterns` survive (`H ∩ L`). |
| `fixed_by_system_if_set` | If System sets a value, lower layers cannot change it. |
| `ascending_semver` | Maximum SemVer (`max_semver(H, L)`). |
| `unrestricted` | Lower layer wins (non-security human UX defaults only, e.g., `defaults.profile`). |

**Two-Case Locked-Knob Rule (`D-33`):** When a knob is locked by System Policy (`locks[]` or `security.posture = "hardened"`):
- A **per-invocation CLI flag or launcher request** asking for a weaker value MUST refuse immediately with **`POLICY_WIDENING_FORBIDDEN`** naming the locked knob.
- A **weaker value stored in a lower configuration file** (`curator-config-machine/2`) is **overridden** to the locked System value, and the overridden layer MUST be reported in `doctor`, `config effective`, and launch reports (it is NEVER silently dropped).
- **Overlay Inconsistency (`D-38`):** Setting `forbid_overlays = true` alongside a non-null `machine_base_context` MUST refuse `CONFIG_KNOB_UNKNOWN`.
- **Cross-Knob Enforcement:** Lower layers MUST NOT obtain a forbidden effective capability by selecting an alternate provider or settings record (`POLICY_WIDENING_FORBIDDEN`).

---

## 4. Permission Policy, Network Egress, and Continuous PQC Trust

### 4.1 Two-Axis Permission Policy & Closed Launch Classes (`CR-PLCY-004`, `decided`)
Closes legacy P1 **`G01-C51`** by separating **effective level** from **flag-mapping source**:
1. **Two Orthogonal Axes:**
   - `permissions.level ∈ {"bypass", "prompt"}` (`bypass < prompt`, default **`prompt`** in every posture).
   - `permissions.mapping ∈ {"native", "qualified"}` (`native < qualified`, default **`qualified`**; `hardened` locks `qualified`).
2. **Closed Input Surfaces (`D-31`):** `permissions.level` comes ONLY from System Policy, Machine Config, Profile, or explicit CLI flags — NEVER inferred from model, prompt, credentials, environment, or host. An unknown value on ANY surface (even a lower layer overridden by a higher one) MUST refuse `CONFIG_KNOB_UNKNOWN`.
3. **Closed Launch-Class Matrix (`D-32`, `G04-C46`, `G04-C03`):**

| Launch Class | Default `permissions.level` | Explicit `--permissions bypass` Request | Absence of Host Selection |
| --- | --- | --- | --- |
| **`interactive`** (live TTY on stdin/stdout/stderr, not headless CI) | `prompt` | Admitted iff NOT locked by System Policy AND (mapping is `native` OR exact harness build has verified bypass qualification) | Uses `session.default_host` knob default (`native`) |
| **`headless`** (closed predicate: no TTY OR `--non-interactive` OR registered CI env marker) | `prompt` (silence resolves strictly to `prompt`) | Refuses `POLICY_WIDENING_FORBIDDEN` if locked; requires `qualified` mapping if `mapping=qualified` | Uses `session.default_host` knob default |
| **`hosted`** (dispatched via `session-host/1`) | `prompt` | Refuses `POLICY_WIDENING_FORBIDDEN` if locked; requires exact build qualification (`PERMISSION_MAPPING_UNVERIFIED` otherwise) | Explicitly selected host (`session.default_host`) |

4. **Qualification Drift Rule (`D-34`):** When a harness build lacks verified bypass qualification or drifts in version, `bypass` MUST refuse **`PERMISSION_MAPPING_UNVERIFIED`** (never mapped "close enough"), while `prompt` proceeds safely.

### 4.2 Typed Network Egress Policy (`CR-PLCY-005`, `decided`)
1. `network.route ∈ {"direct", "proxy", "gateway"}` (`fixed_by_system_if_set`; `hardened` default `gateway`).
2. `network.sensitive_egress ∈ {false, true}` (`true_wins`; `hardened` default `true`). Whenever `network.sensitive_egress == true`, requesting `network.route == "direct"` or attempting direct fallback MUST refuse **`NETWORK_ROUTE_CONFLICT`**.
3. `network.policy ∈ {"optimistic", "strict"}` (`optimistic < strict`; default `strict`). Setting `optimistic` under `hardened` posture or `network.sensitive_egress == true` MUST refuse **`NETWORK_ROUTE_CONFLICT`**. Under `strict`, any non-direct route lacking a valid `curator-network-qualified/2` record and runtime witness refuses **`NETWORK_ROUTE_UNQUALIFIED`** (`SPEC-06`).

### 4.3 Continuous PQC-First Trust Authority Matrix (`CR-PLCY-006`, `decided`)
`crypto.min_suite` (`transitional < pqc-or-hybrid < pqc-only`) and `crypto.denied_algorithms` govern **artifact, release, notarization, and registry authenticity** strictly (NEVER availability-only Git/TLS transport). Candidate version selection ALWAYS completes BEFORE signature verification; a bad signature MUST refuse immediately and NEVER fall back to an older candidate (`D-12`).

| Object / Role | Trust Anchor / Pin | Allowed Signature Algorithms | Signed Subject & Domain | Policy, Freshness & Rotation | Failure Verdict |
| --- | --- | --- | --- | --- | --- |
| **Core Manager / Verifier Binary** | OS package / release maintainer pin (`maintainers.allowed_signers`) | Core MTI PQC / hybrid (`ml-dsa-87`, `slh-dsa-shake-256s`, `ssh-mldsa44-ed25519`) | Release archive + checksum manifest; separate from source commits (`D-06`) | Verified at install/upgrade; ambient Git signers file ignored | Refuse install / `CRYPTO_SIGNATURE_INVALID` |
| **External Provider Binary (`SPEC-05`)** | System/Machine config `executable_sha256` + owner/ACL walk | SHA-256 binary custody pin | Exact executable bytes + non-writable ancestry | Mandatory in `hardened` (`providers.require_sha256=true`) | `PROVIDER_BINARY_UNTRUSTED` |
| **Git Commit / Release Tag (`signed-git-registry`)** | Explicit `source.allowed_signers` (commits) vs `maintainers.allowed_signers` (tags); NEVER shared (`D-06`) | `ssh-mldsa44-ed25519` (`OpenSSH >= 10.6`), `ml-dsa-*`; classical `ssh-ed25519` ONLY under `legacy-ecc-v1` + `transitional` | Commit OID contained in default branch + tag/release statement binding `tree_digest` | Explicit trust file path; ignore ambient `gpg.ssh.allowedSignersFile`; no fallback to older tag | `CRYPTO_SIGNATURE_INVALID` / `CRYPTO_SUITE_POLICY_DENIED` |
| **Artifact Release / Notarization (`seallink-release/1`, `seallink-notary/1`)** | Configured issuer & notary `trust_pins[]` (`key_id` MUST belong to `pin_set`, `D-02`) | `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-shake-256s`, `p384+ml-dsa-87`, `bip340+ml-dsa-65` | Canonical JCS payload (NO `null` per `SL-WIRE-004..006`) binding `target_sha256` | Quorum check + `fail` veto + active revocation + `crypto.denied_algorithms` | `ARTIFACT_POLICY_DENIED` or `Close` (`TRUST_REVOKED_PERMANENT`) |
| **HTTPS Witness Checkpoint (`curator-registry-checkpoint/2`)** | Pinned witness public keys + canonical registry endpoint | `ml-dsa-87`, `ml-dsa-65`, `slh-dsa-shake-256s`, `p384+ml-dsa-87` | `curator-registry-checkpoint/2` (`batch_root`, `denials_root`, `checkpoints_root`, `state_seq`) | Monotonic `state_seq` surviving key rotation (`D-03`); equivocation triggers `durable_close` | `REVOCATION_STATE_ROLLBACK` or `Close` (`TRUST_LOG_COMPROMISED`) |
| **SealLink Ledger Ticket (`seallink-ticket/1`)** | Local `ChainView` / SPV header pin + notary `trust_pins[]` | `bip340+ml-dsa-65` / `ml-dsa-65` (hybrid AND-verified over typed domain + authorized key pair) | `seallink-ticket/1` + `seallink-artifact-id/1` `target_sha256` | Anchored against local `ChainView` freshness + SMT256 non-revocation | `TICKET_PROOF_INVALID` / `ARTIFACT_POLICY_DENIED` / `Close` |
| **Offline Bundle (`curator-offline-bundle/2`)** | Existing local `trust_pins[]` ONLY (keys inside bundle NEVER bootstrap trust, `D-04`) | Same as checkpoint/artifact rules | All-or-nothing bundle verification BEFORE first write | Fails atomically on any bad proof; updates rollback HWM monotonically | `TICKET_PROOF_INVALID` |

**Three Distinct SealLink Interoperability Guarantees:** Implementations and operators MUST distinguish:
1. **Identical Canonical Statement Bytes** (`seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1`, and `seallink-artifact-id/1` `target_sha256`),
2. **Identical Mathematical Proof Verification** (RFC 9162 Merkle + SMT256 + signature suite verification; note `seallink-spec 1.0.0-draft.22` marks `ml-dsa-65` and `bip340+ml-dsa-65` as `reserved_optional_module`), and
3. **Equivalent Trust Admission Policy** (anchor freshness, witness quorum, and migration continuity). Moving a deployment from `https-witness` (`registry-service-v1`) to `seallink-ledger` (`seallink-trust-v1`) MUST establish an explicit continuity anchor or operator-approved re-pin and MUST NOT silently weaken policy or reset anti-rollback state.

### 4.4 Four-Tier Artifact Trust Ladder & Freshness Policy (`CR-PLCY-007`, `decided`)
Evaluated through [`registry/trust-tiers.json`](../registry/trust-tiers.json) and `trust-verifier/1`:
1. **`builtin-catalog`:** Admitted ONLY in `standard` when `tools.builtin_catalog == true`; disabled in `hardened` (`ARTIFACT_POLICY_DENIED`).
2. **`signed-git-registry`:** Verifies commit/tag signatures against explicit `allowed_signers` + `crypto.min_suite`.
3. **`registry-service-v1` (`https-witness`):** Verifies PQC-signed witness checkpoints, RFC 9162 inclusion/consistency proofs, and SMT256 denial proofs.
4. **`seallink-trust-v1` (`seallink-ledger`):** Verifies identical SealLink record types anchored to `ChainView` / SPV.
5. **Local Gatekeeper Verdict & Freshness:** Any `fail` notarization claim vetoes admission; active revocation emits a `durable_close` obligation (`TRUST_REVOKED_PERMANENT`); a lower `revocation_state_seq` or different root at equal sequence refuses **`REVOCATION_STATE_ROLLBACK`** (or `TRUST_LOG_COMPROMISED` on signed equivocation). When an anchor is unreachable on an already-admitted artifact:
   - Within the configured freshness window in `standard`: cached admission MAY proceed with an explicit `stale_warning` reporting anchor type, last checkpoint, and age;
   - Beyond the freshness window or in `hardened` when fresh revocation proof is required: refuses **`TRUST_VERIFICATION_UNAVAILABLE`** (NEVER silently admits and NEVER falsely triggers permanent revocation).

---

## 5. Exact-Path Workspace Trust Ledger & Digest-Bound Consent

### 5.1 Workspace Trust Ledger (`CR-PLCY-008`, `decided`)
Closes legacy P1 **`G11-C28`** and carries `D-39`/`D-40`:
1. **Exact Identity Without Repo Code Execution:** Trust bindings (`curator-workspace-trust/2`) record `exact_path`, no-follow `root_file_id` (`KernelFileID`), and `repo_identity` (`root_commit`, `primary_remote`) discovered strictly by reading Git metadata without executing any repository-controlled hook or `core.fsmonitor`.
2. **Typed Provenance (`event_type`):** Direct operator approval records `operator_direct`; policy-derived approval records `policy_derived` with `policy_entry_digest`; managed worktree approval records `worktree_derived` binding `parent_binding_id`, `common_git_dir_file_id` (parent Git common dir `KernelFileID`), `root_file_id` (worktree root `KernelFileID`), and `worktree_admin_name`. Derived events MUST NEVER be written as `operator_direct`.
   - **Strict Worktree Derivation Limits (`Q2`):** `worktree_derived` is evaluated LIVE against the parent trust entry on every launch/resume, requires a verified **two-way Git link** (`<wt>/.git` -> `<common>/worktrees/<n>` and `<common>/worktrees/<n>/gitdir` -> `<wt>/.git` by `KernelFileID`), and derives **location binding ONLY — NEVER content consents!** Any branch-specific `Skillfile.json`, `.mcp.json`, project context, or native workspace hook whose digest differs from the parent's approved digests MUST pass normal digest-bound consent (`CR-PLCY-009`). Editing or revoking the parent entry immediately blocks new launches/resumes in all derived worktrees.
3. **Lapse & Non-Transferability:** Any change to `root_file_id` or `repo_identity` immediately lapses trust (`TRUST_BIND_REQUIRED`). Maintenance verbs (`update`, `retry`, `resolve`, `repair`) NEVER renew trust. Trust records NEVER travel in profiles, locks, or exports. Unreadable third-party hook state refuses `TRUST_BIND_REQUIRED` even for a launch declaring no hooks.
4. **Implicit Binding on Edge-Case Local Repos (closes `G11-C28`):** Shallow clones, unborn (zero-commit) repositories, and home-rooted directories are governed explicitly by `trust.implicit_bind`:
   - `degrade-warn` (`standard` default): admits with a structured warning recording `repo_identity.kind = "directory"` and why Git root binding was unavailable;
   - `strict-refuse` (`hardened` default): refuses **`TRUST_BIND_REQUIRED`** until an explicit operator grant binds the exact `KernelFileID`.

### 5.2 Digest-Bound Operator Consent & Boundary Floor (`CR-PLCY-009`, `decided`)
1. **Closed Consent Trigger List (`D-13`):** Explicit operator confirmation given on the current invocation is REQUIRED whenever an `update` or `install` adds, changes, OR removes:
   - system-class context modules,
   - `machine_base_context`,
   - MCP server declarations (`mcp-v1`),
   - opted-in source builds (`build-*-v1`), or
   - a `dir`-moved member (`CR-MNFT-002`).
2. **No Pre-Grant & Exact Digest Binding (`R10`, `G08-C22`):** No configuration knob may pre-confirm consent (`POLICY_WIDENING_FORBIDDEN`). In headless mode without an explicit digest-matching confirmation flag, Core refuses **`INTERACTION_REQUIRED`**. Consent binds strictly to `target_digest` in `curator-workspace-trust/2` and NEVER carries over to a refreshed lock digest. Every gating approval digest MUST be embedded in `LaunchSpec.dependency_pins[]` and re-verified immediately before start (`SPEC-06`).
3. **Instruction Floor:** If a protected boundary or profile instruction set version is below `profile.min_instruction_version`, Core refuses **`BOUNDARY_VERSION_BELOW_FLOOR`**.

---

## 6. Exact Refusal Precedence Order (`CR-PLCY-010`, `decided`)

1. `SPEC-01` wire & schema ingress (`WIRE_*`, `MODULE_UNSUPPORTED`)
2. Privileged System Policy ownership/ACL check (`CONFIG_SYSTEM_UNTRUSTED`)
3. Knob grammar, bounds, overlay consistency & unknown surface values (`CONFIG_KNOB_UNKNOWN`)
4. Monotone narrowing & locked-knob CLI widening (`POLICY_WIDENING_FORBIDDEN`)
5. Network policy consistency & permission qualification (`NETWORK_ROUTE_CONFLICT` -> `PERMISSION_MAPPING_UNVERIFIED`)
6. Boundary instruction floor (`BOUNDARY_VERSION_BELOW_FLOOR`)
7. Workspace trust & digest-bound consent (`TRUST_BIND_REQUIRED` -> `INTERACTION_REQUIRED`)
8. Artifact & registry cryptography & Gatekeeper (`CRYPTO_ALG_DENIED` -> `CRYPTO_ALG_UNSUPPORTED` -> `CRYPTO_SUITE_POLICY_DENIED` -> `CRYPTO_KEY_INVALID` -> `CRYPTO_SIGNATURE_INVALID` -> `REVOCATION_STATE_ROLLBACK` -> `TRUST_LOG_COMPROMISED` / `TRUST_REVOKED_PERMANENT` -> `TRUST_VERIFICATION_UNAVAILABLE` -> `ARTIFACT_POLICY_DENIED`)

---

## 7. Conformance Mapping

- **Schemas:** [`schemas/curator-config-system.schema.json`](../schemas/curator-config-system.schema.json), [`schemas/curator-config-machine.schema.json`](../schemas/curator-config-machine.schema.json), [`schemas/curator-workspace-trust.schema.json`](../schemas/curator-workspace-trust.schema.json).
- **Vectors:** `vectors/config-policy-and-trust.json`.
- **Legacy P1 Obligations Closed Here:** `G01-C51` (`CR-PLCY-004`), `G11-C28` (`CR-PLCY-008`).
