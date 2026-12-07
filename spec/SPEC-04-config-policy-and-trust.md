# SPEC-04: Typed Configuration, Monotone Policy, Workspace Trust, and Artifact Gatekeeper

- **Version:** `2.0.0-draft.4`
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

- **Unprivileged Tampering With System Floor:** If `/etc/curator/config.json` (Unix) or `SHGetKnownFolderPath(FOLDERID_ProgramData)\Curator\config.json` (Windows) — or any ancestor directory — is writable by a non-privileged user, or if a production binary honors an environment variable (including `%ProgramData%` on Windows, `B9`) redirecting the System Policy path, a local process could relax `hardened` posture or disable `crypto.denied_algorithms`. `CR-PLCY-002` forbids environment overrides in production builds and enforces privileged ownership across the entire ancestor chain.
- **Fail-Open Empty Defaults (`M20`):** Combining advisory trust with empty allowlists silently admits hostile sources. Every list-valued knob declares its exact `empty_list_meaning` in [`registry/knobs.json`](../registry/knobs.json), and in `hardened` posture an empty `allowed_endpoints` list admits nothing (`ARTIFACT_POLICY_DENIED` / `TRANSPORT_ENDPOINT_DENIED`).
- **Outage vs. Security Failure (`R8`):** An unreachable trust registry or expired cache is `ObservationKind = Unavailable` (`TRUST_VERIFICATION_UNAVAILABLE`), NEVER a permanent revocation and NEVER `Admit`. Conversely, a verified revocation or compromised log is a mandatory `durable_close` obligation (`CR-ARCH-002`) that survives concurrent availability errors.

---

## 3. Typed Configuration and Monotone Policy Layering

### 3.1 Typed `KnobAddress`, Strict Booleans, and List Semantics (`CR-PLCY-001`, `decided`)
1. Every configuration knob MUST be addressed structurally as a two-element `KnobAddress = [namespace, key]` registered in [`registry/knobs.json`](../registry/knobs.json) (31 knobs in exact 1-to-1 parity with [`schemas/curator-config-system.schema.json`](../schemas/curator-config-system.schema.json), enforced mechanically by `tools/speclint.py`). Dotted-string splitting is FORBIDDEN; unregistered addresses or invalid values MUST refuse `CONFIG_KNOB_UNKNOWN`.
2. **Strict Boolean Grammar (`ENV-6`):** Across config files, CLI flags, and admitted environment overrides (which may ONLY narrow policy), boolean strings use ONE closed case-insensitive grammar: `true ∈ {"1", "true", "yes", "on"}`, `false ∈ {"0", "false", "no", "off", ""}`. Any other spelling (e.g., `"y"`, `"enable"`, trailing whitespace) MUST refuse `CONFIG_KNOB_UNKNOWN` naming the input.
3. **Positive Bounded Durations (`XP-7`):** Every duration knob (`timeouts.stall_ms`, `timeouts.overall_ms`, `timeouts.script_ms`, `store.gc_grace_seconds`, `trust.checkpoint_max_age_seconds`, `trust.clock_skew_seconds`) MUST lie within its registered `[min, max]` bounds; `<= 0` for timeout knobs MUST refuse `CONFIG_KNOB_UNKNOWN` before any network or provider call.
4. **Registered Empty-List Meaning (`M20`):** Every `string_set` knob obeys its `empty_list_meaning` in [`registry/knobs.json`](../registry/knobs.json) (`crypto.denied_algorithms`: `denies_nothing`; `env.integration_allowlist`: `admits_nothing`; `env.passthrough_allowlist`: `admits_nothing`; `workspace.disposable_patterns`: `admits_nothing`). In `hardened` posture, an empty `allowed_endpoints` admits nothing.

### 3.2 Compile-Time System Policy Ceiling, Trust Anchors & Optional Machine Config (`CR-PLCY-002`, `decided`)
1. **Fixed Privileged Path (`B9`):** System Policy (`curator-config-system/2`) lives at a compile-time constant path (`/etc/curator/config.json` on Unix; **`SHGetKnownFolderPath(FOLDERID_ProgramData)\Curator\config.json`** on Windows — NEVER resolved from the user-mutable `%ProgramData%` environment variable!). On Windows, if `SHGetKnownFolderPath(FOLDERID_ProgramData)` fails OR if `%ProgramData%` is set in the process environment and disagrees with the Known Folder path, Core MUST refuse **`CONFIG_SYSTEM_UNTRUSTED`** (`reason = "windows_known_folder_env_tampered"`). If present, the file and every ancestor component MUST pass privileged owner/ACL checks (`SPEC-01 CR-WIRE-004`); any failure refuses **`CONFIG_SYSTEM_UNTRUSTED`**. If the file exists but is unreadable or malformed, Core MUST refuse (`CONFIG_SYSTEM_UNTRUSTED` / `WIRE_*`) — NEVER treat an unreadable System Policy as absent!
2. **No Environment Override in Production; Explicit Test-Mode Guard (`X14`):** Production binaries MUST NEVER read any environment variable to relocate System Policy. Dedicated `test-mode` builds (for rootless cross-OS differential CI) MAY accept an explicit `--test-system-config <path>` flag, MUST refuse **`CONFIG_SYSTEM_UNTRUSTED`** if a real privileged System Policy already exists at the compile-time path, and MUST mark every `--json` output envelope with `"test_mode": true`.
3. **Custom CA Bundle, Witness Quorum & Role-Scoped `TrustAnchor[]`:**
   - Custom transport CA trust roots MAY be configured ONLY via `curator-config-system/2#ca_bundle_path` (which MUST pass the full privileged ancestor owner/ACL walk under `SPEC-01 CR-WIRE-004` before opening, refusing `CONFIG_SYSTEM_UNTRUSTED` on any symlink or writable ancestor); inherited `SSL_CERT_FILE`/`NODE_EXTRA_CA_CERTS` environment variables are NEVER honored (`CRIT-03`).
   - Cryptographic trust roots live in `trust_anchors[]` (`TrustAnchor` in [`schemas/curator-common.schema.json`](../schemas/curator-common.schema.json)), where every anchor binds `key_id`, `alg`, `pubkey` (strict unpadded `base64url` for all 7 Core `mti_pq` algorithms; lowercase hex strictly for opt-in `legacy-ecc-v1`), `roles[]` (`release_issuer`, `notary`, `registry_witness`, `revocation_authority`, `qualification_signer`, `bundle_signer`, `git_maintainer`, `git_commit_signer`), and optional `not_before_unix` / `not_after_unix` / `revoked_at_unix` (plus optional `log_id` binding for `registry_witness` / `revocation_authority` anchors). System Policy MAY also configure `witness_threshold` (positive integer `>= 1`, default `1`, requiring at least `witness_threshold` valid signatures from **distinct `key_id`s** bearing role `registry_witness`) and `registry_endpoints[]` (`https://` URLs for `PROFILE-registry-service-v1`, `D2-W28`). Machine Config (`curator-config-machine/2`) MAY declare optional `trust_anchors[]` and `registry_endpoints[]` strictly in `standard` posture when System Policy does not lock them; in `hardened` posture (or whenever System Policy sets `trust_anchors[]`), Machine Config anchors NEVER weaken or replace System Policy anchors.
   - Rotation adds the overlapping successor key prior to retiring the predecessor; recovering from a durable `TRUST_LOG_COMPROMISED` tombstone requires updating `trust_anchors[]` in System Policy and running explicit `curator trust reanchor --confirm-digest <new_anchor_digest>`, where `<new_anchor_digest>` is the canonical `curator-anchor-set-digest/2` digest (`SPEC-01 §3.4.3`), committed atomically under `<manager-home>/locks/trust.lock` (never automatic reset).
4. **Zero-Config Optional Machine Config, Profile Config & Path Expansion (`CF-1`, `CF-2`, `D-63`, `D2-W22`, `D2-E01`):** User machine configuration (`curator-config-machine/2` at `<manager-home>/config.json`) and per-profile policy narrowing config (`curator-config-profile/2` at `<manager-home>/scopes/profiles/<name>/config.json`) are **OPTIONAL** with ZERO required fields beyond `"type"` so zero-config first run works out of the box. Leading `~/` in operator-authored config path fields (`known_hosts_file`, `identity_file`, `worktree_root`) expands strictly against the operator's real `$HOME` on Unix or `SHGetKnownFolderPath(FOLDERID_Profile)` on Windows (NEVER `/etc/passwd` lookup, NEVER `%USERPROFILE%`, and NEVER permitted in SSH config option paths passed to `ssh -F` per `SPEC-02 CR-MNFT-009`). Validation diagnostics MUST name every contributing file. Every config-writing verb MUST validate candidate bytes with the exact same closed Draft 2020-12 parser before atomic preimage-checked replacement (`SPEC-03 CR-LOCK-009`), MUST preserve unknown newer fields strictly inside `extensions.non_critical` during single-knob RMW edits (unknown top-level keys ALWAYS refuse `WIRE_MEMBER`), and MUST permit removing an invalid entry.
5. **Provenance Reporting (`CF-3`, `D-36`):** `curator config effective` and every launch report MUST attach an exact origin token (`builtin | system | system-locked | machine | profile | cli`) to every effective knob and report any overridden lower-layer widening attempt.

### 3.3 Unconditional Monotone Layer Precedence & Locked-Knob Outcomes (`CR-PLCY-003`, `decided`)
Layers compose strictly from highest to lowest authority: **`System Policy -> Machine Config -> Profile -> CLI Flags`**.

| `monotone_direction` | Composition Operator (System / Higher `H`, Lower `L`) |
| --- | --- |
| `ascending` | Higher enum/integer index is stricter (`max(H, L)`). |
| `descending` | Smaller duration bound is stricter (`min(H, L)`). |
| `true_wins` | `H OR L` (once `true`, lower layers cannot set `false`). |
| `false_wins` | `H AND L` (once `false`, lower layers cannot set `true`). |
| `superset_only` | `H ∪ L` (lower layers may add to `crypto.denied_algorithms`, never remove). |
| `subset_of_system_patterns` | When System Policy is present, each list knob intersects its paired System Policy ceiling (`H ∩ L`; an explicit empty `[]` in System Policy admits nothing): `env.integration_allowlist` against `integration_env_patterns`, `env.passthrough_allowlist` against `passthrough_env_ceiling` (exact env var names ONLY, zero wildcards, always empty `[]` in `hardened`), and `workspace.disposable_patterns` against `disposable_patterns_ceiling` (bare `*`, `**`, or patterns matching `.git` / all untracked files MUST refuse `CONFIG_KNOB_UNKNOWN`). When NO System Policy exists on the host, Machine Config elements apply directly in `standard` posture (`B-07`). |
| `fixed_by_system_if_set` | If System sets a value, lower layers cannot change it. |
| `ascending_semver` | Maximum SemVer (`max_semver(H, L)`). |
| `unrestricted` | Lower layer wins (non-security human UX defaults only, e.g., `defaults.profile`). |

**Unconditional Monotone Floor & Two-Case Widening Rule (`D-33`, `CRIT-04`):**
- Monotone narrowing against System Policy applies **UNCONDITIONALLY for every security knob regardless of whether the knob is also listed in `locks[]`** (`locks[]` additionally locks exact equality on `fixed_by_system_if_set`/`unrestricted` knobs or prevents even stricter overrides where required by operators).
- A **per-invocation CLI flag or launcher request** asking for a weaker value than the effective System Policy floor (or changing a knob listed in `locks[]`) MUST refuse immediately with **`POLICY_WIDENING_FORBIDDEN`** naming the knob.
- A **weaker value stored in a lower configuration file** (`curator-config-machine/2` or profile config) is **overridden** to the effective System floor (never silently weakening policy!), and the overridden layer MUST be reported in `doctor`, `config effective`, and launch reports.
- **Hardened Posture Floors:** Whenever effective `security.posture == "hardened"`, Core automatically engages every knob's `hardened_default` in [`registry/knobs.json`](../registry/knobs.json) as an active floor (including `session.resume_policy = "confirm_all"`, `session_import.cross_vendor = "confirm"`, `providers.require_sha256 = true`, `tools.builtin_catalog = false`, `build.allow_audited_vendor_asm = false`, `env.passthrough_allowlist = []`, `network.route = "gateway"`, `network.sensitive_egress = true`, `store.verify_level = 4`, `store.launch_verify_level = 3`, `trust.implicit_bind = "strict-refuse"`, `trust.checkpoint_max_age_seconds = 3600`, `trust.clock_skew_seconds = 60`).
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
| **`interactive`** (live TTY on stdin/stdout/stderr, not headless CI) | `prompt` | Admitted iff NOT forbidden by System Policy AND (mapping is `native` OR exact harness build has verified bypass qualification in `curator-qualification-record/2`) | Uses `session.default_host` knob default (`native`) |
| **`headless`** (closed predicate: no TTY OR `--non-interactive` OR registered CI env marker) | `prompt` (silence resolves strictly to `prompt`) | Refuses `POLICY_WIDENING_FORBIDDEN` if System forbids; requires `qualified` mapping if `mapping=qualified` | Uses `session.default_host` knob default |
| **`hosted`** (dispatched via `session-host/1`) | `prompt` | Refuses `POLICY_WIDENING_FORBIDDEN` if System forbids; requires exact build qualification (`QUALIFICATION_REQUIRED` otherwise) | Explicitly selected host (`session.default_host`) |

4. **Qualification Drift Rule (`D-34`):** When a harness build lacks verified bypass qualification or drifts in version, `bypass` MUST refuse **`QUALIFICATION_REQUIRED`** (`reason = "bypass_mapping_unverified"` — never mapped "close enough"), while `prompt` proceeds safely.

### 4.2 Typed Network Egress Policy (`CR-PLCY-005`, `decided`)
1. `network.route ∈ {"direct", "proxy", "gateway"}` (`fixed_by_system_if_set`; `hardened` default `gateway`).
2. `network.sensitive_egress ∈ {false, true}` (`true_wins`; `hardened` default `true`). Whenever `network.sensitive_egress == true`, requesting `network.route == "direct"` or attempting direct fallback MUST refuse **`NETWORK_ROUTE_CONFLICT`**.
3. `network.policy ∈ {"optimistic", "strict"}` (`optimistic < strict`; default `strict`). Setting `optimistic` under `hardened` posture or `network.sensitive_egress == true` MUST refuse **`NETWORK_ROUTE_CONFLICT`**. Under `strict`, any non-direct route lacking a valid `curator-qualification-record/2` `network_routes[]` entry and runtime witness refuses **`QUALIFICATION_REQUIRED`** (`reason = "network_route_unqualified"`, `SPEC-06`).

### 4.3 Continuous PQC-First Trust Authority Matrix (`CR-PLCY-006`, `decided`)
`crypto.min_suite` (`transitional < pqc-or-hybrid < pqc-only`) and `crypto.denied_algorithms` govern **artifact, release, notarization, qualification, and registry authenticity** strictly (NEVER availability-only Git/TLS transport). Candidate version selection ALWAYS completes BEFORE signature verification; a bad signature MUST refuse immediately and NEVER fall back to an older candidate (`D-12`).

| Object / Role | Trust Anchor / Pin | Allowed Signature Algorithms (`seallink-spec` `1.0.0-draft.25` Parity) | Signed Subject & Domain | Policy, Freshness & Rotation | Failure Verdict |
| --- | --- | --- | --- | --- | --- |
| **Core Manager / Verifier Binary** | OS package / release maintainer pin (`role: git_maintainer`) | All 7 Core `mti_pq` (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, `ssh-mldsa44-ed25519`) | Release archive + checksum manifest; separate from source commits (`D-06`) | Verified at install/upgrade; ambient Git signers file ignored | Refuse install / `CRYPTO_SIGNATURE_INVALID` |
| **External Provider Binary (`SPEC-05`)** | System/Machine config `executable_sha256` + owner/ACL walk | SHA-256 binary custody pin | Exact executable bytes + non-writable ancestry | Mandatory in `hardened` (`providers.require_sha256=true`) | `PROVIDER_BINARY_UNTRUSTED` |
| **Qualification Record (`curator-qualification-record/2`)** | `trust_anchors[]` with `role: qualification_signer` | All 7 Core `mti_pq` (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, `ssh-mldsa44-ed25519`) | Canonical JCS (`signed: true`, zero `null`, `ctx = "curator-v2:<alg>"`) binding exact `subject_kind` & `binary_sha256` | Verified before any `hardened`/qualified permission, route, MCP suppression, repo-hook suppression, GUI, or SSH gate | `QUALIFICATION_REQUIRED` / `CRYPTO_SIGNATURE_INVALID` |
| **Git Commit / Release Tag (`signed-git-registry`)** | Explicit `git_commit_signer` vs `git_maintainer` anchors; NEVER shared (`D-06`) | `ssh-mldsa44-ed25519` (`OpenSSH >= 10.6`), `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65` (`ssh-ed25519` is non-target historical compat ONLY under `legacy-ecc-v1` + `transitional`) | Commit OID contained in default branch + tag/release statement binding `tree_digest` | Explicit trust file path; ignore ambient `gpg.ssh.allowedSignersFile`; no fallback to older tag | `CRYPTO_SIGNATURE_INVALID` / `CRYPTO_SUITE_POLICY_DENIED` |
| **Artifact Release / Notarization / Revocation (`seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1`)** | `trust_anchors[]` with `role: release_issuer` / `notary` / `revocation_authority` (`key_id` or `SHA256(JCS(ThresholdPolicy))` MUST match `pin_set`, `D-02`) | PQ-ONLY `SealLinkThresholdPolicy` (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, `ssh-mldsa44-ed25519`; zero `bip340` or standalone classical!) | Wrapped `{"payload": body, "signatures": SealLinkSignatureSet}` (NO `null` per `SL-WIRE-004..006`, `ctx = "seallink-v1:<alg>"`) binding `target_sha256` | Quorum check + `fail` veto + active revocation + `crypto.denied_algorithms` + multi-sig rollover | `ARTIFACT_POLICY_DENIED` or `Close` (`TRUST_REVOKED_PERMANENT`) |
| **HTTPS Witness Checkpoint (`curator-registry-checkpoint/2`)** | `trust_anchors[]` with `role: registry_witness` (and matching `log_id` when bound) | All 7 Core `mti_pq` (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, `p256+ml-dsa-65`, `ssh-mldsa44-ed25519`) | `curator-registry-checkpoint/2` (`log_id`, `checkpoint_seq`, `tree_size`, `batch_size`, `batch_root`, `denials_root`, `checkpoints_root`, `revocation_state_seq`, zero `null`) | Monotonic `(checkpoint_seq, tree_size, revocation_state_seq)` + immutable `batch_root`/`checkpoints_root`/`denials_root` surviving key rotation (`D-03`) under `<manager-home>/locks/trust.lock`; future-dated `> clock_skew_seconds` refused; distinct-`key_id` `witness_threshold`; witness-signed equivocation triggers `durable_close` | `REVOCATION_STATE_ROLLBACK` or `Close` (`TRUST_LOG_COMPROMISED`) |
| **SealLink Ledger Ticket (`seallink-ticket/1`)** | Local `ChainView` / SPV header pin + Namecoin L1 `rolling_owner` (`"c":"r"`) & `{"p": SHA256(JCS(ThresholdPolicy))}` role commitments + `role: notary` anchors | 100% PQ-ONLY L2 (`ml-dsa-44/65/87`, `slh-dsa-sha2-128s/192s`, `p256+ml-dsa-65`, `ssh-mldsa44-ed25519`; `ecdsa-secp256k1-bip66` + `hash160` isolated strictly to Namecoin L1 `rolling_owner` / `hashlocked_key` / `hashlocked_multisig`!) | `seallink-ticket/1` + `seallink-artifact-id/1` `target_sha256` | Anchored against local `ChainView` freshness + complete SMT256 non-revocation | `TICKET_PROOF_INVALID` / `ARTIFACT_POLICY_DENIED` / `Close` |
| **Offline Bundle (`curator-offline-bundle/2`)** | Existing local `trust_anchors[]` ONLY (`bundle_signer`, `registry_witness`, `release_issuer`, `notary`, `revocation_authority` — keys inside bundle NEVER bootstrap trust, `D-04`) | Same as checkpoint/artifact rules | All-or-nothing bundle verification BEFORE first write (including mandatory `BatchMerkleProof` + `CheckpointsInclusionProof`) | Fails atomically on any bad proof; updates rollback HWM monotonically under `<manager-home>/locks/trust.lock` | `TICKET_PROOF_INVALID` |

**Three Distinct SealLink Interoperability Guarantees:** Implementations and operators MUST distinguish:
1. **Identical Canonical Statement Bytes** (`seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1` wrapped as `{"payload": ..., "signatures": SealLinkSignatureSet}`, and `seallink-artifact-id/1` `target_sha256`),
2. **Identical Post-Quantum Native L2 & Mathematical Proof Verification** (RFC 9162 `BatchMerkleProof` + `CheckpointsInclusionProof` + consistency + fixed 256-depth SMT256 using `k = SHA256(UTF8(denial_key))` and `L(k, v) = H_tag("seallink-smt-leaf/1", k || content_addr_32B(state_record))` + all **7** `seallink-spec` `1.0.0-draft.25` `mti_pq` algorithms with strict unpadded `base64url`, Namecoin L1 role keys committed strictly via `{"p": SHA256(JCS(ThresholdPolicy))}`, and classical `secp256k1` isolated strictly inside Namecoin L1 `rolling_owner` / UTXO seals), and
3. **Equivalent Trust Admission Policy** (anchor freshness, witness quorum, and migration continuity). Moving a deployment from `https-witness` (`registry-service-v1`) to `seallink-ledger` (`seallink-trust-v1`) MUST establish an explicit continuity anchor or operator-approved re-pin and MUST NOT silently weaken policy or reset anti-rollback state.

### 4.4 Four-Tier Artifact Trust Ladder & Freshness Policy (`CR-PLCY-007`, `decided`)
Evaluated through [`registry/trust-tiers.json`](../registry/trust-tiers.json) and `trust-verifier/1`:
1. **`builtin-catalog`:** Admitted ONLY in `standard` when `tools.builtin_catalog == true`; disabled in `hardened` (`ARTIFACT_POLICY_DENIED`).
2. **`signed-git-registry`:** Verifies commit/tag signatures against explicit `allowed_signers` + `crypto.min_suite`.
3. **`registry-service-v1` (`https-witness`):** Verifies PQC-signed witness checkpoints, RFC 9162 `BatchMerkleProof` / `CheckpointsInclusionProof` / consistency proofs, and 256-depth SMT256 denial proofs.
4. **`seallink-trust-v1` (`seallink-ledger`):** Verifies identical SealLink `v1.0.0-draft.25` record types anchored to `ChainView` / SPV (`pqc_native: true`).
5. **Local Gatekeeper Verdict, Tombstone Precedence & Freshness (`trust.checkpoint_max_age_seconds` & `trust.clock_skew_seconds`):**
   - Any checkpoint with `issued_at > now_utc + trust.clock_skew_seconds` (future-dated) MUST refuse **`TICKET_PROOF_INVALID`** (`reason = "checkpoint_future_dated"`).
   - Any `fail` notarization claim vetoes admission; active revocation emits a `durable_close` obligation (`TRUST_REVOKED_PERMANENT`) with closed `closure_scope` matching `^(log|target|rel|act|cred):[0-9a-f]{64}$` persisted in `curator-trust-state/2#durable_closures[]`. **Local Tombstone Permanence:** Once a local `TRUST_REVOKED_PERMANENT` tombstone is committed in `curator-trust-state/2`, a subsequent remote `seallink-log-reinstatement/1` record MUST NEVER automatically clear or override that local tombstone (clearing a local tombstone requires explicit operator action / re-anchor!).
   - A lower `checkpoint_seq` or `revocation_state_seq` refuses **`REVOCATION_STATE_ROLLBACK`** (ONLY after ruling out witness-signed equivocation). Under valid witness signatures (never on unsigned/unverified input — an unsigned corrupted `consistency_proof` refuses non-closing `TICKET_PROOF_INVALID` with ZERO `durable_close`!), ANY of: (a) equal `checkpoint_seq` with differing `checkpoints_root`, `batch_root`, `tree_size`, `denials_root`, or `revocation_state_seq`, (b) advancing `checkpoint_seq > persisted.checkpoint_seq` with shrinking `tree_size < persisted.tree_size` or `revocation_state_seq < persisted.revocation_state_seq`, or (c) equal `revocation_state_seq` with differing `denials_root` (never normal checkpoint growth with unchanged `denials_root`, `B-11`!) MUST emit closing verdict **`TRUST_LOG_COMPROMISED`** (`reason = "checkpoint_equivocation"` / `"tree_size_or_batch_root_equivocation"`) and persist the tombstone under `<manager-home>/locks/trust.lock`.
   - When an anchor is unreachable on an already-admitted artifact:
     - Within `trust.checkpoint_max_age_seconds` (default `86400` in `standard`) in `standard`: cached admission MAY proceed with an explicit `stale_warning` reporting anchor type, last checkpoint, and age;
     - Beyond `trust.checkpoint_max_age_seconds` (default `3600` in `hardened`) or in `hardened` when fresh revocation proof is required: refuses **`TRUST_VERIFICATION_UNAVAILABLE`** (NEVER silently admits and NEVER falsely triggers permanent revocation).

---

## 5. Exact-Path Workspace Trust Ledger & Digest-Bound Consent

### 5.1 Workspace Trust Ledger (`CR-PLCY-008`, `decided`)
Closes legacy P1 **`G11-C28`** and carries `D-39`/`D-40`:
1. **Exact Identity Without Repo Code Execution (`D2-W21`):** Trust bindings (`curator-workspace-trust/2`) record `exact_path`, no-follow `root_file_id` (`KernelFileID`), and `repo_identity` (`kind`, `root_commit`, `primary_remote`) discovered strictly by reading Git metadata without executing any repository-controlled hook or `core.fsmonitor`:
   - `root_commit`: lexicographically minimum hex commit OID among all root commits (`git rev-list --max-parents=0 HEAD`, `min_oid(roots)`), omitted when unborn/shallow (`kind: "directory"`).
   - `primary_remote`: `CanonicalEndpoint(remote.origin.url)` (from `.git/config` `remote "origin"` URL, stripping credentials/query/fragment), omitted when no `origin` remote is configured.
2. **Typed Provenance (`event_type`):** Direct operator approval records `operator_direct`; policy-derived approval records `policy_derived` with `policy_entry_digest`; managed worktree approval records `worktree_derived` requiring `parent_binding_id`, `common_git_dir_file_id` (parent Git common dir `KernelFileID`), `root_file_id` (worktree root `KernelFileID`), and `worktree_admin_name`. Derived events MUST NEVER be written as `operator_direct`.
   - **Strict Worktree Derivation Limits (`Q2`):** `worktree_derived` is evaluated LIVE against the parent trust entry on every launch/resume, requires a verified **two-way Git link** (`<wt>/.git` -> `<common>/worktrees/<n>` and `<common>/worktrees/<n>/gitdir` -> `<wt>/.git` by `KernelFileID`), and derives **location binding ONLY — NEVER content consents!** Any branch-specific `Skillfile.json`, `.mcp.json`, project context, or native workspace hook whose digest differs from the parent's approved digests MUST pass normal subject-scoped digest-bound consent (`CR-PLCY-009`). Editing or revoking the parent entry immediately blocks new launches/resumes in all derived worktrees.
3. **Lapse & Non-Transferability (`B-02`):** Any change to `root_file_id.file_id`, `exact_path`, or `repo_identity` (or same-boot `volume_id`) immediately lapses trust (`TRUST_BIND_REQUIRED`). Across host reboots (`boot_id` changed), automatic `volume_id` (`st_dev`) refresh without lapsing trust is permitted **ONLY** in `standard` posture when ALL of the following hold (`SPEC-01 CR-WIRE-004`): (a) `root_file_id.volume_uuid` was persisted AND equals the current mount's persistent filesystem UUID (never synthesized from `st_dev`), (b) `exact_path`, `root_file_id.file_id`, and `repo_identity` ALL match, (c) `repo_identity.kind != "directory"` (Git root commit identity is present), AND (d) `root_file_id.file_id` is NOT a deterministic volume-root inode (`"2"`, `"5"`, `"64"`, `"128"`, `"256"`). If `volume_uuid` is absent or changed, if `repo_identity.kind == "directory"`, or in `hardened` posture, any `volume_id` change immediately lapses trust (`TRUST_BIND_REQUIRED`). Maintenance verbs (`update`, `retry`, `resolve`, `repair`) NEVER renew trust. Trust records NEVER travel in profiles, locks, or exports. Unreadable third-party hook state refuses `TRUST_BIND_REQUIRED` even for a launch declaring no hooks.
4. **Implicit Binding on Edge-Case Local Repos (closes `G11-C28`):** Shallow clones, unborn (zero-commit) repositories, and home-rooted directories are governed explicitly by `trust.implicit_bind`:
   - `degrade-warn` (`standard` default): admits with a structured warning recording `repo_identity.kind = "directory"` and why Git root binding was unavailable;
   - `strict-refuse` (`hardened` default): refuses **`TRUST_BIND_REQUIRED`** until an explicit operator grant binds the exact `KernelFileID`.

### 5.2 Subject-Scoped Digest-Bound Operator Consent & Boundary Floor (`CR-PLCY-009`, `decided`)
1. **Closed Consent Trigger List (`D-13`):** Explicit operator confirmation given on the current invocation is REQUIRED whenever an `update` or `install` adds, changes, OR removes:
   - system-class context modules (`scope_kind: "system_context"`),
   - `machine_base_context` (`scope_kind: "machine_base"`),
   - MCP server declarations (`scope_kind: "mcp_delta"`, `mcp-v1`),
   - opted-in source builds (`scope_kind: "source_build"`, `build-*-v1`),
   - project context approvals (`scope_kind: "project_context"`, `project-context-v1`), or
   - a `dir`-moved member (`scope_kind: "dir_move"`, `CR-MNFT-002`).
2. **No Pre-Grant & Subject-Scoped Exact Digest Binding (`R10`, `G08-C22`, `HIGH-08`):** No configuration knob may pre-confirm consent (`POLICY_WIDENING_FORBIDDEN`). In headless mode without an explicit digest-matching confirmation flag, Core refuses **`INTERACTION_REQUIRED`**. Every `DigestConsent` record in `curator-workspace-trust/2` MUST bind the 4-tuple **`(subject_kind ∈ {"project", "profile", "machine"}, subject_id, scope_kind, target_digest)`** — an approval for one subject or `scope_kind` MUST NEVER authorize a different subject or scope even if their digests coincide, and consent NEVER carries over to a refreshed lock digest. Every gating approval digest MUST be embedded in `LaunchSpec.dependency_pins[]` and re-verified immediately before start (`SPEC-06`).
3. **Instruction Floor:** If a protected boundary or profile instruction set version is below `profile.min_instruction_version`, Core refuses **`BOUNDARY_VERSION_BELOW_FLOOR`**.

---

## 6. Exact Refusal Precedence Order (`CR-PLCY-010`, `decided`)

1. `SPEC-01` wire & schema ingress (`WIRE_*`, `MODULE_UNSUPPORTED`)
2. Privileged System Policy ownership/ACL check (`CONFIG_SYSTEM_UNTRUSTED`)
3. Knob grammar, bounds, overlay consistency & unknown surface values (`CONFIG_KNOB_UNKNOWN`)
4. Unconditional monotone narrowing & locked-knob CLI widening (`POLICY_WIDENING_FORBIDDEN`)
5. Network policy consistency & qualification (`NETWORK_ROUTE_CONFLICT` -> `QUALIFICATION_REQUIRED`)
6. Boundary instruction floor (`BOUNDARY_VERSION_BELOW_FLOOR`)
7. Workspace trust & subject-scoped digest-bound consent (`TRUST_BIND_REQUIRED` -> `INTERACTION_REQUIRED`)
8. Artifact & registry cryptography & Gatekeeper (`CRYPTO_ALG_DENIED` -> `CRYPTO_ALG_UNSUPPORTED` -> `MODULE_UNSUPPORTED` -> `CRYPTO_SUITE_POLICY_DENIED` -> `CRYPTO_KEY_INVALID` -> `CRYPTO_SIGNATURE_INVALID` -> `CRYPTO_DIGEST_MISMATCH` -> `TRUST_LOG_COMPROMISED` -> `REVOCATION_STATE_ROLLBACK` -> `TICKET_PROOF_INVALID` -> `TRUST_REVOKED_PERMANENT` -> `TRUST_VERIFICATION_UNAVAILABLE` -> `ARTIFACT_POLICY_DENIED`)

---

## 7. Conformance Mapping

- **Schemas:** [`schemas/curator-config-system.schema.json`](../schemas/curator-config-system.schema.json), [`schemas/curator-config-machine.schema.json`](../schemas/curator-config-machine.schema.json), [`schemas/curator-workspace-trust.schema.json`](../schemas/curator-workspace-trust.schema.json).
- **Vectors:** `vectors/config-policy-and-trust.json`.
- **Legacy P1 Obligations Closed Here:** `G01-C51` (`CR-PLCY-004`), `G11-C28` (`CR-PLCY-008`).
