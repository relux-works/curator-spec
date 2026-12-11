# Curator Standard Profiles (`profiles/`)

Standard Profiles extend Curator Core (`spec/SPEC-00..07`) with optional, domain-specific capabilities. Every decided profile under `profiles/PROFILE-<name>-v<N>.md` maps 1-to-1 to an Optional Conformance Module registered in [`registry/modules.json`](../registry/modules.json).

---

## Profile Rules

1. **Fail-Closed Isolation & Safe Absence:** Implementations that do not enable a profile's module MUST refuse its wire objects, manifest fields, and provider actions with `MODULE_UNSUPPORTED` and zero side effects ([`CONFORMANCE.md`](../CONFORMANCE.md)). Disabling a module MUST NEVER allow a managed launch to silently load unapproved native workspace configs or hooks.
2. **Core Invariants Are Non-Negotiable:** No profile may relax `CR-ARCH-001`..`CR-ARCH-013`, weaken `crypto.min_suite` monotonicity, bypass stripped-environment spawning/`FD_CLOEXEC`, or contradict Core refusal precedence.
3. **Drafts Quarantine:** Exploratory or unfinished profiles MUST live in `profiles/drafts/`. `tools/speclint.py` mechanically forbids any `profiles/drafts/` identifier from appearing in `registry/*.json`.
4. **Mandatory Six-Section Template:** Every `PROFILE-*.md` document MUST contain:
   1. Scope, Module Tag & Explicit Non-Goals
   2. Honest Threat Model
   3. Canonical Data Model & Schema References
   4. Deterministic Algorithms / State Machine (plus Crash-Point Matrix if stateful)
   5. Exact Refusal Precedence Order
   6. Conformance & Vector Mapping

---

## Standard Profile Index (17 Decided Profiles)

| Profile | Module ID | Status | Summary |
| --- | --- | --- | --- |
| [`PROFILE-tool-provisioning-v1.md`](PROFILE-tool-provisioning-v1.md) | `tool-provisioning-v1` | `decided` | Declarative `dependencies.tools` (`name@version`), 4-tier trust ladder, availability-only Aqua & symlink-free sealed PyPI wheel (`site-packages`) providers, `tools.builtin_catalog` hardened switch (closes `G12-C35`) |
| [`PROFILE-script-worker-v1.md`](PROFILE-script-worker-v1.md) | `script-worker-v1` | `decided` | `python3-v1` white-box scripts: `python -E -s -B -P [-S] -X utf8 -X pycache_prefix=<empty-dir> -- <script>`, read-only skill trees, stripped inherited PATH, OS containment |
| [`PROFILE-build-go-v1.md`](PROFILE-build-go-v1.md) | `build-go-v1` | `decided` | `go-v1` / `go-repository-v1` over `build-driver/1`, toolchain-floors pinning, whole-package tree-digest pinned `data/go-audited-vendor-asm.json`, domain-tagged closed scan surface (closes `G12-C01`, `G12-C17`) |
| [`PROFILE-build-swiftpm-v1.md`](PROFILE-build-swiftpm-v1.md) | `build-swiftpm-v1` | `decided` | `swiftpm-v1` macOS tool builds over `build-driver/1`, explicit opt-in `Package.swift` evaluation containment & signed-source policy |
| [`PROFILE-build-rust-v1.md`](PROFILE-build-rust-v1.md) | `build-rust-v1` | `decided` | Offline `cargo --locked --offline` over `build-driver/1` with `.cargo/config*` + `rust-toolchain*` ban and honest `build.rs`/proc-macro OS containment |
| [`PROFILE-session-host-v1.md`](PROFILE-session-host-v1.md) | `session-host-v1` | `decided` | `tmux` / `herdr-core` / `Rex` persistent PTY hosting, durable WAL, `deliver/1`, `events/1`, `turn-observation/1`, `OSC 7501` (4096 B cap / strict Base64), `OSC 7577` length-prefixed HMAC + monotonic seq, startup-phase Class A allowlist |
| [`PROFILE-gui-host-v1.md`](PROFILE-gui-host-v1.md) | `gui-host-v1` | `decided` | `session-host/1` `gui_host` capability profile (direct `posix_spawn`, isolated `--user-data-dir`, `codesign` + ASAR pin, `check_project`, exclusive lease, `CAP_ORDER`) |
| [`PROFILE-harness-qualification-v1.md`](PROFILE-harness-qualification-v1.md) | `harness-qualification-v1` | `decided` | Unified signed exact-build `curator-qualification-record/2` (harnesses, routes, GUI bundles, SSH clients), throwaway-`HOME` `capability_drift_probe`, native selector deny lists & allowlisted tail, `D-RESUME` policy |
| [`PROFILE-mcp-v1.md`](PROFILE-mcp-v1.md) | `mcp-v1` | `decided` | Unified profile `requires.mcp` + project `Skillfile.json` MCP folded into `curator-lock/2` + `curator-ownership/2`: package/endpoint declarations, subject-scoped digest consent, owned-entry lifecycle, opaque `project_id` (closes `G07-C05`, `G07-C13`) |
| [`PROFILE-project-context-v1.md`](PROFILE-project-context-v1.md) | `project-context-v1` | `decided` | Permanently additive project-context composition, candidate vs approved copies, honest native isolation claims, kernel-liveness `external_lease_id` |
| [`PROFILE-registry-service-v1.md`](PROFILE-registry-service-v1.md) | `registry-service-v1` | `decided` | Centralized/federated Post-Quantum Native HTTPS transparency & revocation registry using Curator PQC v4 wrapped types (`https-witness`), RFC 9162 + SMT256 proofs, offline bundles |
| [`PROFILE-seallink-trust-v1.md`](PROFILE-seallink-trust-v1.md) | `seallink-trust-v1` | `decided` | Optional decentralized PQC-ledger (`seallink-ledger`) `PROFILE-artifact-v1` verification (Zero-Exposure Rolling Custody L1 + PQ-only L2 `H_tag512`, Tier-1 ChainView & Tier-2 SPV) behind `trust-verifier/1` |
| [`PROFILE-attended-ssh-v1.md`](PROFILE-attended-ssh-v1.md) | `attended-ssh-v1` | `decided` | Interactive attended hardware-key (FIDO2/CTAP2) & passphrase Git-over-SSH: off by default, controlling TTY, qualified OpenSSH >= 10.6, `stty` restore |
| [`PROFILE-session-import-v1.md`](PROFILE-session-import-v1.md) | `session-import-v1` | `decided` | 3-stage offline staging-only `session-converter/1`, create-only seed + `official_harness_import`, Core-written `curator-import-receipt/2`, monotone `session_import.cross_vendor`, `session adopt` |
| [`PROFILE-legacy-ecc-v1.md`](PROFILE-legacy-ecc-v1.md) | `legacy-ecc-v1` | `decided` | Transitional verification of classical algorithms (`p384`, `rsa-pss-3072`, `ssh-ed25519`, `ed25519`, `p256`; zero `bip340`) strictly under `crypto.min_suite = "transitional"` |
| [`PROFILE-network-gateway-v1.md`](PROFILE-network-gateway-v1.md) | `network-gateway-v1` | `decided` | Managed egress network gateway (`network-gateway/1`), phase-split authenticated CONNECT relay, `curator-catalog/2` narrow gateway-slot DI, local loopback models (`llama.cpp`/`strata`/`mlx-lm`/`vllm`/`ollama`), and `curator-route-witness/2` |
| [`PROFILE-model-fetcher-v1.md`](PROFILE-model-fetcher-v1.md) | `model-fetcher-v1` | `decided` | Zero-trust local model weight acquisition (`model-fetcher/1`: `https`, `huggingface`, `local_file`, opt-in hardened `bittorrent` forbidden under `sensitive_egress`), `curator-model-bundle-sha256/2` CAS store, and 5-root GC protection |
