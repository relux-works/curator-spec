# PROFILE-attended-ssh-v1: Interactive Attended Hardware-Key (FIDO2/CTAP2) & Passphrase Git-over-SSH

- **Status:** `decided`
- **Module ID:** `attended-ssh-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies interactive attended Git-over-SSH transport for operators using hardware security keys (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`, and future `sk-ssh-mldsa44-ed25519` once promoted) or passphrase-protected SSH keys, while preserving `SPEC-02` `CR-MNFT-009` non-interactive isolation by default.

- `PR-ASSH-001` (`decided`) **Off by Default & Module Gate:** Attended SSH MUST be OFF by default. If `attended-ssh-v1` is disabled, requesting attended SSH transport MUST refuse `MODULE_UNSUPPORTED`. Attended SSH is strictly an interactive transport capability (`capabilities.json`: `attended_fido_ssh`) and NEVER affects offline signature verification policy (`crypto.min_suite`).
- **Explicit Non-Goals:** NEVER runs in headless, CI, cron, or agent-invoked launches; NEVER relaxes `BatchMode=yes` in unattended paths; NEVER loads arbitrary `~/.ssh/config` directives (`ProxyCommand`, `LocalCommand`, `Match exec`).

---

## 2. Honest Threat Model

- **Deadlocked Agent Runs & Terminal Corruption:** Spawning `ssh` with `BatchMode=no` in an agent or piped session hangs waiting on `/dev/tty` or corrupts host `termios` echo/raw state when interrupted during a FIDO2 PIN/touch prompt.
- **Shadowed OpenSSH Clients & macOS Security-Key Gaps:** macOS system OpenSSH lacks built-in `sk-libfido2` support on several releases and ships experimental PQ encodings below `10.6`. Attended SSH therefore requires a **qualified fixed-root OpenSSH client (`>= 10.6`)** verified to possess a built-in FIDO provider (`ATTENDED_SSH_UNQUALIFIED` otherwise).

---

## 3. Canonical Data Model & Schema References

- **Policy Knob:** Controlled exclusively by protected System/Machine Policy (`transport.attended_ssh`, default `disabled`; cannot be enabled by a skill manifest, `Skillfile.json`, or package overlay — `POLICY_WIDENING_FORBIDDEN`).
- **Toolchain Floor:** OpenSSH `>= 10.6` pinned in [`registry/toolchain-floors.json`](../registry/toolchain-floors.json).

---

## 4. Deterministic Attended Transport Rules

- `PR-ASSH-002` (`decided`) **Strict Interactive Controlling-TTY Precondition:** Before spawning attended `ssh`, Core MUST verify ALL of:
  1. The invocation is interactive per `SPEC-07` `CR-CLI-003` (`stdin`/`stdout`/`stderr` are all TTYs, `--non-interactive` is NOT set, and no closed CI env marker is set);
  2. A controlling terminal (`/dev/tty` on Unix, console handle on Windows) is openable;
  3. Protected policy explicitly admits attended SSH for the target host/alias.
  Failure of (1) or (2) MUST refuse `INTERACTION_REQUIRED` (`reason: "attended_fido_touch_required"`) or `ATTENDED_SSH_UNQUALIFIED` (`reason: "terminal_unavailable"`) BEFORE spawning `git`/`ssh`.
- `PR-ASSH-003` (`decided`) **Qualified OpenSSH >= 10.6 & Built-In FIDO Provider:** Core resolves `ssh` strictly from qualified fixed roots (NEVER ambient `PATH`), verifies OpenSSH `>= 10.6` (`toolchain-floors.json`), verifies built-in FIDO provider presence, and in `hardened` posture requires a matching per-variant qualification record (`ATTENDED_SSH_UNQUALIFIED`, `reason: "client_lacks_fido_provider"` or `"variant_unqualified_in_hardened"`).
- `PR-ASSH-004` (`decided`) **Hardened SSH Options Still Enforced:** Attended mode relaxes ONLY `BatchMode=no` and permits the explicitly configured `IdentityFile` (strictly rejecting `%`, `${`, and `~` tokens per `SPEC-02` `CR-MNFT-009`) plus `IdentitiesOnly=yes`, `StrictHostKeyChecking=yes`, `-F /dev/null`, `ClearAllForwardings=yes`, `ForwardAgent=no`, and command-scoped `git -c core.sshCommand=...`.
- `PR-ASSH-005` (`decided`) **Local Touch Notice & Terminal Mode Save/Restore:**
  1. Core emits an explicit local stderr notice naming the target host and key before waiting for hardware touch (never displaying unescaped remote banners).
  2. Core saves `termios` (`stty`) state before spawn and guarantees deterministic restoration on normal exit, timeout (`timeouts.overall_ms`), or `SIGINT`/`SIGTERM` signal termination.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `attended-ssh-v1` disabled.
2. `POLICY_WIDENING_FORBIDDEN` — attended SSH requested when disallowed by System Policy or requested from untrusted manifest.
3. `SCOPE_SOURCE_INVALID` — invalid endpoint or expandable `%`/`${`/`~` in `IdentityFile` path.
4. `INTERACTION_REQUIRED` — headless/piped/CI invocation cannot perform attended FIDO touch.
5. `ATTENDED_SSH_UNQUALIFIED` — OpenSSH lacks built-in FIDO provider, controlling TTY unavailable, or variant unqualified in `hardened`.
6. `TRANSPORT_ENDPOINT_DENIED` / `TRANSPORT_TIMEOUT_OVERALL` / `TRANSPORT_UNAVAILABLE`.

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-manager`.
- **Vectors:** `attended-ssh-refuse-headless-invocation`, `attended-ssh-refuse-missing-fido-provider`, `attended-ssh-refuse-unqualified-variant-in-hardened`, and `attended-ssh-admit-qualified-interactive-tty` in `vectors/security-conformance.json`.
