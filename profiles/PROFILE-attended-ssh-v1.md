# PROFILE-attended-ssh-v1: Interactive Attended Hardware-Key (FIDO2/CTAP2) & Passphrase Git-over-SSH

- **Version:** `2.0.0-draft.10`
- **Status:** `decided`
- **Module ID:** `attended-ssh-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies interactive attended Git-over-SSH transport for operators using hardware security keys — targeting **YubiKey PQC ML-DSA / `sk-ssh-mldsa44-ed25519`** once promoted (with `sk-ecdsa-sha2-nistp256@openssh.com` / `fido2-es256` strictly as a temporary fallback for legacy hardware keys, and `sk-ssh-ed25519@openssh.com` strictly non-target legacy) — or passphrase-protected PQC SSH keys (`ssh-mldsa44-ed25519`), while preserving `SPEC-02` `CR-MNFT-009` non-interactive isolation by default.

- `PR-ASSH-001` (`decided`) **Off by Default & Module Gate:** Attended SSH MUST be OFF by default. If `attended-ssh-v1` is disabled, requesting attended SSH transport MUST refuse `MODULE_UNSUPPORTED`. Attended SSH is strictly an interactive transport capability (`capabilities.json`: `attended_fido_ssh`) and NEVER affects offline signature verification policy (`crypto.min_suite`).
- **Explicit Non-Goals:** NEVER runs in headless, CI, cron, or agent-invoked launches; NEVER relaxes `BatchMode=yes` in unattended paths; NEVER loads arbitrary `~/.ssh/config` directives (`ProxyCommand`, `LocalCommand`, `Match exec`).

---

## 2. Honest Threat Model

- **Deadlocked Agent Runs & Terminal Corruption:** Spawning `ssh` with `BatchMode=no` in an agent or piped session hangs waiting on `/dev/tty` or corrupts host `termios` echo/raw state when interrupted during a FIDO2 PIN/touch prompt.
- **Shadowed OpenSSH Clients & macOS Security-Key Gaps:** macOS system OpenSSH lacks built-in `sk-libfido2` support on several releases and ships experimental PQ encodings below `10.6`. Attended SSH therefore requires a **qualified fixed-root OpenSSH client (`>= 10.6`)** verified to possess a built-in FIDO provider (`QUALIFICATION_REQUIRED`, `reason: "attended_ssh_client_unqualified"` otherwise).

---

## 3. Canonical Data Model & Schema References

- **Policy Knob:** Controlled exclusively by protected System/Machine Policy (`transport.attended_ssh`, boolean, default `false`, `false_wins`; cannot be enabled by a skill manifest, `Skillfile.json`, or package overlay — `POLICY_WIDENING_FORBIDDEN`).
- **Qualification & Toolchain Floor:** Signed `curator-qualification-record/2` (`subject_kind: "ssh_client"`, `ssh_fido`) and OpenSSH `>= 10.6` pinned in [`registry/toolchain-floors.json`](../registry/toolchain-floors.json).

---

## 4. Deterministic Attended Transport Rules

- `PR-ASSH-002` (`decided`) **Strict Interactive Controlling-TTY Precondition:** Before spawning attended `ssh`, Core MUST verify ALL of:
  1. The invocation is interactive per `SPEC-07` `CR-CLI-003` (`stdin`/`stdout`/`stderr` are all TTYs, `--non-interactive` is NOT set, and no closed CI env marker is set);
  2. A controlling terminal (`/dev/tty` on Unix, console handle on Windows) is openable;
  3. Protected policy (`transport.attended_ssh == true`) explicitly admits attended SSH for the target host/alias.
  Failure of (1) or (2) MUST refuse `INTERACTION_REQUIRED` (`reason: "attended_fido_touch_required"`) or `QUALIFICATION_REQUIRED` (`reason: "attended_ssh_client_unqualified"`) BEFORE spawning `git`/`ssh`.
- `PR-ASSH-003` (`decided`) **Qualified OpenSSH >= 10.6 & Built-In FIDO Provider (Fail-Closed Preconditions):** `attended-ssh-v1` requires transitive module `harness-qualification-v1` (`registry/modules.json`). Core resolves `ssh` strictly from qualified fixed roots (NEVER ambient `PATH`), enforces fail-closed preconditions (`tty_available == false`, `builtin_fido_provider == false`, and omitted/malformed `openssh_version` all refuse `QUALIFICATION_REQUIRED`), validates `openssh_version` against the unified OpenSSH version grammar `^(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})(?:\.(0|[1-9][0-9]{0,9})|p(0|[1-9][0-9]{0,9}))?$` (max 32 ASCII chars, no leading zeros, every numeric component an unsigned 32-bit integer `0 <= n <= 4294967295` / `u32::MAX`; accepting `"10.6"`, portable `"10.6p1"` / `"10.6p2"`, and optional 3-part `"10.6.0"`, and rejecting `< 10.6` or any component `> 4294967295` per `registry/toolchain-floors.json#openssh`), verifies built-in FIDO provider presence, and in `hardened` posture requires a matching signed `curator-qualification-record/2` (`subject_kind: "ssh_client"`) (`QUALIFICATION_REQUIRED`, `reason: "attended_ssh_client_unqualified"` or `"openssh_version_below_floor"`).
- `PR-ASSH-004` (`decided`) **Hardened SSH Options & Dial-Time IP Pinning Still Enforced (`CRIT-05`, `H6`, `CT-H5`):** Attended mode relaxes ONLY `BatchMode=no` and permits the explicitly configured `IdentityFile` (validated as a non-empty Unicode 15.1.0 NFC string forbidding leading `-`/`=`, `\`, `%`, `~`, `;`, `|`, `` ` ``, `$`, `(`, `)`, `?`, `#`, `"`, `'`, `&`, `<`, `>`, `${`, whitespace including `\n`/`\r`/`\t`, C0/C1/DEL control chars, `Default_Ignorable`/`Cf`/`U+2028..U+2029`, and unassigned code points per `SPEC-02` `CR-MNFT-009`), while keeping EVERY `SPEC-02` `CR-MNFT-009` hardening option enforced via a Core-owned `-F <file>`: `IdentitiesOnly=yes`, `IdentityAgent=none`, `StrictHostKeyChecking=yes`, `UpdateHostKeys=no`, `GlobalKnownHostsFile=/dev/null`, `UserKnownHostsFile=<configured_known_hosts>`, `ProxyCommand=none`, `ProxyJump=none`, `PermitLocalCommand=no`, `LocalCommand=none`, `ControlMaster=no`, `ControlPath=none`, `CanonicalizeHostname=no`, `KnownHostsCommand=none`, `ClearAllForwardings=yes`, `ForwardAgent=no`, `RequestTTY=no`, `Tunnel=no`, `RemoteCommand=none`, `PKCS11Provider=none`, `VerifyHostKeyDNS=no`, `HostbasedAuthentication=no`, `GSSAPIAuthentication=no` (and `SecurityKeyProvider=none` when not using the built-in FIDO provider), PLUS mandatory dial-time IP pinning (`-o HostName=<pinned_ip> -o HostKeyAlias=<canonical_host_or_bracketed_port> -o CheckHostIP=no` after resolving and validating DNS against `SPEC-02 §4.3.3`, where `<canonical_host_or_bracketed_port>` is `<canonical_host>` on port 22 and `[<canonical_host>]:<port>` on non-22 ports!). Core MUST explicitly **unset `GIT_SSH_COMMAND` and `GIT_SSH`** in the child environment before passing command-scoped `GIT_CONFIG_COUNT` / `git -c ssh.variant=ssh -c core.sshCommand=...` (because Git prioritizes `GIT_SSH_COMMAND` over `core.sshCommand`!).
- `PR-ASSH-005` (`decided`) **Local Touch Notice, Banner Sanitization & Signal-Safe Terminal Restore:**
  1. Core emits an explicit local stderr notice naming the target host and key before waiting for hardware touch and proxies/sanitizes remote SSH output so unescaped remote banners or terminal escape sequences NEVER reach the operator's TTY directly (`SPEC-07 CR-CLI-004`).
  2. Core saves `termios` (`stty`) state before spawn and guarantees deterministic restoration on normal exit, timeout (`timeouts.overall_ms`), `SIGINT`, `SIGTERM`, `SIGHUP`, and `SIGTSTP`/`SIGCONT` job-control transitions.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `attended-ssh-v1` disabled.
2. `POLICY_WIDENING_FORBIDDEN` — attended SSH requested when `transport.attended_ssh == false` or requested from untrusted manifest.
3. `SCOPE_SOURCE_INVALID` — invalid endpoint, leading-dash component, or expandable `%`/`${`/`~` in SSH path options.
4. `INTERACTION_REQUIRED` — headless/piped/CI invocation cannot perform attended FIDO touch.
5. `QUALIFICATION_REQUIRED` — OpenSSH lacks built-in FIDO provider, controlling TTY unavailable, `openssh_version` omitted/malformed/`> u32::MAX`/`< 10.6`, or client unqualified in `hardened`.
6. `TRANSPORT_ENDPOINT_DENIED` / `TRANSPORT_TIMEOUT` / `TRANSPORT_UNAVAILABLE`.

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-store` and `core-launch`.
- **Vectors:** `attended-ssh-refuse-headless-invocation`, `attended-ssh-refuse-missing-fido-provider`, `attended-ssh-refuse-unqualified-variant-in-hardened`, and `attended-ssh-admit-qualified-interactive-tty` in `vectors/security-conformance.json`.
