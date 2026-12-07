# PROFILE-session-host-v1: Persistent PTY Session Hosting, OSC Framing & Watchdog Primitives

- **Version:** `2.0.0-draft.5`
- **Status:** `decided`
- **Module ID:** `session-host-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies persistent PTY session hosting (`tmux`, `herdr-core`, `Rex`) behind the `session-host/1` provider role (`SPEC-05` `CR-PROV-008`), including front-door idempotency, `deliver/1`, `events/1`, `turn-observation/1`, `OSC 7501` Program Status framing, `OSC 7577` MAC-authenticated session resume, and closed Class A prompt-watchdog primitives.

- `PR-SESS-001` (`decided`) **Fail-Closed Module & Zero Silent Fallback:** If `session-host-v1` is disabled, requesting a hosted launch MUST refuse `MODULE_UNSUPPORTED`. When a configured host daemon is unreachable or a session ID is absent, Core MUST refuse `SESSION_UNAVAILABLE` and MUST NEVER silently fall back to direct unhosted execution.
- **Explicit Non-Goals:** `session-host/1` NEVER resolves skills, NEVER selects generations, NEVER mints credentials, NEVER invents A2A peer identity, and NEVER reorders or synthesizes `LaunchSpec.provider_argv + passthrough_argv`.

---

## 2. Honest Threat Model

- **Split-Brain & Stale Controller Commands:** Without monotonic `fencing_token` checks, a stale orchestrator can inject turns into a restarted incarnation or double-spawn a session after a network/socket drop.
- **Terminal Escape Injection & Forged Readiness:** Untrusted PTY output from an agent process can emit fake ANSI/OSC escape sequences claiming turn completion or spoofing terminal prompts. Therefore:
  - Raw PTY byte hosts MUST NOT claim `turn_completed` (`SPEC-07` `CR-CLI-002`); only hosts advertising frozen `turn-observation/1` (backed by harness hook/structured event stream or authenticated side-channel) may emit `turn_completed`.
  - `OSC 7501` frames are capped at `4096` bytes with strict Base64 + UTF-8 validation and treated as untrusted telemetry unless authenticated.
  - `OSC 7577` resume handshakes MUST carry a constant-time verified HMAC/MAC bound to the session key and incarnation nonce.
- **Bounded IPC & Unambiguous Child Exit (`H1`/`H2`):** `session-host/1 spawn` envelopes (embedding `curator-launch-spec/2`) are capped at `4 MiB`, while all other `session-host/1` control/event frames and `fd-4` refusal records are strictly capped at `65536` bytes (`64 KiB`); host-side refusal diagnostics travel on the dedicated `fd-4` control channel so child exit codes never collide with Curator refusals.

---

## 3. Canonical Data Model & Schema References

- **Host Operations:** `curator-session-operation/2` in [`schemas/curator-session.schema.json`](../schemas/curator-session.schema.json) (`#/$defs/SessionOperation`).
- **Liveness:** `curator-session-liveness/2` in [`schemas/curator-session.schema.json`](../schemas/curator-session.schema.json) (`#/$defs/SessionLiveness`), carrying OS `KernelProcessIdentity` (`boot_id`, `pid`, `start_time`, `uid`, and required `pid_namespace_id` on Linux), optional `native_session_id_observed`, and `frozen_capabilities[]`.
- **Launch Plan:** `curator-launch-spec/2` in [`schemas/curator-launch-spec.schema.json`](../schemas/curator-launch-spec.schema.json) (including `turn_input_channel` and `exclusive_claims[]`).

---

## 4. Deterministic Protocol, OSC Framing & Crash-Point Matrix

- `PR-SESS-002` (`decided`) **Durable Operation WAL, Idempotency & `fencing_token`:**
  1. Every mutating `session-host/1` operation (`spawn`, `deliver`, `send`, `keys`, `stop`, `reconcile`) MUST carry a caller-generated `operation_id` (`32..64` hex chars), `session_id`, `launch_id`, the active `fencing_token`, and a JCS-canonical payload (`<= 4 MiB` for `spawn`, `<= 65536` bytes for all other ops; overflow refuses `WIRE_SIZE`). The host MUST durably flush the `curator-session-operation/2` record and outcome to its private WAL BEFORE returning the response ACK so crash-replays return identical bytes.
  2. Replaying an identical `(operation_id, jcs_digest)` within the retention window returns the recorded result idempotently. Replaying the same `operation_id` with a different JCS digest MUST refuse `SESSION_OPERATION_CONFLICT` (`reason: "operation_id_digest_mismatch"`). Replaying an expired or tombstoned `operation_id` MUST refuse `SESSION_OPERATION_CONFLICT` (`reason: "operation_tombstoned_or_expired"`).
  3. **Monotonic Incarnation Epochs, Capability-First Auth & Read/Control Token Separation (`H-09`):** `fencing_token` is a Core-minted strictly monotonic epoch (`PositiveUint53`) per lease subject persisted in `curator-home-lease/2` before `spawn`; it is NOT a secret. New incarnations minted at `spawn` MUST strictly increase `new_fencing_token > last_fencing_token`. At `spawn`, `session-host/1` returns TWO distinct 256-bit ephemeral capability tokens over the peer-credential-authenticated IPC channel (`SessionHostSpawnResponse`): **`read_capability_token`** (authorizing strictly read-only observation operations `status`, `attach --read-only`, `events`, `read-tail`) and **`control_capability_token`** (authorizing mutating control operations `deliver`, `send`, `keys`, `stop`, `reconcile`). Hosts MUST authenticate the required capability token in constant time **FIRST — BEFORE checking `fencing_token` or session existence** (closing `fencing_token` and session-existence oracles; mismatch or read-token presented to a control op refuses **`SESSION_OPERATION_CONFLICT`**, `reason: "capability_token_invalid"`). Every mutating control operation (`deliver`, `send`, `keys`, `stop`, `reconcile`) MUST then verify exact equality against the active incarnation's token (`observed_fencing_token == active_incarnation_fencing_token`) — both stale (`<`) AND forged future (`>`) tokens MUST refuse **`LEASE_CONFLICT`** (`reason: "fencing_token_stale"`, exit `4`, `recovery_class: "none"`).
- `PR-SESS-003` (`decided`) **Exact `argv` Execution & `fd-4` `uint32_be` Refusal Channel:** The host MUST exec `LaunchSpec.provider_argv + LaunchSpec.passthrough_argv` verbatim in exact element order (`PROVIDER_PROTOCOL_ERROR` on any reorder or flag synthesis). Pre-exec host refusals MUST be written to `fd-4` as `uint32_be(N) || utf8_json_bytes` (`1 <= N <= 65536`) before exiting; absent an `fd-4` record or CLI envelope, child exit code `N` (or `128 + sig`) propagates verbatim (`SPEC-07` `CR-CLI-005`).
- `PR-SESS-004` (`decided`) **`deliver/1`, `keys/1`, `events/1`, `turn-observation/1` & Private `tmux` Isolation (`B-09`, `B-10`, `W-13`, `H-04`, `H-20`):**
  1. `deliver/1` delivers typed turn payloads carrying `mode ∈ {"next_turn","steer","interrupt"}`, `turn_id` (required caller-assigned turn identifier), optional `correlation_id`, `control_capability_token`, and `text` (`maxLength: 60000`, keeping envelopes strictly `<= 65536` bytes!) `| payload_file_ref` (`oneOf`, matching `schemas/curator-provider-ops.schema.json`) over the channel negotiated in `LaunchSpec.turn_input_channel` (`stdin_framed`, `ipc_socket`, `pty_bracketed`, or `file_fd` with `fd >= 5`) — NEVER in process `argv`. Likewise, `read-tail` caps `max_bytes <= 48000` (`tail_b64.maxLength <= 64000`) and `send` caps `bytes_b64.maxLength <= 60000` so every non-`spawn` frame stays strictly within `65536` bytes! For bodies exceeding inline `text` limits (`W-13`), the `<= 64 KiB` control envelope carries `payload_file_ref: {path, file_id, content_sha256, byte_size}` (`byte_size <= 1048576` = 1 MiB) referencing a Core-staged `0600` file verified by `KernelFileID` + `content_sha256`. On `pty_bracketed` (**honest best-effort interactive framing — FORBIDDEN for ALL autonomous non-operator `owner != "operator"` sessions in `hardened` posture**, including BOTH `station:<id>` AND `<reverse-dns>:<id>`, which MUST use `stdin_framed`, `ipc_socket`, or `file_fd`, refusing `POLICY_WIDENING_FORBIDDEN` / `SESSION_CAPABILITY_MISSING`!): (a) payloads — **including bytes read from `payload_file_ref`!** — MUST NOT contain ANY C0 control byte `< 0x20` other than `\n` (`0x0A`) and `\t` (`0x09`), MUST NOT contain `DEL` (`0x7F`), and MUST NOT contain ANY C1 control character `U+0080..U+009F` (including `ESC` `0x1B`, `CR` `0x0D`, and 8-bit CSI `U+009B`, preventing bracketed-paste breakout `ESC[201~` or `0x9B 201~`; refuses `PROVIDER_PROTOCOL_ERROR`, `reason: "pty_escape_sequence_forbidden"`), AND (b) delivery is permitted **ONLY** when the host unconditionally advertises frozen `turn-observation/1` (failing closed with `SESSION_CAPABILITY_MISSING` whenever `frozen_capabilities` omits `"turn-observation/1"` or is absent!) AND `turn_observation_state` is explicitly present AND equal to `"awaiting_user_input"` (if `turn_observation_state` is omitted/absent or any other state, fail closed with `STATE_CONTENTION`, `reason: "session_not_awaiting_input"`, so an Enter keystroke NEVER confirms an open interactive permission modal!).
  2. Raw `send`/`keys` control requires separate human-only capability **`keys/1`** (never granted to autonomous `owner != "operator"` callers) in addition to `(session_id, launch_id, fencing_token, control_capability_token)`.
  3. `events/1` emits bounded NDJSON lifecycle events matching `registry/capabilities.json`: `incarnation_started`, `native_session_id_observed`, `turn_started`, `turn_completed`, `incarnation_ended`, and `gap_resync`.
  4. Any `tmux_attach` host MUST spawn a **per-launch private tmux server with empty config** (**`tmux -f /dev/null -L <curator-private-socket>`**) and `update-environment ""`, launch the child via an `env_clear()` shim, and return `effective_env_digest` in the `spawn` response (preventing ambient `~/.tmux.conf` code execution and `SSH_AUTH_SOCK` leakage from attaching clients, `H-04`).
  5. Any operation requiring a capability (`deliver/1`, `keys/1`, `events/1`, `turn-observation/1`, `process-observation/1`, `gui_host`) absent from `frozen_capabilities[]` MUST refuse `SESSION_CAPABILITY_MISSING`.
- `PR-SESS-005` (`decided`) **Strict `OSC 7501` & `OSC 7577` Wire Grammar & Anti-Echo Framing (`CRIT-07`, `H-10`, `H-20`):**
  1. **`OSC 7501` (Program Status):** Exact wire grammar `ESC ] 7501 ; <canonical_b64> ST` (`ESC = 0x1B`, `ST = ESC \` or `BEL 0x07`, strictly end-anchored with zero trailing newline or garbage), total length `<= 4096` bytes (streaming parsers MUST abort/drop immediately upon reading byte `4097` before `ST` without buffering unbounded data!), canonical RFC 4648 Base64 (no whitespace, valid padding, zero trailing non-canonical bits) decoding to valid UTF-8 JSON object passing strict `SPEC-01` Steps 1–4 parsing (no duplicate keys, no floats/`NaN`/`Infinity`, no lone surrogates, no non-ASCII keys, depth `<= 64`, no control chars). Violations refuse/drop with `OSC_FRAME_INVALID` (`frame_exceeds_4096_bytes`, `invalid_osc_grammar`, or `invalid_base64_or_utf8`).
  2. **`OSC 7577` (Anti-Echo Authenticated Framing):** Exact wire grammar `ESC ] 7577 ; <seq_uint64_dec> ; <canonical_b64> ; <hex64_mac> ST` (strictly end-anchored with zero trailing bytes), total length `<= 4096` bytes (with the same immediate streaming abort at byte `4097`). The host MUST verify: (a) `seq >= 1` and strictly monotonic `seq > last_accepted_seq` where `last_accepted_seq` defaults to `0` and is durably persisted in the host WAL across daemon restarts (`OSC_FRAME_INVALID`, `reason: "sequence_replay_detected"` on replay, zero, or regression), and (b) exact 32-byte (64 lowercase hex) HMAC key and constant-time `HMAC-SHA256(key, b"curator-osc-7577/2\x00" || u32be(len(sid)) || sid || u32be(len(nonce)) || nonce || u64be(seq) || payload_utf8)` matching `<hex64_mac>` (`OSC_FRAME_INVALID`, `reason: "mac_authentication_failed"`). The HMAC key is provisioned strictly via inherited FD/pipe on the trusted host/terminal boundary and MUST NEVER be exported into untrusted agent child environments (`registry/env-allowlist.json` bans `OSC7577_TOKEN`). Honest limit (`H-10`): under a shared OS UID, `OSC 7577` and hook-based `turn-observation/1` provide anti-echo / integrity framing against accidental terminal output — NEVER a cryptographic security boundary against a compromised agent, and MUST NOT gate security-critical approvals.
- `PR-SESS-006` (`decided`) **Closed Class A Watchdog Allowlist (Startup-Phase Gated):** Automated PTY prompt watchdogs are restricted to a closed, signed, per-build-qualified Class A allowlist (`curator-qualification-record/2#class_a_watchdog_rules[]`) gated strictly on `phase == "pre_first_turn_startup"` (NEVER active once agent turns begin!). Unrecognized prompts, permission-escalation prompts, credential prompts, or workspace-trust prompts MUST NEVER be auto-answered; the watchdog escalates with `INTERACTION_REQUIRED`.

| Crash Point | Recovery Rule |
| --- | --- |
| `SH-1` (before `spawn` ACK) | Core lease remains `start_requested`; next launch refuses `LEASE_RECONCILE_REQUIRED` until `reconcile` queries `operation_id` + kernel identity. |
| `SH-2` (during `stop`) | If kernel liveness returns `unknown`, refuse `SESSION_LIVENESS_UNKNOWN` (exit `6`) and retain lease until exit is observed. |
| `SH-3` (post-`deliver` drop) | Caller retries with identical `operation_id`; host replays WAL-persisted receipt or returns `OUTCOME_UNKNOWN` (exit `6`) if child delivery is unobservable. |

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `session-host-v1` disabled.
2. `WIRE_SIZE` / `WIRE_JSON` / `WIRE_MEMBER` — payload > `65536` bytes (`4 MiB` for `spawn`, `1 MiB` for `payload_file_ref`) or malformed envelope.
3. `SESSION_OPERATION_CONFLICT` (`capability_token_invalid`) — missing or invalid `read_capability_token` / `control_capability_token` (authenticated FIRST before session-existence or `fencing_token` checks!).
4. `SESSION_UNAVAILABLE` — host daemon unreachable, session ID not found, or incarnation not running.
5. `LEASE_CONFLICT` — stale or mismatched `fencing_token` (`fencing_token_stale`, exit `4`).
6. `SESSION_CAPABILITY_MISSING` — required capability absent from `frozen_capabilities[]`.
7. `SESSION_OPERATION_CONFLICT` — conflicting digest or expired/tombstoned `operation_id`.
8. `OSC_FRAME_INVALID` — malformed `OSC 7501`/`OSC 7577` grammar, replay `seq`, or failed HMAC.
9. `PROVIDER_PROTOCOL_ERROR` / `SESSION_LIVENESS_UNKNOWN` / `OUTCOME_UNKNOWN`.

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-launch`.
- **Vectors:** `session-host-*` cases in `vectors/providers-and-envelopes.json`, plus `osc-7501-refuse-over-4096-bytes`, `osc-7501-refuse-invalid-base64`, `osc-7577-refuse-bad-mac`, and `osc-7577-admit-valid-mac` in `vectors/security-conformance.json`.
