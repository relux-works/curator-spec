# PROFILE-session-host-v1: Persistent PTY Session Hosting, OSC Framing & Watchdog Primitives

- **Status:** `decided`
- **Module ID:** `session-host-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies persistent PTY session hosting (`tmux`, `herdr-core`, `Rex`) behind the `session-host/1` provider role (`SPEC-05` `CR-PROV-008`), including front-door idempotency, `deliver/1`, `events/1`, `turn-observation/1`, `OSC 7501` Program Status framing, `OSC 7577` MAC-authenticated session resume, and closed Class A prompt-watchdog primitives.

- `PR-SESS-001` (`decided`) **Fail-Closed Module & Zero Silent Fallback:** If `session-host-v1` is disabled, requesting a hosted launch MUST refuse `MODULE_UNSUPPORTED`. When a configured host daemon is unreachable or a session ID is absent, Core MUST refuse `SESSION_UNAVAILABLE` and MUST NEVER silently fall back to direct unhosted execution.
- **Explicit Non-Goals:** `session-host/1` NEVER resolves skills, NEVER selects generations, NEVER mints credentials, NEVER invents A2A peer identity, and NEVER reorders or synthesizes `LaunchSpec.argv`.

---

## 2. Honest Threat Model

- **Split-Brain & Stale Controller Commands:** Without monotonic `fencing_token` checks, a stale orchestrator can inject turns into a restarted incarnation or double-spawn a session after a network/socket drop.
- **Terminal Escape Injection & Forged Readiness:** Untrusted PTY output from an agent process can emit fake ANSI/OSC escape sequences claiming turn completion or spoofing terminal prompts. Therefore:
  - Raw PTY byte hosts MUST NOT claim `turn_completed` (`SPEC-07` `CR-CLI-002`); only hosts advertising frozen `turn-observation/1` (backed by harness hook/structured event stream or authenticated side-channel) may emit `turn_completed`.
  - `OSC 7501` frames are capped at `4096` bytes with strict Base64 + UTF-8 validation and treated as untrusted telemetry unless authenticated.
  - `OSC 7577` resume handshakes MUST carry a constant-time verified HMAC/MAC bound to the session key and incarnation nonce.
- **Bounded IPC & Unambiguous Child Exit (`H1`/`H2`):** All `session-host/1` request/response payloads are strictly capped at `65536` bytes (`64 KiB`); host-side refusal diagnostics travel on the dedicated `fd-4` control channel so child exit codes never collide with Curator refusals.

---

## 3. Canonical Data Model & Schema References

- **Host Operations:** `curator-session-operation/2` in [`schemas/curator-session.schema.json`](../schemas/curator-session.schema.json) (`#/$defs/SessionOperation`).
- **Liveness:** `curator-session-liveness/2` in [`schemas/curator-session.schema.json`](../schemas/curator-session.schema.json) (`#/$defs/SessionLiveness`), carrying OS `KernelProcessIdentity` (`boot_id`, `pid`, `start_time`, `uid`), optional `native_session_id_observed`, and `frozen_capabilities[]`.
- **Launch Plan:** `curator-launch-spec/2` in [`schemas/curator-launch-spec.schema.json`](../schemas/curator-launch-spec.schema.json) (including `turn_input_channel` and `exclusive_claims[]`).

---

## 4. Deterministic Protocol, OSC Framing & Crash-Point Matrix

- `PR-SESS-002` (`decided`) **Idempotency, Tombstone Fencing & `fencing_token`:**
  1. Every mutating `session-host/1` operation (`spawn`, `deliver`, `stop`, `reconcile`) MUST carry a caller-generated `operation_id` (`32..64` hex chars), the active `fencing_token`, and a JCS-canonical payload (`<= 65536` bytes; overflow refuses `WIRE_SIZE`).
  2. Replaying an identical `(operation_id, jcs_digest)` within the retention window returns the recorded result idempotently. Replaying the same `operation_id` with a different JCS digest MUST refuse `SESSION_OPERATION_CONFLICT`. Replaying an expired or tombstoned `operation_id` MUST refuse `SESSION_OPERATION_EXPIRED`.
  3. Any `deliver` or `stop` carrying a `fencing_token` different from the incarnation's bound token MUST refuse `SESSION_INCARNATION_UNAVAILABLE` (`reason: "fenced"`).
- `PR-SESS-003` (`decided`) **Exact `argv` Execution & `fd-4` Refusal Channel:** The host MUST exec `LaunchSpec.argv` verbatim in exact element order (`PROVIDER_PROTOCOL_ERROR` on any reorder or flag synthesis). Pre-exec host refusals MUST be written to `fd-4` before exiting; absent an `fd-4` record or CLI envelope, child exit code `N` (or `128 + sig`) propagates verbatim (`SPEC-07` `CR-CLI-005`).
- `PR-SESS-004` (`decided`) **`deliver/1`, `events/1` & `turn-observation/1`:**
  1. `deliver/1` delivers typed turn payloads over the channel negotiated in `LaunchSpec.turn_input_channel` (`stdin_framed`, `ipc_socket`, `pty_bracketed`, or `file_fd`) — NEVER in process `argv`.
  2. `events/1` emits bounded NDJSON lifecycle events (`incarnation_started`, `native_session_id_observed`, `turn_started`, `turn_completed`, `incarnation_exited`).
  3. Any operation requiring a capability (`deliver/1`, `events/1`, `turn-observation/1`, `process-observation/1`) absent from `frozen_capabilities[]` MUST refuse `SESSION_CAPABILITY_MISSING`.
- `PR-SESS-005` (`decided`) **Strict `OSC 7501` & `OSC 7577` Framing:**
  1. `OSC 7501` (Program Status) frames MUST NOT exceed `4096` bytes total, MUST use canonical RFC 4648 Base64 (no whitespace, valid padding) decoding to valid UTF-8 JSON without control chars (`WIRE_STRING`). Any violation MUST refuse/drop with `OSC_FRAME_INVALID` (`frame_exceeds_4096_bytes` or `invalid_base64_or_utf8`).
  2. `OSC 7577` (Authenticated Resume) frames MUST additionally carry a valid HMAC-SHA256 tag over `(session_id || incarnation_nonce || payload)` verified in constant time; verification failure MUST refuse `OSC_FRAME_INVALID` (`reason: "mac_authentication_failed"`).
- `PR-SESS-006` (`decided`) **Closed Class A Watchdog Allowlist:** Automated PTY prompt watchdogs (used strictly for known non-security startup prompts when explicitly qualified) are restricted to a closed, per-build-qualified Class A allowlist. Unrecognized prompts, permission-escalation prompts, credential prompts, or workspace-trust prompts MUST NEVER be auto-answered; the watchdog escalates with `INTERACTION_REQUIRED`.

| Crash Point | Recovery Rule |
| --- | --- |
| `SH-1` (before `spawn` ACK) | Core lease remains `start_requested`; next launch refuses `LEASE_RECONCILE_REQUIRED` until `reconcile` queries `operation_id` + kernel identity. |
| `SH-2` (during `stop`) | If kernel liveness returns `unknown`, refuse `SESSION_LIVENESS_UNKNOWN` (exit `6`) and retain lease until exit is observed. |
| `SH-3` (post-`deliver` drop) | Caller retries with identical `operation_id`; host replays recorded receipt or returns `OUTCOME_UNKNOWN` (exit `6`) if child delivery is unobservable. |

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `session-host-v1` disabled.
2. `WIRE_SIZE` / `WIRE_JSON` / `WIRE_MEMBER` — payload > `65536` bytes or malformed envelope.
3. `SESSION_UNAVAILABLE` — host daemon unreachable or session ID not found.
4. `SESSION_INCARNATION_UNAVAILABLE` — incarnation not running or stale `fencing_token`.
5. `SESSION_CAPABILITY_MISSING` — required capability absent from `frozen_capabilities[]`.
6. `SESSION_OPERATION_EXPIRED` / `SESSION_OPERATION_CONFLICT` — tombstoned or conflicting `operation_id`.
7. `OSC_FRAME_INVALID` — malformed `OSC 7501` or unauthenticated `OSC 7577` frame.
8. `PROVIDER_PROTOCOL_ERROR` / `SESSION_LIVENESS_UNKNOWN` / `OUTCOME_UNKNOWN`.

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-manager`.
- **Vectors:** `session-host-*` cases in `vectors/providers-and-envelopes.json`, plus `osc-7501-refuse-over-4096-bytes`, `osc-7501-refuse-invalid-base64`, `osc-7577-refuse-bad-mac`, and `osc-7577-admit-valid-mac` in `vectors/security-conformance.json`.
