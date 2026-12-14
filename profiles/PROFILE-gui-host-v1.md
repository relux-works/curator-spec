# PROFILE-gui-host-v1: Managed GUI Application Sessions & Surface Projection

- **Version:** `2.0.0-draft.12`
- **Status:** `decided`
- **Module ID:** `gui-host-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies managed execution of desktop/GUI agent harnesses (Electron/Chromium/IDE-backed runtimes such as Claude Desktop, Antigravity IDE, or Cursor) **as a `gui_host` capability profile of `session-host/1`** (`S-04`, zero separate provider role!), adding isolated per-home user data directories, direct binary spawn, bundle code-signature + ASAR/resource verification, `check_project` workspace guards, `CAP_ORDER` session surface projection, and exclusive GUI instance leases.

- `PR-GUIH-001` (`decided`) **Fail-Closed Module Gate:** If `gui-host-v1` is disabled, launching a GUI runtime profile MUST refuse `MODULE_UNSUPPORTED` with zero app launches or profile directory writes.
- **Explicit Non-Goals:** Never hijacks or attaches silently to an already-running unmanaged personal GUI instance; never shares an ambient OS user-data directory (`~/Library/Application Support/...`) across managed homes.

---

## 2. Honest Threat Model

- **Singleton IPC Hijacking & LaunchServices Bypass:** Many Electron/GUI apps silently forward launch arguments over a single-instance socket to an already-open unmanaged window running with different credentials and profile skills, and macOS LaunchServices (`open -a`) discards Core's scrubbed empty environment or merges into an existing process. Curator defeats this by spawning `Contents/MacOS/<exec>` directly via `posix_spawn` (NEVER `open`), enforcing an isolated `--user-data-dir` (or OS-equivalent isolated app container) inside the managed home, AND verifying no foreign process holds that singleton lock.
- **Tampered App Bundles / Electron ASAR & Silent Project Drift:** Launching an unsigned or modified GUI bundle (including modified `Resources/app.asar` or plugin payloads) or allowing the GUI surface to silently switch projects outside the bound workspace defeats workspace trust (`SPEC-04` `CR-PLCY-008`).
- **Honest Electron `safeStorage` Keychain Limit (`D-01`):** On macOS/Linux/Windows, Electron's `safeStorage` typically stores one shared encryption key per application bundle ID in the OS Keychain / Secret Service regardless of `--user-data-dir`. Managed GUI homes therefore isolate user-data directories and surface state, NOT OS-keychain-wide secret rings across instances of the same app bundle ID, and MUST NOT claim cross-home secret isolation beyond what the OS provides.

---

## 3. Canonical Data Model & Schema References

- **Launch Plan:** `curator-launch-spec/2` (`schemas/curator-launch-spec.schema.json`), binding `host_id`, `gui` (ALL required: `lease_mode: "exclusive"`, `user_data_dir`, `bundle_path`, `bundle_cdhash_sha256`, `isolated_instance_precondition`), `binary_path`, `binary_sha256`, and `exclusive_claims[]`.
- **Qualification Record:** Signed `curator-qualification-record/2` (`schemas/curator-qualification.schema.json`, `subject_kind: "gui_bundle"`) certifying `gui_bundle` (`bundle_path`, `designated_requirement`, `cdhash_sha256`, `asar_sha256`, `isolated_user_data_flag`, `check_project_supported`, `cap_order[]`) and GUI surface isolation flags.

---

## 4. Deterministic GUI Launch & Surface Projection Rules

- `PR-GUIH-002` (`decided`) **Fail-Closed Bundle Integrity, ASAR & Direct Spawn Verification:** Before launch on `darwin` (or signed Authenticode bundles on `windows`), Core MUST verify the application bundle signature, designated requirement / `apple-cdhash-sha256` pin (`codesign --verify --deep --strict` via qualified fixed path or native Security framework), AND any declared `asar_sha256` / resource digest pin. All GUI verification predicates (`codesign_valid`, `asar_valid`, `isolated_instance_ok`, `check_project_ok`) MUST default fail-closed (`false`); omission or failure MUST refuse **`QUALIFICATION_REQUIRED`** (`reason: "gui_codesign_or_guard_failed"`). On `darwin`, the `session-host/1` (`gui_host`) MUST spawn the bundle's `Contents/MacOS/<executable>` directly via `posix_spawn` under a scrubbed empty environment (inheriting `DISPLAY`/`WAYLAND_DISPLAY` ONLY when `gui-host-v1` is enabled per `registry/env-allowlist.json#allowlist_gui_host`) — NEVER via `open(1)` or LaunchServices.
- `PR-GUIH-003` (`decided`) **Isolated Instance Preconditions & Mandatory Exclusive Lease:**
  1. Every GUI managed home MUST configure a dedicated isolated `--user-data-dir` (and isolated cache/session directory) strictly inside the managed home root.
  2. Before spawning, Core MUST acquire an exclusive `curator-home-lease/2` (`lease_mode == "exclusive"`, refusing `LEASE_CONFLICT` if missing or `shared`) and verify `isolated_instance_precondition`: if an existing singleton lock/socket belongs to an unowned or mismatched PID, Core MUST refuse **`QUALIFICATION_REQUIRED`** (`reason: "gui_codesign_or_guard_failed"`).
- `PR-GUIH-004` (`decided`) **`check_project` Guard & `CAP_ORDER` Delivery:**
  1. GUI hosts projecting workspace sessions MUST enforce the `check_project` guard confirming the target workspace matches the bound `workspace_file_id` before projecting session surfaces (`QUALIFICATION_REQUIRED`, `reason: "gui_codesign_or_guard_failed"` on mismatch).
  2. Surface projection and turn delivery follow deterministic `CAP_ORDER` capability precedence registered in [`registry/capabilities.json`](../registry/capabilities.json): **`deliver_mcp_push -> deliver_turn_boundary -> deliver_notify_human`**, refusing `SESSION_CAPABILITY_MISSING` if no declared delivery capability is present.
- `PR-GUIH-005` (`decided`) **Managed Desktop GUI Gateway Mode (Wave C):** When launching a managed desktop GUI harness under `network.route == "gateway"` (`network-gateway-v1` active), Core and the `gui_host` sidecar MUST enforce ALL of:
  1. **OS Kernel TCP Peer-UID Lookup (Honest Tier 1 Label):** Authenticate incoming loopback CONNECT relay sockets using platform kernel peer-UID tables — `net.inet.tcp.pcblist_n` on macOS, `NETLINK_SOCK_DIAG` on Linux, or `GetExtendedTcpTable` on Windows (`gui_gateway_peer_uid` capability). Implementations MUST label this honestly as **Tier 1 cooperative same-user containment** (NEVER claiming RFC 6750 §5.3 TLS-equivalent transport!) and MUST refuse fail-closed **`QUALIFICATION_REQUIRED`** (`reason = "gateway_gui_unsupported"`) whenever OS peer-UID lookup is unavailable OR in `hardened` posture lacking Tier 2 OS/VM netns/UDS containment!
  2. **Dedicated Qualified `gui_connect_allowed_hosts[]`:** Because desktop GUI bundles cannot use CLI reverse-proxy `:p1` for all workspace/API traffic, GUI CONNECT routing MUST use an explicit dedicated `gui_connect_allowed_hosts[]` list (strictly separate from CLI `blocked_hosts[]`), gated on BOTH per-OS/per-build `curator-qualification-record/2` + `curator-route-witness/2` AND verified broker DLP inspection of every destination; absent qualification or empty list refuses **`QUALIFICATION_REQUIRED`** (`reason = "gateway_gui_unsupported"`).
  3. **Loopback-Callback-Safe Proxy Bypass & Isolated User Data:** Configure proxy bypass strictly so local OAuth/app loopback callbacks remain reachable without weakening external host filtering; pass isolated Electron data roots (including `CODEX_ELECTRON_USER_DATA_PATH` for Codex Desktop alongside `--user-data-dir`); detect and refuse macOS login-shell environment leakage or unverified post-update bundle relaunch (`QUALIFICATION_REQUIRED`, `reason = "gui_codesign_or_guard_failed"`) while maintaining directional coexistence with legacy unmanaged desktop launchers.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `gui-host-v1` disabled.
2. `QUALIFICATION_REQUIRED` — invalid signing identity, ASAR, isolation or project guard.
3. `LEASE_CONFLICT` — a non-exclusive lease. After that check, gateway mode refuses missing Tier 2 containment in hardened posture, failed peer UID or DLP checks, empty or invalid GUI host rules, login-shell leakage or an unverified update relaunch with `QUALIFICATION_REQUIRED`.
4. `SESSION_CAPABILITY_MISSING` — required GUI delivery capability (`gui_host` / `CAP_ORDER`) absent.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`gui-host-v1` module).
- **Vectors:** `gui-host-refuse-failed-codesign`, `gui-host-refuse-check-project-mismatch`, and `gui-host-admit-isolated-signed-bundle` in `vectors/security-conformance.json`.
