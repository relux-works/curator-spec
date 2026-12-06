# PROFILE-gui-host-v1: Managed GUI Application Sessions & Surface Projection

- **Status:** `decided`
- **Module ID:** `gui-host-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies managed execution of desktop/GUI agent harnesses (Electron/Chromium/IDE-backed runtimes such as Claude Desktop, Antigravity IDE, or Cursor) with isolated per-home user data directories, bundle code-signature verification, `check_project` workspace guards, `CAP_ORDER` session surface projection, and exclusive GUI instance leases.

- `PR-GUIH-001` (`decided`) **Fail-Closed Module Gate:** If `gui-host-v1` is disabled, launching a GUI runtime profile MUST refuse `MODULE_UNSUPPORTED` with zero app launches or profile directory writes.
- **Explicit Non-Goals:** Never hijacks or attaches silently to an already-running unmanaged personal GUI instance; never shares an ambient OS user-data directory (`~/Library/Application Support/...`) across managed homes.

---

## 2. Honest Threat Model

- **Singleton IPC Hijacking:** Many Electron/GUI apps silently forward launch arguments over a single-instance socket to an already-open unmanaged window running with different credentials and profile skills. Curator defeats this ONLY by enforcing an isolated `--user-data-dir` (or OS-equivalent isolated app container) inside the managed home AND verifying no foreign process holds that singleton lock.
- **Tampered App Bundles & Silent Project Drift:** Launching an unsigned or modified GUI bundle or allowing the GUI surface to silently switch projects outside the bound workspace defeats workspace trust (`SPEC-04` `CR-PLCY-008`).

---

## 3. Canonical Data Model & Schema References

- **Launch Plan:** `curator-launch-spec/2` (`schemas/curator-launch-spec.schema.json`), binding `binary_path`, `binary_sha256` (or bundle `apple-cdhash-sha256`), isolated user-data dir, and `exclusive_claims[]`.
- **Qualification Record:** `curator-qualification-record/2` (`schemas/curator-qualification.schema.json`) certifying GUI surface isolation flags and `check_project` guard support.

---

## 4. Deterministic GUI Launch & Surface Projection Rules

- `PR-GUIH-002` (`decided`) **Bundle Integrity & Codesign Verification:** Before launch on `darwin` (or signed Authenticode bundles on `windows`), Core MUST verify the application bundle signature and designated requirement / `apple-cdhash-sha256` pin (`codesign --verify --deep --strict` via qualified fixed path or native Security framework). Verification failure MUST refuse `GUI_HOST_UNQUALIFIED` (`reason: "codesign_verification_failed"`).
- `PR-GUIH-003` (`decided`) **Isolated Instance Preconditions & Exclusive Lease:**
  1. Every GUI managed home MUST configure a dedicated isolated `--user-data-dir` (and isolated cache/session directory) strictly inside the managed home root.
  2. Before spawning, Core acquires an exclusive `curator-home-lease/2` (`mode: "exclusive"`) and checks `isolated_instance_precondition`: if an existing singleton lock/socket belongs to an unowned or mismatched PID, Core MUST refuse `GUI_HOST_UNQUALIFIED` (`reason: "isolated_instance_precondition_failed"`).
- `PR-GUIH-004` (`decided`) **`check_project` Guard & `CAP_ORDER` Delivery:**
  1. GUI hosts projecting workspace sessions MUST enforce the `check_project` guard confirming the target workspace matches the bound `workspace_file_id` before projecting session surfaces (`GUI_HOST_UNQUALIFIED`, `reason: "check_project_guard_failed"` on mismatch).
  2. Surface projection and turn delivery follow deterministic `CAP_ORDER` capability precedence (`ipc_socket` -> `file_fd` -> `surface_projection`), refusing `SESSION_CAPABILITY_MISSING` if no declared delivery capability is present.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `gui-host-v1` disabled.
2. `GUI_HOST_UNQUALIFIED` — failed codesign check, isolated instance precondition, or `check_project` guard.
3. `HARNESS_UNQUALIFIED` — GUI build digest lacks qualification record.
4. `LEASE_CONFLICT` / `WORKSPACE_HELD` — exclusive GUI home or workspace lease already held.
5. `SESSION_CAPABILITY_MISSING` — required GUI delivery capability absent.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`gui-host-v1` module).
- **Vectors:** `gui-host-refuse-failed-codesign`, `gui-host-refuse-check-project-mismatch`, and `gui-host-admit-isolated-signed-bundle` in `vectors/security-conformance.json`.
