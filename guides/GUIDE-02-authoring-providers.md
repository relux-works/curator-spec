# GUIDE-02: Authoring Out-of-Process Curator v2 Providers

> **Status:** Informative (non-normative). Normative provider rules live in [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md) and [`registry/provider-roles.json`](../registry/provider-roles.json).

---

## 1. The Seven Provider Roles

Curator Core owns ALL state mutations, locks, markers, leases, journals, trust decisions, and CLI policy. Providers are stateless or scoped out-of-process executables speaking `curator-provider-envelope/2` over stdin/stdout (newline-delimited JSON, `<= 4 MiB` general / `<= 64 KiB` for `session-host/1`):

| Role | Module | Core Responsibility |
| --- | --- | --- |
| `runtime-provider/1` | `core` | `describe`, `detect`, `inspect`, `resolve`, `probe-readiness`, `probe-capabilities`, `plan-projection`, `plan-launch`, `plan-import`, `export-snapshot`, `health` |
| `build-driver/1` | `core` | `describe`, `probe`, `plan-build`, `build` inside OS containment |
| `tool-provider/1` | `core` | Availability-only `describe`, `resolve`, `fetch` into Core staging |
| `trust-verifier/1` | `core` | `describe`, `verify-artifact`, `verify-bundle`, `check-revocation`, `sync-state` |
| `session-host/1` | `session-host-v1` | `describe`, `spawn`, `status`, `attach`, `events`, `read-tail`, `deliver`, `send`, `keys`, `stop`, `reconcile` (incl. `gui_host` capability) |
| `credential-broker/1` | `core` | `describe`, `prepare-lease`, `revoke-lease`, `health` |
| `session-converter/1` | `session-import-v1` | Offline staging-only `describe`, `probe`, `plan`, `stage`, `validate` |

---

## 2. Hard Invariants for Every Provider Binary

1. **Zero Secret Echoing:** Never print raw secrets or tokens to stdout, stderr, or `curator-launch-spec/2`. Declare every runtime-specific secret env var in `describe.reserved_credential_vars[]`.
2. **Honest Read-Only Operations:** `describe`, `probe`, `plan-projection`, `plan-launch`, and `inspect` MUST write ZERO bytes to disk, even in `~/.cache` or `$TMPDIR`.
3. **Closed Draft 2020-12 Envelopes:** Emit strictly valid `curator-provider-envelope/2` responses with no unknown keys, no floats, no `NaN`/`Infinity`, and ASCII object keys.
4. **Custody & Pinning:** External providers MUST be distributed with reproducible SHA-256 checksums (`executable_sha256` pin is mandatory in `hardened` posture) and installed in non-group/world-writable directories.
5. **Exact `argv` & `fencing_token` (for `session-host/1`):** Exec `LaunchSpec.argv` verbatim without reordering, enforce `fencing_token` on every mutating call, and write pre-exec host refusals to `fd-4`.
6. **Offline Staging Only (for `session-converter/1`):** Read ONLY from the Core-staged transcript directory and write ONLY `curator-import-bundle/2` + create-only seed files into the Core-allocated staging sink; never touch source or target managed homes.
