# GUIDE-06: Network Gateways, Proxy Chains, Brokers & Key Custody

> **Status:** Informative (non-normative) for **Curator `2.0.0-draft.15`**. Normative requirements live in [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`PROFILE-network-gateway-v1`](../profiles/PROFILE-network-gateway-v1.md), [`PROFILE-custody-signer-v1`](../profiles/PROFILE-custody-signer-v1.md), [`PROFILE-service-broker-v1`](../profiles/PROFILE-service-broker-v1.md), [`PROFILE-gui-host-v1`](../profiles/PROFILE-gui-host-v1.md), [`schemas/curator-gateway-profile.schema.json`](../schemas/curator-gateway-profile.schema.json), and [`schemas/curator-auth-adapter.schema.json`](../schemas/curator-auth-adapter.schema.json).

Passing live API keys, corporate OAuth tokens, or private signing keys into an AI coding agent's environment exposes those credentials to every tool, build script, and prompt-injected command the agent spawns. Curator solves this with three orthogonal out-of-process security roles:
- **`network-gateway/1`** — zero-token-in-env LLM egress reverse proxies, phase-split CONNECT relays, and multi-hop proxy chains (`1..4` hops).
- **`service-broker/1`** — out-of-sandbox outbound CLI, MCP, and invocation mediation using declarative `curator-auth-adapter/2` contracts.
- **`custody-signer/1`** — five-tier key custody, a crash-safe two-phase AES-256-GCM envelope vault, and non-exporting structured cryptographic signing.

---

## 1. Zero-Token-in-Env Egress Architecture

```text
+--------------------------------------------------+
| Agent Process (Tier-1 Home or Tier-2 OS Sandbox) |
|   Zero real API keys / OAuth tokens / privkeys   |
|   Holds ONLY per-session capability + placeholder|
+---------+------------------------------+---------+
          |                              |
          | :p1 reverse proxy / :p2      | /run/curator/endpoints/*.sock
          | CONNECT (or UDS/vsock)       | (SHA256(cap_k) + OS peer auth)
          v                              v
+-------------------------+    +-------------------------+
| network-gateway/1       |    | service-broker/1        |
|  hop_0 (policy-proxy)   |    |  tool_auth_gateway      |
|  -> hop_k (egress swap) |    |  mcp_bridge / signing   |
|  KMP response redactor  |    |  method/path allowlist  |
+------------+------------+    +------------+------------+
             |                              |
             |  TLS 1.2+ / real upstream    |  Non-exporting sign /
             |  credentials injected here   |  vault custody outside Tier 2
             v                              v
   Upstream LLM / Broker         +-------------------------+
                                 | custody-signer/1        |
                                 |  AES-256-GCM vault +    |
                                 |  Tier 2/3 signing keys  |
                                 +-------------------------+
```

### Honest Security Tiers & Three Orthogonal Axes

Curator decouples security assurance along **three independent axes** (`SPEC-00 §2`, `PROFILE-network-gateway-v1 §2`):
1. **Process containment (`containment_tier`):** `tier0_uncontained` < `tier1_cooperative` < `tier2_os_sandbox` < `tier3_microvm`.
2. **Secret & key custody (`custody_tier`):** `tier0_ephemeral_memory` < `tier1_same_uid_scripting` < `tier1_5_vault_proxy_no_export` < `tier2_app_bound_keychain` < `tier3_hardware_non_exportable`.
3. **Gateway principal & egress assurance:** Tier-1 same-UID cooperative routing vs. Tier-2 isolated custody principal / OS sandbox / microVM.

In a **Tier-1 same-UID workstation**, gateways eliminate tokens from disk, managed homes, `argv`, `LaunchSpec`, and child `env`, and defeat browser CSRF/DNS rebinding, compressed-body DLP bypasses, off-route redirects, and response token echoing — while honestly acknowledging that routing is cooperative under a shared OS UID. Moving the agent into **Tier-2 OS containment** (`sandbox-runtime-v1`) with `default_egress: "deny"` and out-of-sandbox listeners turns routing and secret isolation into kernel-enforced boundaries.

---

## 2. The Five `network-gateway/1` Drivers

Gateway profiles (`curator-gateway-profile/2`, [`schemas/curator-gateway-profile.schema.json`](../schemas/curator-gateway-profile.schema.json)) are loaded strictly from System Policy or Operator Machine Config (`0600`) — never from project repositories. Five closed drivers cover every deployment topology:

| Driver | `upstream_base_url` | Admitted `auth.mode` | `auth.swap_mode` | Typical Role |
| --- | --- | --- | --- | --- |
| **`oauth2-device-gateway`** | Required HTTPS (SSRF-checked) | `oauth2_device_public`, `delegation_proof` | `passthrough`, `brokered_placeholder` | Corporate OIDC device-flow LLM gateway with refresh serialization and account-binding checks. |
| **`static-secret-gateway`** | Required HTTPS (SSRF-checked) | `static_secret` | `passthrough`, `brokered_placeholder` | API-key-backed upstream gateway keeping static provider keys in the vault/keychain, never in child env. |
| **`external-uds-gateway`** | Required HTTPS (SSRF-checked) | `none`, `mtls_external`, `delegation_proof` | `passthrough`, `brokered_placeholder` | External enterprise egress daemon reached over a private `0700` Unix domain socket (`<= 96` UTF-8 bytes). |
| **`local-loopback-backend`** | Required HTTPS schema field (loopback engine binds via `local_model_profile_id`) | `none`, `static_secret` | `passthrough` only | Local model inference serving (`GUIDE-07`). |
| **`policy-proxy`** | `null` permitted exclusively here | `none`, `delegation_proof` | `passthrough` only | Intermediate chain hop enforcing RPM limits, metadata-only telemetry, or delegation checks. Standalone or terminal `policy-proxy` is unconditionally refused (`GATEWAY_CHAIN_INVALID`). |

### Example Gateway Profile (`curator-gateway-profile/2`)

```json
{
  "type": "curator-gateway-profile/2",
  "schema_version": 2,
  "gateway_id": "corp-llm",
  "driver": "oauth2-device-gateway",
  "upstream_base_url": "https://gateway.example.com",
  "auth": {
    "mode": "oauth2_device_public",
    "swap_mode": "brokered_placeholder",
    "issuer": "https://idp.example.com",
    "client_id": "curator-cli",
    "inject_header": "X-Corp-Gateway-Token",
    "refresh_margin_seconds": 120
  },
  "blocked_agent_path_prefixes": ["/admin", "/internal/tokens"],
  "enforce_uncompressed_request_body": true,
  "redact_response_token_echo": true,
  "provider_prefixes": {
    "anthropic": "/v1/anthropic",
    "openai": "/v1/openai"
  },
  "connect_relay": {
    "enabled": true,
    "broker_url": "https://broker.example.com",
    "protocol": "https_connect",
    "auth_mode": "proxy_authorization_basic_token",
    "zone_header": "X-Corp-Zone",
    "require_zone_echo": true,
    "tls_min_version": "1.3",
    "login_allowed_hosts": ["idp.example.com", "login.example.com"],
    "run_allowed_hosts": ["idp.example.com"],
    "blocked_hosts": ["metadata.example.com"],
    "unlisted_hosts": "refuse"
  },
  "local_transport": {
    "mode": "per_session_ephemeral",
    "bind_host": "127.0.0.1",
    "capability_header": "X-Curator-Cap",
    "connect_cli_auth": true
  },
  "rpm_policy": {
    "default_rpm": 60,
    "tz": "UTC",
    "windows": [
      { "name": "overnight-batch", "start": "23:00", "end": "07:00", "rpm": 120 }
    ],
    "per_model_rpm": { "claude-sonnet-4-6": 40 },
    "on_limit": "queue",
    "max_queue_wait_ms": 5000
  },
  "telemetry_sink": {
    "enabled": true,
    "format": "jsonl",
    "rel_path": "telemetry/corp-llm.jsonl",
    "max_file_bytes": 10485760
  },
  "lifecycle": "shared_pool"
}
```

### Operator Gateway Lifecycle Commands

```bash
# Register and authenticate an OIDC device-flow gateway (interactive TTY login)
curator gateway add corp-llm
curator gateway login corp-llm

# Provision a static-secret-gateway without passing a raw secret flag on argv
curator gateway set-secret partner-api   # reads strictly via --secret-file, --secret-env NAME, or stdin

# Inspect unscoped availability vs. workload-scoped realized containment
curator gateway list --json
curator gateway status corp-llm --json
curator gateway status corp-llm --session ses-<id> --launch-id <launch_id> --json

# Manage shared_pool lifecycle and inspect metadata-only telemetry
curator gateway start corp-llm
curator gateway usage corp-llm --json
curator gateway stop corp-llm            # refuses LEASE_CONFLICT if live holders exist (use --force to drain)

# Bind aliases, sync drift, or revoke credentials atomically via .epoch bump
curator gateway alias corp-llm default-llm
curator gateway sync corp-llm
curator gateway logout corp-llm
curator gateway remove corp-llm
```

On `logout`, `remove`, or `sync`, Core atomically bumps the `0600` revocation epoch at `<manager-home>/state/gateways/<id>.epoch` **before** deleting OS keychain entries, aborting active streams and closing CONNECT tunnels. If a refreshed token changes `(sub/account_id, issuer, audience, granted_scopes)` mid-session, the gateway fails closed with `NETWORK_ROUTE_CONFLICT` (`reason: "gateway_account_changed"`).

---

## 3. Phase-Split `:p1` / `:p2` / `:p2b` Listeners & PSL Host Rules

To isolate LLM API calls, runtime token refreshes, and interactive browser sign-ins, `network-gateway/1` splits traffic across distinct listeners with zero capability tokens in `argv`:

| Listener | Purpose | Caller Authentication | Hardening Guards |
| --- | --- | --- | --- |
| **`:p1` Reverse Proxy** | LLM API calls routed via full-segment `provider_prefixes` (`/v1/anthropic`, `/v1/openai`). | 256-bit CSPRNG token in `X-Curator-Cap` (single header, constant-time compare, stripped upstream). | `<= 64 KiB` raw header pre-scan; exact `Host: 127.0.0.1:<p1>`; rejects `Origin`/`Referer`/`Sec-Fetch-Site`/`Upgrade`; enforces uncompressed request bodies (`guardrail_unreadable`); refuses upstream redirects `300`/`301`/`302`/`303`/`307`/`308` as `502` (`304` allowed); streams through KMP token-echo redactor. |
| **`:p2` CLI CONNECT Relay** | `CONNECT <dns-host>:443` strictly for runtime token refresh (`run_allowed_hosts[]`). | Separate 256-bit `cap2` in `Proxy-Authorization: Basic` (delivered via `gateway_proxy_auth_binding`, never `env_secret_bindings[]`). | Rejects IP literals, non-443 ports, and plain HTTP; dials `connect_relay.broker_url` over TLS `>= 1.2`; verifies `zone_header` echo when `require_zone_echo: true` (`gateway_zone_echo_failed`); validates TLS `ClientHello` SNI; returns `403` for `blocked_hosts[]` and (in `hardened`) `unlisted_hosts: "refuse"`. |
| **`:p2b` Login Browser Proxy** | Short-lived loopback proxy for Core-spawned isolated login browser windows (`login_allowed_hosts[]`). | OS kernel peer PID tree + UID verification (`proc_listchildpids`/`proc_pidfdinfo` on macOS, `NETLINK_SOCK_DIAG` on Linux, `GetExtendedTcpTable` on Windows). | Fails closed with `NETWORK_ROUTE_CONFLICT` (`gateway_browser_proxy_unsupported`) if OS PID-tree verification is unavailable; closes immediately once login completes. |

Every host entry in `login_allowed_hosts[]`, `run_allowed_hosts[]`, `blocked_hosts[]`, `gui_connect_allowed_hosts[]`, and `network.internal_no_proxy_suffixes[]` is validated offline against the SHA-256-pinned Public Suffix List (`data/public-suffix-list.json`): wildcards (`*`), IP literals, `localhost`, and bare public suffixes (such as `.com` or `.amazonaws.com`) are rejected, and `blocked_hosts[]` must be strictly disjoint from every allowlist and from `internal_no_proxy_suffixes[]`.

---

## 4. Multi-Hop Proxy Chains (`1..4` Hops), `brokered_placeholder` & `shared_pool`

Organizations that separate policy/telemetry enforcement from upstream credential custody can declare ordered `gateway_chains` (`1..4` unique hops) in System Policy or Machine Config (`PROFILE-network-gateway-v1 PR-NGTW-007`):

- **Topologies & invariants:** Acyclic across canonical IDs and aliases (`GATEWAY_CHAIN_CYCLE`); at most one hop with `connect_relay.enabled: true`; at most one hop with `auth.swap_mode: "brokered_placeholder"`, which must be the terminal non-`policy-proxy` egress hop; `chain_id` cannot collide with any `gateway_id` or alias (`GATEWAY_CHAIN_INVALID`). System Policy `gateway_chains[id]` always overrides Machine Config (attempting to reorder or strip hops refuses `POLICY_WIDENING_FORBIDDEN`).
- **Tail-to-head acquisition & atomic rollback:** At `exec` time, Core acquires hops strictly **tail-to-head (`hop_k -> hop_0`)** using stable `curator-acquire-idempotency/2` digests and bidirectional non-blocking secret channels (`<= 64 KiB` frames), and releases **head-to-tail (`hop_0 -> hop_k`)**. Any hop failure, process exit, `.epoch` revocation, or framing error cascades atomic teardown (`GATEWAY_CHAIN_BROKEN`). Multi-hop lock acquisition sorts Tier-3 `locks/gateways/<id>.lock` in ascending UTF-8 byte order to prevent AB/BA deadlocks.
- **Live re-derivation on `exec --plan-fd`:** Core re-derives the effective chain from live policy during `exec` and refuses `LAUNCH_DIGEST_MISMATCH` (`gateway_chain_binding_mismatch`) if an untrusted `LaunchSpec` omitted, altered, or reordered `gateway_chain_binding`.
- **How `brokered_placeholder` swaps credentials:** The terminal egress hop `hop_k` mints a distinct 256-bit CSPRNG placeholder per `(session_id, provider_prefix, expected_wire_header)` triple. Core multiplexes `hop_0`'s `cap_0` and `hop_k`'s placeholder frame inside the single `curator-env-secret-frame/2` channel (or `SESSION_PROJECTION_RO`). Intermediate `policy-proxy` hops verify `cap_i`, enforce `rpm_policy` and 18-field metadata-only JSONL `telemetry_sink` (zero prompt/response bodies, headers, or tokens), swap only `cap_i -> cap_{i+1}`, and forward the synthetic placeholder untouched. On egress, `hop_k` verifies both `cap_k` and the prefix-bound placeholder in constant time (`403` on mismatch), strips all four native vendor auth headers (`Authorization`, `X-Api-Key`, `Chatgpt-Account-Id`, `x-goog-api-key`), injects only the real credential bound to that `provider_prefix`, and applies Multi-Secret streaming KMP redaction across every secret held by that proxy instance.
- **`rpm_policy` & `shared_pool`:** Local token-bucket rate limits evaluate `per_model_rpm[model]` > active IANA-timezone window `rpm` (supporting overnight wrap such as `23:00`–`07:00`) > `default_rpm`, rejecting strictly pre-upstream with HTTP `429` (`GATEWAY_RATE_LIMITED`, `retry_safe`). Under `lifecycle: "shared_pool"`, one fenced sidecar serves concurrent sessions with per-session capabilities; `curator gateway stop` refuses `LEASE_CONFLICT` (`gateway_pool_holders_active`) while live holders remain unless `--force` is passed.

---

## 5. Out-of-Sandbox `service-broker/1` & Declarative `curator-auth-adapter/2`

While `network-gateway/1` mediates LLM traffic and `credential-broker/1` is narrowed strictly to Core-mediated launch-time secret leases, **`service-broker/1`** mediates live out-of-sandbox tool, API, MCP, and invocation calls over local IPC (`uds-ndjson` / `named-pipe-ndjson`, never `stdio-json`).

Access is **default-deny**: every broker ID must appear as an exact `SafeName` in effective `sandbox.allowed_service_brokers[]` (empty by default -> `SERVICE_BROKER_FORBIDDEN`, `broker_not_in_allowlist`). Five broker kinds are defined (`PROFILE-service-broker-v1 PR-SBRK-003`):
1. **`tool_auth_gateway`:** Hosts Modes A1 (local HTTP/UDS base URL), A2 (ephemeral local TLS chained to the session CA in `SESSION_PROJECTION_RO`), and B (`curator-mcp-bridge`) using Rung-2 `dummy_carrier` (`bearer`, `basic_password`, or `header:<name>`).
2. **`mcp_bridge`:** Runs `curator-mcp-bridge` outside Tier 2 (`mcp-v1` + `service-broker-v1`) so sandboxed MCP clients never touch raw MCP tokens (replacing legacy Mode C `curator-mcp-exec`, which refuses `AUTH_SCOPED_ENV_REFUSED` in Tier-2 `hardened` and `SANDBOX_REQUIRED_FOR_BYPASS` under `sandboxed_bypass`).
3. **`signing_broker`:** Policy-checked signing front-end over `custody-signer/1` (`custody-signer-v1`).
4. **`seallink_invocation_broker`:** Mediates SealLink `v1.0-draft.27` invocations out-of-sandbox (`custody-signer-v1` + `seallink-authority-v1`).
5. **`mailbox_gateway`:** External station messaging profile gated on `sandbox.allowed_service_brokers[]`.

### Declarative Auth Adapter (`curator-auth-adapter/2`)

Skills declare outbound tool-auth dependencies via `dependencies.auth[]` referencing a closed declarative `curator-auth-adapter/2` descriptor ([`schemas/curator-auth-adapter.schema.json`](../schemas/curator-auth-adapter.schema.json)):

```json
{
  "type": "curator-auth-adapter/2",
  "service_id": "issue-tracker",
  "cli_modes": ["mode_a1", "mode_a2"],
  "base_url_env": "TRACKER_API_URL",
  "dummy_carrier": "bearer",
  "allowed_methods": ["GET", "POST"],
  "allowed_path_prefixes": ["/api/v2/issues", "/api/v2/projects"],
  "template_vars": {
    "api_endpoint": "${ENDPOINT:issue-tracker}"
  }
}
```

Key protections (`PR-SBRK-002`, `PR-SBRK-004`):
- **Origin & template safety:** Foreign absolute URLs or unapproved template variables refuse **`AUTH_ADAPTER_ORIGIN_FORBIDDEN`**. Any new or changed `dependencies.auth` binding requires subject-scoped **`auth_delta`** operator consent (`INTERACTION_REQUIRED`, `auth_delta_confirmation_required`).
- **Fail-closed unsupported auth schemes:** Protocols requiring client-side cryptographic signing with the raw secret (**AWS SigV4**, custom HMAC signing, or client certificate pinning) fail closed rather than exposing real secrets inside Tier 2.
- **Honest platform peer binding:** Core pre-registers only `SHA256(cap_k)` via `register-session` (never raw `cap_k`). On **Linux**, `/run/curator/endpoints/*.sock` verifies both kernel **`SO_PEERPIDFD`** PID-namespace ancestry and constant-time `SHA256(cap_k)` (`AUTH_PEER_ANCESTRY_MISMATCH`). On **macOS**, Seatbelt `allowed_endpoints[]` + `(deny sysctl-read)` blocking `KERN_PROCARGS2` + constant-time `SHA256(cap_k)` protect the endpoint (`LOCAL_PEERPID` is treated strictly as advisory).

---

## 6. Key Custody (`custody-signer/1`) & Two-Phase Envelope Vault

`custody-signer/1` (`PROFILE-custody-signer-v1`, local IPC only) governs both the cross-OS encrypted credential vault and non-exporting cryptographic signing.

### Five Ordered Custody Tiers (`security.min_custody_tier`)

| Tier | Boundary | Behavior Against `tier2_app_bound_keychain` Floor (`hardened` default) |
| --- | --- | --- |
| `tier0_ephemeral_memory` | Process RAM only | Refuses `CUSTODY_TIER_INSUFFICIENT` (`provider_below_min_custody_tier`). |
| `tier1_same_uid_scripting` | Same-UID `0600` file or unprotected keychain item | Refuses `CUSTODY_TIER_INSUFFICIENT` (`provider_below_min_custody_tier`). |
| `tier1_5_vault_proxy_no_export` | Same-principal non-exporting daemon lacking OS app/UID enforcement | Unconditionally refuses `CUSTODY_TIER_INSUFFICIENT` (**`tier1_5_refused_for_tier2_floor`**). |
| `tier2_app_bound_keychain` | macOS Developer ID + Notarized Hardened Runtime (`audit_token_t` + `CS_VALID\|CS_HARD\|CS_KILL\|CS_RUNTIME\|!CS_DEBUGGED`); Linux dedicated vault UID + TPM2/`systemd-creds` (`SO_PEERCRED`/`SO_PEERPIDFD` + `/proc/<pid>/exe`); Windows MSIX/Service SID + DPAPI-NG/TPM KSP + Authenticode | Satisfies `hardened` default floor; invalid/debugged callers refuse `CUSTODY_CALLER_UNAUTHORIZED`. |
| `tier3_hardware_non_exportable` | Secure Enclave, TPM2 non-exportable handle, FIDO2/CTAP2 authenticator, or HSM | Exceeds Tier-2 floor; hardware `up`/`uv` presence refuses `INTERACTION_REQUIRED` if headless. |

### Crash-Safe Two-Phase AES-256-GCM Envelope Vault (`PR-CUST-002`)

Across macOS (Data Protection Keychain), Linux (TPM2 `systemd-creds`), and Windows (CredMan / DPAPI-NG), the native OS store holds **only** a 32-byte AES-256 KEK (`<domain>.curator.custody.kek.v1`) and a compact anti-rollback manifest keyed strictly by the composite pair **`(service, account_id)`** -> `{"version": N, "sha256": "<hex64>"}`. Encrypted blobs (`<= 262144` bytes / `256 KiB`) live under `<manager-home>/auth-store/` bound to canonical `curator-vault-entry/2` AAD:

```text
AAD = ASCII("curator-vault-entry/2") || 0x00 ||
      UTF8(JCS({"account_id": account_id, "service": service, "version": version}))
```

Writes follow a three-step two-phase commit: (1) write + `fsync` + atomic rename `.v<N>.enc` keeping `.v<N-1>.enc` intact, (2) durably commit the OS-store manifest to version `N`, (3) unlink `.v<N-1>.enc`. Every encryption generates a fresh **96-bit CSPRNG nonce** (never derived deterministically from `version` alone, preventing nonce reuse after a `CV-2` crash recovery).

### Signing-Oracle Defense & Profile Separation

`custody-signer/1` exposes strictly `describe`, `list-keys`, `get-public-key`, `sign`, and `health` — there is no `export-private-key` operation and raw untagged hashes are never signed. Every `sign` request enforces (1) explicit `(profile, key_role, object_type, algorithm)` admission, (2) full Restricted JCS schema parsing before computing the domain-tagged preimage, and (3) trusted IPC caller + Core session/policy authorization (`signer_policy_unauthorized`). Signing profiles stay strictly partitioned:
- **`profile: "curator_v2"`:** 64-byte `H_tag512` across all `7` Core MTI PQC suites plus Git SSHSIG (`bip340` unconditionally forbidden).
- **`profile: "seallink_v1"`:** Explicit SealLink `v1.0-draft.27` invocation compatibility (`bip340`, `p256`, `ed25519`, `ssh-ed25519`, optional FIDO2 `fido2-es256`/`fido2-eddsa`) — keys scoped here can never sign Curator artifacts or Git trust records.
- **`profile: "seallink_v2"`** signs external draft.29 payloads with ML-DSA-65 or SLH-DSA-SHA2-192s. Bind the original executor policy and reconcile through [the invocation journal](../profiles/PROFILE-seallink-authority-v1.md) after either loss point.

---

## 7. Desktop GUI Host Gateways & Locked System Policy Floors

### Managed Desktop GUI Gateways (`PROFILE-gui-host-v1`)

Desktop harnesses (Electron/Chromium/IDE apps) run under the `gui_host` capability of `session-host/1`:
- On macOS, `gui_host` spawns `Contents/MacOS/<executable>` directly via `posix_spawn` under a scrubbed environment (never `open(1)`), enforces an isolated `--user-data-dir`, verifies bundle `codesign` + `asar_sha256` + `check_project`, and requires an `exclusive` lease.
- Under `network.route: "gateway"`, GUI CONNECT routing authenticates loopback sockets via OS kernel TCP peer-UID tables (`net.inet.tcp.pcblist_n` / `NETLINK_SOCK_DIAG` / `GetExtendedTcpTable` — honestly labeled **Tier-1 cooperative**; `hardened` posture requires Tier-2 containment) and routes strictly through dedicated qualified **`gui_connect_allowed_hosts[]`** with verified broker DLP inspection (`QUALIFICATION_REQUIRED`, `gateway_gui_unsupported` otherwise). Note that Electron `safeStorage` keys remain OS-bundle-ID-scoped rather than isolated per `--user-data-dir`.

### Locking the Enterprise Floor (`/etc/curator/config.json`)

System Policy (`curator-config-system/2`, [`schemas/curator-config-system.schema.json`](../schemas/curator-config-system.schema.json)) lives at a compile-time privileged path (`/etc/curator/config.json` on Unix; `SHGetKnownFolderPath(FOLDERID_ProgramData)\Curator\config.json` on Windows, never `%ProgramData%`). Every security knob set here enforces its `monotone_direction` unconditionally:

```json
{
  "type": "curator-config-system/2",
  "knobs": {
    "security": {
      "posture": "hardened",
      "min_custody_tier": "tier2_app_bound_keychain"
    },
    "permissions": {
      "level": "sandboxed_bypass",
      "mapping": "qualified",
      "allow_destructive_bypass": false,
      "allow_destructive_bypass_in_sandbox": false
    },
    "sandbox": {
      "enabled": true,
      "required_for_bypass": true,
      "allowed_service_brokers": ["issue-tracker-broker"]
    },
    "network": {
      "route": "gateway",
      "gateway": "corp-chain",
      "sensitive_egress": true,
      "policy": "strict",
      "allow_local_models": false,
      "allowed_gateway_origins": ["https://gateway.example.com", "https://broker.example.com"]
    },
    "catalog": {
      "allow_gateway_templates": false
    }
  },
  "locks": [
    ["network", "route"],
    ["network", "gateway"]
  ],
  "gateway_chains": {
    "corp-chain": {
      "hops": ["local-policy-proxy", "corp-llm"],
      "description": "Local RPM and telemetry proxy chained into corporate OIDC gateway"
    }
  }
}
```

Any CLI flag attempting to weaken a floor or bypass a locked knob (such as `--gateway direct`) immediately refuses **`POLICY_WIDENING_FORBIDDEN`** (exit `3`), while weaker values in Machine or Profile config clamp silently to the System floor and appear with exact origin provenance in `curator config effective --json` and `curator doctor`.
