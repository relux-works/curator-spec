# PROFILE-service-broker-v1: Out-of-Sandbox Service Broker, Declarative Auth Adapters & Platform Peer Binding

- **Version:** `2.0.0-draft.15`
- **Status:** `decided`
- **Module ID:** `service-broker-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Provider Role:** `service-broker/1` (12th registered role in [`registry/provider-roles.json`](../registry/provider-roles.json))
- **Related specifications:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`PROFILE-sandbox-runtime-v1`](PROFILE-sandbox-runtime-v1.md), [`PROFILE-custody-signer-v1`](PROFILE-custody-signer-v1.md), [`PROFILE-seallink-authority-v1`](PROFILE-seallink-authority-v1.md), [`PROFILE-mcp-v1`](PROFILE-mcp-v1.md)

Dependency links are informational unless named in the registries. The role's own module gates every operation. Only `service-broker/1 acquire-endpoint` with `broker_kind == "seallink_invocation_broker"` additionally requires `custody-signer-v1` and `seallink-authority-v1`. A `tool_auth_gateway` request needs neither. The classical draft.27 `seallink_v1` compatibility profile is explicit. The `seallink_v2` profile uses the independent signed SealLink v2 domain. A disabled module refuses before any key access, endpoint acquisition or fallback.

---

## 1. Scope, Module Tag & Explicit Non-Goals

Coordinate slot updates and crash recovery under [SPEC-03 §4.5.1](../spec/SPEC-03-state-locks-and-store.md). When using the envelope vault, follow [PR-CUST-002](PROFILE-custody-signer-v1.md) as a storage format without enabling a live signing service.

This profile specifies Curator v2's out-of-sandbox **`service-broker/1`** provider role, the declarative **`curator-auth-adapter/2`** wire contract for skill-declared `dependencies.auth`, subject-scoped `auth_delta` consent, honest platform peer binding, and the five hosted broker kinds (`tool_auth_gateway`, `seallink_invocation_broker`, `signing_broker`, `mcp_bridge`, and `mailbox_gateway`).

- `PR-SBRK-001` (`decided`) **Fail-Closed Module Gate, Four-Role Orthogonality & `sandbox.allowed_service_brokers` Allowlist:**
  1. If `service-broker-v1` is disabled, `curator-auth-adapter/2` objects, skill `dependencies.auth` declarations, and `service-broker/1` provider envelopes MUST refuse `MODULE_UNSUPPORTED` with zero listeners bound and zero outbound requests.
  2. **Four-Role Orthogonality (`SPEC-05`):** `service-broker/1` mediates live out-of-sandbox service calls cleanly separated from `credential-broker/1` (narrowed strictly to Core-mediated launch-time secret leases in `curator-env-secret-frame/2`, including legacy Mode C `curator-mcp-exec`), `custody-signer/1` (non-exporting key custody and cryptographic signing), and `sandbox-runtime/1` (OS process containment).
  3. **Default-Deny Broker Allowlist (`sandbox.allowed_service_brokers`):** Controlled by `sandbox.allowed_service_brokers` (`string_set` of exact `SafeName` entries with no globbing, `monotone_direction: "subset_of_system_patterns"`, `empty_list_meaning: "admits_nothing"`, default `[]`, `hardened` default `[]`). Requesting any broker ID absent from effective `sandbox.allowed_service_brokers` MUST refuse **`SERVICE_BROKER_FORBIDDEN`** (`reason: "broker_not_in_allowlist"`, exit `3`).
- **Explicit Non-Goals:** `service-broker/1` NEVER holds raw exportable signing keys (`PROFILE-custody-signer-v1`), NEVER provides OS containment (`PROFILE-sandbox-runtime-v1`), NEVER replaces multi-hop LLM inference gateway chains (`PROFILE-network-gateway-v1`), and NEVER injects real upstream service credentials into Tier 2 sandboxes.

---

## 2. Honest Threat Model

| Platform | Peer Authentication Mechanism | Realized Guarantees | Explicit Non-Guarantees |
| --- | --- | --- | --- |
| **Linux** | Control-socket pre-registration of `SHA256(cap_k)` ONLY; `0700` host UDS dir (`/run/curator/endpoints`) + kernel **`SO_PEERPIDFD`** PID-namespace ancestry verification + constant-time `SHA256(cap_k)` check | Defeats cross-session endpoint hijacking, raw secret exfiltration into Tier 2, and foreign-namespace UDS dialing (`AUTH_PEER_ANCESTRY_MISMATCH`). | Compromise of host kernel, host root, or the broker principal itself. |
| **macOS** | Control-socket pre-registration of `SHA256(cap_k)` ONLY; `0700` host UDS dir + Seatbelt `allowed_endpoints[]` allowlist + constant-time `SHA256(cap_k)` where `cap_k` is protected from sibling process inspection by `(deny sysctl-read)` blocking `KERN_PROCARGS2` | Prevents unallowed sandboxed processes from dialing the broker UDS and prevents sandboxed siblings from reading `cap_k` via `KERN_PROCARGS2`; keeps real upstream credentials strictly outside Tier 2. | `LOCAL_PEERPID` is **advisory only** and NEVER claimed as equivalent to Linux kernel PID-namespace ancestry isolation; a hostile same-UID process outside Tier 2 is not defeated by Seatbelt alone. |
| **Windows** | Owner-only protected DACL named pipe + Control-socket `SHA256(cap_k)` pre-registration (`named-pipe-ndjson`) | Isolates credentials from child environment and logs; Tier 2 OS sandboxing remains fail-closed unsupported on Windows (`PROFILE-sandbox-runtime-v1`). | Same-user uncontained processes can access same-user IPC pipes until Tier 2/3 Windows isolation ships. |

- **Declarative Auth-Adapter & Protocol Boundary:** Authored skills MUST NEVER supply executable proxy code, arbitrary external URLs, or unapproved template variables (`AUTH_ADAPTER_ORIGIN_FORBIDDEN`). Protocols that cryptographically bind the client's raw secret directly into request signatures or TLS handshakes (AWS SigV4, custom HMAC signing, client certificate pinning) MUST fail closed rather than downgrading to in-sandbox secret exposure.

---

## 3. Canonical Data Model & Schema References

- **Standalone Auth Adapter Wire Type (54th registered wire type):** **`curator-auth-adapter/2`** in [`schemas/curator-auth-adapter.schema.json`](../schemas/curator-auth-adapter.schema.json) (registered in [`registry/object-types.json`](../registry/object-types.json) with `encoding: "authored"`, `signed: false`, `"type": {"const": "curator-auth-adapter/2"}`, zero numeric `schema_version`, `additionalProperties: false`), declaring closed fields: `type`, `service_id`, `cli_modes`, `base_url_env`, `dummy_carrier` (`"bearer" | "header:<name>" | "basic_password"`), `allowed_methods`, `allowed_path_prefixes`, and `template_vars`.
- **Skill, Context, Launch & Consent Bindings:**
  - Closed `dependencies.auth` in [`schemas/curator-skill.schema.json`](../schemas/curator-skill.schema.json) (gated on `service-broker-v1`);
  - Resolved adapter references in [`schemas/curator-context-manifest.schema.json`](../schemas/curator-context-manifest.schema.json);
  - `LaunchSpec.dependency_pins[].kind == "auth_adapter"` in [`schemas/curator-launch-spec.schema.json`](../schemas/curator-launch-spec.schema.json);
  - `DigestConsent.scope_kind == "auth_delta"` in [`schemas/curator-workspace-trust.schema.json`](../schemas/curator-workspace-trust.schema.json).
- **Provider Role & Operation Schemas:** `service-broker/1` (`transports: ["uds-ndjson", "named-pipe-ndjson"]`, `default_timeout_ms: 15000`) in [`registry/provider-roles.json`](../registry/provider-roles.json) and [`schemas/curator-provider-ops.schema.json`](../schemas/curator-provider-ops.schema.json):
  - `describe` (`#/$defs/ProviderDescribeRequest`, `#/$defs/ProviderDescribeResponse`),
  - `register-session` (`#/$defs/ServiceBrokerRegisterSessionRequest`, `#/$defs/ServiceBrokerRegisterSessionResponse`),
  - `acquire-endpoint` (`#/$defs/ServiceBrokerAcquireEndpointRequest`, `#/$defs/ServiceBrokerAcquireEndpointResponse`),
  - `revoke-session` (`#/$defs/ServiceBrokerRevokeSessionRequest`, `#/$defs/ServiceBrokerRevokeSessionResponse`),
  - `health` (`#/$defs/ProviderHealthRequest`, `#/$defs/ProviderHealthResponse`),
  wrapped in [`schemas/curator-provider-envelope.schema.json`](../schemas/curator-provider-envelope.schema.json).

---

## 4. Deterministic Service Broker, Hosted Kinds & Auth-Adapter Rules

- `PR-SBRK-002` (`decided`) **`service-broker/1` 5-Operation Contract & Honest Platform Peer Binding:**
  1. **Five Closed Operations (`describe`, `register-session`, `acquire-endpoint`, `revoke-session`, `health`):**
     - `describe` (plan-safe): advertises supported hosted broker kinds, transports, and peer-binding capabilities with zero disk or network side effects.
     - `register-session` (Control Socket, fenced by `session_id`, `launch_id`, `fencing_token`, `request_digest`): Core pre-registers the session's policy envelope (`allowed_methods[]`, `allowed_path_prefixes[]`, target broker kinds, and sandbox PID-namespace metadata where available) and transmits **`SHA256(cap_k)` ONLY** — raw `cap_k` is NEVER persisted in broker state or written to logs.
     - `acquire-endpoint` (fenced by `session_id`, `launch_id`, `fencing_token`, `request_digest`): provisions a dedicated per-`(session, service)` listener and returns concrete endpoint metadata for Core to bind `${ENDPOINT:<channel_id>}` at `exec` time.
     - `revoke-session` (fenced by `session_id`, `fencing_token`): atomically invalidates all registered `SHA256(cap_k)` entries for `session_id`, closes dedicated per-`(session, service)` listeners, and aborts active streams.
     - `health`: reports broker liveness and backing custody availability.
  2. **Platform Peer Binding Enforcement:**
     - On **Linux**, every connection on a `0700` UDS endpoint under `/run/curator/endpoints` MUST verify BOTH kernel **`SO_PEERPIDFD`** PID-namespace ancestry matching the registered sandbox AND constant-time **`SHA256(cap_k)`** match; PID-namespace mismatch refuses **`AUTH_PEER_ANCESTRY_MISMATCH`** (`reason: "peer_pid_namespace_mismatch"`, exit `3`), and an unregistered or revoked endpoint refuses **`AUTH_PEER_ANCESTRY_MISMATCH`** (`reason: "peer_endpoint_unbound"`, exit `3`).
     - On **macOS**, every connection on the `0700` UDS endpoint relies on Seatbelt `allowed_endpoints[]` enforcement plus constant-time **`SHA256(cap_k)`** protected from sibling inspection by `(deny sysctl-read)` blocking `KERN_PROCARGS2` (`PROFILE-sandbox-runtime-v1`); `LOCAL_PEERPID` is strictly advisory and NEVER substitutes for `cap_k` verification.
     - When a brokered service requires initial interactive login/consent in a non-TTY/headless run, fail closed with **`INTERACTION_REQUIRED`** (`reason: "auth_interactive_login_required"`).

- `PR-SBRK-003` (`decided`) **Hosted Broker Kinds (`tool_auth_gateway`, `seallink_invocation_broker`, `signing_broker`, `mcp_bridge`, `mailbox_gateway`):**
  1. **`tool_auth_gateway` (Modes A1, A2, B & `curator-mcp-bridge` Rung 2):**
     - Supports **Mode A1** (service `base_url_env` redirected to dedicated per-`(session, service)` local HTTP/UDS listener), **Mode A2** (ephemeral local TLS listener with per-session leaf certificate chained to the session CA bundle projected strictly via `SESSION_PROJECTION_RO`), and **Mode B** (brokered local bridge including `curator-mcp-bridge`).
     - **Rung 2 `dummy_carrier`:** Admits strictly `"bearer"`, `"header:<name>"`, and `"basic_password"`. Every `(session, service)` pair binds a **dedicated listener** where the 256-bit CSPRNG dummy credential IS the per-`(session, service)` capability `cap_k`; the listener verifies `SHA256(cap_k)` in constant time (`403` on mismatch), strips the dummy carrier, and injects the real service credential strictly outside Tier 2.
     - **Fail-Closed Unsupported Auth Schemes:** Requests targeting protocols requiring client-side cryptographic signing with the raw secret — specifically **AWS SigV4, custom HMAC signing, or client certificate pinning** — MUST fail closed (`TRANSPORT_ENDPOINT_DENIED` / `POLICY_WIDENING_FORBIDDEN`) rather than exposing real credentials inside Tier 2.
     - **Decoupled Request Scope Enforcement:** Enforces declarative `allowed_methods[]` and `allowed_path_prefixes[]` independently on every request BEFORE upstream forwarding (`TRANSPORT_ENDPOINT_DENIED` on violation).
  2. **`seallink_invocation_broker`** requires `custody-signer-v1` and `seallink-authority-v1` only at `acquire-endpoint` for this kind. Keep a live Tier-1 `ChainView` with at least one independent comparison peer. Authenticate remote executors through `service.tls_spki_sha256` or a verified `transport-binding` in `manifest.sets.certs`. Dial local UDS executors strictly from operator configuration.
     - Omitted `seallink_profile` retains the existing classical request shape. Explicit `seallink_v1` uses draft.27 signing and verifies `seallink-receipt/1` against `service.receipt_key`.
     - Explicit `seallink_v2` requires `caller_actor`, `executor_ref` and any grant-bound `affiliation_ref`. Pin the original executor and apply [PR-SLNK-008](PROFILE-seallink-authority-v1.md) before a new dispatch and during reconciliation. Submit the canonical signed invocation once. A timeout authorizes reconciliation only. Never switch signing profiles after a refusal.
     - Forbid these four fields on all other broker kinds. A plain `tool_auth_gateway` acquires no invocation authority or signer dependency.
  3. **`signing_broker`:** Endpoint acquisition requires only `custody-signer-v1` beyond the broker. Mediates policy-checked signing workflows over `custody-signer/1` (`PROFILE-custody-signer-v1`) with zero raw private-key exposure and zero untagged raw-hash signing.
  4. **`mcp_bridge`:** Endpoint acquisition additionally requires `mcp-v1` alone. Hosts `curator-mcp-bridge` (`PROFILE-mcp-v1`) out-of-sandbox so sandboxed MCP clients communicate exclusively over an allowlisted endpoint without in-sandbox secrets.
  5. **`mailbox_gateway`:** External station/messaging broker profile admitted strictly through `sandbox.allowed_service_brokers`.

- `PR-SBRK-004` (`decided`) **Declarative `curator-auth-adapter/2` Contract, `dependencies.auth`, `auth_adapter` Dependency Pin & `auth_delta` Consent Preimage:**
  1. **Origin & Template Safety (`AUTH_ADAPTER_ORIGIN_FORBIDDEN`, exit `3`):** `curator-auth-adapter/2` MUST contain strictly declarative fields matching `schemas/curator-auth-adapter.schema.json` (`additionalProperties: false`). Any foreign absolute URL outside the operator-pinned service origin MUST refuse **`AUTH_ADAPTER_ORIGIN_FORBIDDEN`** (`reason: "foreign_absolute_url"`), and any unapproved template variable in `template_vars` or carrier definitions MUST refuse **`AUTH_ADAPTER_ORIGIN_FORBIDDEN`** (`reason: "unapproved_template_variable"`).
  2. **`dependencies.auth` Resolution & `auth_adapter` Pin:** Skill `dependencies.auth` requires `service-broker-v1` enabled (`MODULE_UNSUPPORTED` if disabled), resolves into `curator-context-manifest/2`, and pins every resolved adapter inside `LaunchSpec.dependency_pins[]` with `kind: "auth_adapter"` using the canonical `curator-dependency-pin/2` JCS-object digest (`SPEC-01 §3.4.3`):
     ```text
     pin_digest = "sha256:" || hex(SHA256(
         ASCII("curator-dependency-pin/2") || 0x00 ||
         ASCII("auth_adapter") || 0x00 ||
         UTF8(pin_id) || 0x00 ||
         UTF8(JCS(adapter_object))
     ))
     ```
  3. **Subject-Scoped `auth_delta` Consent Preimage (`SPEC-01`, `SPEC-04`):** Any newly added or changed `dependencies.auth` adapter binding MUST obtain explicit operator consent in `curator-workspace-trust/2` (`DigestConsent.scope_kind == "auth_delta"`), refusing **`INTERACTION_REQUIRED`** (`reason: "auth_delta_confirmation_required"`) when unconfirmed. The canonical `curator-consent-target/2` preimage binds the closed 3-key JCS object **`{"adapter_digest", "service_id", "skill_id"}`**:
     ```text
     adapter_digest = "sha256:" || hex(SHA256(UTF8(JCS(adapter_object))))
     skill_id       = lowercase_hex(SHA256(UTF8(JCS(resource_id))))
                      # resource_id is the complete canonical ResourceID
                      # {scope, kind, source_id, dir, name} with kind == "skill" (SPEC-02 §3.1)
                      # yielding a 64-char lowercase hex SafeName preventing cross-source/dir replay
     target_digest  = "sha256:" || hex(SHA256(
         ASCII("curator-consent-target/2") || 0x00 ||
         ASCII("auth_delta") || 0x00 ||
         UTF8(JCS({ "adapter_digest": adapter_digest, "service_id": service_id, "skill_id": skill_id }))
     ))
     ```

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `service-broker-v1` disabled.
2. `WIRE_MEMBER` / `WIRE_SIZE` — malformed `curator-auth-adapter/2`, malformed `dependencies.auth`, or malformed `service-broker/1` envelope.
3. `AUTH_ADAPTER_ORIGIN_FORBIDDEN` — `foreign_absolute_url` or `unapproved_template_variable` in `curator-auth-adapter/2`.
4. `SERVICE_BROKER_FORBIDDEN` — `broker_not_in_allowlist` (requested broker absent from `sandbox.allowed_service_brokers`).
5. `POLICY_WIDENING_FORBIDDEN` — attempt to widen `sandbox.allowed_service_brokers` beyond System Policy or downgrade unsupported SigV4/HMAC/cert-pin schemes into sandbox secret exposure.
6. `INTERACTION_REQUIRED` — `auth_delta_confirmation_required` (missing subject-scoped `auth_delta` consent) or `auth_interactive_login_required` (headless login bootstrap needed).
7. `AUTH_PEER_ANCESTRY_MISMATCH` — `peer_pid_namespace_mismatch` (Linux `SO_PEERPIDFD` ancestry failure) or `peer_endpoint_unbound` (unregistered/revoked endpoint).
8. `TRANSPORT_ENDPOINT_DENIED` — disallowed HTTP method/path prefix outside `allowed_methods[]`/`allowed_path_prefixes[]`, SSRF/private target, or SigV4/HMAC/cert-pin refusal.
9. `SECRET_CARRIER_FORBIDDEN` — attempt to place raw upstream service secrets into `LaunchSpec`, `curator-auth-adapter/2`, or sandbox projections.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`service-broker-v1` module).
- **Vectors:** `d13-sbrk-*`, `d13-wire-auth-adapter-*`, and `d13-wire-service-broker-*` cases in `vectors/security-conformance.json`, `vectors/providers-and-envelopes.json`, and `vectors/wire-jcs-and-hashes.json`, covering all 5 `service-broker/1` ops, `sandbox.allowed_service_brokers` allowlist (`SERVICE_BROKER_FORBIDDEN`), `curator-auth-adapter/2` validation & `AUTH_ADAPTER_ORIGIN_FORBIDDEN`, `auth_adapter` pin & `auth_delta` consent preimage, Rung 2 `dummy_carrier` / ephemeral TLS / SigV4 fail-closed refusal, and Linux `SO_PEERPIDFD` peer binding (`AUTH_PEER_ANCESTRY_MISMATCH`).
