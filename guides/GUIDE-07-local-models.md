# GUIDE-07: Local Models & Shared VRAM

> **Status:** Informative (non-normative) for **Curator `2.0.0-draft.14`**. Normative requirements live in [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`PROFILE-model-fetcher-v1`](../profiles/PROFILE-model-fetcher-v1.md), [`PROFILE-network-gateway-v1`](../profiles/PROFILE-network-gateway-v1.md), [`schemas/curator-local-model-profile.schema.json`](../schemas/curator-local-model-profile.schema.json), [`schemas/curator-catalog.schema.json`](../schemas/curator-catalog.schema.json), and [`registry/commands.json`](../registry/commands.json).

Running local LLMs for coding agents usually causes two operational problems: each tool spawns its own duplicate inference process (exhausting unified memory or GPU VRAM), and multi-gigabyte weight files get pulled from unpinned URLs with ad-hoc shell flags. Curator addresses both by splitting **zero-trust weight acquisition (`model-fetcher/1`)** from **reference-counted local serving (`network-gateway/1`, `driver: "local-loopback-backend"`)** over a shared content-addressed model store.

---

## 1. Architecture: Separating Acquisition from Serving

Curator isolates downloading from serving behind two distinct Optional Conformance Modules:

| Responsibility | Module & Provider Role | Authority Boundary |
| --- | --- | --- |
| **Weight acquisition** | `model-fetcher-v1` · `model-fetcher/1` (`describe`, `probe`, `fetch`, `cancel`) | Bounded **before I/O** by fetcher allowlist, host allowlist, anti-SSRF, and disk quotas. Writes strictly to a private `0700` staging directory; has zero authority to serve inference or promote files into CAS without Core SHA-256 verification. |
| **Inference serving** | `network-gateway-v1` · `network-gateway/1` (`driver: "local-loopback-backend"`) | Serves verified CAS blobs over a short-path `0700` POSIX UDS or loopback endpoint using a closed engine flag compiler and reference-counted `managed_shared` holders. Has zero authority to download model weights or install engines. |

### Local Model CLI Workflow

All verbs below are registered in [`registry/commands.json`](../registry/commands.json) (`pull` and `install` require both `network-gateway-v1` and `model-fetcher-v1`; the remaining verbs require `network-gateway-v1`):

```bash
# 1. Size compatible quantizations strictly offline (read-only, zero network calls)
curator local-model recommend --json

# 2. Fetch and SHA-256-verify model weights into the content-addressed store
curator local-model pull coder-32b-q4
curator local-model install coder-32b-q4

# 3. Inspect installed profiles and running backend status (read-only)
curator local-model list --json
curator local-model status coder-32b-q4 --json

# 4. Start, use across multiple concurrent sessions, and stop safely
curator local-model start coder-32b-q4
curator run api --profile reviewer --gateway local-coder --harness codex-cli
curator local-model stop coder-32b-q4        # refuses LEASE_CONFLICT if live holders exist (use --force to drain)

# 5. Remove a profile and optionally purge unreferenced CAS blobs (5-root GC protected)
curator local-model remove coder-32b-q4 --purge-blobs
```

---

## 2. Offline Hardware Sizing & Quantization Recommendations

Before downloading tens of gigabytes of weights, `curator local-model recommend [--json]` evaluates the local machine's accelerator (`metal`, `cuda`, `rocm`, `cpu`) and available memory strictly offline — zero writes, zero locks, zero network calls — against catalog artifact descriptors (`curator-catalog/2#/$defs/CatalogModelArtifact`):

- **`min_hardware` & `recommended_hardware`:** Match accelerator compatibility (`["metal", "cuda", "rocm", "cpu"]`) and minimum/recommended `memory_gb`.
- **Closed `launch_presets`:** Every catalog model artifact defines typed, non-executable presets (`min_memory_gb`, `ctx_size`, `gpu_layers`, `flash_attn`, `cache_type_k`, `cache_type_v`, `parallel`, integer fixed-point `temperature_milli`, `jinja`, `reasoning_format`). Any catalog attempting to inject `executable`, `extra_args[]`, or shell strings refuses **`CATALOG_EXECUTABLE_FORBIDDEN`** (exit `3`).

**Sizing rule of thumb for concurrent coding agents:** Reserve memory not only for the quantized weights (`gguf`, `safetensors`, or `mlx`), but also for KV cache across `parallel` concurrent slots (`cache_type_k`/`cache_type_v`: `"q8_0"` or `"q4_0"` significantly reduces KV pressure at `ctx_size >= 32768`) plus OS and build-toolchain headroom.

---

## 3. Zero-Trust Weight Acquisition (`model-fetcher/1`)

Every fetch is gated by three monotone knobs in [`registry/knobs.json`](../registry/knobs.json) **before any socket opens or subprocess starts** (`PROFILE-model-fetcher-v1 PR-MFET-002`):

- **`network.allowed_model_fetchers`** (`subset_of_system_patterns`, default `["https", "huggingface", "local_file"]`; empty `[]` admits nothing -> `POLICY_WIDENING_FORBIDDEN`, `model_fetcher_disallowed`).
- **`network.allowed_model_hosts`** (`nullable_string_set`, `standard` default `null`, **`hardened` default `[]` admitting nothing** -> `TRANSPORT_ENDPOINT_DENIED`, `model_host_not_allowlisted`). Host rules are validated offline against the pinned Public Suffix List (`data/public-suffix-list.json`) with exact host or leading-dot subdomain matching (no `*`, no IP literals, no bare public suffixes).
- **`network.local_file_allowed_roots`** (`subset_of_system_patterns`, default `[]` admitting nothing -> `TRANSPORT_ENDPOINT_DENIED`, `local_file_root_denied`).

### Supported Fetchers & Hardening Rules

| Fetcher | Required Locator | Security & Anti-SSRF Enforcement |
| --- | --- | --- |
| **`https`** | `url` (`https://...`) | TLS `>= 1.2`, native OS trust store, `allowed_model_hosts[]`, full RFC 6890 global-unicast anti-SSRF on initial host and every redirect hop (`ssrf_blocked`), strips `Authorization` on cross-origin redirects. |
| **`huggingface`** | `repo`, pinned 40/64-hex `revision`, `file` | Requires `huggingface.co` admitted by `allowed_model_hosts[]`; optional token comes strictly from OS secret store/broker (never ambient env); strips `Authorization: Bearer` on cross-origin S3/CDN LFS redirects. |
| **`local_file`** | Absolute `path` | Must be a strict descendant inside `local_file_allowed_roots[]` (root itself is never a source file; shared temp paths and traversals rejected), verified with `O_NOFOLLOW`. |
| **`bittorrent`** *(opt-in)* | `magnet` or `torrent_url` | **Unconditionally refused whenever `network.sensitive_egress == true`** (`model_fetcher_disallowed`, zero DHT sockets). Requires explicit `https://` tracker(s) validated against `allowed_model_hosts[]` + anti-SSRF (`model_fetcher_tracker_required` on trackerless magnets), closed magnet query allowlist `{xt, tr, dn, xl}` (no BEP 19 web seeds or peer hints), and fixed hardened `aria2c` argv (`--enable-dht=false --enable-peer-exchange=false --bt-enable-lpd=false --seed-time=0`) with strict pre-flight size cap. |
| **External plugins** | Registered `model-fetcher/1` ID | Requires `executable_sha256` pin + non-writable ancestry (`PROVIDER_BINARY_UNTRUSTED`), zero ambient secrets, bounded quotas, and mandatory OS containment in `hardened` (`CONTAINMENT_UNAVAILABLE`). |

---

## 4. Staging Verification, `curator-model-bundle-sha256/2` & 5-Root CAS GC

Before transfer begins, Core checks free disk space and confirms `sum(expected_files[].bytes) <= max_bytes_quota` (`RESOURCE_LIMIT_EXCEEDED`), creating a private `0700` staging directory at `<manager-home>/models/.staging/<tx_id>/`.

After the fetcher finishes — and **before** any file enters the Content-Addressed Model Store — Core independently verifies every staged entry (`PR-MFET-003`):
1. Canonical NFC `RelPosixPath`, `O_NOFOLLOW`, regular file with `st_nlink == 1`, zero symlinks, hardlinks, or special files (`TREE_UNSAFE`).
2. Exact inventory matching `expected_files[]` with **zero extraneous files** (`MODEL_DIGEST_MISMATCH`, `model_extraneous_file`).
3. Exact byte length (`observed_bytes == expected.bytes` -> `model_size_mismatch`) and exact lowercase 64-hex SHA-256 (`observed_sha256 == expected.sha256` -> `model_digest_mismatch`; BitTorrent SHA-1 infohashes and HTTP `ETag` headers are never trusted as integrity proofs).
4. For multi-file sharded models (which exceed the `64 MiB` / `512 MiB` limits on `curator-dir-tree-sha256/2`), Core computes the canonical **`curator-model-bundle-sha256/2`** digest over `{bytes, rel_path, sha256}` entries sorted strictly ascending by raw UTF-8 byte order of `rel_path`:
   ```text
   bundle_digest = "sha256:" || hex(SHA256("curator-model-bundle-sha256/2\x00" || JCS(sorted_entries)))
   ```

On any mismatch, Core immediately deletes `<staging_dir>` and refuses **`MODEL_DIGEST_MISMATCH`** (exit `3`). Verified blobs promote atomically under Tier-4 `locks/local-model.lock` into `<manager-home>/models/blobs/sha256/<hex64>`, deduplicating identical weights across profiles and presets.

### Five-Root Garbage Collection Protection (`PR-MFET-004`)

Both `curator gc` and `curator local-model remove <model> --purge-blobs` hold `locks/local-model.lock` and protect **all five** reachability roots before unlinking any unreferenced blob:
1. Installed `curator-local-model-profile/2` profiles (`weights_sha256` and `extra_model_files[].sha256`);
2. Active `managed_shared` engine leases;
3. Active `managed_per_session` engines;
4. In-progress staging transactions (`<manager-home>/models/.staging/<tx>/`);
5. Pending atomic publication journals (`curator-journal/2`).

If **any** reachability root is unreadable, GC obeys the Zero-Deletion Law, deletes zero blobs, and returns `STATE_CONTENTION` (`gc_reachability_unavailable`).

---

## 5. Local Model Profiles, Closed Engine Presets & Shared VRAM

An operator-owned local model profile (`curator-local-model-profile/2`, [`schemas/curator-local-model-profile.schema.json`](../schemas/curator-local-model-profile.schema.json)) binds a verified CAS blob, an inference engine (`llama.cpp`, `strata`, `mlx-lm`, `vllm`, `ollama`, or `custom`), a lifecycle mode, and closed runtime parameters (using integer fixed-point `temperature_milli` to keep wire JSON float-free per `SPEC-01`):

```json
{
  "type": "curator-local-model-profile/2",
  "schema_version": 2,
  "model_profile_id": "coder-32b-q4",
  "driver": "local-loopback-backend",
  "engine": "llama.cpp",
  "lifecycle_mode": "managed_shared",
  "executable": "/opt/homebrew/bin/llama-server",
  "executable_closure_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "weights_path": "/var/lib/curator/models/blobs/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "weights_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "runtime_params": {
    "ctx_size": 32768,
    "gpu_layers": 99,
    "flash_attn": "on",
    "cache_type_k": "q8_0",
    "cache_type_v": "q8_0",
    "parallel": 4,
    "temperature_milli": 200,
    "jinja": true,
    "reasoning_format": "auto"
  },
  "served_model_id": "coder-32b-q4",
  "dialects": ["openai_chat", "openai_responses", "anthropic"],
  "readiness_probe": {
    "path": "/health",
    "timeout_seconds": 60
  },
  "idle_shutdown_seconds": 900,
  "no_cloud_fallback": true
}
```

### Lifecycle Modes & Shared VRAM (`managed_shared`)

| `lifecycle_mode` | Engine Ownership | Best Used For |
| --- | --- | --- |
| **`managed_shared`** | Curator spawns one engine instance keyed by `instance_generation` + `(model_profile_id, executable_closure_id, weights_sha256, params_digest)` and tracks active sessions via kernel-incarnation holder leases `{pid, uid, boot_id, start_time}` in `<manager-home>/state/models/<id>/holders.json`. | Concurrent agent sessions sharing one large weight footprint in GPU/unified VRAM, with automatic `idle_shutdown_seconds`. |
| **`managed_per_session`** | Curator spawns and tears down a dedicated engine per session. | Strict per-session memory isolation or different `ctx_size`/`temperature_milli` experiments. |
| **`attached`** | Connects strictly to an operator-declared `attached_endpoint` (`http://127.0.0.1[:port]`, `http://[::1][:port]`, or a private absolute POSIX UDS path `<= 96` UTF-8 bytes — zero paths, queries, fragments, or public IPs). | Pre-existing local inference servers (such as a managed `ollama` or `vllm` daemon). |

Calling `curator local-model stop <model>` on a `managed_shared` engine while verified holders are active refuses **`LEASE_CONFLICT`** (`reason: "model_holders_active"`, exit `4`). Pass `--force` to transition to `draining` and terminate only the incarnation-verified managed engine.

### Engine Containment, Closed Flag Compiler & Dialect Matching

When Curator launches a managed POSIX engine (`llama-server`), it enforces (`PROFILE-network-gateway-v1 PR-NGTW-005`):
- **Short-path `0700` UDS binding:** Binds `<manager-home>/r/<12hex>.sock` (`<= 96` UTF-8 bytes — paths exceeding `96` bytes refuse `WIRE_MEMBER` on wire / `RESOURCE_LIMIT_EXCEEDED` at runtime).
- **Scrubbed environment & Core-last flags:** Strips `LLAMA_ARG_*`, `LLAMA_API_KEY`, `DYLD_*`, and `LD_*`, then appends Core-owned flags last (`--host`, `--api-key-file`, `--offline`, `--no-webui`, `--no-slots`).
- **Closed `operator_extra_args` grammar:** Only a closed allowlist of numeric/enum flags (`--mlock`, `--no-mmap`, `--threads`/`-t`, `--batch-size`/`-b`, `--n-predict`/`-n`, `--top-k`, `--top-p`, `--min-p`, `--repeat-penalty`, `--mirostat`, `--seed`, `--numa`, `--prio`) is accepted in `standard` posture. Under **`network.sensitive_egress == true` or `hardened` posture**, `operator_extra_args[]` MUST be empty (`POLICY_WIDENING_FORBIDDEN`, `operator_extra_args_forbidden`).
- **Strict harness dialect matching:** Codex CLI requires `"openai_responses"` in `dialects[]`; Claude Code requires `"anthropic"` in `dialects[]`. Mismatches fail closed before launch with **`NETWORK_ROUTE_CONFLICT`** (`reason: "gateway_dialect_unsupported"`).

---

## 6. Containment Guarantees & Zero Silent Cloud Fallback

### No Silent Cloud Fallback (`no_cloud_fallback: true`)

Setting `"no_cloud_fallback": true` guarantees that if the local inference engine is stopped, crashes, fails its `readiness_probe`, or lacks a matching dialect, Curator fails closed (`NETWORK_ROUTE_UNAVAILABLE` / `NETWORK_ROUTE_CONFLICT`) and **never** silently redirects prompts to a cloud API or falls back to direct egress.

Be clear on the Tier-1 vs. Tier-2 boundary (`PROFILE-network-gateway-v1 §2`):
- On a **Tier-1 same-UID workstation** without an OS sandbox, `no_cloud_fallback` is enforced by the gateway and harness route configuration (cooperative routing).
- Combining a local model gateway with **`sandbox-runtime-v1`** (`--sandbox`, `default_egress: "deny"`, allowing only the local model gateway endpoint) enforces **kernel-level zero external egress** so neither the harness nor any agent-spawned tool can contact external hosts.

### Enterprise `sensitive_egress` & `hardened` Controls

The cross-knob rule in [`SPEC-04 CR-PLCY-005`](../spec/SPEC-04-config-policy-and-trust.md) protects enterprise fleets from unapproved local inference binaries:
- Whenever `network.sensitive_egress` is `true` (always forced in `hardened` posture), effective `network.allow_local_models` is forced to **`false`** (`POLICY_WIDENING_FORBIDDEN`, `local_models_forbidden_under_sensitive_egress`) unless **System Policy** explicitly sets `network.allow_local_models: true`.
- Even when System Policy enables `allow_local_models: true` alongside `sensitive_egress: true`:
  - Managed engine binaries must carry an admin-pinned `executable_closure_sha256` (executed from a manager-owned content-addressed copy in `hardened`);
  - `attached` endpoints and `engine: "custom"` are forbidden unless explicitly allowlisted in System Policy's `sensitive_local_models.<id>` map (matching `modes[]` and `executable_closure_sha256`);
  - `bittorrent` fetching and `operator_extra_args[]` remain unconditionally forbidden.

### Troubleshooting Local Model Refusals

| Refusal Code (Exit) | Typical Cause | Resolution |
| --- | --- | --- |
| `MODEL_DIGEST_MISMATCH` (`3`) | Staged file size, SHA-256, bundle digest, or inventory did not match expected manifest (staging auto-deleted). | Verify upstream catalog pin and re-run `curator local-model pull <model>`. |
| `CATALOG_EXECUTABLE_FORBIDDEN` (`3`) | Catalog `launch_presets` included `executable`, `extra_args[]`, or shell strings. | Remove executable fields from `catalog.json`; pin engine binaries strictly in operator/system profiles. |
| `POLICY_WIDENING_FORBIDDEN` (`3`) | `allow_local_models` blocked under `sensitive_egress`, disallowed fetcher (`bittorrent`), or non-empty `operator_extra_args` in `hardened`. | Inspect `curator config effective --json`; align with System Policy or remove `operator_extra_args`. |
| `TRANSPORT_ENDPOINT_DENIED` (`3`) | Download host absent from `allowed_model_hosts[]` (default `[]` in `hardened`), SSRF target, missing HTTPS tracker, or `local_file` outside `local_file_allowed_roots[]`. | Allowlist the exact HTTPS host or local root in policy (never wildcard `*` or public suffixes). |
| `NETWORK_ROUTE_CONFLICT` (`3`) | Harness requires a dialect not present in `dialects[]` (e.g., `openai_responses` for Codex CLI or `anthropic` for Claude Code). | Select a model/engine preset declaring the required dialect. |
| `LEASE_CONFLICT` (`4`) | `curator local-model stop` called while live `managed_shared` holders are active (`model_holders_active`). | Close active sessions first, or pass `curator local-model stop <model> --force`. |
| `RESOURCE_LIMIT_EXCEEDED` (`3`) | Transfer size exceeds `max_bytes_quota` / free disk space, or UDS path exceeds `96` UTF-8 bytes. | Free disk space, choose a smaller quantization via `curator local-model recommend`, or shorten `<manager-home>`. |
