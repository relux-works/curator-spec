# PROFILE-model-fetcher-v1: Zero-Trust Model Weight Acquisition, Confinement & Content-Addressed Model Store

- **Version:** `2.0.0-draft.13`
- **Status:** `decided`
- **Module ID:** `model-fetcher-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Provider Role:** `model-fetcher/1` (9th registered role in [`registry/provider-roles.json`](../registry/provider-roles.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md)

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies Curator v2's zero-trust model weight acquisition contract behind the **`model-fetcher/1`** provider role (`describe`, `probe`, `fetch`, `cancel`), intentionally separated from local model serving (`network-gateway/1`) so download permissions, containment, quotas, and network egress rules are enforced BEFORE any weight I/O occurs.

- `PR-MFET-001` (`decided`) **Fail-Closed Module Gate & Separate Acquisition Boundary:** If `model-fetcher-v1` is disabled, `model-fetcher/1` provider envelopes and model-fetch operations MUST refuse `MODULE_UNSUPPORTED` with zero network traffic, subprocess launches, or staging writes. `model-fetcher/1` carries ZERO authority to serve inference traffic, modify managed homes, or promote files into the Content-Addressed Model Store without Core verification.
- **Explicit Non-Goals:** Does NOT serve inference requests (`PROFILE-network-gateway-v1`); does NOT trust BitTorrent v1 SHA-1 infohashes or remote HTTP `ETag`/`Content-Length` headers as cryptographic integrity proof; does NOT read ambient shell proxy or credential environment variables.

---

## 2. Honest Threat Model

- **SSRF & Credential Leakage on Model Mirrors / LFS Redirects:** Model registries frequently redirect to third-party S3/CDN endpoints. An attacker-controlled catalog source or open redirect could pivot to loopback/link-local/private IPs or steal a Hugging Face `Authorization: Bearer` header. Core enforces pre-I/O host allowlists (`network.allowed_model_hosts[]`), RFC 6890 global-unicast anti-SSRF on every hop, and mandatory `Authorization` header stripping on cross-origin redirects.
- **BitTorrent DHT/PEX/LPD & Unbounded Disk Exhaustion:** Enabling peer-to-peer weight fetches under enterprise `sensitive_egress == true` risks exfiltrating metadata over UDP DHT/LPD or landing unverified/extraneous files on disk. Therefore `bittorrent` is opt-in ONLY, unconditionally refused under `sensitive_egress == true` (zero DHT sockets), requires explicit `https://` trackers validated against `network.allowed_model_hosts[]` + anti-SSRF, runs `aria2c` strictly with fixed hardened argv, and aborts immediately if declared or written bytes exceed `sum(expected_files[].bytes)`.
- **Arbitrary Local File Disclosure & Symlink/Hardlink Smuggling:** An unguarded `local_file` fetcher or malicious external plugin could stage `/etc/shadow` or smuggle symlinks/hardlinks into CAS blobs. Core restricts `local_file` strictly to `network.local_file_allowed_roots[]` (empty by default -> admits nothing) and independently verifies `RelPosixPath`, `O_NOFOLLOW`, `st_nlink == 1`, zero extraneous files, exact byte length, and exact SHA-256 before CAS promotion.

---

## 3. Canonical Data Model & Schema References

- **Provider Operations:** `model-fetcher/1` (`describe`, `probe`, `fetch`, `cancel`) in [`schemas/curator-provider-ops.schema.json`](../schemas/curator-provider-ops.schema.json), with REQUIRED `curator-provider-envelope/2#binding.request_digest` on mutating `fetch` and `cancel` requests.
- **Catalog Model Artifacts & Sources:** `curator-catalog/2#/$defs/CatalogModelArtifact` & `CatalogModelSource` in [`schemas/curator-catalog.schema.json`](../schemas/curator-catalog.schema.json).
- **Policy Knobs:** `network.allowed_model_fetchers` (`default: ["https", "huggingface", "local_file"]`, `subset_of_system_patterns`, `empty_list_meaning: "admits_nothing"`), `network.allowed_model_hosts` (`nullable_string_set`, `standard: null`, `hardened: []`), and `network.local_file_allowed_roots` (`default: []`) in [`registry/knobs.json`](../registry/knobs.json).
- **Multi-File Shard Digest Domain:** `curator-model-bundle-sha256/2` registered in [`registry/object-types.json`](../registry/object-types.json) and defined in [`SPEC-01 §3.4.3`](../spec/SPEC-01-wire-and-crypto.md).

---

## 4. Deterministic Fetcher Policy, Staging Verification & CAS GC Rules

- `PR-MFET-002` (`decided`) **Zero-Trust Fetcher Policy Gate (Authority Bounded BEFORE I/O):**
  1. **Fetcher Allowlist:** The provider ID matches `^[a-z][a-z0-9_-]{0,63}$`. Reject wildcards. Non-built-in IDs require an explicitly admitted, trusted external provider. On wire, the fetcher must match `source.fetcher` and built-in locators are mutually exclusive. Probe and fetch use the same host and root validators. A runtime HTTP or Hugging Face transfer requires a nonempty `target_url`. On wire, `huggingface` requires `huggingface.co` to be covered by any non-null `allowed_model_hosts[]` ceiling (`TRANSPORT_ENDPOINT_DENIED`), and any non-built-in fetcher without a validated `local_file` `path` (or runtime `target_url`) MUST refuse `TRANSPORT_ENDPOINT_DENIED` whenever `allowed_model_hosts` is empty `[]` (including the `hardened` default `[]`). Every `staging_dir` on BOTH `ModelFetcherFetchRequest` and `ModelFetcherCancelRequest` MUST satisfy EB-H1 private absolute path hygiene (`WIRE_MEMBER`). In hardened posture an omitted host ceiling admits nothing.  Requested `fetcher` MUST belong to effective `network.allowed_model_fetchers[]` (default `["https", "huggingface", "local_file"]`; empty `[]` admits nothing -> `POLICY_WIDENING_FORBIDDEN`, `reason = "model_fetcher_disallowed"`).
  2. **`https`:** Enforces TLS `>= 1.2`, native OS trust store, optional HTTP `Range` resume, `network.allowed_model_hosts[]` when non-null (explicit `[]` admits nothing -> `TRANSPORT_ENDPOINT_DENIED`, `reason = "model_host_not_allowlisted"`), RFC 6890 anti-SSRF on initial target and every redirect hop (`TRANSPORT_ENDPOINT_DENIED`, `reason = "ssrf_blocked"`), and strips `Authorization` on cross-origin redirects.
     Use the SHA-256-pinned [Public Suffix List](../data/public-suffix-list.json) in `spec-config.json` without a network lookup. Both `icann_suffixes` and `private_suffixes` participate, including the additional private boundary `amazonaws.com`. Strip one optional leading dot. Require at least two lowercase ASCII DNS labels, letters or digits at both ends and only letters, digits and hyphens within, 1–63 octets per label and at most 253 octets total before the optional prefix. Validate the stripped host as a strict IDNA2008 / Punycode A-label hostname (`SPEC-01 §3.2.8`, rejecting malformed Punycode, fullwidth dots, Bidi controls, and non-NFC decoded labels). Reject `localhost` and its descendants, decimal and hexadecimal final labels (including octal-looking forms), literals, wildcards and trailing dots. Compare DNS labels right to left. Match literal suffixes and a leftmost `*.` consuming one label. An exception `!` wins and removes the exception rule's leftmost label. Otherwise take the longest match, defaulting to the final label. Reject the entire rule if its host is the resulting public suffix, if its host is a wildcard parent (`*.<host>` in the PSL, e.g. `compute.amazonaws.com`, `kawasaki.jp`, `nom.br`, `run.app`, `azurecontainer.io`), or if the rule starts with a leading dot and its host is a strict multi-label ancestor of any non-exception PSL rule (e.g. `.on.aws`, `.amazoncognito.com`, `.run.app`, `.databricksapps.com`). An exact host matches only itself. A leading dot denotes proper descendants at label boundaries. For disjointness also treat the dotted and undotted spelling of the same apex as overlapping.
  3. **`huggingface`:** Requires pinned 40/64-hex commit `revision`, optional token strictly from OS secret store/broker (never ambient env), same `allowed_model_hosts[]` and anti-SSRF enforcement, and strips `Authorization: Bearer` on cross-origin S3/CDN LFS redirects.
  4. **`local_file`:** Source path MUST resolve no-follow (`O_NOFOLLOW`) inside an explicit root listed in `network.local_file_allowed_roots[]` (empty `[]` admits nothing -> `TRANSPORT_ENDPOINT_DENIED`, `reason = "local_file_root_denied"`).
     Reject a relative or bare root, shared temp path, traversal or unsafe component at staging, probe, fetch, catalog load, policy composition and runtime. Normalize either drive separator before the EB-H1 check, compare path components case-sensitively and require a strict descendant. The root itself is never a source file.
  5. **Opt-In `bittorrent` (Hardened `aria2c`):**
     - **Unconditionally refused whenever `network.sensitive_egress == true`** (`POLICY_WIDENING_FORBIDDEN`, `reason = "model_fetcher_disallowed"`, zero DHT sockets).
     - Requires `"bittorrent"` explicitly enabled in effective `network.allowed_model_fetchers[]`.
     - **Requires explicit `https://` tracker URL(s)** (`&tr=` in `magnet:` or `announce` in `.torrent`); trackerless magnets MUST refuse fail-closed **`TRANSPORT_ENDPOINT_DENIED`** (`reason = "model_fetcher_tracker_required"`) because DHT/PEX/LPD are disabled.
     - Accept a 40-hex or 32-character Base32 `btih` or SHA-256 multihash `btmh:1220<hex64>`. Restrict `magnet:` query parameters strictly to the closed allowlist `{xt, tr, dn, xl}` with raw unencoded lowercase parameter keys: forbid percent-encoded key names (e.g. `&%74r=`) and forbid ALL parameters outside `{xt, tr, dn, xl}` — specifically including BEP 19 web seeds (`ws`, `as`), BEP 9 exact sources (`xs`), peer hints (`x.pe`), and indexed tracker keys (`tr.<n>`). Split on raw ampersands, reject any non-allowlisted raw parameter key (`WIRE_MEMBER` on schema / `TRANSPORT_ENDPOINT_DENIED` semantically), percent-decode each `tr` value once, require at least one HTTPS tracker, and reject any unsafe tracker, including later occurrences. Validate the torrent metadata URL independently. Recheck every resolved address including `resolved_ip` at connection time.
     - Validates EVERY tracker host against `network.allowed_model_hosts[]` + RFC 6890 anti-SSRF BEFORE invoking `aria2c`.
     - Invokes `aria2c` strictly with fixed hardened argv: `--no-conf --seed-time=0 --enable-dht=false --enable-dht6=false --enable-peer-exchange=false --bt-enable-lpd=false --enable-rpc=false --bt-save-metadata=false --allow-overwrite=false --auto-file-renaming=false --follow-torrent=mem --listen-port=<single-ephemeral-port>` (plus `--select-file=<indices>` for `.torrent` or `--select-file=1` for single-file magnets, `--dir <staging_dir>`, and strict pre-flight total-size cap canceling and wiping staging immediately if declared or written bytes exceed `sum(expected_files[].bytes)`).
  6. **External `model-fetcher/1` Plugins:** MUST pass external binary custody checks (`executable_sha256` + non-writable ancestry, `PROVIDER_BINARY_UNTRUSTED`), zero ambient secrets, handle-relative `staging_dir`, bounded disk/time quotas, and mandatory OS containment in `hardened` (`CONTAINMENT_UNAVAILABLE` if unavailable).

- `PR-MFET-003` (`decided`) **Staging Containment, Exact Inventory, `curator-model-bundle-sha256/2` & CAS Promotion:**
  1. Before initiating transfer, Core checks free disk space and exact total `bytes` cap (`sum(expected_files[].bytes) <= max_bytes_quota`, refusing `RESOURCE_LIMIT_EXCEEDED` on overflow) and creates a private `0700` staging directory `<manager-home>/models/.staging/<tx>/`.
  2. After transfer completes (BEFORE CAS promotion), Core independently verifies EVERY staged file inside `<staging_dir>`:
     - canonical NFC `RelPosixPath` (forbidding escapes, symlinks, hardlinks `st_nlink != 1`, and special files -> `TREE_UNSAFE`);
     - exact file inventory matching `expected_files[]` with **zero extraneous files** (`MODEL_DIGEST_MISMATCH`, `reason = "model_extraneous_file"`);
     - exact byte count (`observed_bytes == expected.bytes` -> `MODEL_DIGEST_MISMATCH`, `reason = "model_size_mismatch"`);
     - exact lowercase 64-hex SHA-256 (`observed_sha256 == expected.sha256` -> `MODEL_DIGEST_MISMATCH`, `reason = "model_digest_mismatch"`, NEVER trusting BitTorrent v1 SHA-1 infohashes alone!).
  3. **Canonical Multi-File Shard Bundle Digest (`curator-model-bundle-sha256/2`):** For sharded model weights (which exceed `registry/limits.json`'s `64 MiB`/`512 MiB` `curator-dir-tree-sha256/2` caps), Core computes:
     `sha256:<hex(SHA256("curator-model-bundle-sha256/2\x00" || JCS(entries)))>`
     where `entries` is the array of `{"bytes": b, "rel_path": rp, "sha256": h}` objects sorted **strictly ascending by raw UTF-8 byte order of canonical `rel_path`**. Duplicate `rel_path` entries MUST refuse fail-closed (`WIRE_MEMBER`). Permuted input order MUST produce byte-identical digests. All inventories, including catalog files, profile extras, expected and staged files, and digest inputs, MUST pass CR-LOCK-005 across the entire set (including folded prefix aliases and ignored OS segments). Only the three declared keys contribute. The runtime checks optional `kind` and `nlink` separately. Refuse duplicate staged runtime paths even if every byte agrees. Validate `ModelFetcherFetchResponse` against the recomputed digest and sum of sizes (`MODEL_DIGEST_MISMATCH`), after rejecting structurally invalid or duplicate paths (`WIRE_MEMBER`).
  4. On ANY digest, size, or inventory mismatch, Core MUST immediately delete `<staging_dir>` and refuse **`MODEL_DIGEST_MISMATCH`**. Only verified files promote atomically to `<manager-home>/models/blobs/sha256/<hex64>`.

- `PR-MFET-004` (`decided`) **Content-Addressed Model Store & Complete 5-Root GC Protection:** Multiple model presets sharing identical weights deduplicate onto a single blob `<manager-home>/models/blobs/sha256/<hex64>`. `curator gc` and `local-model remove --purge-blobs` MUST hold the local-model lock and protect ALL **5** GC reachability roots before unlinking any unreferenced blob:
  1. Installed `curator-local-model-profile/2` profiles (`weights_sha256` and `extra_model_files[].sha256`);
  2. Active `managed_shared` engine leases;
  3. Active `managed_per_session` engines;
  4. In-progress staging/install transactions (`<manager-home>/models/.staging/<tx>/`);
  5. Pending atomic publication journals (`curator-journal/2`).
  If any root is unreadable, GC MUST NOT unlink blobs (`STATE_CONTENTION`, `reason = "gc_reachability_unavailable"`).

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `model-fetcher-v1` disabled.
2. `WIRE_MEMBER` — malformed envelope/request, duplicate `rel_path` in `expected_files[]`, or missing `binding.request_digest` on `fetch`/`cancel`.
3. `PROVIDER_BINARY_UNTRUSTED` / `CONTAINMENT_UNAVAILABLE` — untrusted external fetcher binary or missing mandatory containment in `hardened`.
4. `POLICY_WIDENING_FORBIDDEN` — `model_fetcher_disallowed` (`fetcher` not in `network.allowed_model_fetchers[]` or `bittorrent` under `network.sensitive_egress == true`).
5. `TRANSPORT_ENDPOINT_DENIED` — `model_fetcher_tracker_required`, `model_host_not_allowlisted`, `local_file_root_denied`, or `ssrf_blocked`.
6. `RESOURCE_LIMIT_EXCEEDED` — declared or written transfer bytes exceed `max_bytes_quota` or free disk quota.
7. `TREE_UNSAFE` — symlink, hardlink (`st_nlink != 1`), special file, or unsafe `RelPosixPath` in staging directory.
8. `MODEL_DIGEST_MISMATCH` — `model_extraneous_file`, `model_size_mismatch`, `model_digest_mismatch`, or `model_bundle_digest_mismatch` (staging deleted immediately).
9. `STATE_CONTENTION` — unreadable GC reachability root (`gc_reachability_unavailable`).

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`model-fetcher-v1` module).
- **Vectors:** `w4b-mfet-*` and `w4b-digest-model-bundle-*` cases in `vectors/security-conformance.json` and `vectors/refusal-coverage-matrix.json`.
