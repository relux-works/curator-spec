# SPEC-02: Manifests, Unified Two-Scope Algebra, and Hardened Transport

- **Version:** `2.0.0-draft.2`
- **Status:** `draft` (normative rules tagged `decided` or `open`; open items tracked in [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md))
- **Evidence / Maturity:** `prose`
- **Normative Language:** RFC 2119 and RFC 8174
- **Registries:** [`registry/scopes.json`](../registry/scopes.json), [`registry/resource-kinds.json`](../registry/resource-kinds.json), [`registry/object-types.json`](../registry/object-types.json), [`registry/refusal-codes.json`](../registry/refusal-codes.json), [`registry/limits.json`](../registry/limits.json), [`registry/toolchain-floors.json`](../registry/toolchain-floors.json)
- **Schemas:** [`schemas/curator-skill.schema.json`](../schemas/curator-skill.schema.json), [`schemas/curator-skillfile.schema.json`](../schemas/curator-skillfile.schema.json), [`schemas/curator-context-manifest.schema.json`](../schemas/curator-context-manifest.schema.json)

---

## 1. Scope and Explicit Non-Goals

`SPEC-02` defines Curator v2's unified two-scope model (`project`, `profile` with reserved implicit `"default"` profile replacing legacy global state), canonical authored manifests (`agent-skill.json`, `Skillfile.json`, `Skillfile.dev.json`, `context-manifest.json`), first-class manifestless skills, deterministic version/dependency resolution, legacy v1 input translation, and the single hardened Git, HTTP, and attended hardware-key SSH transport contract shared across every acquisition lane.

### 1.1 Explicit Non-Goals
- Does NOT define lockfile persistence, filesystem materialization, or store GC (`SPEC-03`).
- Does NOT define machine/system configuration policy or trust verification (`SPEC-04`).
- Does NOT execute skill-controlled code during acquisition or resolution (`CR-ARCH-001`).

---

## 2. Honest Threat Model

- **Hostile Upstream Repositories:** A declared Git repository or local directory may contain malicious `.git/hooks`, `core.fsmonitor` triggers, `ext::` protocol exploits, clean/smudge checkout filters, symlinks escaping the repository root, repointed tags, or embedded URL credentials. Core neutralizes all of these before reading repository contents (`CR-MNFT-009`).
- **Content Never Selects Machine Policy (`CR-MNFT-001`, `decided`):** Authored manifests (`agent-skill.json`, `Skillfile.json`, `context-manifest.json`), overlays, and remote repositories MUST NEVER select credential stores, network routes, permission levels, provider binaries, or trust roots. A repository may declare requirements or propose substitutions; only machine/system policy and explicit digest-bound operator consent may apply them.
- **Git Commit OIDs Are Availability Locators Only:** Because public Git forges still use SHA-1 object IDs, commit OIDs and tag-to-commit bindings establish transport continuity only; cryptographic authenticity binds strictly to Curator's `curator-dir-tree-sha256/2` / `curator-dir-tree-sha512/2` digests (`SPEC-01`, `SPEC-04`).
- **HTTP Cross-Origin Credential Leakage:** Redirect chains across origins or `https -> http` downgrades can exfiltrate bearer tokens or basic auth headers if implementations compare only adjacent hops; `CR-MNFT-010` mandates comparison against the **original** request origin at every hop.

---

## 3. Canonical Data Model

### 3.1 Unified Two-Scope Algebra & Canonical ResourceID (`CR-MNFT-002`, `decided`)
1. Every conforming `core-manager` MUST support both scopes registered in [`registry/scopes.json`](../registry/scopes.json):
   - **`project`** — repository root containing `Skillfile.json` (plus optional non-committed local `Skillfile.dev.json`), materializing into `.agents/`.
   - **`profile`** — named machine scope (`<manager-home>/scopes/profiles/<name>/Skillfile.json`), selected via `--profile <name>` or `CURATOR_PROFILE` (or interactive human `defaults.profile` in `SPEC-04`; never mutated implicitly by `install`). The reserved profile name **`"default"`** replaces legacy global scope cleanly with zero separate algebra (`<manager-home>/scopes/profiles/default/Skillfile.json`).
2. **Canonical 5-Part Resource Identity:** Every resource across both scopes is uniquely identified by:
   `ResourceID = (scope, kind, source_id, dir, name)`
   where `kind` is registered in [`registry/resource-kinds.json`](../registry/resource-kinds.json) and `dir` is the normalized relative subdirectory inside `source_id` (`""` for source root).
3. **`dir` Identity Mandate (closes `G02-C01`):** `dir` is an immutable component of resource identity everywhere:
   - Lockfile keying, freshness checks, and update deltas MUST include `(kind, source_id, dir, name)`.
   - Changing `dir` at the same `source_id` and commit MUST be classified as a `moved` member in lock deltas and MUST fire all system/tool/MCP confirmation triggers identically to a version or commit change.

### 3.2 Canonical Skill Manifest (`curator-skill/2`) & Manifestless Skills (`CR-MNFT-003`, `decided`)
1. A skill root directory MUST contain `SKILL.md` (exact case; case-fold collisions refuse `TREE_UNSAFE`, `SPEC-01`).
2. **Manifested Skills:** An `agent-skill.json` (`type: "curator-skill/2"`, [`schemas/curator-skill.schema.json`](../schemas/curator-skill.schema.json)) declares:
   - `name` (`SafeName`), `version` (`Semver`), optional `description` (skill localization is intentionally excluded from Core v2; any optional UI localization metadata belongs strictly in `extensions.non_critical` and NEVER affects `tree_digest`, `lock_digest`, or `evaluate_currentness`);
   - optional `min_spec_version` (`Semver`; if higher than the manager's supported spec version, refuse `MANIFEST_INVALID`);
   - optional `sources` map (named upstream repositories referenced by `dependencies.skills[]`, subject to identical endpoint hygiene and machine allowlists as `Skillfile.json`);
   - optional `capabilities[]` (closed tokens from `registry/capabilities.json`, treated strictly as **declared intent** audited for drift against actual behavior);
   - optional `dependencies`:
     - `skills[]` (each carrying `name`, `source`, optional `dir`, version constraint `range | tag | revision`, and `mode ∈ {"full", "runtime"}`, default `"full"` where `"full"` delivers skill context + commands and `"runtime"` delivers commands only);
     - `system_commands[]` (host OS prerequisite commands such as `curl`, `ssh`, `ssh-keygen`, with optional `hint` and `search_policy`; checked WITHOUT executing across the entire selected closure BEFORE mutating any registration; all missing commands and hints MUST be collected into one diagnostic refusing `HOST_PREREQUISITE_MISSING`; system prerequisites never create command exports);
     - module-gated slots: `tools[]` (`tool-provisioning-v1`), `scripts[]` (`script-worker-v1`, open `runtime`, explicit `capabilities[]`, bounded `timeout_ms`), `builds[]` (`build-go-v1` / `build-swiftpm-v1` / `build-rust-v1`, supporting both local `source_dir` and external `go-repository-v1`), `mcp[]` (`mcp-v1`, strictly `https://` remote URLs with zero `npx` execution). Presenting a slot whose module is disabled MUST fail closed with `MODULE_UNSUPPORTED`;
   - optional `extensions: {"critical": {...}, "non_critical": {...}}` (`SPEC-01`). Any unknown key under `extensions.critical` MUST refuse `WIRE_MEMBER`; unknown keys under `extensions.non_critical` MUST be ignored without error.
3. **First-Class Manifestless Skills (closes `G06-C16`):** A pure-context skill directory containing `SKILL.md` with NO `agent-skill.json` is natively valid in Core v2 across both scopes. Its lock and ownership record store `"manifest_mode": "manifestless"` (a manager MUST NEVER fabricate a synthetic manifest version).
   - **Strict `ENOENT`-Only Fallback:** `manifestless` mode applies **ONLY** when `lstat("agent-skill.json")` returns `ENOENT` (file absent). If `agent-skill.json` exists as a symlink (including a dangling symlink), unreadable file, directory, or malformed JSON, Core MUST refuse (`TREE_UNSAFE` or `MANIFEST_INVALID`) and NEVER fall back to `manifestless`.
   - **No Borrowing:** Missing selected content under `dir` MUST refuse; a sibling directory or repository root manifest MUST NEVER lend its capabilities or act as a fallback.
4. **Closed Skill Package Roots (`CR-MNFT-004`, `decided`):** Whether manifested or manifestless, ONLY the closed root entries registered in [`registry/resource-kinds.json`](../registry/resource-kinds.json) (`SKILL.md`, `agents/`, `references/`, `.skill_triggers/`, `assets/`, `templates/`, `examples/`, `data/`) may be materialized into agent-visible surfaces. Any sibling file outside these roots (e.g., `.github/`, undeclared `scripts/`, `.env`) is never exposed to the agent; `install` and `skill check` MUST emit a structured warning reporting the count of unexposed non-root files (`H-04`) so authors and operators notice undeclared `scripts/` immediately. Declared `builds[]` source roots MUST NOT equal `.` and MUST NOT overlap any runtime/agent-visible root (`MANIFEST_INVALID`).

### 3.3 Unified Scope Manifest (`curator-skillfile/2`) & Context Manifest (`curator-context-manifest/2`) (`CR-MNFT-005`, `decided`)
1. `Skillfile.json` (`type: "curator-skillfile/2"`, [`schemas/curator-skillfile.schema.json`](../schemas/curator-skillfile.schema.json)) declares named `sources` (Git URLs or local paths, with optional `mirrors[]`), `skills[]` (individual or collection selection, optional `dir`, `range | tag | revision`, `mode`), optional `contexts[]`, optional module-gated `tools[]` and `mcp[]`, optional `min_spec_version`, and `extensions`.
   - **Path Source Boundary (`W4`, `H-07`):** Any local `path` source resolves relative paths strictly from the declaring manifest's directory, MUST pass protected-boundary checks (owner-only, non-group/world-writable, link-free real directory) at every resolve and before materialization (`SCOPE_SOURCE_INVALID`), MAY carry system-class content ONLY when directly named by the operator, and in **`hardened` posture** is admitted ONLY when explicitly allowlisted in System Policy (`TRANSPORT_ENDPOINT_DENIED` otherwise).
2. `Skillfile.dev.json` (permitted ONLY in `project` scope; ignored/refused if committed to lock without explicit `--dev` opt-in) MAY override local source paths for development while retaining identical safety checks (`TREE_UNSAFE`, `TRANSPORT_*`, no policy widening). Package data MUST NEVER create or alter a substitution; locks containing substitutions record both `declared_source` and effective `source_pin` and MUST refuse in `hardened` posture (`SCOPE_SOURCE_INVALID`).
3. `context-manifest.json` (`type: "curator-context-manifest/2"`, [`schemas/curator-context-manifest.schema.json`](../schemas/curator-context-manifest.schema.json)) declares reusable profile instruction modules, `requires.skills[]`, optional `requires.mcp[]` (`mcp-v1`), and optional `tag_prefix` for package-prefixed overlay range tags (e.g., `pkg-a/v1.2.0`).
4. **Four-Layer Overlay Ordering & Normative `EffectiveContext` (`CR-MNFT-006`, `decided`):**
   - Overlay sources (including optional `machine base context`) MUST be declared ONLY in System/Machine configuration (`SPEC-04`), never inside a remote package or project repository.
   - Deterministic composition order is strictly:
     **`(0) machine base context (optional, default null) -> (1) package profile -> (2) process overlay -> (3) operator overlay (persona and memory)`**.
   - **Machine Base Context Rules (Decision 0023):** When absent (`null`), nothing is added (including across upgrades). When configured, it holds top instruction authority that no lower layer may remove or weaken; every change requires explicit `update` with confirmation and enters `curator-lock/2`; configuring a machine base while overlays are forbidden is an invalid configuration (`CONFIG_KNOB_UNKNOWN`).
   - **Normative `EffectiveContext` Function:** Before runtime adaptation (`SPEC-05`/`SPEC-06`), Core computes ONE deterministic `EffectiveContext` over the pinned lock, ordered layers `(0..3)`, and `mode` visibility (`full` vs `runtime` — `runtime`-only dependencies MUST NEVER leak skill prose into agent-visible context), recording the exact provenance of every winning instruction module and its canonical `context_digest` (pinned in `LaunchSpec`). Even a cryptographically signed instruction layer gains ZERO authority to enable additional tools, MCP servers, secrets, or permission modes. Core and providers MUST distinguish **"materialized/delivered by Curator"** from **"verified consumed by harness"** (claimed ONLY for qualified harness builds).

### 3.4 Deterministic Legacy v1 Input Translation (`CR-MNFT-007`, `decided`)
While on-disk machine state (`locks`, `ownership`, `configs`) is a strict Clean Break (`LEGACY_STATE_MIGRATION_REQUIRED`, `SPEC-03`), every conforming `core-store` and `core-launch` manager **MUST** (`H-05`) accept legacy v1 authored input manifests — specifically v1 `agent-skill.json` (schemas 3, 8, 10, or `csk-skill.json`), v1 `Skillfile.json` (schemas 1, 2), v1/v2 `agent-context.json`, v1 MCP package manifests, and v1 external build descriptors (`skill-build.json` / schema 8 build commands) — strictly through a **deterministic, read-only translation pass** into in-memory `curator-*/2` documents so Go, Python, and Rust produce byte-identical locks from legacy repositories:
- Legacy fields with no v2 security/execution equivalent (e.g., removed JS build drivers `node-v1`/`npm-v1`/`pnpm-v1`/`yarn-v1`, removed `assurance` blocks) MUST refuse `MODULE_UNSUPPORTED` or `MANIFEST_INVALID` rather than being silently dropped; non-security legacy `locale` metadata is safely ignored with a structured warning (never affecting `tree_digest` or `lock_digest`).
- The read-only legacy v1 input translator MAY accept UTF-8 BOM or UTF-16-encoded legacy v1 manifests with a structured warning (strict v2 documents ALWAYS refuse `WIRE_JSON` per `SPEC-01 CR-WIRE-002`, `H2`).
- A legacy v1 manifest that declares an enforced execution policy (e.g., enforced script capabilities or contained build) that the manager cannot enforce because the corresponding module is disabled MUST refuse **`MODULE_UNSUPPORTED`** and MUST NEVER install or run the command unenforced.
- The resulting lock and ownership record written to disk are ALWAYS native `curator-lock/2` and `curator-ownership/2`.

---

## 4. Deterministic Resolution and Hardened Transport

### 4.1 Deterministic Version & Dependency Resolution (`CR-MNFT-008`, `decided`)
1. **Exact vs. Range Separation & Unified SemVer 2.0.0 Range Grammar:**
   - A `revision` (full 40-char SHA-1 or 64-char SHA-256 commit OID) fixes the candidate set to that single target commit and **MUST succeed on tagless repositories** whenever that commit is reachable (closing legacy `G01-C01`).
   - An exact `tag` fixes the candidate set to that single tag ref (resolving annotated tags to their peeled commit); a missing exact tag MUST refuse `SCOPE_RESOLUTION_CONFLICT`.
   - A semver `range` (e.g., `^1.2.0`, `latest`) uses ONE unified SemVer 2.0.0 §11 grammar across skills, contexts, and tools:
     - Precedence compares `(major, minor, patch)` numerically; when equal, a stable version has higher precedence than a prerelease; two prereleases are split on `.` and compared identifier-by-identifier (numeric identifiers compared numerically so `rc.2 < rc.10`, alphanumeric lexically in ASCII order, numeric < non-numeric, fewer identifiers < more when all preceding identifiers match).
     - Exclusive upper bounds compare against `<X.Y.Z-0` (so `<3` does NOT match `3.0.0-rc.1`).
     - A prerelease tag is a candidate ONLY when a range primitive explicitly names a prerelease of the same `major.minor.patch`.
     - `latest` equals `*` and selects stable versions only (refuses against prerelease-only sources).
     - `^0.Y.Z` locks `0.Y.*` (`>=0.Y.Z <0.(Y+1).0-0`); `^0.0.Z` locks exact `0.0.Z`.
     - **Tag-to-Version Grammar (`W-05`):** Release tags map to SemVer candidates via `<tag_prefix?>v?<major>.<minor>.<patch>(-<prerelease>)?` (optional `v` prefix after optional `tag_prefix`). If a repository defines BOTH `<tag_prefix?>vX.Y.Z` and `<tag_prefix?>X.Y.Z` peeling to **different** commits, Core MUST refuse **`SCOPE_RESOLUTION_CONFLICT`** (`reason = "ambiguous_version_tag"`). Tags carrying build metadata (`+build`) or non-conforming SemVer strings are never candidates.
   - A repository with no matching version tags refuses `SCOPE_RESOLUTION_CONFLICT`.
2. **Name Cross-Check:** Whenever a manifest exists at the addressed `(source_id, dir)`, its internal `name` MUST equal the key/name requested by every requirer (`MANIFEST_INVALID` on mismatch, closing legacy `G01-C02`).
3. **Fixed Greedy Resolver (No Backtracking):** Dependency closures MUST use the fixed deterministic algorithm:
   - Process pending dependencies in lexicographic `(source_id, dir, name)` order.
   - Select the highest satisfying candidate (under full SemVer 2.0.0 §11 ordering); on subsequent compatible constraints for the same resource, re-select downward-only within already-admitted bounds; **NEVER backtrack**.
   - All requirers of one resource name MUST agree on `source_id` and `dir`, and two exact constraints peeling to different commits MUST refuse.
   - Any conflict, cycle, or closure requiring backtracking MUST refuse **`SCOPE_RESOLUTION_CONFLICT`** naming **every requirer** in the conflict set.

### 4.2 Unified Hardened Git Transport Contract (`CR-MNFT-009`, `decided`)
**Single Lane Law (closes `G06-C24`):** One identical transport policy governs **every** Git acquisition lane (`project`, `profile`, context overlays, and external build repositories). Every lane admits HTTPS and SSH endpoints (including explicit non-default ports, declared mirrors, and machine-configured host aliases subject to System/Machine endpoint allowlists; denied endpoints refuse `TRANSPORT_ENDPOINT_DENIED`).

Every Git subprocess invoked by Core MUST enforce ALL of the following hardening controls:
1. **Closed Per-Transport Endpoint Grammar (Core & Git Agreement):** Before invoking Git, Core MUST validate every declared endpoint against the closed grammar (`<= max_endpoint_bytes = 2048`):
   - **HTTP(S) URLs:** MUST NOT contain ANY `userinfo` (refuse BOTH `https://user:pass@host/repo` AND bare `https://TOKEN@host/repo` with `SCOPE_SOURCE_INVALID`).
   - **SSH Endpoints (`ssh://` or scp-like):** MAY include a username (`ssh://git@host/org/repo.git`, `git@host:org/repo.git`), MUST NEVER contain a password (`ssh://git:pass@host/...` refuses `SCOPE_SOURCE_INVALID`), MUST refuse single-letter scp hosts (`c:org/repo.git`, which Git parses as a Windows drive path) across **all three platforms**, and MUST refuse **any component (`user`, `host`, or `path`) beginning with `-`** (e.g., `git@-oProxyCommand=id:org/repo.git`, `ssh://-oProxyCommand=id@host/repo`, `SCOPE_SOURCE_INVALID`, `reason = "ssh_leading_dash_component"` — prevents OpenSSH argv option injection!).
   - **Unconditionally Refused Forms:** Git remote-helper syntax (`x::...`, `ext::...`), opaque `scheme:...` forms, bracketed authorities (except valid IPv6 literals where permitted by allowlist), percent-escapes in host/userinfo, whitespace, ASCII control characters, backslashes (`\`), leading `-` on the full endpoint or any authority/path component, and unregistered schemes MUST refuse (`SCOPE_SOURCE_INVALID` / `TRANSPORT_ENDPOINT_DENIED`). Always pass `--` before the endpoint in `argv`.
   - **Redaction:** Diagnostics and logs MUST redact userinfo, query strings, and fragments, and MUST withhold raw child stderr if it could echo credentials.
2. **Qualified Binary, OpenSSH Unix Isolation & Clean Environment:**
   - Resolve `git` strictly from explicit config or qualified OS locations (NEVER blind `PATH`).
   - Strip all inherited `GIT_*`, `SSH_AUTH_SOCK`, `SSH_ASKPASS`, `*_ASKPASS`, `LD_*`, `DYLD_*`, and CA overrides (`registry/env-allowlist.json`), forbid ambient `~/.netrc` across ALL fetches and `skill check` probes (operator-allowlisted HTTP(S) proxy variables MAY be used for availability-only transport per machine policy, never forwarding credentials cross-origin), run with a Core-controlled throwaway `HOME`/`XDG_CONFIG_HOME`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, and `GIT_TERMINAL_PROMPT=0`.
   - **Explicit `GIT_SSH_COMMAND` Isolation & Declarative Private Source Credentials (`B-08`, `H-01`):** Because OpenSSH reads the user's home directory from `/etc/passwd` (ignoring `HOME`), Core MUST ALWAYS invoke batch SSH via an explicit Core-owned `GIT_SSH_COMMAND` pointing at a qualified `ssh` binary with a manager-generated `-F <file>` setting `IdentityFile none` (or explicit host-scoped key from `curator-config-machine/2#transport_credentials[]`) + `IdentitiesOnly yes`, `IdentityAgent none` (unless `credential-broker/1` OR a host-scoped `transport_credentials[]` `agent_socket` explicitly grants a socket in `standard`), `BatchMode yes`, `HostbasedAuthentication no`, `GSSAPIAuthentication no`, `ProxyCommand none`, `ProxyJump none`, `PermitLocalCommand no`, `LocalCommand none`, `ControlMaster no`, `ControlPath none`, `CanonicalizeHostname no`, `KnownHostsCommand none`, `ForwardAgent no`, `StrictHostKeyChecking yes`, `GlobalKnownHostsFile /dev/null`, and explicit `UserKnownHostsFile <configured_known_hosts>` (no TOFU!). Private HTTPS sources MAY similarly declare host-scoped `transport_credentials[]` (`helper ∈ {"osxkeychain", "manager", "libsecret", "wincred", "store"}`, `token_env`, or `broker_ref`) in `standard` posture (every path passes `CR-WIRE-004` owner/ACL checks; in **`hardened`**, ONLY `broker_ref` is admitted). Every SSH path option (`CertificateFile`, `ControlPath`, `IdentityAgent`, `IdentityFile`, `Include`, `RevokedHostKeys`, `UserKnownHostsFile`, `GlobalKnownHostsFile`, `KnownHostsCommand`) MUST lexically reject `%`, `${`, and leading `~` (`SCOPE_SOURCE_INVALID`, `reason = "ssh_path_expandable"`).
3. **Command-Scope Untrusted-Clone Config Flags & Single-Ref Fetch (`H-01`, `W5`):**
   - Pass explicit command-scope `-c` overrides (or `GIT_CONFIG_COUNT`/`KEY`/`VALUE` — NEVER relying solely on `GIT_CONFIG_GLOBAL`, which repository-local `.git/config` overrides!) on every Git invocation: `core.hooksPath=<empty-manager-owned-dir>`, `core.fsmonitor=false`, `core.askPass=` (empty), `core.longpaths=true`, `credential.helper=` (empty unless an explicit host-scoped `transport_credentials[]` entry grants one in `standard`), `fetch.fsckObjects=true`, `transfer.fsckObjects=true`, `http.followRedirects=false`, `protocol.version=2`, `protocol.allow=never`, `protocol.https.allow=always`, `protocol.http.allow=never`, `protocol.ssh.allow=always`, `protocol.file.allow=never` (for remote sources), `ssh.variant=ssh`, `submodule.recurse=false`.
   - **`CanonicalEndpoint()` & Redirect Refusal (`B-12`):** Canonical endpoint identity normalizes (a) lowercase `scheme`, (b) UTS#46 non-transitional IDNA 2008 lowercase A-label `host`, (c) elided default port (`:443` for `https`, `:22` for `ssh`), (d) scp-like `[user@]host:path` normalized to `ssh://[user@]host/path` for cache-key/mirror equivalence, and (e) stripped trailing `/` without silently adding or removing `.git` (mixed `.../skill` vs `.../skill.git` spellings across scopes refuse `SCOPE_SOURCE_INVALID`, `reason = "endpoint_grammar_invalid"`). A declared Git repository URL that responds with an HTTP redirect MUST refuse `SCOPE_SOURCE_INVALID` without fetching the redirect target or falling back to a stored `origin` (enforced directly inside Git via `-c http.followRedirects=false`, `W5`).
   - Every fetch MUST name the **exact declared endpoint URL** and **exact single refspec** (`+refs/tags/<t>:refs/curator/tmp/<t>` or exact commit fetch) into fresh private cache state, passing `--progress` so `timeouts.stall_ms` receives progress updates even without a controlling TTY (`W5`) — NEVER "fetch all remotes", NEVER trusting stored remotes or `include.path` / `url.*.insteadOf` inside the cache repository, and NEVER moving published refs before authorization passes.
4. **Direct Git Object-DB Extraction (NO `git archive`, NO Checkout Filters):**
   - Core MUST read raw committed blobs directly from the verified Git object database (e.g., `git ls-tree -r -z` + `git cat-file --batch`) into a private staged directory, recomputing object IDs and walking the tree/blob graph itself.
   - Core MUST NOT use working-tree checkout OR `git archive` (which honors `core.autocrlf`, `export-subst`, and `export-ignore`, causing machine-dependent tree digests).
   - Gitlinks (`160000` / submodules), Git LFS pointer files, partial-clone lazy hydrations, alternates, replace refs, and grafts MUST refuse (`TREE_UNSAFE`).
5. **Tag-to-Commit Binding & Mirror Failover Rule:**
   - When resolving a `tag`, Core MUST request ONLY that exact tag ref (no fallback to a branch of the same name or "all tags") and verify its peeled commit equals the locked full commit OID (`TRANSPORT_TAG_BINDING_FAILED` in every posture on locked install).
   - Declared `mirrors[]` (which MUST share the exact repository path on a different host) MAY be tried **ONLY** after an availability failure (`TRANSPORT_UNAVAILABLE` / `TRANSPORT_TIMEOUT`) — NEVER after a TLS error, SSH host-key refusal, tag-binding failure, or cryptographic signature failure.

### 4.3 Hardened HTTP Client, Non-Transitional IDNA, SSRF Defense & Bounded Timeouts (`CR-MNFT-010`, `decided`)
Applies uniformly to tool fetches, toolchain downloads, and HTTPS registry queries:
1. **Strict HTTPS & UTS#46 Non-Transitional IDNA 2008:** Redirects MUST refuse any `https -> http` downgrade or non-`https` target scheme (`TRANSPORT_ENDPOINT_DENIED`, `reason = "https_downgrade_forbidden"`). Host comparison MUST use **UTS#46 non-transitional IDNA 2008** A-label normalization (so `straße.de` -> `xn--strae-oqa.de` remains distinct from `strasse.de`, unlike IDNA 2003 / transitional UTS#46); invalid IDNA labels MUST refuse `SCOPE_SOURCE_INVALID` (`reason = "idna_invalid_label"`).
2. **Cross-Origin Redirect Credential Stripping:** On EVERY HTTP redirect (`301`, `302`, `303`, `307`, `308`), compare the redirect target origin `(scheme, host_idna2008_a_label_lower, effective_port)` against the **ORIGINAL request origin** (never merely the previous hop! Trailing-dot hosts such as `a.example.` are DISTINCT from `a.example`; explicit default ports `:443`/`:80` equal implicit default ports). Any mismatch MUST strip all `Authorization`, `Proxy-Authorization`, `Cookie`, and custom token headers **permanently (latched) for the entire remainder of the redirect chain**. Implementations MUST NOT rely on standard-library defaults (e.g. Go `net/http`).
3. **Dial-Time SSRF Guard:** On every initial connection and every redirect target, after DNS resolution and before connecting (mitigating DNS rebinding), Core MUST verify that the resolved IP address is NOT loopback (`127.0.0.0/8`, `::1`), RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), ULA (`fc00::/7`), unspecified (`0.0.0.0/8`, `::`), or an IPv4-mapped IPv6 form (`::ffff:0:0/96`, e.g., `::ffff:169.254.169.254`) unless explicitly permitted by operator endpoint allowlist (`TRANSPORT_ENDPOINT_DENIED`, `reason = "ssrf_blocked"`).
4. **307/308 Body Guard, CA Hygiene, Portable `NO_PROXY` & Redirect Cap:** A `307`/`308` redirect to a different origin carrying a credential-bearing request body MUST refuse `TRANSPORT_ENDPOINT_DENIED`. Exceeding `max_http_redirects = 9` (10 requests, [`registry/limits.json`](../registry/limits.json)) MUST refuse `TRANSPORT_ENDPOINT_DENIED`. Transport CA bundles come ONLY from `curator-config-system/2#ca_bundle_path` or OS roots (NEVER inherited `SSL_CERT_FILE`/`NODE_EXTRA_CA_CERTS`, `CRIT-03`), filtering distrusted roots into a private copy with one warning per process (empty/non-PEM bundles refuse `TRANSPORT_ENDPOINT_DENIED`). `.netrc` is FORBIDDEN; operator-allowlisted proxies (`HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY`) are permitted on availability-only downloads, where `NO_PROXY` MUST obey a closed portable grammar (`W6`: comma-separated exact hostnames or leading-dot `.suffix` matching subdomains only, optional `:port`; wildcards `*` and CIDR blocks MUST be rejected or normalized by Core before propagation so Go `net/http`, Python `urllib`, and `libcurl` match identically).
5. **Distinct Stall and Overall Timeouts:** Every network and Git operation MUST enforce both `timeouts.stall_ms` (`TRANSPORT_TIMEOUT`, `reason = "no_progress_stall"`) and `timeouts.overall_ms` (`TRANSPORT_TIMEOUT`, `reason = "overall_deadline_exceeded"`) on a high-resolution monotonic clock (`perf_counter` / OS monotonic; retries share the overall deadline). A timeout value `<= 0` is strictly FORBIDDEN (`CONFIG_KNOB_UNKNOWN`); zero NEVER means infinite.

### 4.4 Attended Hardware-Key SSH (`CR-MNFT-011`, `decided`)
Interactive attended Git-over-SSH with hardware security keys (FIDO2/CTAP2) or passphrase prompts is factored into the optional Standard Profile **`PROFILE-attended-ssh-v1`** (module `attended-ssh-v1`, off by default, enabled ONLY by protected policy `transport.attended_ssh == true` + live controlling TTY, bundled in the `standard-manager` conformance class). In Core batch/headless operation without `attended-ssh-v1` enabled, SSH ALWAYS runs in `BatchMode yes` with zero TTY prompts and refuses interactive authentication cleanly (`INTERACTION_REQUIRED` / `TRANSPORT_UNAVAILABLE`).

---

## 5. Exact Refusal Precedence Order (`CR-MNFT-012`, `decided`)

For any manifest acquisition and resolution operation, Core evaluates checks in this exact order (closing legacy `G02-C03`):
1. `SPEC-01` 8-step wire ingress (`WIRE_*`, `MODULE_UNSUPPORTED`)
2. Source & selector validation: URL userinfo, SSH leading-dash/expandable-path, IDNA 2008 label, endpoint allowlist, `dir` syntax/existence/escape/symlink traversal (`SCOPE_SOURCE_INVALID` -> `TRANSPORT_ENDPOINT_DENIED`)
3. Transport acquisition & timeouts (`TRANSPORT_TIMEOUT` / `TRANSPORT_UNAVAILABLE` -> `TRANSPORT_TAG_BINDING_FAILED`)
4. Tree safety & limits (`TREE_UNSAFE` -> `RESOURCE_LIMIT_EXCEEDED`)
5. Package manifest semantics (`SKILL.md` presence, `min_spec_version`, `name` cross-check, unknown critical extensions -> `MANIFEST_INVALID` / `WIRE_MEMBER`)
6. Version & dependency closure (`SCOPE_RESOLUTION_CONFLICT`)

---

## 6. Conformance Mapping

- **Schemas:** [`schemas/curator-skill.schema.json`](../schemas/curator-skill.schema.json), [`schemas/curator-skillfile.schema.json`](../schemas/curator-skillfile.schema.json), [`schemas/curator-context-manifest.schema.json`](../schemas/curator-context-manifest.schema.json).
- **Vectors (Wave 3):** `vectors/manifests-scopes-and-transport.json`, `vectors/refusal-coverage-matrix.json`, `vectors/security-conformance.json`.
- **Legacy P1 Obligations Authored Here:** `G02-C01` (`CR-MNFT-002`), `G06-C16` (`CR-MNFT-003`), `G06-C24` (`CR-MNFT-009`).
