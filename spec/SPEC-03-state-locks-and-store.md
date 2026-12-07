# SPEC-03: Locks, Ownership Markers, Journals, Store Verification, and Safe GC

- **Version:** `2.0.0-draft.2`
- **Status:** `draft` (normative rules tagged `decided` or `open`; open items tracked in [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md))
- **Evidence / Maturity:** `prose`
- **Normative Language:** RFC 2119 and RFC 8174
- **Registries:** [`registry/object-types.json`](../registry/object-types.json), [`registry/refusal-codes.json`](../registry/refusal-codes.json), [`registry/ignorable-os-files.json`](../registry/ignorable-os-files.json), [`registry/limits.json`](../registry/limits.json), [`registry/scopes.json`](../registry/scopes.json)
- **Schemas:** [`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json), [`schemas/curator-ownership.schema.json`](../schemas/curator-ownership.schema.json), [`schemas/curator-journal.schema.json`](../schemas/curator-journal.schema.json), [`schemas/curator-consumer-registry.schema.json`](../schemas/curator-consumer-registry.schema.json), [`schemas/curator-state-internal.schema.json`](../schemas/curator-state-internal.schema.json)

---

## 1. Scope and Explicit Non-Goals

`SPEC-03` defines Curator v2's byte-compatible on-disk state layer shared identically by Go `curator`, Python `cocoaskills`, and future Rust Core: canonical `<manager-home>` and `.agents/` file paths, unified lockfiles (`curator-lock/2`), unified whole-file/seed-once/entry-level ownership (`curator-ownership/2`), multi-step crash-recovery journals (`curator-journal/2`), consumer reachability registries (`curator-consumer-registry/2`), internal state objects (`curator-store-meta/2`, `curator-trust-state/2`, `curator-generation-pointer/2`, `curator-lock-holder/2`), filesystem adversary defenses, content-addressed read-only store verification (`L1..L4`), protected command-name collision rules, 5-level bounded fair locking, atomic preimage-checked commits, safe garbage collection, and crash recovery.

### 1.1 Explicit Non-Goals
- Does NOT define two-phase managed-home process leases or `curator run` (`SPEC-06`).
- Does NOT define signature trust policy (`SPEC-04`).
- Does NOT natively read or mutate legacy v1 on-disk state (`LEGACY_STATE_MIGRATION_REQUIRED`).

---

## 2. Honest Threat Model

- **Filesystem Adversaries:** Untrusted archives or repositories can attempt symlink traversal, case-insensitive overwrite (`SKILL.md` vs `skill.md`), Unicode NFC/NFD shadowing, Windows device-name crashes, `.git` injection, zip-bomb resource exhaustion, or unowned-file clobbering.
- **Cross-Implementation & Concurrent Contention:** Go `curator` and Python `cocoaskills` MAY operate against the same project checkout AND the same machine manager home. Non-FIFO locks can starve waiters; torn writes without preimage verification or macOS `F_FULLFSYNC` can corrupt locks and markers.
- **Dangerous Garbage Collection & Missing Volumes:** Naive GC that deletes unvisited generations breaks running 24/7 sessions and causes `D-PATH` to fall through to `base PATH`. Naive recovery that drops a journal whenever a directory is missing destroys state when an external drive or project checkout is temporarily unmounted.

---

## 3. Canonical Byte-Compatible Data Model

### 3.1 Clean Break From Legacy v1 On-Disk State & Canonical Path Layout (`CR-LOCK-001`, `decided`)
1. **Clean Break:** Core v2 reads and writes ONLY `curator-*/2` state objects. If a v2 manager detects legacy v1 on-disk state (`.csk-install.json`, `.csk-managed.json`, v1 `schema_version` locks/markers, or a v1 machine home) at its target root, it MUST refuse immediately with **`LEGACY_STATE_MIGRATION_REQUIRED`** and zero mutations, pointing the operator to `curator migrate v1-to-v2` (and v2's distinct default machine root in `SPEC-06`).
2. **Normative `<manager-home>` and `.agents/` Path Layout (`registry/scopes.json#canonical_layout`):** Every conforming manager MUST use these exact relative paths (note `generations/<alg>/<hex>/` uses a `/` directory separator rather than `:` so paths are identically valid on Windows NTFS, macOS APFS, and Linux ext4):

| State Object | Canonical Relative Path | Schema / Type |
| --- | --- | --- |
| Machine config | `<manager-home>/config.json` | `curator-config-machine/2` |
| Workspace trust ledger | `<manager-home>/trust/workspace-trust.json` | `curator-workspace-trust/2` |
| Registry trust state & HWM | `<manager-home>/trust/trust-state.json` | `curator-trust-state/2` |
| Signed qualification records | `<manager-home>/trust/qualifications/<id>.json` | `curator-qualification-record/2` |
| Consumer reachability registry | `<manager-home>/state/consumers.json` | `curator-consumer-registry/2` |
| Transaction journals | `<manager-home>/state/journals/<tx_id>.json` | `curator-journal/2` |
| Lockfiles & holder records | `<manager-home>/locks/<lock_key>.lock` & `.holder.json` (`claims.lock`, `scope-<id>.lock`, `store.lock`, `generation.lock`, `home-<id>.lock`) | `curator-lock-holder/2` |
| Profile scope manifests/locks | `<manager-home>/scopes/profiles/<name>/{Skillfile.json,curator-lock.json,ownership.json}` (default profile = `"default"`) | `curator-skillfile/2`, `curator-lock/2`, `curator-ownership/2` |
| Content-addressed store & meta | `<manager-home>/store/<alg>/<hex>/` & `<manager-home>/store/<alg>/<hex>.meta.json` | `curator-store-meta/2` |
| Repository cache | `<manager-home>/cache/repos/<cache_key>/` | `CR-WIRE-006` |
| Immutable generation & manifest | `<manager-home>/generations/<alg>/<hex>/` & `generation-manifest.json` & `bin/` | `curator-generation-manifest/2` |
| Managed home state | `<manager-home>/homes/<home_id>/{home-marker.json,ownership.json,active-generation.json,leases/<lease_id>.json}` | `curator-home-marker/2`, `curator-ownership/2`, `curator-generation-pointer/2`, `curator-home-lease/2` |
| Session records & import receipts | `<manager-home>/sessions/<session_id>.json` & `<manager-home>/sessions/imports/<import_id>.json` | `curator-session-record/2`, `curator-import-receipt/2` |
| Project context record | `<manager-home>/projects/<project_id>/project-context.json` | `curator-project-context/2` |
| Project scope state | `<project-root>/.agents/{curator-lock.json,ownership.json,skills/,bin/}` | `curator-lock/2`, `curator-ownership/2` |

### 3.2 Unified Lockfile (`curator-lock/2`) (`CR-LOCK-002`, `decided`)
Shared identically by `project` (`.agents/curator-lock.json`) and `profile` (`<manager-home>/scopes/profiles/<name>/curator-lock.json`, including `"default"`) scopes ([`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json)):
- `type: "curator-lock/2"`, `scope ∈ {"project", "profile"}`, optional `profile_name` (required iff `scope == "profile"`), optional `project_id`, `spec_version`, `lock_digest` (`curator-lock-digest/2` over compact canonical JCS lock body excluding `lock_digest` itself). On disk, `curator-lock/2` is serialized as **Canonical Pretty JCS** (RFC 8785 key order, 2-space indent, LF line endings, single trailing LF, UTF-8 without BOM) so Git diffs remain readable and byte-identical across Go, Python, and Rust (`A-05`).
- **Host-Path Purity & Reproducibility:** No host-specific local path, username, or timestamp may enter the `lock_digest` preimage so two machines locking identical sources compute identical digests. Cache and generation keys MUST depend strictly on content and policy identity (never per-operation nonces, timestamps, or host capability inventories).
- **Closed Lock-Writing Verb Set:** Only explicit lock-mutating verbs (`update`, `migrate v1-to-v2`) MAY write `curator-lock/2`, and ONLY after audit/trust checks pass on every new member. Read-only verbs (`status`, `doctor`, `plan`) and `install` / `exec` MUST NEVER rewrite `curator-lock/2`.
- **Replay From Lock:** When installing from an existing lock and a store object is absent, Core fetches strictly by the locked `commit_locator` (never requiring upstream tags or branches to still exist), accepts the fetched tree ONLY when identity and `tree_digest` equal the lock (`CRYPTO_DIGEST_MISMATCH` on content change vs `TRANSPORT_UNAVAILABLE` on network failure), and never rewrites the lock.
- `entries[]`: sorted lexicographically by `(kind, source_id, dir, name)`. Each entry binds:
  - 5-part `resource_id` (`scope`, `kind`, `source_id`, `dir`, `name`);
  - `manifest_mode ∈ {"manifest", "manifestless"}`;
  - `mode ∈ {"full", "runtime"}` (for skills);
  - optional `requested` constraint (`range | tag | revision`) recording what the manifest asked for alongside the resolved pin;
  - `tree_digest` (`TaggedDigest` using `curator-dir-tree-sha256/2` or `curator-dir-tree-sha512/2`);
  - optional `artifact_identity` (`ArtifactIdentity` for SealLink/registry trust binding);
  - optional `source_pin` (`commit_locator`, optional `tag`, canonical `endpoint`);
  - optional `declared_source` (`endpoint`, `substituted_by`) recorded whenever resolved via an operator or `Skillfile.dev.json` substitution (refused in `hardened`);
  - optional `requirers[]` (informational graph provenance only; NOT a per-skill currentness trigger);
  - optional `exported_commands[]` (each command name with its single owning `resource_id`);
  - optional `platforms` map (`<os>/<arch>` -> per-platform `tree_digest` / `artifact_identity` for multi-platform tools & builds);
  - optional module-gated `tool_receipt` / `build_receipt` / `mcp_pin` (folding MCP pins directly into `curator-lock/2` with zero separate MCP lockfile).
- `protected_commands_pin`: `{"version": "<semver>", "digest": "<TaggedDigest>"}` binding the exact protected-command inventory baseline active when locked.

### 3.3 Unified Whole-File, Seed-Once, and Entry-Level Ownership (`curator-ownership/2`) (`CR-LOCK-003`, `decided`)
Core v2 replaces separate install markers and entry-ownership registries with ONE unified ownership record **`curator-ownership/2`** ([`schemas/curator-ownership.schema.json`](../schemas/curator-ownership.schema.json)) stored at `.agents/ownership.json` (project), `<manager-home>/scopes/profiles/<name>/ownership.json` (profile), and `<manager-home>/homes/<home_id>/ownership.json` (managed home; always outside any co-owned harness config file). Each record carries `lock_digest`, `manifest_mode`, and an `entries[]` array where every entry has `mode ∈ {"whole_file", "seed_once", "entry_owned"}`:
1. **`whole_file` Entries (closes `G06-C12`):**
   - Records every materialized relative file/directory path, its `KernelFileID`, and its exact `content_digest`.
   - Before modifying, replacing, or removing any file or directory inside a managed root, Core MUST verify valid `curator-ownership/2` proof. Unowned siblings or unexpected user files MUST refuse **`OWNERSHIP_CONFLICT`** (`reason = "marker_ownership_unproven"`) (except runtime-walk regular files matching [`registry/ignorable-os-files.json`](../registry/ignorable-os-files.json) and narrow regenerable `__pycache__/*.pyc` entries under `CR-LOCK-005`).
   - **Drift Protection:** A locally modified managed file (`drifted`) MUST NEVER be silently overwritten; `install` MUST refuse `LOCK_INTEGRITY_FAILED` unless `--force` is passed, and `--force` MUST back up the drifted file (recording entry type, mode, and owner; restoring symlinks as symlinks) before writing.
   - **Handle-Walked Enumeration & Cleanup:** All enumeration, verification, and deletion inside managed directories MUST walk component-by-component via directory handles (`openat` + `lstat == fstat` on POSIX; handle-relative opens on Windows), NEVER following symlinks even inside manager home and NEVER deleting by filename glob/pattern.
2. **`seed_once` Entries:** Created only when absent (recording creation provenance); never overwritten or deleted automatically once seeded.
3. **`entry_owned` Entries (Co-Owned Config Files, `B-06`):**
   - Governs co-owned files (harness `settings.json`, `.mcp.json`, workspace trust projections, `.gitignore` / `info/exclude`) via typed path segments **`entry_path[]`** (an array of exact segment strings — NEVER slash-joined strings that misparse keys containing `/` or `.`!) and declared `syntax ∈ {"raw", "json", "jsonc", "toml", "line_block"}`. For `line_block` files (`.gitignore`, edited ONLY on explicit `--fix-gitignore` or explicit operator opt-in), managed blocks MUST be delimited by `# BEGIN CURATOR MANAGED <entry_id>` / `# END CURATOR MANAGED <entry_id>`.
   - Core MUST ONLY create, update, or remove entries whose `curator-ownership/2` record belongs to Curator and matches the recorded entry preimage digest (`last_written_digest`). `last_written_digest` is computed over the **canonicalized parsed entry value** (Restricted JCS for JSON/JSONC, canonical key-sorted TOML value, or LF-normalized lines inside the `line_block` markers) rather than raw host formatting bytes; `file_id` guards in-transaction preimage TOCTOU — if an editor, `git checkout`, or harness atomically replaces the co-owned file (changing its inode) while Curator's owned entry still matches `last_written_digest`, Core updates `file_id` cleanly rather than misclassifying its own entry as foreign!
   - **Strict Foreign-Entry Collision & Duplicate-Key Ban:** A foreign (unregistered in `curator-ownership/2`) entry carrying the same `entry_path[]` MUST refuse **`OWNERSHIP_CONFLICT`** (`reason = "entry_ownership_conflict"`) even if its serialized bytes are identical to what Curator intends to write. Any co-owned JSON/JSONC/TOML file containing **duplicate object/table keys** MUST refuse **`OWNERSHIP_CONFLICT`** (`reason = "duplicate_key_in_coowned_file"`) without writing.
   - **Format-Preserving Edits & Metadata Preservation:** Co-owned files MUST be edited via a format-preserving parser/editor for the file's declared `syntax` (NEVER decoded and re-encoded through Curator's restricted float-free protocol JSON!). Owned keys MUST be matched at exact parsed AST nodes (handling TOML inline tables vs sub-tables and preserving JSON floats, large integers, and comments). Explicit `null` and absent are distinct in every schema. If syntax or file owner/mode (`chmod`/`chown`) cannot be preserved safely, Core MUST refuse **`OWNERSHIP_CONFLICT`** before writing a single byte.

### 3.4 Byte-Compatible Journal, Consumer Registry & Internal State Records (`CR-LOCK-004`, `decided`)
1. **Transaction Journal (`curator-journal/2`, [`schemas/curator-journal.schema.json`](../schemas/curator-journal.schema.json)):** Persists `tx_id`, `operation ∈ {"scope_commit", "entry_commit", "store_publish", "store_gc", "generation_publish", "home_project", "worktree_create", "config_write", "migrate_v1", "session_import"}`, `phase ∈ {"prepared", "staging_written", "preimage_verified", "committed", "cleaned"}`, optional `store_publish_phase ∈ {"staged_sealed", "thawed_for_rename", "renamed_unsealed", "sealed"}` (for macOS/APFS sealed-directory rename & Windows `FILE_ATTRIBUTE_READONLY` recovery), `linearization_step_index`, and an ordered `steps[]` array where each step binds `parent_dir_file_id` (`KernelFileID`), optional `target_file_id` (`KernelFileID`, `null` for `create-new`), optional `staging_file_id` (`KernelFileID`, MANDATORY from phase `staging_written` onward for non-`store_gc` operations, `B-04`), `expected_preimage_digest` (`null` for `create-new`), `staging_digest` (MANDATORY from phase `staging_written` onward for non-`store_gc` operations), optional `staging_path` (omitted for `store_gc` deletions, `W-07`), and `target_path`. All private state files MUST be written through ONE protected-owner/ACL writer primitive (`0600` on POSIX, owner-only protected DACL on Windows). Both Go `curator` and Python `csk` MUST read and recover each other's journals byte-compatibly.
2. **Consumer Reachability Registry (`curator-consumer-registry/2`, [`schemas/curator-consumer-registry.schema.json`](../schemas/curator-consumer-registry.schema.json)):** Stored at `<manager-home>/state/consumers.json`, recording every known consumer root (`project` checkouts by `project_id`, `KernelFileID`, canonical root path, and last observed `lock_digest`; all `profile` scopes including `"default"`; and retention pins).
3. **Internal Machine-Home State Objects ([`schemas/curator-state-internal.schema.json`](../schemas/curator-state-internal.schema.json)):**
   - `curator-store-meta/2` (`<manager-home>/store/<alg>/<hex>.meta.json`): records UTC `published_at`, `tree_digest`, `file_count`, `total_bytes`, and provenance for GC grace windows and L2 verification.
   - `curator-trust-state/2` (`<manager-home>/trust/trust-state.json`): persists per-registry checkpoint high-water marks (`last_checkpoint_seq`, `last_tree_size`, `last_root_hash`, `last_checkpoint_digest`), `revocation_hwm`, and durable permanent-close tombstones (`TRUST_REVOKED_PERMANENT` / `TRUST_LOG_COMPROMISED`).
   - `curator-generation-pointer/2` (`<manager-home>/homes/<home_id>/active-generation.json`): small atomic-renamed file pointing a managed home to its active `generation_digest` and `lock_digest` (NEVER a directory symlink!).
   - `curator-lock-holder/2` (`<manager-home>/locks/<lock_key>.holder.json`): diagnostic holder metadata `{boot_id, pid, start_time, uid, op, acquired_at}`.

---

## 4. Deterministic Algorithms, Store, Locking, GC, and Crash Recovery

### 4.1 Filesystem Adversary & Resource Limits (`CR-LOCK-005`, `decided`)
Every archive extraction, Git object-DB read, and directory verification MUST enforce:
1. **Unsafe Entries (`TREE_UNSAFE`):** Enforce EVERY path and entry ban in `SPEC-01 §3.4.4`: symlinks, hardlinks with `nlink > 1`, ALL Windows `FILE_ATTRIBUTE_REPARSE_POINT` entries, FIFOs, sockets, block/char devices, `.` / `..` segments, `.git` components (matched case- and Unicode-`Cf`-insensitively), ANY Unicode `Cf` format character (`U+200B`, `U+FEFF`, bidi controls), Windows 8.3 short names (`~[0-9]+`), gitlinks/submodules, LFS pointers, `\`, `:`, NUL bytes, trailing `.` or space in any segment, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0..9`, `LPT0..9`, `COM¹..³`, `LPT¹..³`, `CONIN$`, `CONOUT$`), and case-folding or Unicode NFC/NFD collisions across **both full paths and every ancestor directory prefix** in the same tree.
2. **Per-Path Resource Bounds (`RESOURCE_LIMIT_EXCEEDED`):** Enforce every cap in [`registry/limits.json`](../registry/limits.json) (`max_tree_files`, `max_tree_file_bytes`, `max_tree_total_bytes`, `max_relative_path_depth`, `max_relative_path_bytes`) **BEFORE** filtering runtime-walk ignorable OS files. Tree byte limits are charged **per materialized path** (never deduplicated by Git blob OID), budget MUST be reserved before copying bytes, and any input exceeding a bound MUST refuse immediately without truncation.
3. **Ignorable OS Metadata & Three-Layer Python Bytecode Defense (`CSK-1` / `PY-2`):**
   - Regular files matching [`registry/ignorable-os-files.json`](../registry/ignorable-os-files.json) (`.DS_Store`, `Icon\r` (`name_hex: "49636f6e0d"`), `Thumbs.db`, `desktop.ini`, and `._*` AppleDouble prefix) that do NOT collide with any package member are ignored **ONLY during live local runtime filesystem walks** (after path-safety and limit accounting); inside archives or Git trees they MUST refuse `TREE_UNSAFE` (`ignorable_os_file_in_archive`), and symlinks or directories with those names ALWAYS refuse `TREE_UNSAFE`. At skills/store roots, non-member regular files are left untouched with a note (only directories and links require ownership proof).
   - **Prevention First:** Store and generation trees are read-only (`0555`/`0444`); Core launches synthesize `PYTHONPYCACHEPREFIX=<lease-private empty directory>` (stripping all other `PYTHON*` variables), and `script-worker-v1` executes `<qualified-python3> -E -s -B -X pycache_prefix=<fresh-0700-dir> -- <verified-script-path>` (`B10`: ignores `PYTHON*`, user site, `cwd`, and `__pycache__` while preserving sealed read-only sibling module imports in `scripts/` and `site`).
   - **Strict Verification (No Shape Exemption):** Tree verification MUST NEVER ignore `__pycache__` or `*.pyc` by name or shape (a planted `.pyc` with matching source headers still executes under `python -B`!). Any added bytecode entry renders a materialized tree non-current.
   - **Clean Auto-Rematerialization:** When **100% of observed differences** in a materialized skill tree are added `__pycache__/*.pyc` regular files (zero edited skill files, zero symlinks), `install` and `run` MAY transparently rematerialize the clean tree from the sealed store rather than failing with drift; any edited real file MUST refuse `LOCK_INTEGRITY_FAILED` (`reason = "drift_requires_force"`).

### 4.2 Content-Addressed Read-Only Store & Verification Levels `L1..L4` (`CR-LOCK-006`, `decided`)
1. Store entries live under `<manager-home>/store/<alg>/<hex>/` paired with `curator-store-meta/2` (`<hex>.meta.json`), sealed with read-only permissions (`0555` dirs / `0444` files on Unix; `FILE_ATTRIBUTE_READONLY` + owner-only read ACL on Windows) after journaled `store_publish` atomic publication from a private same-parent staging directory `<manager-home>/store/<alg>/.tmp-<tx_id>/` (same-parent placement lets POSIX `0555` directory rename succeed directly via parent write permission without thawing `A6`, while cross-directory moves and Windows `FILE_ATTRIBUTE_READONLY` renames use the full `staged_sealed` -> `thawed_for_rename` -> `renamed_unsealed` -> `sealed` transitions in `CP-8`). Entry ages for GC grace windows (`store.gc_grace_seconds`) MUST come strictly from UTC `published_at` recorded in `curator-store-meta/2` — NEVER filesystem `mtime`/`atime`/`ctime` or `utime(follow_symlinks=False)` on links (`FS-10`/`ST-3`).
2. **Manager-Created Provenance Requirement:** A self-consistent digest alone proves nothing. Reusing an existing store entry requires a manager-created, owner-protected, link-free directory boundary; if provenance or protection cannot be proven, treat the entry as a miss/refusal rather than repairing permissions to adopt planted bytes (the sole permitted re-seal path is recovering an active `store_publish` journal in `thawed_for_rename` post-rename or `renamed_unsealed`, sealing permissions BEFORE running L3 digest verification). Mode/owner remediation MUST NEVER `chmod` non-directories with `nlink > 1` (`FS-8`).
3. **Four Verification Levels:**
   - **`L1` (Structural):** Store directory exists and matches expected `KernelFileID`, owner, and read-only mode.
   - **`L2` (Metadata — fast default at launch, `store.launch_verify_level = 2`):** `L1` plus file/directory inventory, sizes, and mode bits match recorded `curator-store-meta/2`.
   - **`L3` (Full Content — default for `install`/`doctor`/`verify`, `store.verify_level = 3`):** Full `curator-dir-tree-*` digest recomputation over every byte matching the lock pin.
   - **`L4` (Provenance — default in `hardened`):** `L3` plus re-verification of stored cryptographic provenance/trust receipts.
4. **Structural Refusal Before Repair & No Contention Quarantine:** `STORE_INTEGRITY_FAILED` is reserved strictly for a completed read whose computed content, mode, or provenance disagrees with the expected record (transient OS sharing violations return `STATE_CONTENTION` / `Unavailable` and NEVER trigger quarantine; invalid non-UTF-8 / surrogate OS filenames refuse `TREE_UNSAFE` with `reason = "path_encoding_invalid"`; on Windows CPython `>= 3.12`, stability rechecks MUST compare like-for-like: handle `fstat` with `fstat`, or path `lstat` with `lstat`). Any integrity failure MUST refuse `STORE_INTEGRITY_FAILED` naming the exact offending path and actionable remedy (`curator verify --repair` / `curator recover`, `H9`) before any `--repair` mutation may run; repair NEVER executes implicitly during read-only verbs or ordinary `run`.

### 4.3 Protected Command Inventory & Single Command Owner (`CR-LOCK-007`, `decided`)
1. **Protected Command Collision:** No skill, tool, or build export may publish a command name colliding with the union of (a) the inventory version pinned in `curator-lock/2`'s `protected_commands_pin`, (b) the manager's current baseline inventory ([`data/protected-commands.json`](../data/protected-commands.json)), and (c) the reserved command prefixes (`curator-*`, `csk-*`, `git-*`, `pip3.*`, `python3.*`, `ssh-*`) (`PROTECTED_CMD_COLLISION`).
2. **Retained Baseline Mandate (closes `G02-C55`):** Managers MUST retain/embed every inventory version they admit in locks; if a locked inventory version's bytes are unavailable, Core MUST refuse **`PROTECTED_INVENTORY_UNAVAILABLE`** (silently checking only the newer baseline is a forbidden downgrade).
3. **Platform Suffix Normalization & Dotted-Name Ban (closes `G02-C58`):** Command exports MUST NOT contain `.` on Windows (and on Unix MUST NOT carry executable suffixes); comparison normalizes ASCII lowercase and strips Windows executable suffixes across the closed set `{.exe, .cmd, .bat, .com, .ps1, .js, .vbs, .wsf}`. Unsafe symlinks in command directories always refuse `PROTECTED_CMD_COLLISION`.
4. **One Owner & Verified Binary Presence:** Two packages in the same scope exporting the same normalized command name MUST refuse **`PROTECTED_CMD_COLLISION`** (`reason = "command_owner_conflict"`). A `lock_digest` alone is NOT evidence that exported platform binaries exist; a generation is launchable ONLY when every exported command file is verified present on disk (`HOME_REPAIR_REQUIRED`, `reason = "exported_command_missing"`).

### 4.4 Byte-Compatible Bounded Locking & 5-Level Global Acquisition Order (`CR-LOCK-008`, `decided`)
1. **Single Interoperable Lock Primitive & Windows Share Flags (`B-02`):** Exclusive locks live under `<manager-home>/locks/` using **ONE interoperable OS primitive per platform**:
   - **POSIX (Linux / macOS):** **`flock(2)` (`LOCK_EX | LOCK_NB`)** ONLY, polled with bounded jittered backoff (`10ms..100ms`) up to `max_lock_wait_ms` — implementations MUST NOT use POSIX `fcntl(F_SETLK)` (which does not interoperate with `flock(2)` on Linux and drops locks whenever any file descriptor to the inode is closed).
   - **Windows (`B3`):** **`LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, Overlapped{Offset: 0, OffsetHigh: 0})`** (exact 1-byte exclusive lock at offset 0) polled with bounded jittered backoff (`10ms..100ms`) up to `max_lock_wait_ms`, paired with mandatory **`FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`** on all state file readers (read-all-then-close) so concurrent atomic `MoveFileExW` replacement never fails with spurious sharing violations.
   - Every held lock writes a sibling `curator-lock-holder/2` diagnostic record `{lock_tier, holder, operation, acquired_at_unix}`.
2. **Mandatory 5-Level Global Acquisition Order & Intra-Tier Tie-Break (Deadlock-Free):** Any operation acquiring multiple locks MUST acquire them strictly in ascending total order of **`(lock_tier_rank, canonical_lock_path_utf8_bytes)`**, where `lock_tier_rank` is:
   **`0. claims -> 1. scope -> 2. store -> 3. generation -> 4. home`**.
   (For example, `launch` acquires `claims -> scope -> store -> generation -> home`, while `curator gc` acquires `store -> generation -> home`, guaranteeing a strict total order across all verbs and sibling scopes with zero lock-inversion cycles.)
3. **Bounded Wait & Never Hold Across External Waits (`B-01`):** Waiters MUST poll with bounded jittered backoff (`10ms..100ms`) up to `<= max_lock_wait_ms` (`default_lock_wait_ms = 30000`, [`registry/limits.json`](../registry/limits.json)). On expiry, refuse **`LOCK_TIMEOUT`** including the active holder metadata in diagnostics. Core MUST NEVER hold any state lock across external waits (network I/O, child processes, login/browser flows, or TTY prompts). Concurrent identical store fetches MUST coalesce idempotently on the content-addressed digest.

### 4.5 Preimage-Checked Atomic Transactional Commit (`CR-LOCK-009`, `decided`)
Every state file mutation (`curator-lock/2`, `curator-ownership/2`, `curator-consumer-registry/2`, `curator-trust-state/2`, `curator-generation-pointer/2`, co-owned files) executes strictly as:
1. Record `parent_dir_file_id`, `target_file_id` (`null` if `create-new`), and `expected_preimage_digest` (`null` if `create-new`) and commit `curator-journal/2` in phase `prepared` with durable platform flush (`F_FULLFSYNC` on macOS, `fsync` + dir `fsync` on Linux, `FlushFileBuffers` on Windows).
2. Write complete replacement bytes to a private same-filesystem sibling staging file (`0600` / protected owner ACL for private state, preserving owner/mode for user-authored files), durably flush it, record its `staging_file_id` and `staging_digest` in the journal, and advance journal to `staging_written`.
3. Under the held lock, re-read `parent_dir_file_id`, target `KernelFileID`, and target digest (or confirm target `ENOENT` for `create-new`); if anything changed concurrently, refuse **`STATE_CONTENTION`** without renaming. Advance journal to `preimage_verified`.
4. Atomically rename staging onto target (for `create-new` on exFAT/FAT: try `link()` -> `renameat2(RENAME_NOREPLACE)` / `renamex_np(RENAME_EXCL)` -> `O_CREAT|O_EXCL` fallback), durably flush parent directory, advance journal to `committed`, then remove journal (`cleaned`). If cleanup fails after durable commit, report `OUTCOME_UNKNOWN` (`reason = "committed_cleanup_pending"`, exit 6, `recovery_class = "reconcile_first"`) and NEVER demote to `failed`.

### 4.6 Activation Rule & Unified Currentness Function (`CR-LOCK-010`, `decided`)
1. **No Implicit Activation (closes `G06-C43`):** `install` MUST NEVER set or change `defaults.profile` or any global active profile pointer.
2. **Single Currentness Function (`CR-LOCK-011`, `decided`):** `install`, `status`, `status --check`, and `doctor` MUST call ONE shared pure predicate `evaluate_currentness(manifest, selection_inputs, lock, ownership, store_observation)` over the closed input set — where `selection_inputs = {target_runtimes, mode, activation, transitive_closure}` (`requirers` is informational graph provenance stored in `curator-lock/2`, NOT a per-skill currentness drift trigger!) — returning `current | stale | drifted | corrupt | unavailable` so all verbs agree identically on scope health.

### 4.7 Store Reachability, Safe GC & Crash-Point Matrix (`CR-LOCK-012`, `decided`)
1. **Reachability Root Set:** A store object or immutable generation directory is reachable iff referenced by at least one of:
   - any registered `project` consumer lock (or its snapshotted `root_set` when temporarily unmounted/missing, `H-12`) in `curator-consumer-registry/2`;
   - any `profile` scope lock (including the reserved `"default"` profile);
   - any **active or unreconciled `curator-home-lease/2` generation pin** (`SPEC-06`);
   - any **strict-pinned resumable `curator-session-record/2`** (`resume_policy == "pinned"`, or an in-flight `pending_import` receipt); an unreadable session record directory is an `Unavailable` root triggering the Zero-Deletion Law (`CR-LOCK-012`);
   - any active journal staging reference or entry within the UTC `published_at` grace window (`store.gc_grace_seconds`, default `3600`).
2. **Safe GC, Three-Way Exit Status & Zero-Deletion-on-Unavailable Law (`curator gc` / `curator tool prune`):**
   - MUST support `--dry-run` (zero writes), recognize store entries structurally at fixed depth (never descending into content or symlinks), and acquire locks in strict global order **`store -> generation -> home`**.
   - **Zero-Deletion Law:** If **ANY** reachability input (consumer registry, any scope lock, any lease record, any session record directory, or any journal) returns `Unavailable` (unreadable, truncated, or unparsable), GC MUST delete **ZERO** entries across **EVERY** store/generation and return **`incomplete` (exit 1)** naming the unavailable root.
   - **Worktree Consumer Protection:** `curator-consumer-registry/2` stores identity and reachability ONLY (no UX defaults). GC NEVER removes a managed Git worktree (worktree removal happens strictly via explicit `curator session close`, `SPEC-06`), and drops a worktree consumer record automatically ONLY when its parent repository's administrative worktree entry has been intentionally removed (`git worktree remove`) rather than merely missing on an unmounted volume.
   - **Three-Way GC Outcome (`ST-4`):** `complete` (exit 0); `complete-with-retention` (exit 0, one warning per entry retained by policy such as grace window, unexpected neighbour, or missing volume — retention by policy is NEVER a failure); `incomplete` (exit 1, naming every failed read/removal or unavailable root).
   - MUST NEVER delete any reachable object or lease-pinned generation (eliminating live `D-PATH` fallthrough), and MUST NEVER auto-drop a consumer entry merely because its path is temporarily missing (unmounted volume / moved project -> retain and warn unless operator explicitly runs `gc --prune-missing <consumer_id>`).

### 4.8 Transactional Crash-Point Matrix (`CR-LOCK-013`, `decided`)

Journals recover **independently** (`JR-2`: one corrupt journal keeps its files and is reported by ID without blocking valid sibling journals). **Auto-Recovery vs. Operator-Only Rows (`A-07`):** Under the relevant held lock, mutating verbs MUST automatically apply the strictly deterministic, zero-ambiguity crash rows **`CP-1`, `CP-2`, `CP-4`, `CP-5`, `CP-6`, and `CP-8`** (recording recovered `tx_id`s in `curator-cli-envelope/2` diagnostics/warnings), while strictly halting with **`LOCK_INTEGRITY_FAILED`** for explicit operator `curator recover` on divergent/ambiguous rows **`CP-3` (diverged target)** and **`CP-7` (missing/substituted parent or target)**. Read-only verbs (`status`, `doctor`, `plan`, `--dry-run`) NEVER mutate journals and report `pending_recovery` instead. For every non-`store_publish` step, recovery MUST evaluate checks in this exact deterministic order (`B-04`): **(1)** verify `parent_dir_file_id` matches (else `CP-7`); **(2)** in `preimage_verified`, if target is present with `target_file_id == journal.staging_file_id` AND digest == `staging_digest`, classify **`CP-5`** (`finalize_committed`, unambiguously handling identical-bytes no-op writes too!); **(3)** verify target matches `target_file_id` + `expected_preimage_digest` (or is absent for `create-new`) for `CP-1..CP-4`; **(4)** otherwise classify **`CP-7`** (`retain_journal`).

| Crash Point | Disk State Observed on Recovery (`curator recover`) | Deterministic Recovery Action |
| --- | --- | --- |
| **`CP-1` (after `prepared`)** | Journal `prepared`, no staging file; `parent_dir_file_id` matches | Safe no-op; delete journal after confirming target matches `expected_preimage_digest` (or is absent when `expected_preimage_digest == null`). |
| **`CP-2` (during staging write)** | Journal `prepared`, partial staging file; `parent_dir_file_id` matches | Delete partial staging file, verify target unchanged (or absent for `create-new`), delete journal. |
| **`CP-3` (after `staging_written`)** | Journal `staging_written`, complete staging file, target unrenamed | If target still matches `expected_preimage_digest` (and `target_file_id`, or absent for `create-new`), roll back cleanly (remove staging + journal); if target diverged, refuse `LOCK_INTEGRITY_FAILED` for operator inspection. |
| **`CP-4` (after `preimage_verified`, before rename)** | Journal `preimage_verified`, complete staging file, target STILL matches `expected_preimage_digest` (or absent for `create-new`) | **Deterministic rollback (`rollback_staging`):** remove staging file, flush parent dir, remove journal, leaving target untouched at `expected_preimage_digest` (ensures identical post-state across Go and Python!). |
| **`CP-5` (after rename, before `committed`)** | Journal `preimage_verified`, `parent_dir_file_id` matches, target `KernelFileID == journal.staging_file_id`, and target digest equals `staging_digest` | **Deterministic finalize (`finalize_committed`):** recognize completed rename by `staging_file_id` + digest equality (works identically for overwrite AND `create-new`!), flush parent dir, advance to `committed`, remove journal. |
| **`CP-6` (after `committed`, before journal removal)** | Journal `committed` | Remove leftover staging (if any) and delete journal. |
| **`CP-7` (parent/target disappeared / unmounted / substituted)** | `parent_dir_file_id` missing or changed, OR target vanished when `expected_preimage_digest != null`, OR target `KernelFileID` matches NEITHER `target_file_id` NOR `staging_file_id` | **NEVER auto-drop or auto-rollback journal!** Refuse `LOCK_INTEGRITY_FAILED` (preserving journal intact); when the original volume/checkout returns with matching `KernelFileID`, re-running `curator recover` finishes cleanly. Only an explicit operator `--abandon` gives up a target, after which that path is never touched again for that journal. |
| **`CP-8` (`store_publish`: `staged_sealed` / `thawed_for_rename` / `renamed_unsealed`)** | Active `store_publish` journal on staged or newly renamed store entry | If target is NOT yet present (`staged_sealed` or pre-rename `thawed_for_rename`), delete staging cleanly; if target IS present (post-rename `thawed_for_rename` OR `renamed_unsealed`), **FIRST re-seal permissions (`0555`/`0444` on Unix, read-only ACL on Windows) BEFORE running L3 content verification**; if L3 digest equals expected store key, flush parent dir, advance to `sealed`, and remove journal (otherwise quarantine and refuse `STORE_INTEGRITY_FAILED`). |

---

## 5. Exact Refusal Precedence Order (`CR-LOCK-014`, `decided`)

1. Legacy v1 on-disk state check (`LEGACY_STATE_MIGRATION_REQUIRED`)
2. Lock acquisition & contention (`LOCK_TIMEOUT` -> `STATE_CONTENTION`)
3. Divergent/ambiguous pending journal detection (`CP-3` diverged target, `CP-7`, or corrupt journal -> `LOCK_INTEGRITY_FAILED` directing operator to `curator recover`; deterministic `CP-1/2/4/5/6/8` rows auto-recover on mutating verbs under held lock per `A-07`)
4. Tree safety & limits (`TREE_UNSAFE` -> `RESOURCE_LIMIT_EXCEEDED`)
5. Store verification (`STORE_INTEGRITY_FAILED`)
6. Protected commands & command ownership (`PROTECTED_INVENTORY_UNAVAILABLE` -> `PROTECTED_CMD_COLLISION`)
7. Whole-file, seed-once & entry-level ownership (`OWNERSHIP_CONFLICT`)

---

## 6. Conformance Mapping

- **Schemas:** [`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json), [`schemas/curator-ownership.schema.json`](../schemas/curator-ownership.schema.json), [`schemas/curator-journal.schema.json`](../schemas/curator-journal.schema.json), [`schemas/curator-consumer-registry.schema.json`](../schemas/curator-consumer-registry.schema.json), [`schemas/curator-state-internal.schema.json`](../schemas/curator-state-internal.schema.json).
- **Vectors & Live Relay (Wave 3 + Wave 1 Vertical Slice):** `vectors/locks-markers-and-leases.json`, `tools/differential_gate.py` (including Go ↔ Python cross-over crash recovery at `CP-1..CP-7`!).
- **Legacy P1 Obligations Authored Here:** `G06-C12` (`CR-LOCK-003`), `G06-C43` (`CR-LOCK-010`).
