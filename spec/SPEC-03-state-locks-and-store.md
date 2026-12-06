# SPEC-03: Locks, Ownership Markers, Journals, Store Verification, and Safe GC

- **Version:** `2.0.0-draft.1`
- **Status:** `draft` (normative rules tagged `decided` or `open`; open items tracked in [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md))
- **Evidence / Maturity:** `prose`
- **Normative Language:** RFC 2119 and RFC 8174
- **Registries:** [`registry/object-types.json`](../registry/object-types.json), [`registry/refusal-codes.json`](../registry/refusal-codes.json), [`registry/ignorable-os-files.json`](../registry/ignorable-os-files.json), [`registry/limits.json`](../registry/limits.json), [`registry/scopes.json`](../registry/scopes.json)
- **Schemas:** [`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json), [`schemas/curator-install-marker.schema.json`](../schemas/curator-install-marker.schema.json), [`schemas/curator-entry-ownership.schema.json`](../schemas/curator-entry-ownership.schema.json), [`schemas/curator-journal.schema.json`](../schemas/curator-journal.schema.json), [`schemas/curator-consumer-registry.schema.json`](../schemas/curator-consumer-registry.schema.json)

---

## 1. Scope and Explicit Non-Goals

`SPEC-03` defines Curator v2's byte-compatible on-disk state layer shared identically by Go `curator`, Python `cocoaskills`, and future Rust Core: unified lockfiles (`curator-lock/2`), whole-file ownership markers (`curator-install-marker/2`), entry-level ownership registries (`curator-entry-ownership/2`), crash-recovery journals (`curator-journal/2`), consumer reachability registries (`curator-consumer-registry/2`), filesystem adversary defenses, content-addressed read-only store verification (`L1..L4`), protected command-name collision rules, bounded fair locking, atomic preimage-checked commits, safe garbage collection, and crash recovery.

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

### 3.1 Clean Break From Legacy v1 On-Disk State (`CR-LOCK-001`, `decided`)
Core v2 reads and writes ONLY `curator-*/2` state objects. If a v2 manager detects legacy v1 on-disk state (`.csk-install.json`, `.csk-managed.json`, v1 `schema_version` locks/markers, or a v1 machine home) at its target root, it MUST refuse immediately with **`LEGACY_STATE_MIGRATION_REQUIRED`** and zero mutations, pointing the operator to `curator migrate v1-to-v2` (and v2's distinct default machine root in `SPEC-06`).

### 3.2 Unified Lockfile (`curator-lock/2`) (`CR-LOCK-002`, `decided`)
Shared identically by `project` (`.agents/curator-lock.json`), `global`, and `profile` scopes ([`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json)):
- `type: "curator-lock/2"`, `scope`, optional `profile_name` (required iff `scope == "profile"`), `spec_version`, `lock_digest` (algorithm-tagged digest over canonical JCS lock body excluding `lock_digest` itself).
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
  - optional `exported_commands[]` (each command name with its single owning `resource_id`);
  - optional module-gated `tool_receipt` / `build_receipt` / `mcp_pin`.
- `protected_commands_pin`: `{"version": "<semver>", "digest": "<TaggedDigest>"}` binding the exact protected-command inventory baseline active when locked.

### 3.3 Whole-File & Entry-Level Ownership (`CR-LOCK-003`, `decided`)
1. **Whole-File Ownership Marker (`curator-install-marker/2`, closes `G06-C12`):**
   - Stored at `<scope-root>/.curator-install.json` ([`schemas/curator-install-marker.schema.json`](../schemas/curator-install-marker.schema.json)).
   - Records `lock_digest`, `manifest_mode`, and every materialized relative file/directory path with its exact `TaggedDigest`.
   - Before modifying, replacing, or removing any file or directory inside a managed root, Core MUST verify valid `curator-install-marker/2` ownership proof. Unowned siblings or unexpected user files MUST refuse **`MARKER_OWNERSHIP_UNPROVEN`** (except regular files registered in [`registry/ignorable-os-files.json`](../registry/ignorable-os-files.json) and narrow regenerable `__pycache__/*.pyc` entries under `CR-LOCK-005`).
   - **Drift Protection:** A locally modified managed file (`drifted`) MUST NEVER be silently overwritten; `install` MUST refuse `LOCK_INTEGRITY_FAILED` unless `--force` is passed, and `--force` MUST back up the drifted file (recording entry type, mode, and owner; restoring symlinks as symlinks) before writing.
   - **Handle-Walked Enumeration & Cleanup:** All enumeration, verification, and deletion inside managed directories MUST walk component-by-component via directory handles (`openat` + `lstat == fstat` on POSIX; handle-relative opens on Windows), NEVER following symlinks even inside manager home and NEVER deleting by filename glob/pattern.
2. **Entry-Level Ownership Registry (`curator-entry-ownership/2`):**
   - Stored in protected manager state **outside** the edited target file ([`schemas/curator-entry-ownership.schema.json`](../schemas/curator-entry-ownership.schema.json)), governing co-owned files (harness `settings.json`, `.mcp.json`, workspace trust projections, `.gitignore` / `info/exclude`).
   - Core MUST ONLY create, update, or remove entries whose ownership record belongs to Curator and matches the recorded target `(volume_id, file_id)` (`KernelFileID`) and entry preimage digest.
   - **Strict Foreign-Entry Collision Rule:** A foreign (unregistered) entry carrying the same key/name MUST refuse **`ENTRY_OWNERSHIP_CONFLICT`** even if its serialized bytes are identical to what Curator intends to write.
   - **Format-Preserving Edits & Metadata Preservation:** Co-owned files MUST be edited via a format-preserving parser/editor for the file's own syntax (NEVER decoded and re-encoded through Curator's restricted float-free protocol JSON!). Owned keys MUST be matched by parsing at the top level only (correctly handling TOML inline tables vs sub-tables and preserving JSON floats, large integers, and comments). Explicit `null` and absent are distinct in every schema. If syntax or file owner/mode (`chmod`/`chown`) cannot be preserved safely, Core MUST refuse **`ENTRY_OWNERSHIP_CONFLICT`** before writing a single byte.

### 3.4 Byte-Compatible Journal & Consumer Registry (`CR-LOCK-004`, `decided`)
1. **Transaction Journal (`curator-journal/2`, [`schemas/curator-journal.schema.json`](../schemas/curator-journal.schema.json)):** Persists `tx_id`, `operation ∈ {"scope_commit", "entry_commit", "store_publish", "store_gc", "migrate_v1"}`, `phase ∈ {"prepared", "staging_written", "preimage_verified", "committed", "cleaned"}`, optional `store_publish_phase ∈ {"staged_sealed", "thawed_for_rename", "renamed_unsealed", "sealed"}` (for macOS/APFS sealed-directory rename recovery), target `KernelFileID`, `expected_preimage_digest`, `staging_path`, and `target_path`. All private state files MUST be written through ONE protected-owner/ACL writer primitive (`0600` on POSIX, owner-only protected DACL on Windows). Both Go `curator` and Python `csk` MUST read and recover each other's journals byte-compatibly.
2. **Consumer Reachability Registry (`curator-consumer-registry/2`, [`schemas/curator-consumer-registry.schema.json`](../schemas/curator-consumer-registry.schema.json)):** Stored at `<manager-home>/store/consumers.json`, recording every known consumer root (`project` checkouts by `KernelFileID` + canonical root path + last observed `lock_digest`, `global`, all `profile` scopes, and retention pins).

---

## 4. Deterministic Algorithms, Store, Locking, GC, and Crash Recovery

### 4.1 Filesystem Adversary & Resource Limits (`CR-LOCK-005`, `decided`)
Every archive extraction, Git object-DB read, and directory verification MUST enforce:
1. **Unsafe Entries (`TREE_UNSAFE`):** Refuse symlinks, hardlinks with link count `> 1`, FIFOs, sockets, block/char devices, `.` / `..` segments, `.git` path components, gitlinks/submodules, LFS pointers, `\`, `:`, NUL bytes, trailing `.` or space in any segment, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9` with or without extension), and case-folding or Unicode NFC/NFD collisions across **both full paths and every ancestor directory prefix** in the same tree.
2. **Per-Path Resource Bounds (`RESOURCE_LIMIT_EXCEEDED`):** Enforce every cap in [`registry/limits.json`](../registry/limits.json) (`max_tree_files`, `max_tree_file_bytes`, `max_tree_total_bytes`, `max_relative_path_depth`, `max_relative_path_bytes`). Tree byte limits are charged **per materialized path** (never deduplicated by Git blob OID), budget MUST be reserved before copying bytes, and any input exceeding a bound MUST refuse immediately without truncation.
3. **Ignorable OS Metadata & Three-Layer Python Bytecode Defense (`CSK-1` / `PY-2`):**
   - Regular files matching [`registry/ignorable-os-files.json`](../registry/ignorable-os-files.json) (`.DS_Store`, `Icon\r`, `Thumbs.db`, `desktop.ini`, and `._*` AppleDouble prefix) that do NOT collide with any package member are ignored by tree hashing, ownership classification, and GC; symlinks or directories with those names MUST still refuse `TREE_UNSAFE`. At skills/store roots, non-member regular files are left untouched with a note (only directories and links require ownership proof).
   - **Prevention First:** Store and generation trees are read-only (`0555`/`0444`); Core launches synthesize `PYTHONPYCACHEPREFIX=<lease-private empty directory>` (stripping all other `PYTHON*` variables), and `script-worker-v1` executes `python -E -s -B -X pycache_prefix=<lease-private empty directory> <script>`.
   - **Strict Verification (No Shape Exemption):** Tree verification MUST NEVER ignore `__pycache__` or `*.pyc` by name or shape (a planted `.pyc` with matching source headers still executes under `python -B`!). Any added bytecode entry renders a materialized tree non-current.
   - **Clean Auto-Rematerialization:** When **100% of observed differences** in a materialized skill tree are added `__pycache__/*.pyc` regular files (zero edited skill files, zero symlinks), `install` and `run` MAY transparently rematerialize the clean tree from the sealed store rather than failing with drift; any edited real file MUST refuse `LOCK_INTEGRITY_FAILED` (`reason = "drift_requires_force"`).

### 4.2 Content-Addressed Read-Only Store & Verification Levels `L1..L4` (`CR-LOCK-006`, `decided`)
1. Store entries live under `<manager-home>/store/<alg>/<hex>/` with read-only permissions (`0555` dirs / `0444` files on Unix; read-only ACL on Windows) after journaled `store_publish` atomic publication from a private sibling staging directory (`staged_sealed` -> `thawed_for_rename` -> `renamed_unsealed` -> `sealed`). Entry ages for GC grace windows MUST come strictly from UTC `published_at` recorded in store metadata — NEVER filesystem `mtime`/`atime`/`ctime` or `utime(follow_symlinks=False)` on links (`FS-10`/`ST-3`).
2. **Manager-Created Provenance Requirement:** A self-consistent digest alone proves nothing. Reusing an existing store entry requires a manager-created, owner-protected, link-free directory boundary; if provenance or protection cannot be proven, treat the entry as a miss/refusal rather than repairing permissions to adopt planted bytes (the sole permitted re-seal path is recovering an active `store_publish` journal in `renamed_unsealed`). Mode/owner remediation MUST NEVER `chmod` non-directories with `nlink > 1` (`FS-8`).
3. **Four Verification Levels:**
   - **`L1` (Structural):** Store directory exists and matches expected `KernelFileID`, owner, and read-only mode.
   - **`L2` (Metadata — fast default at launch, `store.launch_verify_level = 2`):** `L1` plus file/directory inventory, sizes, and mode bits match recorded manifest metadata.
   - **`L3` (Full Content — default for `install`/`doctor`/`verify`, `store.verify_level = 3`):** Full `curator-dir-tree-*` digest recomputation over every byte matching the lock pin.
   - **`L4` (Provenance — default in `hardened`):** `L3` plus re-verification of stored cryptographic provenance/trust receipts.
4. **Structural Refusal Before Repair & No Contention Quarantine:** `STORE_INTEGRITY_FAILED` is reserved strictly for a completed read whose computed content, mode, or provenance disagrees with the expected record (transient OS sharing violations return `STATE_CONTENTION` / `Unavailable` and NEVER trigger quarantine; on Windows CPython `>= 3.12`, stability rechecks MUST compare like-for-like: handle `fstat` with `fstat`, or path `lstat` with `lstat`). Any integrity failure MUST refuse `STORE_INTEGRITY_FAILED` before any `--repair` mutation may run; repair NEVER executes implicitly during read-only verbs or ordinary `run`.

### 4.3 Protected Command Inventory & Single Command Owner (`CR-LOCK-007`, `decided`)
1. **Protected Command Collision:** No skill, tool, or build export may publish a command name colliding with the union of (a) the inventory version pinned in `curator-lock/2`'s `protected_commands_pin`, (b) the manager's current baseline inventory, and (c) the manager's own reserved command namespace (`curator-*`, `csk-*`) (`PROTECTED_CMD_COLLISION`).
2. **Retained Baseline Mandate (closes `G02-C55`):** Managers MUST retain/embed every inventory version they admit in locks; if a locked inventory version's bytes are unavailable, Core MUST refuse **`PROTECTED_INVENTORY_UNAVAILABLE`** (silently checking only the newer baseline is a forbidden downgrade).
3. **Platform Suffix Normalization (closes `G02-C58`):** On Unix, command names MUST NOT carry executable suffixes; on Windows, comparison strips case-insensitively across the exact closed suffix set `{.exe, .cmd, .bat, .com, .ps1}`. Unsafe symlinks in command directories always refuse `PROTECTED_CMD_COLLISION`.
4. **One Owner & Verified Binary Presence:** Two packages in the same scope exporting the same normalized command name MUST refuse **`COMMAND_OWNER_CONFLICT`**. A `lock_digest` alone is NOT evidence that exported platform binaries exist; a generation is launchable ONLY when every exported command file is verified present on disk (`HOME_STALE_REPAIR_REQUIRED`).

### 4.4 Byte-Compatible Bounded Fair Locking & Acquisition Order (`CR-LOCK-008`, `decided`)
1. **Lock Files & Holder Record:** Exclusive locks live at `<lock-scope>/.curator.lock` (advisory `flock`/`fcntl` on POSIX, `LockFileEx` on Windows) paired with a metadata record `{boot_id, pid, start_time, uid, op, acquired_at}`.
2. **Mandatory Global Acquisition Order (Deadlock-Free):** Any operation acquiring multiple locks MUST acquire them strictly in ascending order:
   **`1. scope -> 2. store -> 3. generation -> 4. home`**.
3. **Bounded Fair Wait & Never Hold Across External Waits:** Waiters MUST poll/queue with bounded timeout `<= max_lock_wait_ms` (`default_lock_wait_ms = 30000`, [`registry/limits.json`](../registry/limits.json)). On expiry, refuse **`LOCK_TIMEOUT`** including the active holder metadata in diagnostics. Core MUST NEVER hold any state lock across external waits (network I/O, child processes, login/browser flows, or TTY prompts). Concurrent identical store fetches MUST coalesce idempotently on the content-addressed digest.

### 4.5 Preimage-Checked Atomic Transactional Commit (`CR-LOCK-009`, `decided`)
Every state file mutation (`curator-lock/2`, `curator-install-marker/2`, `curator-entry-ownership/2`, `curator-consumer-registry/2`) executes strictly as:
1. Record `expected_preimage_digest` (`null` if absent) and commit `curator-journal/2` in phase `prepared` with durable platform flush (`F_FULLFSYNC` on macOS, `fsync` + dir `fsync` on Linux, `FlushFileBuffers` on Windows).
2. Write complete replacement bytes to a private same-filesystem sibling staging file (`0600` / protected owner ACL for private state, preserving owner/mode for user-authored files) and durably flush; advance journal to `staging_written`.
3. Under the held lock, re-read target `KernelFileID` and digest; if it changed concurrently, refuse **`STATE_CONTENTION`** without renaming. Advance journal to `preimage_verified`.
4. Atomically rename staging onto target (for create-if-absent on exFAT/FAT/SMB: try `link()` -> `renameat2(RENAME_NOREPLACE)` / `renamex_np(RENAME_EXCL)` -> `O_CREAT|O_EXCL` fallback), durably flush parent directory, advance journal to `committed`, then remove journal (`cleaned`). If cleanup fails after durable commit, report `OUTCOME_UNKNOWN` (`reason = "committed_cleanup_pending"`, exit 6) and NEVER demote to `failed`.

### 4.6 Activation Rule & Unified Currentness Function (`CR-LOCK-010`, `decided`)
1. **No Implicit Activation (closes `G06-C43`):** `install` MUST NEVER set or change `defaults.profile` or any global active profile pointer.
2. **Single Currentness Function (`CR-LOCK-011`, `decided`):** `install`, `status`, `status --check`, and `doctor` MUST call ONE shared pure predicate `evaluate_currentness(manifest, selection_inputs, lock, marker, store_observation)` over the closed input set — where `selection_inputs = {locale, target_runtimes, mode, activation, transitive_closure}` (`requirers` is informational graph provenance stored in `curator-lock/2`, NOT a per-skill currentness drift trigger!) — returning `current | stale | drifted | corrupt | unavailable` so all verbs agree identically on scope health.

### 4.7 Store Reachability, Safe GC & Crash-Point Matrix (`CR-LOCK-012`, `decided`)
1. **Reachability Root Set:** A store object or immutable generation directory is reachable iff referenced by at least one of:
   - any registered `project` consumer lock in `curator-consumer-registry/2` (whose checkout is present OR temporarily unmounted/missing);
   - the `global` scope lock;
   - any `profile` scope lock;
   - any **active or unreconciled `curator-home-lease/2` generation pin** (`SPEC-06`);
   - any **strict-pinned resumable `curator-session-record/2`** (`resume_policy == "pinned"`, or an in-flight `pending_import` receipt); an unreadable session record directory is an `Unavailable` root triggering the Zero-Deletion Law (`CR-LOCK-012`);
   - any object mapped/opened by a live running process observed via OS process tables;
   - any active journal staging reference or entry within the UTC `published_at` grace window.
2. **Safe GC, Three-Way Exit Status & Zero-Deletion-on-Unavailable Law (`curator gc` / `curator tool prune`):**
   - MUST support `--dry-run` (zero writes), recognize store entries structurally at fixed depth (never descending into content or symlinks), and acquire `store -> generation` locks.
   - **Zero-Deletion Law:** If **ANY** reachability input (consumer registry, any scope lock, any lease record, any session record directory, or any journal) returns `Unavailable` (unreadable, truncated, or unparsable), GC MUST delete **ZERO** entries across **EVERY** store/generation and return **`incomplete` (exit 1)** naming the unavailable root.
   - **Worktree Consumer Protection:** `curator-consumer-registry/2` stores identity and reachability ONLY (no UX defaults). GC NEVER removes a managed Git worktree (worktree removal happens strictly via explicit `curator session close`, `SPEC-06`), and drops a worktree consumer record automatically ONLY when its parent repository's administrative worktree entry has been intentionally removed (`git worktree remove`) rather than merely missing on an unmounted volume.
   - **Three-Way GC Outcome (`ST-4`):** `complete` (exit 0); `complete-with-retention` (exit 0, one warning per entry retained by policy such as grace window, unexpected neighbour, or missing volume — retention by policy is NEVER a failure); `incomplete` (exit 1, naming every failed read/removal or unavailable root).
   - MUST NEVER delete any reachable object or lease-pinned generation (eliminating live `D-PATH` fallthrough), and MUST NEVER auto-drop a consumer entry merely because its path is temporarily missing (unmounted volume / moved project -> retain and warn unless operator explicitly runs `gc --prune-missing <consumer_id>`).

### 4.8 Transactional Crash-Point Matrix (`CR-LOCK-013`, `decided`)

Journals recover **independently** (`JR-2`: one corrupt journal keeps its files and is reported by ID without blocking valid sibling journals).

| Crash Point | Disk State Observed on Recovery (`curator recover`) | Deterministic Recovery Action |
| --- | --- | --- |
| **`CP-1` (after `prepared`)** | Journal `prepared`, no staging file | Safe no-op; delete journal after confirming target matches `expected_preimage_digest`. |
| **`CP-2` (during staging write)** | Journal `prepared`, partial staging file | Delete partial staging file, verify target unchanged, delete journal. |
| **`CP-3` (after `staging_written`)** | Journal `staging_written`, complete staging file, target unrenamed | If target still matches `expected_preimage_digest`, roll back cleanly (remove staging + journal); if target diverged, refuse `LOCK_INTEGRITY_FAILED` for operator inspection. |
| **`CP-4` (after `preimage_verified`, before rename)** | Journal `preimage_verified`, complete staging file, target STILL matches `expected_preimage_digest` | **Deterministic rollback (`rollback_staging`):** remove staging file, flush parent dir, remove journal, leaving target untouched at `expected_preimage_digest` (ensures identical post-state across Go and Python!). |
| **`CP-5` (after rename, before `committed`)** | Target digest equals staging digest; journal still `preimage_verified` | **Deterministic finalize (`finalize_committed`):** recognize completed rename by digest equality, flush parent dir, advance to `committed`, remove journal. |
| **`CP-6` (after `committed`, before journal removal)** | Journal `committed` | Remove leftover staging (if any) and delete journal. |
| **`CP-7` (target disappeared / unmounted / substituted)** | Target path missing OR `KernelFileID` changed unexpectedly | **NEVER auto-drop or auto-rollback journal!** Refuse `LOCK_INTEGRITY_FAILED` (preserving journal intact); when the original volume/checkout returns with matching `KernelFileID`, re-running `curator recover` finishes cleanly. Only an explicit operator `--abandon` gives up a target, after which that path is never touched again for that journal. |
| **`CP-8` (`store_publish`: `staged_sealed` / `thawed_for_rename` / `renamed_unsealed`)** | Active `store_publish` journal on staged or newly renamed store entry | If target not yet renamed (`staged_sealed` / `thawed_for_rename`), delete staging cleanly; if renamed (`renamed_unsealed`) and L3 digest verifies equal to expected store key, re-seal permissions (`0555`/`0444`), flush parent dir, advance to `sealed`, and remove journal (otherwise quarantine and refuse `STORE_INTEGRITY_FAILED`). |

---

## 5. Exact Refusal Precedence Order (`CR-LOCK-014`, `decided`)

1. Legacy v1 on-disk state check (`LEGACY_STATE_MIGRATION_REQUIRED`)
2. Lock acquisition & contention (`LOCK_TIMEOUT` -> `STATE_CONTENTION`)
3. Pending journal detection (`LOCK_INTEGRITY_FAILED` -> direct operator to `curator recover`)
4. Tree safety & limits (`TREE_UNSAFE` -> `RESOURCE_LIMIT_EXCEEDED`)
5. Store verification (`STORE_INTEGRITY_FAILED`)
6. Protected commands & command ownership (`PROTECTED_INVENTORY_UNAVAILABLE` -> `PROTECTED_CMD_COLLISION` -> `COMMAND_OWNER_CONFLICT`)
7. Whole-file & entry-level ownership (`MARKER_OWNERSHIP_UNPROVEN` -> `ENTRY_OWNERSHIP_CONFLICT`)

---

## 6. Conformance Mapping

- **Schemas:** [`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json), [`schemas/curator-install-marker.schema.json`](../schemas/curator-install-marker.schema.json), [`schemas/curator-entry-ownership.schema.json`](../schemas/curator-entry-ownership.schema.json), [`schemas/curator-journal.schema.json`](../schemas/curator-journal.schema.json), [`schemas/curator-consumer-registry.schema.json`](../schemas/curator-consumer-registry.schema.json).
- **Vectors & Live Relay (Wave 3 + Wave 1 Vertical Slice):** `vectors/locks-markers-and-leases.json`, `tools/differential_gate.py` (including Go ↔ Python cross-over crash recovery at `CP-1..CP-7`!).
- **Legacy P1 Obligations Authored Here:** `G06-C12` (`CR-LOCK-003`), `G06-C43` (`CR-LOCK-010`).
