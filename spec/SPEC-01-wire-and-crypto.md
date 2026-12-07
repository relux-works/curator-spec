# SPEC-01: Wire Format, Path Identity, Digests, and PQC-First Cryptography

- **Version:** `2.0.0-draft.2`
- **Status:** `draft` (normative rules tagged `decided` or `open`; `CR-WIRE-001` tracks `OQ-001` in [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md))
- **Evidence / Maturity:** `prose`
- **Normative Language:** RFC 2119 and RFC 8174
- **Registries:** [`registry/crypto-algorithms.json`](../registry/crypto-algorithms.json), [`registry/artifact-schemes.json`](../registry/artifact-schemes.json), [`registry/object-types.json`](../registry/object-types.json), [`registry/refusal-codes.json`](../registry/refusal-codes.json), [`registry/limits.json`](../registry/limits.json), [`registry/toolchain-floors.json`](../registry/toolchain-floors.json)

---

## 1. Scope and Explicit Non-Goals

`SPEC-01` specifies the deterministic wire representation, JSON parsing rules, cross-OS path identity and platform durability matrix, canonical content and directory-tree hashing, algorithm-agile PQC-first cryptographic primitives, 3-valued verdict algebra, and the 8-step wire validation pipeline shared by all Core chapters and Standard Profiles.

### 1.1 Explicit Non-Goals
- Does NOT define Git/HTTP transport authentication (`SPEC-02`); `crypto.min_suite` never governs availability-only transport.
- Does NOT mandate a specific cryptographic library; production implementations MUST use vetted FIPS 204/205 libraries (either in-process OR delegated to a bundled/`executable_sha256`-pinned `trust-verifier/1` binary per `CONFORMANCE.md §2.7`, NEVER hand-rolled pure-Python PQC).

---

## 2. Honest Threat Model

- **Parser-Differential Attacks:** Relaxed JSON parsers (duplicate keys, comments, trailing garbage, float coercion, non-ASCII UTF-16 key sort differences) cause signature and policy confusion across Go, Python, and Rust. Strict no-sniff decoding plus ASCII-only member keys eliminates these differentials.
- **Cryptographic Agility Under Accelerated PQC Risk:** As documented in [`SECURITY.md`](../SECURITY.md), 256-bit classical curves face accelerated deprecation pressure under NSA CNSA 2.0 guidance (`PP-26-4956`) while lattice and classical assumptions can shift independently. Separating Core digests from algorithm-agile signature verification and supporting `crypto.denied_algorithms` allows immediate rollover without breaking wire formats.
- **Filesystem Aliasing & Durability Divergence:** Case-insensitive APFS, Unicode NFC/NFD normalization, macOS firmlinks (`/System/Volumes/Data`), `/var -> /private/var`, Windows reserved names, and macOS `fsync` vs `F_FULLFSYNC` cause cross-implementation corruption and security bypasses unless normalized normatively here.

---

## 3. Canonical Data Model, Wire Rules, and Platform Matrix

### 3.1 Canonical Schema Namespace (`CR-WIRE-001`, `open` -> `OQ-001`)
Every Draft 2020-12 JSON Schema in `schemas/` MUST declare `"$id": "<spec_base_url>/schemas/<filename>"` synchronized with [`spec-config.json`](../spec-config.json). Finalization of the public `spec_base_url` domain is tracked in `OQ-001` ([`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md)).

### 3.2 Restricted RFC 8785 JCS & Strict No-Sniff JSON (`CR-WIRE-002`, `decided`)
1. **UTF-8 & Framing:** All JSON documents MUST be valid UTF-8 with NO byte-order mark (`EF BB BF`), NO comments, NO trailing commas, and NO trailing non-whitespace bytes (`WIRE_JSON`).
2. **Regular Input, Lexical Depth & Size Bounds:** File inputs MUST be regular files (or bounded streams; non-regular inputs such as FIFOs MUST refuse `WIRE_SIZE` without blocking). Raw byte length MUST NOT exceed the registered `max_bytes` in [`registry/object-types.json`](../registry/object-types.json) (or global ingress cap `4 MiB` before `type` is known). Nesting depth MUST be enforced in a lexical pre-pass BEFORE duplicate-key or DOM parsing and MUST NOT exceed `max_json_nesting_depth = 64` ([`registry/limits.json`](../registry/limits.json)) (`WIRE_SIZE`).
3. **No Duplicate Keys, ASCII Member Names & Signed Zero-`null` Rule:** Duplicate object member keys (after JSON escape resolution) MUST refuse `WIRE_DUPLICATE`. All normative schema property names MUST be pure ASCII (`U+0020..U+007E`) so UTF-16 code-unit sorting under RFC 8785 JCS is trivially identical to UTF-8 lexicographic byte order across Go, Python, and Rust (`WIRE_STRING`). In EVERY canonical signed record (`signed == true` in [`registry/object-types.json`](../registry/object-types.json): `curator-qualification-record/2`, `curator-registry-checkpoint/2`, `curator-offline-bundle/2`, and all signed `seallink-*` records), explicit JSON `null` is FORBIDDEN per `SL-WIRE-004..006` (use field absence instead; refuse `WIRE_MEMBER` with `null_where_absent_required`).
4. **Safe Integers (`uint53`) vs. 128-Bit Unsigned Decimal Strings:** Protocol count/size integer fields MUST be exact JSON integers without leading zeros, fractional parts, exponents, or signs (where unsigned) in `[0, 2^53 - 1]` (`WIRE_NUMBER`). Implementations MUST NOT route protocol integers through IEEE 754 floating-point arithmetic. OS device, volume-serial, inode/file-ID fields (`KernelFileID`), and process start timestamps (`KernelProcessIdentity.start_time`) MUST be encoded as canonical unsigned decimal strings in `[0, 2^128 - 1]` (`UnsignedDecimal128`, no leading zeros except `"0"`, NEVER JSON numbers, since Windows volume serials and `FILETIME` exceed `2^53` and ReFS IDs are 128-bit).
5. **String Hygiene:** Strings MUST NOT contain C0 control characters (`< U+0020`, except `U+000A` LF in explicitly designated multiline prose fields), `U+007F` DEL, C1 controls (`U+0080..U+009F`), unpaired UTF-16 surrogates (including `\uD800`..`\uDFFF` escapes checked lexically before Go/Python decoders silently substitute U+FFFD!), Unicode line/paragraph separators `U+2028`/`U+2029` (which Go `encoding/json` escapes differently from RFC 8785 JCS unless disabled), or Unicode noncharacters (`U+FDD0..U+FDEF`, `U+xxFFFE`, `U+xxFFFF`) (`WIRE_STRING`).
6. **Canonical JCS Enforcement & On-Disk State Encoding (`B2`, `A-05`):** Any signed (`signed == true`) or content-hashed JSON payload MUST equal its Restricted RFC 8785 JCS serialization byte-for-byte; non-canonical bytes MUST refuse `WIRE_NOT_CANONICAL` with zero silent re-encoding. Every machine-private v2 state file persisted under `<manager-home>` (`curator-ownership/2`, `curator-journal/2`, `curator-consumer-registry/2`, `curator-store-meta/2`, `curator-trust-state/2`, `curator-generation-manifest/2`, `curator-generation-pointer/2`, `curator-lock-holder/2`, `curator-home-marker/2`, `curator-home-lease/2`, `curator-session-record/2`, `curator-import-receipt/2`, `curator-workspace-trust/2`, `curator-project-context/2`) MUST be written as **compact Restricted RFC 8785 JCS UTF-8 with NO BOM and NO trailing newline (`\n`)**. Scope lockfiles (`curator-lock/2`, including Git-committed `.agents/curator-lock.json`) MUST be written as **Canonical Pretty JCS** (exact RFC 8785 key order, 2-space indentation, LF `\n` line endings, single trailing `\n`, UTF-8 without BOM) so `git diff` stays human-reviewable while Go, Python, and Rust produce byte-identical lockfiles (`lock_digest` is ALWAYS computed over compact JCS per §3.4.3). Human-authored manifests (`Skillfile.json`, `agent-skill.json`, `context-manifest.json`, `config.json`) MAY use arbitrary valid RFC 8259 JSON formatting.
7. **RE2-Safe Schema Regex Subset (`CR-WIRE-003`, `decided`):** Every `pattern` and `patternProperties` regex in `schemas/*.schema.json` MUST belong to the linear-time RE2-safe subset (NO lookahead `(?=`, `(?!`, NO lookbehind `(?<=`, `(?<!`, NO backreferences `\1..\9`), enforced by `tools/speclint.py`.

### 3.3 Path Identity, Kernel Process Identity, and Cross-OS Platform Matrix (`CR-WIRE-004`, `decided`)
1. **Path Identity by Kernel File ID (Same-Boot Exact vs. Cross-Reboot `volume_id` Rebind, `B-02`):** Implementations MUST compare filesystem targets (overlap guards, consumer registries, workspace trust bindings, journal `parent_dir_file_id`/`staging_file_id`, lease roots) by kernel identity (`KernelFileID` with `UnsignedDecimal128` `volume_id`, `file_id`, and optional `boot_id`) — NEVER by raw path spelling or `realpath` output alone. Within a single host boot (`boot_id` unchanged — locks, live leases, journal crash recovery, overlap guards), BOTH `volume_id` and `file_id` MUST match exactly. Across host reboots or remounts (`boot_id` changed, where Linux overlayfs/btrfs subvolumes/NVMe or macOS disk order may reassign `st_dev`), if `canonical_path`, `file_id`, and (for Git checkouts) `repo_identity` ALL remain unchanged and ONLY `volume_id` changed, Core updates the persisted `volume_id`/`boot_id` seamlessly rather than falsely firing `IDENTITY_CHANGED` or `TRUST_BIND_REQUIRED`; any change to `file_id`, `canonical_path`, or `repo_identity` MUST still refuse immediately.
2. **Per-OS `KernelFileID` and `KernelProcessIdentity` Normative Encoding Table:**

| Field | Linux | macOS | Windows |
| --- | --- | --- | --- |
| **`KernelFileID.volume_id`** | `decimal(uint64(stat.st_dev))` | `decimal(uint64(stat.st_dev))` | `decimal(uint64(FILE_ID_INFO.VolumeSerialNumber))` via `GetFileInformationByHandleEx(FileIdInfo)` |
| **`KernelFileID.file_id`** | `decimal(uint64(stat.st_ino))` | `decimal(uint64(stat.st_ino))` | `decimal(uint128_le(FILE_ID_INFO.FileId.Identifier))` (16-byte little-endian unsigned integer; NTFS 64-bit IDs zero-extended in high 8 bytes) |
| **`KernelProcessIdentity.boot_id`** | Lowercase trimmed `/proc/sys/kernel/random/boot_id` UUID | Lowercase `sysctlbyname("kern.bootsessionuuid")` UUID (fallback `decimal(boottime.tv_sec*1000000+tv_usec)` if unavailable) | Registry `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management` boot session GUID or `decimal(boot_epoch_filetime)` |
| **`KernelProcessIdentity.pid`** | `uint53(pid)` | `uint53(pid)` | `uint53(GetProcessId)` |
| **`KernelProcessIdentity.start_time`** | `decimal(uint64(stat_field_22))` (clock ticks since boot from `/proc/<pid>/stat` after last `')'`) | `decimal(uint64(pbi_start_tvsec) * 1_000_000 + uint64(pbi_start_tvusec))` via `proc_pidinfo(PROC_PIDTBSDINFO)` | `decimal(uint64(CreationTime))` (`FILETIME` 100ns ticks since 1601-01-01 UTC via `GetProcessTimes`) |
| **`KernelProcessIdentity.uid`** | `decimal(geteuid)` (e.g. `"501"`) | `decimal(geteuid)` (e.g. `"501"`) | Canonical user SID string (e.g. `"S-1-5-21-..."`) |
| **`KernelProcessIdentity.pid_namespace_id`** *(optional, `W-02`)* | `decimal(uint64(stat("/proc/<pid>/ns/pid").st_ino))` (cross-container mismatch -> `SESSION_LIVENESS_UNKNOWN`) | Omitted | Omitted |

3. **Trusted System Ancestor Links vs. Managed-Tree Symlinks (`B-09`):**
   - **Privileged roots** (System Policy `/etc/curator/config.json` and privileged ancestors) MUST be owned by `root` (`uid == 0`) with `mode & 0o022 == 0` (Windows `{SYSTEM, BUILTIN\Administrators}`, non-admin write denied).
   - Every ancestor component from `/` to a **user trust root** (manager home, project root, store) — links and directories alike — MUST be owned by `root` or the current user and NOT writable by others. POSIX group write is permitted ONLY for (a) root-equivalent groups (`gid 0`, plus `gid 80` on macOS), OR (b) in `standard` posture, a verified Linux **User-Private Group** (`st_uid == geteuid()` AND `st_gid == getegid()` AND `/etc/group` lists zero other users in `st_gid`, accommodating `umask 002` / `0775` checkouts on Ubuntu/Debian/Fedora/RHEL; disabled in `hardened` where strict `mode & 0o022 == 0` applies). Other-writable parents are permitted ONLY with the sticky bit set and entry owned by `root`/current user; Windows trusted principals are `{current user SID, token default owner, SYSTEM, BUILTIN\Administrators}`, absent/NULL DACL refused. System symlinks and firmlinks strictly above a trust root that pass this walk (e.g., macOS `/var -> /private/var`, `/tmp -> /private/tmp`, `/System/Volumes/Data` firmlinks, Fedora Atomic `/home -> /var/home`) MUST be followed.
   - Symlinks and Windows reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`) **inside** any managed skill tree, store entry, generation, or `.agents/` subtree MUST be refused with `TREE_UNSAFE`. Active generation pointers (`curator-generation-pointer/2`) MUST be small canonical files replaced via atomic rename — NEVER directory symlinks and NEVER directory swaps (ensuring identical unprivileged atomicity on Linux, macOS, and Windows).
4. **Platform Durability & OS Matrix:**

| Property | Linux | macOS | Windows |
| --- | --- | --- | --- |
| **Durable file flush** | `fsync(fd)` + parent dir `fsync` | **`fcntl(fd, F_FULLFSYNC)`** (REQUIRED in BOTH Go and Python!) + parent dir `fsync`; `ENOTSUP`/`ENOTTY` on remote/network mounts refuses `PLATFORM_UNSUPPORTED` | `FlushFileBuffers(handle)` |
| **System Policy path** | `/etc/curator/config.json` | `/etc/curator/config.json` | `SHGetKnownFolderPath(FOLDERID_ProgramData)\Curator\config.json` (NEVER resolved from `%ProgramData%`; env mismatch or API failure refuses `CONFIG_SYSTEM_UNTRUSTED`; fixed user roots likewise use `SHGetKnownFolderPath(FOLDERID_LocalAppData / FOLDERID_UserProgramFiles)`) |
| **Privileged owner check** | `uid == 0`, mode `& 0o022 == 0` | `uid == 0`, mode `& 0o022 == 0` | Owner in `{Administrators, SYSTEM}`, ACL denies non-admin write |
| **User owner check** | `uid == geteuid()` | `uid == geteuid()` | Token default owner (accepts `BUILTIN\Administrators` when elevated) |
| **Broker IPC transport** | `0700` Unix domain socket (`SO_PEERCRED`) | `0700` Unix domain socket (`LOCAL_PEERCRED`) | ACL-pinned Named Pipe (`GetNamedPipeClientProcessId`) |
| **Atomic create / rename** | `O_CREAT \| O_EXCL` / `rename` | `O_CREAT \| O_EXCL` / `rename`; same-parent `0555` rename succeeds via parent dir write permission, while cross-dir or `EACCES` sealed-directory rename MUST follow journaled `store_publish` (`thawed_for_rename` -> `renamed_unsealed` -> `sealed`, `SPEC-03`) | `CREATE_NEW` / `MoveFileExW` (clear `FILE_ATTRIBUTE_READONLY` before rename, re-apply after; fallback when hard links unavailable on exFAT/FAT); long-path extended APIs (`\\?\`) + `-c core.longpaths=true` on every Git call |
| **Concurrent sharing retry** | Advisory lock contention -> `LOCK_TIMEOUT` | Advisory lock contention -> `LOCK_TIMEOUT` | Bounded retry on transient open-file sharing violations, then `STATE_CONTENTION` (`Unavailable`) — NEVER `STORE_INTEGRITY_FAILED` and NEVER triggers quarantine |
| **Case sensitivity (`H3`)** | Case-sensitive (ext4/btrfs/xfs; casefold directories guarded by §3.4.4) | APFS case-insensitive default (or case-sensitive volumes); both guarded by §3.4.4 | NTFS default case-insensitive (`$UpCase`), plus per-directory `FileCaseSensitiveInfo` (WSL/Win10+); guarded identically by §3.4.4 full CaseFolding + simple uppercase |
| **Tree mode bits** | Derived from source/archive metadata (0644/0755) | Derived from source/archive metadata (0644/0755) | Derived from source/archive metadata (NOT host ACLs) |
| **Unsupported feature** | Refuse `PLATFORM_UNSUPPORTED` | Refuse `PLATFORM_UNSUPPORTED` | Refuse `PLATFORM_UNSUPPORTED` (e.g., no `utime(follow_symlinks=False)` or network-mounted home) |

### 3.4 Hash-Agile Digest Grammar, Canonical Preimages & Directory Tree Hashing (`CR-WIRE-005`, `decided`)
1. **Algorithm-Tagged Digest Strings:** All Curator v2 locks, ownership records, journals, and manifests MUST encode digests as `<alg>:<lowercase_hex>` where `<alg>` is a registered `family == "hash"` entry in [`registry/crypto-algorithms.json`](../registry/crypto-algorithms.json) (`sha256:<64-hex>`, `sha384:<96-hex>`, `sha512:<128-hex>`, `shake256:<128-hex>`).
2. **SealLink `ArtifactIdentity` & `target_sha256` Interop:** For every `ArtifactIdentity` (`{"scheme", "digest", "params"?}`) registered in [`registry/artifact-schemes.json`](../registry/artifact-schemes.json):
   - `target_sha256 = H_tag("seallink-artifact-id/1", JCS({"digest": digest, "scheme": scheme}))` where `H_tag(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)` (strictly excluding `params`, byte-identical to SealLink `SL-ARTF-002`).
   - `params` is **untrusted display metadata** and MUST NEVER influence security decisions, EXCEPT when the scheme registers `fixed_params` in [`registry/artifact-schemes.json`](../registry/artifact-schemes.json) (notably `fsverity-sha256` requiring `block_size == 4096` and `hash_alg == "sha256"`): if `params` is supplied for such a scheme and differs from `fixed_params`, verifiers MUST refuse `WIRE_MEMBER` (`fixed_params_mismatch`).
3. **Canonical Digest & Signing Preimage Table:** Every domain tag in `registry/object-types.json#reserved_internal_domains` has ONE exact byte formula (`||` = byte concatenation, `0x00` = single NUL byte, `JCS(...)` = Restricted RFC 8785 JCS):

| Domain Tag | Exact Preimage & Output Encoding |
| --- | --- |
| `curator-dir-tree-sha256/2` / `curator-dir-tree-sha512/2` | `<alg>:<hex(H(domain || 0x00 || concatenated_sorted_entries))>` (see §3.4.4) |
| `curator-repo-cache-key/2` | `hex(SHA256("curator-repo-cache-key/2\x00" || canonical_endpoint_utf8))` (`CR-WIRE-006`) |
| `curator-project-id/2` | `"proj-" || hex(SHA256("curator-project-id/2\x00" || id_seed_utf8))[:32]` (minted once at `project register` from CSPRNG 16-byte seed; immutable opaque handle) |
| `curator-home-id/2` | `hex(SHA256("curator-home-id/2\x00" || JCS({"credential_domain": d, "profile": p, "project_id"?: pid, "runtime_id": r})))[:32]` (deterministic managed-home ID shared by Go/Python, `B-03`) |
| `curator-lock-digest/2` | `sha256:<hex(SHA256("curator-lock-digest/2\x00" || JCS(curator-lock/2)))>` |
| `protected_commands_pin.digest` | `sha256:<hex(SHA256("curator-protected-commands/2\x00" || JCS({"commands": sorted(commands), "inventory_version": version})))>` (`B-05`) |
| `curator-context-digest/2` | `sha256:<hex(SHA256("curator-context-digest/2\x00" || JCS(curator-context-manifest/2)))>` (root-context render prepends literal `# Curator Root Context v2\n` followed by LF-only modules separated by `\n\n`) |
| `curator-generation-digest/2` | `sha256:<hex(SHA256("curator-generation-digest/2\x00" || JCS(curator-generation-manifest/2 without "generation_digest" and "created_at_unix")))>` (excludes timestamp so identical builds match byte-for-byte, `B-05`) |
| `curator-system-digest/2` | `sha256:<hex(SHA256("curator-system-digest/2\x00" || JCS(sorted files[] where resume_class == "system")))>` |
| `curator-capability-digest/2` | `sha256:<hex(SHA256("curator-capability-digest/2\x00" || JCS(sorted files[] where resume_class == "capability")))>` |
| `curator-launch-digest/2` | `sha256:<hex(SHA256("curator-launch-digest/2\x00" || JCS(curator-launch-spec/2 without "launch_digest")))>` |
| `curator-projection-digest/2` | `sha256:<hex(SHA256("curator-projection-digest/2\x00" || JCS(curator-projection-plan/2)))>` |
| `curator-osc-7577/2` | `HMAC-SHA256(key, "curator-osc-7577/2\x00" || u32be(len(sid)) || sid || u32be(len(nonce)) || nonce || u64be(seq) || payload_utf8)` (`PROFILE-session-host-v1`) |
| Signed objects (`signed == true`) | Signing preimage = `object.type || 0x00 || JCS(object without "signature" / "signatures")`; FIPS 204/205 `ctx = object.type` (SealLink records also follow `H_tag` rules in `PROFILE-registry-service-v1`) |

4. **Canonical Directory Tree Hash (`curator-dir-tree-sha256/2` & `curator-dir-tree-sha512/2`):**
   - Walk regular files AND directories under the root, rejecting:
     - symlinks, hardlinks (`nlink > 1` on non-directories), FIFOs, sockets, devices, and ALL Windows reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`, including junctions, mount points, and cloud placeholders);
     - `.git` components matched **case- and Cf-insensitively** (`casefold(strip_Unicode_Cf(seg)) == ".git"`);
     - ANY Unicode `Cf` format character (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+206F`, `U+FEFF`, etc., which APFS/HFS+ silently strip on lookup!);
     - Windows 8.3 short-name segments (stem ending in `~[0-9]+`, e.g. `SKILL~1.MD`);
     - case-fold collisions using pinned **Unicode 15.1.0 full CaseFolding** (`NFC(full_casefold(NFC(seg)))`, e.g., `ß` folds to `ss`, `İ` folds to `i\u0307` — Go implementations MUST use full case-folding such as `x/text/cases.Fold`, NEVER stdlib simple `strings.ToLower`/`strings.EqualFold`!) **AND Unicode 15.1.0 simple uppercase** (`NFC(simple_upper(NFC(seg)))`, matching Windows NTFS `$UpCase` so collisions such as Turkish dotless `ı` `U+0131` vs `I` `U+0049` refuse identically across Linux, macOS, and Windows, `B13`), non-NFC paths (every member path MUST already be in Unicode NFC; non-NFC paths such as HFS+ decomposed NFD refuse `TREE_UNSAFE`, `reason = "non_nfc_path_forbidden"`, `B-04`), invalid OS filename encodings (non-UTF-8 Linux bytes or unpaired UTF-16 surrogates on Windows refuse `TREE_UNSAFE`, `reason = "path_encoding_invalid"`, `H9`), and collisions across **both full paths and every ancestor directory prefix** (e.g., `Dir/a.md` vs `dir/b.md`, `straße.md` vs `STRASSE.md`, `ı.md` vs `I.md`, or file `a` vs directory prefix `A/b`);
     - Windows reserved device names (comparing the stem before the first `.` with trailing spaces removed, case-insensitively against `CON`, `PRN`, `AUX`, `NUL`, `COM0..9`, `LPT0..9`, `COM¹..³`, `LPT¹..³`, `CONIN$`, `CONOUT$`), trailing dots/spaces, and illegal portable characters (`/`, `\`, `:`, `*`, `?`, `"`, `<`, `>`, `|`, NUL, C0/C1 controls) (`TREE_UNSAFE`).
   - **Ignorable OS Files Ordering & Archive Ban:** Implementations MUST validate path legality AND count every walked entry against `max_tree_files` / `max_tree_bytes` (`RESOURCE_LIMIT_EXCEEDED`) **BEFORE** filtering entries matching [`registry/ignorable-os-files.json`](../registry/ignorable-os-files.json) (`.DS_Store`, `Icon\r` (`name_hex: "49636f6e0d"`), `Thumbs.db`, `desktop.ini`, and `._*` AppleDouble prefix). Ignorable OS file filtering applies **ONLY to live local runtime filesystem walks**; inside archives or Git trees, any entry matching `ignorable-os-files.json` MUST refuse `TREE_UNSAFE` (`ignorable_os_file_in_archive`). A directory whose ONLY children were filtered runtime-walk ignorable OS files is treated as empty after filtering.
   - Normalize relative paths using `/` separators and sort strictly by UTF-8 byte order. The root directory itself NEVER emits a `D` entry (an empty root hashes strictly as `H(domain || 0x00)`, `B-03`). Every hashed entry carries an explicit single-byte type marker (`F` for regular file, `D` for **leaf empty directory** — i.e., a directory containing zero files and zero child directories after filtering; non-empty directories are implied by their children so Git trees and filesystem trees hash identically):
     - For regular files (`F`): record canonical mode (`0755` iff Git blob mode is `100755`, archive mode sets owner exec bit, or POSIX local walk satisfies `st_mode & 0o100 != 0`; local directory walks on Windows default to `0644` unless Git/archive metadata sets `0755`, `B-03`/`B-04`) and feed `b"F\x00" || path_utf8 || b"\x00" || mode_ascii || b"\x00" || uint64_be(len(bytes)) || H_file(bytes)`.
     - For leaf empty directories (`D`): feed `b"D\x00" || path_utf8 || b"\x000755\x00"`.
   - Compute `H(domain || 0x00 || concatenated_sorted_entries)`, where `domain` is `curator-dir-tree-sha256/2` (with `H = H_file = SHA-256`) or `curator-dir-tree-sha512/2` (with `H = H_file = SHA-512`).
5. **Canonical Repository Cache Key (`CR-WIRE-006`, `decided`):** Local repository cache directories MUST be keyed by `SHA256("curator-repo-cache-key/2" || 0x00 || canonical_endpoint_utf8)` — never by raw URL/host path components (prevents cache collision and path traversal).

### 3.5 Algorithm-Agile, PQC-First Cryptography (`CR-WIRE-007`, `decided`)
1. **Explicit Algorithm Discriminator, Exact Lengths & Pin-Set Role Binding:** Every public key and every signature object MUST carry an explicit `"alg"` registered in [`registry/crypto-algorithms.json`](../registry/crypto-algorithms.json) (`WIRE_MEMBER` / `CRYPTO_ALG_UNSUPPORTED`), and decoded public-key and signature byte lengths MUST exactly match the algorithm's registered `pubkey_bytes` and `sig_bytes` (`CRYPTO_KEY_INVALID` / `CRYPTO_SIGNATURE_INVALID`). Signature verification ALWAYS takes `(key_id, pin_set, required_role, algorithm, domain, now_utc)` as input: a signature produced by a key outside `pin_set`, lacking `required_role` in `TrustAnchor.roles[]`, or outside `[not_before, not_after]` (within `trust.clock_skew_seconds`) MUST refuse `CRYPTO_KEY_INVALID`.
2. **Core MTI Signature Suite (Artifact & Registry Authenticity; In-Process or Delegated to `trust-verifier/1`, `A2`/`A-02`):**
   Core managers (`core-store` / `core-launch`) MUST enforce all four MTI algorithms below either via an in-process vetted library OR by delegating signature verification to a bundled or `executable_sha256`-pinned `trust-verifier/1` helper binary (Core retains digest computation, policy enforcement, anti-rollback HWM, and `durable_close` commits):
   - **`ml-dsa-87`** (`FIPS 204`, NIST Level 5, CNSA 2.0 default; `ctx` set to the exact signing domain string)
   - **`ml-dsa-65`** (`FIPS 204`, NIST Level 3; aligned with SealLink PQC slot)
   - **`slh-dsa-shake-256s`** (`FIPS 205`, NIST Level 5 stateless hash-based cold root)
   - **`ssh-mldsa44-ed25519`** (`OpenSSH >= 10.6` composite `SSHSIG`; MUST verify via a qualified client meeting [`registry/toolchain-floors.json`](../registry/toolchain-floors.json) or a native verifier — NEVER ambient `PATH` `ssh-keygen`, and NEVER pre-10.6 experimental encodings).
3. **AND-Hybrid Semantics:** For composite algorithms (`ssh-mldsa44-ed25519`, `p384+ml-dsa-87`, `bip340+ml-dsa-65`), verification succeeds **if and only if BOTH** component signatures verify over the exact domain-separated preimage (`CRYPTO_SIGNATURE_INVALID` if either fails).
4. **Reserved Future Hardware Keys:** `sk-ssh-mldsa44-ed25519` (`status: "reserved_open"`, `not_yet_available: true`) MUST refuse `CRYPTO_ALG_UNSUPPORTED` until promoted via qualification record and Registry Update.
5. **Policy Enforcement (`crypto.denied_algorithms` & `crypto.min_suite`):**
   - Before verifying any signature, check `alg not in effective_policy.crypto.denied_algorithms` (`CRYPTO_ALG_DENIED`).
   - Check `suite_tier(alg) >= effective_policy.crypto.min_suite` under ascending strictness **`transitional < pqc-or-hybrid < pqc-only`** (`CRYPTO_SUITE_POLICY_DENIED`).
   - `crypto.min_suite` applies strictly to **artifact, release, notarization, qualification, and registry authenticity** — NEVER to availability-only Git/TLS transport.
   - Classical algorithms in `legacy-ecc-v1` (`p384`, `rsa-pss-3072`, `ssh-ed25519`, `ed25519`, `bip340`, `p256`) require BOTH the `legacy-ecc-v1` module enabled (`MODULE_UNSUPPORTED` otherwise) AND `crypto.min_suite == "transitional"`, and MUST emit a structured warning in `status` and `doctor`.

---

## 4. Separated Observation, Admission, and Mandatory Obligations (`CR-WIRE-008`, `decided`)

1. **Three Orthogonal Components:** Every gate evaluation produces:
   - **`observation`:** `{kind ∈ {present, absent, unavailable}, reason, subject, component}` — `unavailable` (network error, unreadable store, unmounted volume, transient OS sharing violation, helper spawn failure, unqualified probe) MUST NEVER collapse to `absent`, `admit`, `STORE_INTEGRITY_FAILED`, or a permanent revocation.
   - **`admission`:** `admit | refuse` with primary refusal code determined by chapter precedence.
   - **`obligations[]`:** zero or more mandatory side-effect obligations (`{kind: "durable_close", scope, refusal_code, status ∈ {"committed", "pending_readonly", "commit_failed"}}`).
2. **Composition Rule & Deterministic Iteration (`B-08`):**
   - Multi-resource operations (`install`, `update`, `plan`, `exec`, `run`, `doctor`) iterate resources strictly in ascending UTF-8 byte order of `JCS(ResourceID)` so the first failure is deterministic across implementations.
   - **Composite Verdict Lattice (`Admit < Refuse < Close`):** If ANY check produces a `durable_close` obligation, the composite verdict is `close` (or `pending_close` in read-only verbs), with the closing code as primary and any concurrent non-closing failure recorded in `secondary_refusal_code`; otherwise, if ANY check refuses, the composite verdict is `refuse` with the first refusal code; `admit` requires ALL checks to admit.
3. **Read-Only vs. Mutating Execution of Obligations:**
   - In **mutating verbs** (`install`, `update`, `trust import-bundle`), every `durable_close` obligation MUST be durably committed BEFORE returning the refusal. If persisting ANY `durable_close` obligation fails on disk (`obligation.status == "commit_failed"`), Core MUST return `verdict: "refuse"`, `primary_refusal_code: "OUTCOME_UNKNOWN"` (CLI exit `6`, `recovery_class: "reconcile_first"`), MUST NOT admit, and MUST NOT return `verdict: "close"` (never claim closure succeeded when persistence failed!).
   - In **read-only verbs** (`status`, `doctor`, `plan`, `--dry-run`), Core MUST write ZERO bytes and report `"verdict": "pending_close"` with `"obligations": [{..., "status": "pending_readonly"}]`.

---

## 5. Exact 8-Step Deterministic Wire Validation Pipeline (`CR-WIRE-009`, `decided`)

Every conforming verifier and manager MUST evaluate incoming JSON wire/file objects in this exact deterministic order, stopping at the FIRST failing step:

| Step | Check | Refusal Code |
| --- | --- | --- |
| **1** | Regular file or bounded stream (never block on FIFO), byte size `<= max_ingress_bytes` (`16 MiB`, [`registry/limits.json`](../registry/limits.json)) before `type` is known (and `<= object max_bytes` once `type` is known at Step 6), and pre-parse lexical nesting depth `<= 64` | `WIRE_SIZE` |
| **2** | Valid UTF-8, no BOM, strict RFC 8259 JSON, no trailing tokens | `WIRE_JSON` |
| **3** | Lexical unpaired UTF-16 surrogate escape check (`\uD800..\uDFFF` BEFORE key-equality comparison so Go `U+FFFD` substitution cannot turn `{"\ud800":1,"\udbff":2}` into `WIRE_DUPLICATE`, `B12`), followed by duplicate member key check after escape resolution | `WIRE_STRING` -> `WIRE_DUPLICATE` |
| **4** | Strict number grammar (`uint53` / non-float) & remaining string hygiene (no illegal controls, `U+2028`/`U+2029`, or noncharacters) | `WIRE_NUMBER` -> `WIRE_STRING` |
| **5** | Legacy v1 machine-state sniff (`"type"` absent and integer `"schema_version"` present -> `LEGACY_STATE_MIGRATION_REQUIRED` exit `5` BEFORE JCS equality, so pretty-printed v1 markers report migration required rather than `WIRE_NOT_CANONICAL`, `B2`), followed by Canonical Restricted RFC 8785 JCS equality (REQUIRED for all `signed: true` types, content-hashed payloads, and v2 machine-state files) | `LEGACY_STATE_MIGRATION_REQUIRED` -> `WIRE_NOT_CANONICAL` |
| **6** | Registered canonical `"type"` string in [`registry/object-types.json`](../registry/object-types.json) (and object `max_bytes` check) | `WIRE_TYPE` (or `WIRE_SIZE`) |
| **7** | Optional Conformance Module gate (`registry/modules.json`): an object type is admitted if `core` OR **any** module listed in its `modules[]` entry is enabled; otherwise refuse with zero writes | `MODULE_UNSUPPORTED` |
| **8** | Closed Draft 2020-12 JSON Schema validation (`additionalProperties: false`, zero-`null` enforcement on `signed: true` types, `fixed_params` check, unknown critical extension check) followed by semantic/cryptographic checks (`CRYPTO_ALG_DENIED` -> `CRYPTO_ALG_UNSUPPORTED` -> `CRYPTO_SUITE_POLICY_DENIED` -> `CRYPTO_KEY_INVALID` -> `CRYPTO_SIGNATURE_INVALID` -> `CRYPTO_DIGEST_MISMATCH`) | `WIRE_MEMBER` -> `CRYPTO_*` |

---

## 6. Conformance Mapping

- **Pure-Function Vectors (Wave 3):** `vectors/wire-jcs-and-hashes.json`, `vectors/refusal-coverage-matrix.json` (paired with positive controls), `vectors/security-conformance.json`.
- **Legacy P1 Obligations Addressed:** `G08-C17` (closed by `CR-ARCH-001` & `CR-ARCH-011` removing `AssuranceVerified` from Core; tracked in [`conformance/legacy-p1-tracker.json`](../conformance/legacy-p1-tracker.json)).
