# SPEC-01: Wire Format, Path Identity, Digests, and PQC-First Cryptography

- **Version:** `2.0.0-draft.1`
- **Status:** `draft` (normative rules tagged `decided` or `open`; `CR-WIRE-001` tracks `OQ-001` in [`OPEN-QUESTIONS.md`](../OPEN-QUESTIONS.md))
- **Evidence / Maturity:** `prose`
- **Normative Language:** RFC 2119 and RFC 8174
- **Registries:** [`registry/crypto-algorithms.json`](../registry/crypto-algorithms.json), [`registry/artifact-schemes.json`](../registry/artifact-schemes.json), [`registry/object-types.json`](../registry/object-types.json), [`registry/refusal-codes.json`](../registry/refusal-codes.json), [`registry/limits.json`](../registry/limits.json), [`registry/toolchain-floors.json`](../registry/toolchain-floors.json)

---

## 1. Scope and Explicit Non-Goals

`SPEC-01` specifies the deterministic wire representation, JSON parsing rules, cross-OS path identity and platform durability matrix, canonical content and directory-tree hashing, algorithm-agile PQC-first cryptographic primitives, 3-valued verdict algebra, and the 8-step wire validation pipeline shared by all Core chapters and Standard Profiles.

### 1.1 Explicit Non-Goals
- Does NOT define Git/HTTP transport authentication (`SPEC-02`); `crypto.min_suite` never governs availability-only transport.
- Does NOT mandate a specific cryptographic library; production implementations MUST use vetted implementations rather than hand-rolled pure-Python PQC (`CONFORMANCE.md §3`).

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
2. **Regular Input, Nesting & Size Bounds:** File inputs MUST be regular files (or bounded streams; non-regular inputs such as FIFOs MUST refuse `WIRE_SIZE` without blocking). Nesting depth MUST NOT exceed `max_json_nesting_depth = 64` ([`registry/limits.json`](../registry/limits.json)), and raw byte length MUST NOT exceed the registered `max_bytes` in [`registry/object-types.json`](../registry/object-types.json) (`WIRE_SIZE`).
3. **No Duplicate Keys, ASCII Member Names & SealLink `null` Rule:** Duplicate object member keys (after JSON escape resolution) MUST refuse `WIRE_DUPLICATE`. All normative schema property names MUST be pure ASCII (`U+0020..U+007E`) so UTF-16 code-unit sorting under RFC 8785 JCS is trivially identical to UTF-8 lexicographic byte order across Go, Python, and Rust (`WIRE_STRING`). In canonical signed SealLink-isomorphic records (`seallink-*`, `curator-registry-checkpoint/2`), explicit JSON `null` is FORBIDDEN per `SL-WIRE-004..006` (use field absence instead).
4. **Safe Integers (`uint53`) vs. 128-Bit File Identities:** Protocol count/size integer fields MUST be exact JSON integers without leading zeros, fractional parts, exponents, or signs (where unsigned) in `[0, 2^53 - 1]` (`WIRE_NUMBER`). Implementations MUST NOT route protocol integers through IEEE 754 floating-point arithmetic. OS device, volume-serial, and inode/file-ID fields (`KernelFileID`) MUST be encoded as canonical unsigned decimal strings in `[0, 2^128 - 1]` without leading zeros (NEVER JSON numbers, since Windows volume serials exceed `2^63` and ReFS IDs are 128-bit).
5. **String Hygiene:** Strings MUST NOT contain C0 control characters (`< U+0020`, except `U+000A` LF in explicitly designated multiline prose fields), `U+007F` DEL, C1 controls (`U+0080..U+009F`), unpaired surrogates, or Unicode noncharacters (`U+FDD0..U+FDEF`, `U+xxFFFE`, `U+xxFFFF`) (`WIRE_STRING`).
6. **Canonical JCS Enforcement:** Any signed or content-hashed JSON payload MUST equal its Restricted RFC 8785 JCS serialization byte-for-byte; non-canonical bytes MUST refuse `WIRE_NOT_CANONICAL` with zero silent re-encoding.
7. **RE2-Safe Schema Regex Subset (`CR-WIRE-003`, `decided`):** Every `pattern` and `patternProperties` regex in `schemas/*.schema.json` MUST belong to the linear-time RE2-safe subset (NO lookahead `(?=`, `(?!`, NO lookbehind `(?<=`, `(?<!`, NO backreferences `\1..\9`), enforced by `tools/speclint.py`.

### 3.3 Path Identity and Cross-OS Platform Matrix (`CR-WIRE-004`, `decided`)
1. **Path Identity by Kernel File ID:** Implementations MUST compare filesystem targets (overlap guards, consumer registries, workspace trust bindings, lease roots) by kernel identity (`KernelFileID` with canonical unsigned decimal string `volume_id` and `file_id` in `[0, 2^128 - 1]`) — `(st_dev, st_ino)` on POSIX and `(dwVolumeSerialNumber, FileId)` on Windows — NEVER by raw path spelling or `realpath` output alone.
2. **Trusted System Ancestor Links vs. Managed-Tree Symlinks:**
   - Every ancestor component from `/` to a trust root (manager home, project root, store, System Policy file) — links and directories alike — MUST be owned by `root` or the current user and NOT writable by others (POSIX group write permitted ONLY for root-equivalent groups `gid 0`, plus `gid 80` on macOS; other-writable parents permitted ONLY with the sticky bit set and entry owned by `root`/current user; Windows trusted principals `{current user SID, token default owner, SYSTEM, BUILTIN\Administrators}`, absent/NULL DACL refused). System symlinks and firmlinks strictly above a trust root that pass this walk (e.g., macOS `/var -> /private/var`, `/tmp -> /private/tmp`, `/System/Volumes/Data` firmlinks, Fedora Atomic `/home -> /var/home`) MUST be followed.
   - Symlinks **inside** any managed skill tree, store entry, generation, or `.agents/` subtree MUST be refused with `TREE_UNSAFE`. Active generation pointers MUST be small canonical files replaced via atomic rename — NEVER directory symlinks and NEVER directory swaps (ensuring identical unprivileged atomicity on Linux, macOS, and Windows).
3. **Platform Durability & OS Matrix:**

| Property | Linux | macOS | Windows |
| --- | --- | --- | --- |
| **Durable file flush** | `fsync(fd)` + parent dir `fsync` | **`fcntl(fd, F_FULLFSYNC)`** (REQUIRED in BOTH Go and Python!) + parent dir `fsync` | `FlushFileBuffers(handle)` |
| **System Policy path** | `/etc/curator/config.json` | `/etc/curator/config.json` | `%ProgramData%\Curator\config.json` |
| **Privileged owner check** | `uid == 0`, mode `& 0o022 == 0` | `uid == 0`, mode `& 0o022 == 0` | Owner in `{Administrators, SYSTEM}`, ACL denies non-admin write |
| **User owner check** | `uid == geteuid()` | `uid == geteuid()` | Token default owner (accepts `BUILTIN\Administrators` when elevated) |
| **Broker IPC transport** | `0700` Unix domain socket (`SO_PEERCRED`) | `0700` Unix domain socket (`LOCAL_PEERCRED`) | ACL-pinned Named Pipe (`GetNamedPipeClientProcessId`) |
| **Atomic create / rename** | `O_CREAT \| O_EXCL` / `rename` | `O_CREAT \| O_EXCL` / `rename`; **sealed (`0555`) directory rename returns `EACCES` on APFS/macOS** -> MUST follow journaled `store_publish` (`thawed_for_rename` -> `renamed_unsealed` -> `sealed`, `SPEC-03`) | `CREATE_NEW` / `MoveFileExW` (fallback when hard links unavailable on exFAT/FAT/SMB); long-path extended APIs (`\\?\`) + `-c core.longpaths=true` on every Git call |
| **Concurrent sharing retry** | Advisory lock contention -> `LOCK_TIMEOUT` | Advisory lock contention -> `LOCK_TIMEOUT` | Bounded retry on transient open-file sharing violations, then `STATE_CONTENTION` (`Unavailable`) — NEVER `STORE_INTEGRITY_FAILED` and NEVER triggers quarantine |
| **Tree mode bits** | Derived from source/archive metadata (0644/0755) | Derived from source/archive metadata (0644/0755) | Derived from source/archive metadata (NOT host ACLs) |
| **Unsupported feature** | Refuse `PLATFORM_UNSUPPORTED` | Refuse `PLATFORM_UNSUPPORTED` | Refuse `PLATFORM_UNSUPPORTED` (e.g., no `utime(follow_symlinks=False)`) |

### 3.4 Hash-Agile Digest Grammar & Canonical Directory Tree Hashing (`CR-WIRE-005`, `decided`)
1. **Algorithm-Tagged Digest Strings:** All Curator v2 locks, markers, journals, and manifests MUST encode digests as `<alg>:<lowercase_hex>` where `<alg>` is a registered `family == "hash"` entry in [`registry/crypto-algorithms.json`](../registry/crypto-algorithms.json) (`sha256:<64-hex>`, `sha384:<96-hex>`, `sha512:<128-hex>`, `shake256:<128-hex>`).
2. **SealLink `ArtifactIdentity` & `target_sha256` Interop:** For every `ArtifactIdentity` (`{"scheme", "digest", "params"?}`) registered in [`registry/artifact-schemes.json`](../registry/artifact-schemes.json):
   - `target_sha256 = H_tag("seallink-artifact-id/1", JCS({"digest": digest, "scheme": scheme}))` where `H_tag(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg)` (strictly excluding `params`, byte-identical to SealLink `SL-ARTF-002`).
3. **Canonical Directory Tree Hash (`curator-dir-tree-sha256/2` & `curator-dir-tree-sha512/2`):**
   - Walk regular files AND explicit directories under the root (so empty directories are represented losslessly across Git, filesystem, and L2 verification), rejecting symlinks, hardlinks (`nlink > 1` on non-directories), FIFOs, sockets, devices, non-link Windows reparse points (cloud placeholders), `.git` components, case-fold collisions and Unicode NFC/NFD collisions (`NFC(casefold(NFC(seg)))`) across **both full paths and every ancestor directory prefix** (e.g., `Dir/a.md` vs `dir/b.md`, or file `a` vs directory prefix `A/b`), Windows reserved device names on ANY supported version (comparing the stem before the first `.` with trailing spaces removed, case-insensitively against `CON`, `PRN`, `AUX`, `NUL`, `COM0..9`, `LPT0..9`, `COM¹..³`, `LPT¹..³`, `CONIN$`, `CONOUT$`), trailing dots/spaces, and illegal portable characters (`/`, `\`, `:`, `*`, `?`, `"`, `<`, `>`, `|`, NUL, C0/C1 controls) (`TREE_UNSAFE`), while ignoring regular files matching [`registry/ignorable-os-files.json`](../registry/ignorable-os-files.json) (`.DS_Store`, `Icon\r`, `Thumbs.db`, `desktop.ini`, and `._*` AppleDouble prefix) that do not collide with any package member.
   - Normalize relative paths using `/` separators and sort strictly by UTF-8 byte order. Every entry carries an explicit single-byte type marker (`F` for regular file, `D` for explicit directory):
     - For regular files (`F`): record canonical mode (`0755` if executable bit set in source metadata, else `0644`) and feed `b"F\x00" || path_utf8 || b"\x00" || mode_ascii || b"\x00" || uint64_be(len(bytes)) || H_file(bytes)`.
     - For explicit directories (`D`, including empty directories): feed `b"D\x00" || path_utf8 || b"\x000755\x00"`.
   - Compute `H(domain || 0x00 || concatenated_sorted_entries)`, where `domain` is `curator-dir-tree-sha256/2` (with `H = H_file = SHA-256`) or `curator-dir-tree-sha512/2` (with `H = H_file = SHA-512`).
4. **Canonical Repository Cache Key (`CR-WIRE-006`, `decided`):** Local repository cache directories MUST be keyed by `SHA256("curator-repo-cache-key/2" || 0x00 || canonical_endpoint_utf8)` — never by raw URL/host path components (prevents cache collision and path traversal).

### 3.5 Algorithm-Agile, PQC-First Cryptography (`CR-WIRE-007`, `decided`)
1. **Explicit Algorithm Discriminator & Pin-Set Binding:** Every public key and every signature object MUST carry an explicit `"alg"` registered in [`registry/crypto-algorithms.json`](../registry/crypto-algorithms.json) (`WIRE_MEMBER` / `CRYPTO_ALG_UNSUPPORTED`). Signature verification ALWAYS takes `(key_id, pin_set, algorithm, domain)` as input: a cryptographically valid signature produced by a key outside `pin_set` MUST refuse `CRYPTO_KEY_INVALID`.
2. **Core MTI Signature Suite (Artifact & Registry Authenticity):**
   - **`ml-dsa-87`** (`FIPS 204`, NIST Level 5, CNSA 2.0 default; `ctx` set to the exact signing domain string)
   - **`ml-dsa-65`** (`FIPS 204`, NIST Level 3; aligned with SealLink PQC slot)
   - **`slh-dsa-shake-256s`** (`FIPS 205`, NIST Level 5 stateless hash-based cold root)
   - **`ssh-mldsa44-ed25519`** (`OpenSSH >= 10.6` composite `SSHSIG`; MUST verify via a qualified client meeting [`registry/toolchain-floors.json`](../registry/toolchain-floors.json) or a native verifier — NEVER ambient `PATH` `ssh-keygen`, and NEVER pre-10.6 experimental encodings).
3. **AND-Hybrid Semantics:** For composite algorithms (`ssh-mldsa44-ed25519`, `p384+ml-dsa-87`, `bip340+ml-dsa-65`), verification succeeds **if and only if BOTH** component signatures verify over the exact domain-separated preimage (`CRYPTO_SIGNATURE_INVALID` if either fails).
4. **Reserved Future Hardware Keys:** `sk-ssh-mldsa44-ed25519` (`status: "reserved_open"`, `not_yet_available: true`) MUST refuse `CRYPTO_ALG_UNSUPPORTED` until promoted via qualification record and Registry Update.
5. **Policy Enforcement (`crypto.denied_algorithms` & `crypto.min_suite`):**
   - Before verifying any signature, check `alg not in effective_policy.crypto.denied_algorithms` (`CRYPTO_ALG_DENIED`).
   - Check `suite_tier(alg) >= effective_policy.crypto.min_suite` under ascending strictness **`transitional < pqc-or-hybrid < pqc-only`** (`CRYPTO_SUITE_POLICY_DENIED`).
   - `crypto.min_suite` applies strictly to **artifact, release, notarization, and registry authenticity** — NEVER to availability-only Git/TLS transport.
   - Classical algorithms in `legacy-ecc-v1` (`p384`, `rsa-pss-3072`, `ssh-ed25519`, `ed25519`, `bip340`, `p256`) require BOTH the `legacy-ecc-v1` module enabled (`MODULE_UNSUPPORTED` otherwise) AND `crypto.min_suite == "transitional"`, and MUST emit a structured warning in `status` and `doctor`.

---

## 4. Separated Observation, Admission, and Mandatory Obligations (`CR-WIRE-008`, `decided`)

1. **Three Orthogonal Components:** Every gate evaluation produces:
   - **`observation`:** `{kind ∈ {present, absent, unavailable}, reason, subject, component}` — `unavailable` (network error, unreadable store, unmounted volume, transient OS sharing violation, helper spawn failure, unqualified probe) MUST NEVER collapse to `absent`, `admit`, `STORE_INTEGRITY_FAILED`, or a permanent revocation.
   - **`admission`:** `admit | refuse` with primary refusal code determined by chapter precedence.
   - **`obligations[]`:** zero or more mandatory side-effect obligations (`{kind: "durable_close", scope, refusal_code, status ∈ {"committed", "pending_readonly", "commit_failed"}}`).
2. **Composition Rule (Closing `Close` + `Refuse` Masking):**
   - When combining multiple checks for an operation, any `refuse` prevents admission (`admit` requires ALL checks to admit).
   - **Obligations are unioned independently of non-closing `Refuse` / `Unavailable` results:** if check A yields a verified permanent revocation or log compromise (`durable_close` obligation) while check B returns `TRANSPORT_UNAVAILABLE` (`refuse`), the `durable_close` obligation MUST NOT be dropped or masked.
3. **Read-Only vs. Mutating Execution of Obligations:**
   - In **mutating verbs** (`install`, `update`, `verify --commit`), every `durable_close` obligation MUST be durably committed BEFORE returning the refusal. If persisting a `durable_close` obligation fails on disk, Core MUST report `obligation.status = "commit_failed"` (`reason = "obligation_commit_failed"`), MUST NOT admit, and MUST NOT claim closure succeeded.
   - In **read-only verbs** (`status`, `doctor`, `plan`, `--dry-run`), Core MUST write ZERO bytes and report `"verdict": "pending_close"` with `"obligations": [{..., "status": "pending_readonly"}]`.

---

## 5. Exact 8-Step Deterministic Wire Validation Pipeline (`CR-WIRE-009`, `decided`)

Every conforming verifier and manager MUST evaluate incoming JSON wire/file objects in this exact deterministic order, stopping at the FIRST failing step:

| Step | Check | Refusal Code |
| --- | --- | --- |
| **1** | Regular file or bounded stream (never block on FIFO), byte size `<= object max_bytes` (or global ingress cap `4 MiB` before `type` is known), and nesting depth `<= 64` | `WIRE_SIZE` |
| **2** | Valid UTF-8, no BOM, strict RFC 8259 JSON, no trailing tokens | `WIRE_JSON` |
| **3** | No duplicate member keys after escape resolution | `WIRE_DUPLICATE` |
| **4** | Strict number grammar (`uint53` / non-float) & string hygiene (no illegal controls, surrogates, noncharacters) | `WIRE_NUMBER` -> `WIRE_STRING` |
| **5** | Canonical Restricted RFC 8785 JCS equality (REQUIRED for all signed/hashed payloads and canonical records) | `WIRE_NOT_CANONICAL` |
| **6** | Registered canonical `"type"` string in [`registry/object-types.json`](../registry/object-types.json) (detect legacy v1 files here -> `LEGACY_STATE_MIGRATION_REQUIRED` for machine state) | `WIRE_TYPE` (or `LEGACY_STATE_MIGRATION_REQUIRED`) |
| **7** | Optional Conformance Module gate (`registry/modules.json`): refuse disabled module with zero writes | `MODULE_UNSUPPORTED` |
| **8** | Closed Draft 2020-12 JSON Schema validation (`additionalProperties: false`, unknown critical extension check) followed by semantic/cryptographic checks (`CRYPTO_ALG_DENIED` -> `CRYPTO_ALG_UNSUPPORTED` -> `CRYPTO_SUITE_POLICY_DENIED` -> `CRYPTO_KEY_INVALID` -> `CRYPTO_SIGNATURE_INVALID` -> `CRYPTO_DIGEST_MISMATCH`) | `WIRE_MEMBER` -> `CRYPTO_*` |

---

## 6. Conformance Mapping

- **Pure-Function Vectors (Wave 3):** `vectors/wire-jcs-and-hashes.json`, `vectors/refusal-coverage-matrix.json` (paired with positive controls), `vectors/security-conformance.json`.
- **Legacy P1 Obligations Addressed:** `G08-C17` (closed by `CR-ARCH-001` & `CR-ARCH-011` removing `AssuranceVerified` from Core; tracked in [`conformance/legacy-p1-tracker.json`](../conformance/legacy-p1-tracker.json)).
