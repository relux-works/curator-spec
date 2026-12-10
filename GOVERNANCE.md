# Curator Specification v2 Governance

- **Version:** `2.0.0-draft.9`
- **Status:** `decided`
- **Normative Language:** RFC 2119 and RFC 8174

---

## 1. Authority Hierarchy & "One Fact, One Home"

1. **Single Source of Truth (SSOT):** Normative prose (`spec/SPEC-*.md`, decided `profiles/PROFILE-*.md`), machine-readable registries (`registry/*.json`), closed Draft 2020-12 schemas (`schemas/*.schema.json`), pinned normative data (`data/`), and executable conformance vectors (`vectors/*.json`, `vectors/RUNNERS.md`) are the sole authority. If they disagree, the specification release is defective; an implementation is never the oracle.
2. **One Fact, One Home (Zero Amendment Chains):** Every normative rule has **exactly one** owning chapter or profile. Stacking `*-amendments.md`, `*-proposal.md`, or `rcN-carriers.md` patch files inside `spec/` or `profiles/` is **FORBIDDEN**. Updating a rule modifies its owning document, schema, registry, and vectors atomically in the same PR.
3. **Exploratory Quarantine:** Non-normative proposals live strictly under `profiles/drafts/`. `tools/speclint.py` MUST fail CI if any draft refusal code, object type, module ID, or knob leaks into `registry/`.
4. **Informative Projections:** `decisions/ADR-*.md`, `guides/GUIDE-*.md`, and downstream books/sites are strictly informative. Where any informative document disagrees with the normative tree, the normative tree prevails.

---

## 2. Rule States & Evidence Maturity

Every normative rule carries a unique identifier `CR-<AREA>-<NNN>` and one of two states:
- **`decided`** — binding normative requirement.
- **`open`** — unresolved design choice tracked in [`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md). Conforming implementations MUST fail closed on any unprofiled `open` construct. Zero `open` Core rules may remain before tagging `v2.0.0-rc.1`.

Each normative document tracks empirical maturity:
1. **`prose`** — normative prose, registries, and closed Draft 2020-12 schemas pass `tools/speclint.py`.
2. **`vectors`** — deterministic positive/negative and adversarial vectors execute with 100% refusal-code coverage, deterministic regeneration across independent randomized hash seeds, and 5-mode AST mutation audit meeting `conformance/floor.json`.
3. **`multi-impl`** (`v2.0.0-rc.1` gate) — at least two independent conforming implementations (with at least one covering `conformance_class == "all"`) pass 100% of their claimed conformance class `vectors/*.json` with byte-identical canonical NDJSON (`canonical_ndjson_sha256`) AND pass live black-box differential scenarios (`tools/differential_gate.py`), attested by independent keys in `conformance/implementer-signers`.
4. **`live-qualified`** — real-world end-to-end verification across supported OS targets (macOS and Linux) and external providers (`runtime-provider/1`, `build-driver/1`, `session-host/1`, `trust-verifier/1`).

---

## 3. Release Freeze (`v2.0.0-rc.1` -> `v2.0.0`) and Post-Freeze Evolution

### 3.1 Candidate Freeze Policy
Once `v2.0.0-rc.1` is tagged:
- Any normative change to the exact `spec-config.json#normative_trees` corpus — `spec/`, decided `profiles/PROFILE-*.md` (strictly excluding `profiles/drafts/`), `registry/`, `schemas/`, `data/`, `CONFORMANCE.md`, `conformance/differential-scenarios.json`, `GOVERNANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md` — or to `vectors/*.json` invalidates `normative_tree_sha256` / `vectors_tree_sha256` and **MUST** cut a new candidate (`v2.0.0-rc.2`, ...) with fresh multi-implementation re-qualification before tagging `v2.0.0`.
- Strictly editorial changes outside those trees may land before `v2.0.0` only if all normative and vector digests remain byte-identical.

### 3.2 Three-Tier Post-Freeze Governance (After `v2.0.0`)
1. **Lightweight `Registry Update`:** Additive, non-breaking entries in `registry/capabilities.json`, `data/protected-commands.json` (data additions), or `reserved_optional_module` slots in `registry/crypto-algorithms.json` / `registry/artifact-schemes.json` MAY land via a reviewed PR + vectors without opening a Core CIP.
2. **Optional Module CIP:** Adding a new Standard Profile (`profiles/PROFILE-<name>-vN.md`), activating a new wire signature algorithm, or adding a new optional provider role requires a numbered CIP (`CIP-TEMPLATE.md`) shipping prose, closed schemas, registry entries, and vectors synchronously. Implementations without the module enabled MUST fail closed (`MODULE_UNSUPPORTED`).
3. **Core CIP:** Breaking wire-format changes, Core MTI cryptography changes, new Core refusal codes, or changes to Core `SPEC-00..07` invariants require a numbered Core CIP, a major/minor specification version bump, and dual-implementation re-qualification.

---

## 4. Cryptographic Provenance, Pre-RC.1 Release Gate & Signing

- Release tags are immutable; defective releases are superseded, never rewritten.
- Transitional release signing uses SSH signatures verified against [`maintainers.allowed_signers`](maintainers.allowed_signers) (source provenance via [`source.allowed_signers`](source.allowed_signers)).
- Prior to `v2.0.0-rc.1`, release artifacts and `SHA256SUMS` MUST additionally carry **PQC detached attestations** (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, or `p256+ml-dsa-65` per `registry/crypto-algorithms.json`) alongside OpenSSH `>= 10.6` `ssh-mldsa44-ed25519` so specification provenance does not rely solely on 256-bit elliptic curves.

### 4.1 Non-Draft Release Gate Requirements (`DEC-01`, `DEC-12`)
Before tagging any non-draft release (`status ∈ {"rc", "final"}`), `tools/speclint.py#validate_release_config` and `tools/verify_rc1_gate.py#validate_rc1_release_config` MUST enforce all of the following fail-closed preconditions:
1. **Version <-> Status Parity:** `status == "rc"` requires version matching `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.[1-9][0-9]*$`; `status == "final"` requires bare `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`.
2. **Finalized Public ASCII-Only HTTPS Base URL:** `domain_status` MUST equal `"finalized"` strictly (rejecting `"placeholder*"`, `"TBD"`, or any other value). `spec_base_url` (validated identically in BOTH `validate_release_config` and `--set-base-url`) MUST be pure ASCII `https://<host>/<path>` with NO `http://`, NO userinfo, NO port, NO `?query` or `#fragment`, NO non-ASCII/Unicode lookalike host characters, NO IPv4/IPv6/shorthand/octal/hex IP literals (e.g., `127.0.0.1`, `127.1`, `0177.0.0.1`, `0x7f.0.0.1`, `[::1]`), and NO reserved/private TLDs or hosts (`.example`, `.test`, `.invalid`, `.localhost`, `.local`, `.internal`, `.home.arpa`, `localhost`, `localhost.localdomain`, `example.com`, `example.net`, `example.org` and their subdomains). All 27 `schemas/*.schema.json#$id` URIs MUST match exact `<spec_base_url>/schemas/<filename>`, and `tools/verify_rc1_gate.py` MUST run full `tools/speclint.py` linting and Draft 2020-12 `curator-rc1-evidence.schema.json` validation.
3. **Pinned SealLink Interop (`>= 1.0.0-draft.26`):** `seallink_pin.status` MUST equal `"pinned"`, `seallink_pin.version` MUST match the strict grammar `^(?:[1-9][0-9]*\.[0-9]+\.[0-9]+(?:-(?:draft\.[1-9][0-9]*|rc\.[1-9][0-9]*))?)$` AND satisfy strict numeric `(major, minor, patch, stage, num) >= 1.0.0-draft.26` (rejecting earlier draft numbers, leading-zero numeric segments, missing dot separators, or trailing alphanumeric/prerelease suffixes), and `seallink_pin.commit` MUST be a non-all-zero 40-char lowercase hex commit SHA.
4. **Zero Open Core Rules:** Every rule declared across ALL Core chapters `spec/SPEC-*.md` (including `SPEC-10+`!) and `OPEN-QUESTIONS.md` MUST have state `"decided"` (catching 3- and 4-digit IDs, duplicate decided-then-open declarations, and `open`/`deferred`/`TBD` rows; `tools/verify_rc1_gate.py` unconditionally loads all normative rules and supplies them to release-config validation).

### 4.2 Authoritative Normative Tree, Vector & Differential Digest Preimages
Every digest in a signed `curator-rc1-evidence/2` bundle ([`schemas/curator-rc1-evidence.schema.json`](schemas/curator-rc1-evidence.schema.json)) MUST match these exact byte preimages bit-for-bit (`||` = byte concatenation, `0x00` = NUL byte, `0x0A` = LF):
1. **`normative_tree_sha256` (`tools/speclint.py#compute_normative_tree_sha256`):**
   - Collect every regular file reachable from `spec-config.json#normative_trees` (`spec`, `profiles`, `registry`, `schemas`, `data`, `CONFORMANCE.md`, `conformance/differential-scenarios.json`, `GOVERNANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md`), excluding any path equal to or nested beneath `spec-config.json#excluded_non_normative` (`profiles/drafts`).
   - Deduplicate and sort all collected files by repo-relative POSIX path (`rel`, `/` separators) in ascending UTF-8 byte order.
   - Hash the concatenation over all sorted files of `UTF8(rel) || 0x00 || ASCII(lowercase_hex(SHA256(file_bytes))) || 0x0A` with `SHA-256` and encode as 64-char lowercase hex.
2. **`vectors_tree_sha256` (`tools/verify_rc1_gate.py#compute_vectors_tree_sha256`):**
   - Collect every `vectors/*.json` regular file sorted by repo-relative POSIX path (`rel`) in ascending UTF-8 byte order.
   - Hash the concatenation over all sorted files of `UTF8(rel) || 0x00 || ASCII(lowercase_hex(SHA256(file_bytes))) || 0x0A` with `SHA-256` and encode as 64-char lowercase hex.
3. **`canonical_ndjson_sha256` (`tools/curator_verifier.py --emit-ndjson [--class core-store | core-launch]`):**
   - Sort executed vector rows by `(suite, case_id)` in ascending UTF-8 order, serialize each row `{"case_id", "module", "outputs_sha256", "refusal_code", "suite", "verdict"}` using Restricted RFC 8785 JCS separated by `0x0A` with a single trailing `0x0A` (empty byte string if zero rows), and emit `lowercase_hex(SHA256(ndjson_bytes))`.
4. **`differential_digest_sha256` (`tools/differential_gate.py#build_multi_scenario_stream` / `compare_multi_scenario_snapshots`):**
   - Parse suite JSON strictly with duplicate-key rejection, require at least `conformance/floor.json#floors.min_differential_scenarios` (`15`) unique registered scenario IDs from `conformance/differential-scenarios.json#scenarios[]`, and forbid empty `{}` snapshots.
   - Apply the closed `conformance/differential-scenarios.json#differential_digest_spec.snapshot_key_conventions` (`root_prefixes`: `manager_home/`, `project_root/`, `worktree_root/`; `cli_envelope_keys`: `cli/00-envelope.json` or `^cli/[0-9]{2}-[a-z0-9-]+\.json$`; and `differing_temp_roots: true`), construct one closed scenario record `{"scenario_id": "<id>", "snapshot": {<normalized_rel_path>: <masked_value>}}` per scenario sorted in ascending UTF-8 byte order of `scenario_id`, and serialize each `snapshot` object in canonical RFC 8785 UTF-16BE key order.
   - Validate `curator-cli-envelope/2` (`CliData*` / `CliRefusalData`), `KernelFileID`, `KernelProcessIdentity` (including strict integer `pid`), and `state/claims.json` key formats **BEFORE** applying any field mask; then apply the exact per-field mask sentinels from `conformance/differential-scenarios.json#field_mask`: `KernelFileID.{boot_id, volume_id, file_id, volume_uuid}` -> `"<MASKED>"` (preserving `platform` and `volume_uuid` presence); `KernelProcessIdentity.{boot_id, pid, start_time, uid, pid_namespace_id}` -> `"<MASKED>"` (preserving `pid_namespace_id` presence); `test_mode` -> `"<MASKED>"` **strictly on `curator-cli-envelope/2` objects** (NEVER on non-envelope objects); `state/claims.json` keys `file_id:<platform>:<MASKED>:<MASKED>` / `parent_leaf:<platform>:<MASKED>:<MASKED>:<leaf_hex>` while **preserving exact `claims[]` array order** (NEVER silently re-sorting `claims[]`!); root prefixes `<MANAGER_HOME>`, `<PROJECT_ROOT>`, and `<WORKTREE_ROOT>` on strict `/` segment boundaries; when `differing_temp_roots == true`, deterministic per-scenario indexed normalization `<ROOT_HASH32_0>`, `<ROOT_HASH32_1>`, ... in first-appearance order for `scope-project-<ROOT_HASH32_<i>>.lock` and `projects/<project_id>/roots/<ROOT_HASH32_<i>>/{ownership,project-context}.json` (refusing any normalized snapshot key collision!) plus self-consistent `curator-launch-spec/2#plan_digest` -> `"<MASKED_PLAN_DIGEST>"`; and `curator-cli-envelope/2` free-text `remedy`, `warnings[].message`, and `doctor` `data.checks[].detail` -> `"<MASKED_FREE_TEXT>"` (preserving all codes and statuses).
   - Encode every non-JSON regular file (e.g., `.agents/.gitattributes`, `.agents/.gitignore`, raw/binary files) as the closed object `{"byte_length": <uint53>, "encoding": "raw_sha256", "sha256": "<64-lowercase-hex SHA-256 of raw file bytes>"}`.
   - Serialize each sorted scenario record as one compact Restricted RFC 8785 JCS UTF-8 line (RFC 8785 UTF-16BE key order, no floats/NaN/Infinity, no BOM, raw UTF-8 non-ASCII without `\uXXXX` escaping) terminated by `0x0A`, verify byte-for-byte equality across participating implementations, and emit `differential_digest_sha256 = lowercase_hex(SHA-256(concatenated_stream_bytes))` (non-zero 64-char lowercase hex).

### 4.3 `conformance/implementer-signers` Layout & `curator-rc1-evidence/2` Attestation Format
1. **Pin-Set Layout (`conformance/implementer-signers`, passed via `--pinned-signers <path>`):** Strict UTF-8 JSON object (`forbid_null = true`, zero duplicate keys, zero comments/trailing commas) mapping each `signer_id` (`SafeName`) to a closed object `{"alg": "<mti_pq alg>", "pubkey": "<canonical unpadded base64url>"}` where `alg ∈ {"ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "slh-dsa-sha2-192s", "p256+ml-dsa-65", "ssh-mldsa44-ed25519"}` and `pubkey` obeys the exact `pubkey_bytes` / `pubkey_b64url_len` and zero trailing-bit rules of `registry/crypto-algorithms.json` and `SPEC-01 §3.5.1`. Public keys inside an evidence bundle NEVER bootstrap trust.
2. **Evidence, Per-Class NDJSON Matching & PQC Attestation Format (`curator-rc1-evidence/2`):** Compact Restricted RFC 8785 JCS object conforming to [`schemas/curator-rc1-evidence.schema.json`](schemas/curator-rc1-evidence.schema.json) (`signed: true`, zero `null` values, zero LF/TAB control characters). Every entry in `implementations` MUST declare its explicit `"conformance_class"` (`"all"`, `"core-store"`, or `"core-launch"` — matching `CONFORMANCE.md §1`), and at least one participating implementation MUST cover `conformance_class == "all"`. For every implementation entry, `tools/verify_rc1_gate.py` matches `canonical_ndjson_sha256` strictly against the reference verifier's `--emit-ndjson` digest for that entry's declared `conformance_class` (`all` -> unfiltered full suite, `core-store` -> `--class core-store`, `core-launch` -> `--class core-launch`). The 32-byte signing digest is `digest_32B = H_tag("curator-rc1-evidence/2", JCS(evidence without top-level "attestations"))` verified strictly under `domain_prefix = "curator-v2"` (`ctx = "curator-v2:<alg>"` for pure FIPS 204/205 & `p256+ml-dsa-65`; `namespace = "curator-v2"` for `ssh-mldsa44-ed25519`). Every entry in `attestations[]` carries strictly `{"signer_id", "alg", "sig"}` with unique `signer_id`, matching the pinned `alg` and `pubkey` in `conformance/implementer-signers`; admission REQUIRES at least one verified non-SSH PQC attestation (`PQRoleAlgorithm`) AND at least one verified `ssh-mldsa44-ed25519` attestation.
