# PROFILE-tool-provisioning-v1: Declarative Prebuilt CLI Tool Provisioning

- **Version:** `2.0.0-draft.14`
- **Status:** `decided`
- **Module ID:** `tool-provisioning-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Related specifications:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md)
- **Legacy P1 Closure:** Closes `G12-C35` (CIP-0007 Option B conflict with built-in tool catalog).

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies deterministic, prebuilt CLI tool provisioning for `dependencies.tools[]` in `curator-skill/2` and `tools[]` in `curator-skillfile/2` across `project` and `profile` scopes (including the reserved `"default"` profile).

- `PR-TOOL-001` (`decided`) **Fail-Closed Module Boundary:** If `tool-provisioning-v1` is disabled, any manifest declaring non-empty `dependencies.tools` or `tools[]` MUST refuse `MODULE_UNSUPPORTED` with zero downloads or disk writes.
- **Explicit Non-Goals:** This profile NEVER compiles arbitrary source code (see `PROFILE-build-go-v1`, `PROFILE-build-swiftpm-v1`, `PROFILE-build-rust-v1`), NEVER executes post-install hooks or setup scripts from tool archives, and NEVER substitutes ambient `PATH` binaries for declared version-pinned tools.

---

## 2. Honest Threat Model

- **Availability-Only Providers:** Out-of-process `tool-provider/1` implementations (such as Aqua registry fetchers or curated PyPI `uv` wheel fetchers) are strictly **availability-only untrusted transports** (`SPEC-05` `CR-PROV-006`). They NEVER own trust verdicts, NEVER write directly into the Core store or generation `bin/` directory, and NEVER read host `~/.netrc` (`SPEC-02` `CR-MNFT-010`).
- **Four-Tier Trust Ladder:** Tool downloads admit ONLY after Core computes the downloaded archive/binary digest itself and evaluates `trust-verifier/1` according to the four registered tiers in [`registry/trust-tiers.json`](../registry/trust-tiers.json):
  1. `builtin-catalog` (tier 1 — curated built-in catalog; admitted ONLY in `standard` when `tools.builtin_catalog == true`, forbidden in `hardened`),
  2. `signed-git-registry` (tier 2 — raw Git commit & release-tag objects read via `git --no-replace-objects cat-file` and verified via Core-native strict cofactorless Ed25519 + ML-DSA-44 armored SSHSIG against pinned `TrustAnchor`s, NEVER invoking `git verify-commit`/`git verify-tag` or ambient `allowed_signers` per `DEC-16`),
  3. `registry-service-v1` (tier 3 — PQC-signed HTTPS witness checkpoints with RFC 9162 + SMT256 proofs),
  4. `seallink-artifact-v1` (tier 4 — decentralized SealLink ChainView / SPV anchored proofs).
- **Operator Proxies:** Because tool providers are availability-only and Core verifies every byte against a cryptographic digest/signature before extraction, operator-configured allowlisted HTTP(S) proxies (`HTTP_PROXY`/`HTTPS_PROXY` from explicit config, never `.netrc`) are permitted for artifact transport.

---

## 3. Canonical Data Model & Schema References

- **Manifest Declarations:** `dependencies.tools[]` inside [`schemas/curator-skill.schema.json`](../schemas/curator-skill.schema.json) (`curator-skill/2`) and `tools[]` inside [`schemas/curator-skillfile.schema.json`](../schemas/curator-skillfile.schema.json) (`curator-skillfile/2`).
- **Lock Pinning:** Resolved tool artifacts are pinned as `kind: "tool"` entries in [`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json) (`curator-lock/2`), binding exact `name`, `version`, per-platform `platforms` (`<os>/<arch>`), `tree_digest` / `tool_receipt`, and exported command names.
- **Provider Envelope:** All tool fetch and catalog queries use `curator-provider-envelope/2` with `role: "tool-provider/1"` (`describe`, `resolve`, `fetch`).

---

## 4. Deterministic Algorithms & Hardened Catalog Switch

- `PR-TOOL-002` (`decided`) **Built-In Catalog Switch (`G12-C35`):** The built-in tool catalog is controlled strictly by the monotone boolean System/Machine knob `tools.builtin_catalog` in [`registry/knobs.json`](../registry/knobs.json) (`true` in `standard`, **unconditionally forced `false` in `hardened`**, `false_wins`). When `tools.builtin_catalog == false` (or `posture == "hardened"`), resolving a tool that relies on the built-in catalog without an explicit System-approved catalog pin (`explicit_system_catalog_pin == true`) or signed trust ticket MUST refuse `ARTIFACT_POLICY_DENIED` (`reason: "builtin_catalog_disabled"`). Built-in catalog entries NEVER bypass `crypto.min_suite` or `allowed_endpoints`.
- `PR-TOOL-003` (`decided`) **Core-Owned Extraction & Verification:** `tool-provider/1` downloads the raw archive or binary into a Core-allocated `0700` staging directory. Core independently:
  1. Verifies the raw artifact digest **FIRST, fail-closed** against a mandatory locked or catalog-pinned `expected_digest` (omitted, non-string, or mismatched `expected_digest` or `observed_digest` MUST immediately refuse `CRYPTO_DIGEST_MISMATCH`);
  2. Runs archive/tree adversary validation per `SPEC-01` `CR-WIRE-005` and `SPEC-03` `CR-LOCK-005` (no symlinks, hardlinks, reparse points, path escapes, Unicode `Cf`, Windows 8.3/device names, ignorable OS files inside archives, case-fold/NFC-NFD collisions, duplicate ZIP member entries, or limit overflows);
  3. Calls `trust-verifier/1` when required by posture/tier;
  4. Publishes into the read-only content-addressed store via journaled `store_publish` (`CP-8`) and checks exported command names against [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md) `CR-LOCK-007` (`PROTECTED_CMD_COLLISION`, `PROTECTED_INVENTORY_UNAVAILABLE`).
- `PR-TOOL-004` (`decided`) **Symlink-Free Sealed PyPI Curated Wheel Discipline & Host-Independent Launcher Wrapper Templates (`H-14`, `DEC-05`, `DEC-09`, `DEC-13`, `DEC-27`, `D9-N3`):**
  1. Curated Python CLI tools MUST pin strictly immutable prebuilt wheel archives and lockfile digests (`--no-build`, `--require-hashes`, zero `sdist` execution — any `sdist` refuses **`ARTIFACT_POLICY_DENIED`**) inside the content-addressed store and `curator-lock/2`. **PEP 427 / Archive Bans:** Core MUST unconditionally refuse **`TREE_UNSAFE`** for any wheel containing **`*.data/data/*`**, **`*.data/scripts/*`**, or **`*.data/headers/*`** installation payloads, ANY **`.pth`** file anywhere inside the archive, OR **duplicate ZIP member names** (including case-fold collisions), and MUST NEVER invoke `site.addsitedir`!
  2. **Virtual environments (`uv venv` / `venv` symlinks) are FORBIDDEN inside immutable `generations/`** (`SPEC-01 §3.3.3` zero-symlink invariant!). Instead, Core extracts verified wheel contents strictly without symlinks into sealed read-only `<manager-home>/generations/<alg>/<hex>/tool-libs/<tool>/site-packages/` (`0555`/`0444`) and generates deterministic static **host-independent** Core launchers in `<manager-home>/generations/<alg>/<hex>/bin/` (ZERO host-absolute paths in any file hashed into `curator-generation-digest/2`!). **Native Windows PE Trampoline Launcher (`DEC-27`, Kills BatBadBut / CVE-2024-24576):** `.cmd`/`.bat` batch wrappers are **UNCONDITIONALLY FORBIDDEN** in **BOTH `standard` AND `hardened`** postures on Windows (refusing `ARTIFACT_POLICY_DENIED`). Every Windows launcher deploys a fixed, immutable native Windows PE trampoline executable (`<name>.exe`, verified by SHA-256 `trampoline_sha256` — mandatory in `hardened` posture) paired with a sealed compact Restricted RFC 8785 JCS sibling launch descriptor (`<name>.curator-launch.json`, `mode: "0444"` / `FILE_ATTRIBUTE_READONLY`, `exec_mode: "create_process_w"`) that enforces strict Windows ASCII/path hygiene ([launcher portability](../spec/PORTABILITY-launchers.md)) and calls `CreateProcessW` directly with verbatim `argv` (zero `cmd.exe` parsing!). At launch time, Core synthesizes `CURATOR_STORE_ROOT`, `CURATOR_PYTHON3`, and `PYTHONPYCACHEPREFIX` (`registry/env-allowlist.json#core_synthesized_vars`, exempt from ambient `CURATOR_*` denylist):
     - The examples below reproduce the applicable templates in [launcher portability](../spec/PORTABILITY-launchers.md) for tool implementers. The portability contract is the sole format owner.
     - **Direct Store Binary Launcher (`generations/<alg>/<hex>/bin/<cmd>`):**
       - POSIX (`mode 0755`, LF): `#!/bin/sh\ncase "${CURATOR_STORE_ROOT:?}" in /*) ;; *) exit 1 ;; esac\nexec "${CURATOR_STORE_ROOT:?}/<alg>/<hex>/<rel_posix_path>" "$@"\n`
       - Windows (`<cmd>.exe` PE trampoline + `<cmd>.curator-launch.json`, compact JCS, `mode 0444`): `{"descriptor_version":1,"exec_mode":"create_process_w","fixed_argv":[],"kind":"generation_binary","required_env":["CURATOR_STORE_ROOT"],"store_env_var":"CURATOR_STORE_ROOT","store_rel_path":"<alg>\\<hex>\\<rel_win_path>","type":"curator-launch-descriptor/1"}`
     - **Sealed PyPI Wheel Launcher (`generations/<alg>/<hex>/bin/<tool>` + `tool-libs/<tool>/entrypoint.py`):** invokes `${CURATOR_PYTHON3}` with `-I -S -B -P -X utf8 -X pycache_prefix=${PYTHONPYCACHEPREFIX}` appending ONLY `<generation>/tool-libs/<tool>/site-packages` **after** stdlib (`sys.path.append`, NEVER `sys.path.insert(0, ...)`; zero `.pth` execution, zero `site.addsitedir`) before invoking the pinned entry point parsed strictly from `[console_scripts]` in `<dist>.dist-info/entry_points.txt` (pinned in `tool_receipt.console_scripts`, `DEC-26`):
       - POSIX (`mode 0755`, LF, with leading-`/` `PYTHONPYCACHEPREFIX` validation per `D9-N3`): `#!/bin/sh\nGEN_DIR=$(CDPATH= cd -P -- "$(dirname -- "$0")/.." && pwd -P)\ncase "${CURATOR_PYTHON3:?}" in /*) ;; *) exit 1 ;; esac\ncase "${PYTHONPYCACHEPREFIX:?}" in /*) ;; *) exit 1 ;; esac\nexec "${CURATOR_PYTHON3:?}" -I -S -B -P -X utf8 -X "pycache_prefix=${PYTHONPYCACHEPREFIX:?}" -- "$GEN_DIR/tool-libs/<tool>/entrypoint.py" "$@"\n`
       - Windows (`<tool>.exe` PE trampoline + `<tool>.curator-launch.json`, compact JCS, `mode 0444`): `{"descriptor_version":1,"exe_env_var":"CURATOR_PYTHON3","exec_mode":"create_process_w","fixed_argv":["-I","-S","-B","-P","-X","utf8","-X","pycache_prefix=${PYTHONPYCACHEPREFIX}","--","${GEN_DIR}\\tool-libs\\<tool>\\entrypoint.py"],"kind":"generation_wheel","required_env":["CURATOR_PYTHON3","PYTHONPYCACHEPREFIX"],"type":"curator-launch-descriptor/1"}`
       - Normative `<sealed-entrypoint>` (`tool-libs/<tool>/entrypoint.py`, `mode 0444`, LF):
         `import os, sys, importlib\nsys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "site-packages"))\n_m = importlib.import_module("<module_name>")\nraise SystemExit(getattr(_m, "<attr_name>")())\n`
         where `<module_name>` MUST match `^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$`, `<attr_name>` MUST match `^[A-Za-z_][A-Za-z0-9_]*$`, the top-level module segment MUST NOT target forbidden Python stdlib modules (`site`, `os`, `sys`, `subprocess`, `builtins`, `importlib`), and EVERY dotted segment of `<module_name>` and `<attr_name>` MUST reject dunders (`__`) and Python 3 reserved keywords ([launcher portability](../spec/PORTABILITY-launchers.md) -> `TREE_UNSAFE`).
     - **Machine-Local Project `.agents/bin/<cmd>` Launchers (`DEC-05`, `DEC-09`, `DEC-27` — NEVER hashed into `generation_digest`, NEVER committed to Git):** use exact `<abs-store-target> = kernel_canonical(<manager-home>) + "/store/" + alg + "/" + hex + "/" + RelPosixPath` (`/` on POSIX, `\` without `\\?\` on Windows; see [launcher portability](../spec/PORTABILITY-launchers.md) for exact direct-binary, sealed-wheel, and script-worker `.agents/bin/` templates and full POSIX/Windows path hygiene):
       - POSIX direct binary (`mode 0755`, LF): `#!/bin/sh\nexec '<posix-sq-escaped-abs-store-target>' "$@"\n` (escaping every single quote `'` as `'\''`)
       - Windows direct binary (`<cmd>.exe` PE trampoline + `<cmd>.curator-launch.json`, compact JCS, `mode 0444`): `{"descriptor_version":1,"exec_mode":"create_process_w","fixed_argv":[],"kind":"project_bin","required_env":[],"target_path":"<abs-store-target-win>","type":"curator-launch-descriptor/1"}` (storing verbatim paths without `%%` batch escaping because `CreateProcessW` never invokes `cmd.exe`, after refusing forbidden metacharacters `!^"&|<>\r\n\x00` on `manager_home` and `` !^"&|<>\r\n\x00%$`\ `` on package-controlled paths, NTFS ADS `:`, Ctrl-Z `\x1a`, wildcards `*`/`?`, C0/C1/Bidi/`Cf`, shared temp/UNC/NT/8.3/`%WINDIR%`/`%TEMP%`/`%TMP%`/`%SYSTEMROOT%`, Windows reserved device segments, trailing slashes, and ANY non-ASCII character with `TREE_UNSAFE`).
     (See `SPEC-03 §4.2.5` for the complete export-to-store-path mapping table across `tool`, `build`, and `script`; store and generation digests remain 100% host-independent and symlink-free!)
- `PR-TOOL-005` (`decided`) **D-PATH Export Atomicity:** Provisioned tool binaries are exposed strictly through the immutable generation `protected_tool_dir` (`SPEC-06` `CR-HOME-002`). Missing exported binaries during home verification refuse `HOME_REPAIR_REQUIRED` (`reason: "exported_command_missing"`).

---

## 5. Exact Refusal Precedence Order

The `tool_provision` fixture starts with strict boolean and module checks. Test the mandatory tagged expected digest and exact observed match before catalog or sdist policy. Then reject malformed wheel lists and entries (`WIRE_MEMBER`) before unsafe paths (`TREE_UNSAFE`). Earlier declaration, provider and transport gates below belong to the enclosing transaction.

1. `MODULE_UNSUPPORTED` — `tool-provisioning-v1` disabled.
2. `WIRE_TYPE` / `WIRE_MEMBER` / `MANIFEST_INVALID` — malformed tool declaration or provider response.
3. `PROVIDER_UNREGISTERED` / `PROVIDER_BINARY_UNTRUSTED` — tool provider missing or unpinned.
4. `TRANSPORT_ENDPOINT_DENIED` / `TRANSPORT_TIMEOUT` / `TRANSPORT_UNAVAILABLE` — download blocked, timed out, or unreachable (empty `allowed_endpoints` in `hardened` refuses `ARTIFACT_POLICY_DENIED` before fetch).
5. `CRYPTO_DIGEST_MISMATCH` / `CRYPTO_SIGNATURE_INVALID` — Core digest or cryptographic trust verification failed (matches `SPEC-04 CR-PLCY-010`).
6. `ARTIFACT_POLICY_DENIED` — `tools.builtin_catalog == false` (`G12-C35`), trust tier below policy floor, or Gatekeeper veto.
7. `TREE_UNSAFE` / `RESOURCE_LIMIT_EXCEEDED` — adversarial archive or size/file cap exceeded.
8. `PROTECTED_INVENTORY_UNAVAILABLE` / `PROTECTED_CMD_COLLISION` / `HOME_REPAIR_REQUIRED` — command export, owner conflict, or missing exported binary in `protected_tool_dir` during home launch (`PR-TOOL-005`).

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-store` and `core-launch`.
- **Legacy P1 Vector Coverage:** `G12-C35` verified by `tool-builtin-catalog-disabled-in-hardened-g12-c35` and `tool-builtin-catalog-admitted-in-standard-g12-c35` in `vectors/security-conformance.json`.
- **Refusal Coverage:** All tool-related refusal codes covered in `vectors/refusal-coverage-matrix.json`.
