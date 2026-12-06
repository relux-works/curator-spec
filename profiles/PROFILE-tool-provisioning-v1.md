# PROFILE-tool-provisioning-v1: Declarative Prebuilt CLI Tool Provisioning

- **Status:** `decided`
- **Module ID:** `tool-provisioning-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md)
- **Legacy P1 Closure:** Closes `G12-C35` (CIP-0007 Option B conflict with built-in tool catalog).

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies deterministic, prebuilt CLI tool provisioning for `dependencies.tools[]` in `curator-skill/2` and `tools[]` in `curator-skillfile/2` across `project`, `global`, and `profile` scopes.

- `PR-TOOL-001` (`decided`) **Fail-Closed Module Boundary:** If `tool-provisioning-v1` is disabled, any manifest declaring non-empty `dependencies.tools` or `tools[]` MUST refuse `MODULE_UNSUPPORTED` with zero downloads or disk writes.
- **Explicit Non-Goals:** This profile NEVER compiles arbitrary source code (see `PROFILE-build-go-v1`, `PROFILE-build-swiftpm-v1`, `PROFILE-build-rust-v1`), NEVER executes post-install hooks or setup scripts from tool archives, and NEVER substitutes ambient `PATH` binaries for declared version-pinned tools.

---

## 2. Honest Threat Model

- **Availability-Only Providers:** Out-of-process `tool-provider/1` implementations (such as Aqua registry fetchers or curated PyPI `uv` wheel fetchers) are strictly **availability-only untrusted transports** (`SPEC-05` `CR-PROV-006`). They NEVER own trust verdicts, NEVER write directly into the Core store or generation `bin/` directory, and NEVER read host `~/.netrc` (`SPEC-02` `CR-MNFT-010`).
- **Four-Tier Trust Ladder:** Tool downloads admit ONLY after Core computes the downloaded archive/binary digest itself and evaluates `trust-verifier/1` according to [`registry/trust-tiers.json`](../registry/trust-tiers.json):
  1. `tier-1-pqc-attested` (PQC signature + transparency/denial proof),
  2. `tier-2-pinned-digest` (exact pinned `sha256`/`sha512` in lockfile or approved catalog),
  3. `tier-3-vendor-cosign` (qualified vendor signature + pinned digest),
  4. `tier-4-unverified` (forbidden in `hardened`; requires explicit operator confirmation in `standard` and never silently admits).
- **Operator Proxies:** Because tool providers are availability-only and Core verifies every byte against a cryptographic digest/signature before extraction, operator-configured allowlisted HTTP(S) proxies (`HTTP_PROXY`/`HTTPS_PROXY` from explicit config, never `.netrc`) are permitted for artifact transport.

---

## 3. Canonical Data Model & Schema References

- **Manifest Declarations:** `dependencies.tools[]` inside [`schemas/curator-skill.schema.json`](../schemas/curator-skill.schema.json) (`curator-skill/2`) and `tools[]` inside [`schemas/curator-skillfile.schema.json`](../schemas/curator-skillfile.schema.json) (`curator-skillfile/2`).
- **Lock Pinning:** Resolved tool artifacts are pinned as `kind: "tool"` entries in [`schemas/curator-lock.schema.json`](../schemas/curator-lock.schema.json) (`curator-lock/2`), binding exact `name`, `version`, `platform` (`os/arch`), `tree_digest` / binary digest, and exported command names.
- **Provider Envelope:** All tool fetch and catalog queries use `curator-provider-envelope/2` with `role: "tool-provider/1"` (`describe`, `resolve`, `fetch`).

---

## 4. Deterministic Algorithms & Hardened Catalog Switch

- `PR-TOOL-002` (`decided`) **Built-In Catalog Switch (`G12-C35`):** The built-in tool catalog is controlled strictly by the monotone System/Machine knob `tools.builtin_catalog` in [`registry/knobs.json`](../registry/knobs.json) (`enabled` in `standard`, `disabled` in `hardened`). When `tools.builtin_catalog == "disabled"`, resolving a tool that relies on the built-in catalog without an explicit System-approved catalog pin or signed trust ticket MUST refuse `ARTIFACT_POLICY_DENIED` (`reason: "builtin_catalog_disabled"`). Built-in catalog entries NEVER bypass `crypto.min_suite` or `allowed_endpoints`.
- `PR-TOOL-003` (`decided`) **Core-Owned Extraction & Verification:** `tool-provider/1` downloads the raw archive or binary into a Core-allocated `0700` staging directory. Core independently:
  1. Verifies the raw artifact digest against the locked or catalog-pinned digest (`CRYPTO_DIGEST_MISMATCH` on mismatch);
  2. Runs archive/tree adversary validation per `SPEC-01` `CR-WIRE-005` and `SPEC-03` `CR-LOCK-005` (no symlinks, hardlinks, path escapes, Windows device names, case-fold/NFC-NFD collisions, or limit overflows);
  3. Calls `trust-verifier/1` when required by posture/tier;
  4. Publishes into the read-only content-addressed store via journaled `store_publish` (`CP-8`) and checks exported command names against [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md) `CR-LOCK-007` (`PROTECTED_CMD_COLLISION`, `COMMAND_OWNER_CONFLICT`, `PROTECTED_INVENTORY_UNAVAILABLE`).
- `PR-TOOL-004` (`decided`) **PyPI Curated Wheel Discipline (`uv`):** Curated Python CLI tools provisioned via `uv` MUST install strictly from locked hash-pinned prebuilt wheels (`--no-build`, `--require-hashes`, zero `sdist` execution) into an isolated read-only store subtree, with `PYTHONPYCACHEPREFIX` redirected per `SPEC-03` `CR-LOCK-006`.
- `PR-TOOL-005` (`decided`) **D-PATH Export Atomicity:** Provisioned tool binaries are exposed strictly through the immutable generation `protected_tool_dir` (`SPEC-06` `CR-HOME-002`). Missing exported binaries during home verification refuse `HOME_STALE_REPAIR_REQUIRED`.

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `tool-provisioning-v1` disabled.
2. `WIRE_TYPE` / `WIRE_MEMBER` / `MANIFEST_INVALID` — malformed tool declaration or provider response.
3. `PROVIDER_UNREGISTERED` / `PROVIDER_BINARY_UNTRUSTED` — tool provider missing or unpinned.
4. `ARTIFACT_POLICY_DENIED` — `tools.builtin_catalog == "disabled"` (`G12-C35`), empty `allowed_endpoints`, or trust tier below policy floor.
5. `TRANSPORT_ENDPOINT_DENIED` / `TRANSPORT_TIMEOUT_*` / `TRANSPORT_UNAVAILABLE` — download blocked, timed out, or unreachable.
6. `CRYPTO_DIGEST_MISMATCH` / `CRYPTO_SIGNATURE_INVALID` — Core digest or trust verification failed.
7. `TREE_UNSAFE` / `RESOURCE_LIMIT_EXCEEDED` — adversarial archive or size/file cap exceeded.
8. `PROTECTED_INVENTORY_UNAVAILABLE` / `PROTECTED_CMD_COLLISION` / `COMMAND_OWNER_CONFLICT` — command export conflict.

---

## 6. Conformance & Vector Mapping

- **Required For:** `standard-manager`; optional for `core-manager`.
- **Legacy P1 Vector Coverage:** `G12-C35` verified by `tool-builtin-catalog-disabled-in-hardened-g12-c35` and `tool-builtin-catalog-admitted-in-standard-g12-c35` in `vectors/security-conformance.json`.
- **Refusal Coverage:** All tool-related refusal codes covered in `vectors/refusal-coverage-matrix.json`.
