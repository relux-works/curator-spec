# PROFILE-build-go-v1: Verified Go Source Builds (`go-v1` / `go-repository-v1`)

- **Status:** `decided`
- **Module ID:** `build-go-v1` (registered in [`registry/modules.json`](../registry/modules.json))
- **Normative Dependencies:** [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md)
- **Legacy P1 Closure:** Closes `G12-C01` (Core vs Manager vendored Go assembly/`x/sys` policy conflict) and `G12-C17` (undefined declared-directory Go scan input set).

---

## 1. Scope, Module Tag & Explicit Non-Goals

This profile specifies reproducible, policy-gated Go source builds (`go-v1` and `go-repository-v1`) mediated exclusively through the `build-driver/1` provider contract (`SPEC-05` `CR-PROV-005`).

- `PR-BLDG-001` (`decided`) **Fail-Closed Module & Opt-In Gate:** If `build-go-v1` is disabled, any manifest declaring `dependencies.builds[]` with `driver: "go-v1"` or `"go-repository-v1"` MUST refuse `MODULE_UNSUPPORTED`. Source builds are NEVER implicitly enabled by installing a pure-context skill.
- **Explicit Non-Goals:** This profile does NOT execute arbitrary `go generate` hooks, does NOT permit `cgo` (`CGO_ENABLED=0` mandatory), and does NOT allow ambient `PATH` Go toolchains.

---

## 2. Honest Threat Model

- **Build-Time Arbitrary Code & Native Escape:** Even with `CGO_ENABLED=0`, Go packages can ship `.s` assembly files, `//go:linkname` directives, `unsafe` calls, `//go:embed` escapes, or malicious `vendor/` trees. Static scanning narrows obvious native/escape vectors, while **OS-level containment** (network-isolated, read-only source mount, ephemeral build scratch) provides the actual boundary during `go build`.
- **Single Unified Vendored Policy (`G12-C01`):** Legacy v1 contradicted itself by forbidding vendored assembly/`golang.org/x/sys` in Core while permitting it in Manager. Curator v2 defines ONE authoritative policy in this profile: default-deny assembly (`.s`) and `unsafe` outside an explicit, audited, hash-pinned `vendored_exceptions[]` list pinned in the build policy and recorded in the build receipt (`curator-lock/2`). No Core rule contradicts this policy.

---

## 3. Canonical Data Model & Schema References

- **Manifest Slot:** `dependencies.builds[]` in [`schemas/curator-skill.schema.json`](../schemas/curator-skill.schema.json) (`driver: "go-v1"`).
- **Toolchain Floor:** Minimum Go toolchain version and digest pins live exclusively in [`registry/toolchain-floors.json`](../registry/toolchain-floors.json).
- **Lock Receipt:** Successful builds record `toolchain_version`, `toolchain_digest`, `source_tree_digest`, `scan_surface_digest`, `vendored_exceptions_used[]`, and output binary `sha256`/`sha512` digest in `curator-lock/2`.

---

## 4. Deterministic Scan Surface, Vendored Policy & Build Pipeline

- `PR-BLDG-002` (`decided`) **Closed Declared-Directory Scan Surface (`G12-C17`, `CRIT-08`):** Before invoking `build-driver/1`, Core MUST compute the exact Go scan input set deterministically from the declared `source_dir` (which MUST satisfy `RelPosixPath` and contain `go.mod` at its root):
  1. Walk strictly inside `source_dir` using the `SPEC-03` `CR-LOCK-005` safe-tree walker (refusing symlinks, hardlinks, `.git`, Unicode `Cf`, Windows 8.3, case-fold/NFC-NFD collisions, and `..` escapes).
  2. Include EVERY regular file matching `go.mod`, `go.sum`, `vendor/modules.txt`, `*.go`, `*.s`, `*.S`, `*.sx`, `*.c`, `*.h`, `*.cc`, `*.cpp`, `*.m`, `*.mm`, `*.syso`, and every file matched by any `//go:embed` directive (whose relative path MUST stay inside `source_dir`, refusing `..`, absolute paths, or symlinks).
  3. Any `replace` directive in `go.mod` pointing outside `source_dir`, using Windows backslashes (`\`), or using an absolute/parent path MUST refuse `SCOPE_SOURCE_INVALID` (`reason: "replace_escape_forbidden"`).
  4. The lexicographically sorted `(rel_path, sha256)` content-hash list defines `scan_surface_digest` (NEVER filenames alone); build drivers MUST reject any package file absent from this verified scan set.
- `PR-BLDG-003` (`decided`) **Unified Vendored Assembly, `unsafe` & `x/sys` Policy (`G12-C01`, `CRIT-08`):**
  1. `CGO_ENABLED=0`, `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, `GOWORK=off`, `GOFLAGS=`, `GOENV=off`, `-mod=vendor` (or locked offline module cache), `-trimpath`, and `-buildvcs=false` are MANDATORY.
  2. `.c`/`.h`/`.cc`/`.cpp`/`.m`/`.mm`/`.sx`/`.syso` files and `import "C"` are unconditionally refused (`MANIFEST_INVALID`).
  3. `.s`/`.S` assembly files, `//go:linkname` directives, AND `import "unsafe"` are refused (`ARTIFACT_POLICY_DENIED`) UNLESS `build.allow_audited_vendor_asm == true` (default `true` in `standard`, `false` in `hardened`) AND the exact **`(module_path, module_version, rel_path, file_sha256)`** tuple matches an audited entry pinned in [`data/go-audited-vendor-asm.json`](../data/go-audited-vendor-asm.json) (matching `allows_unsafe: true` for `import "unsafe"`). A matching path with a different `file_sha256` MUST ALWAYS refuse `ARTIFACT_POLICY_DENIED`!
- `PR-BLDG-004` (`decided`) **Pinned Go Toolchain Custody:** Core resolves the Go toolchain strictly from the Core-managed toolchain store pinned against [`registry/toolchain-floors.json`](../registry/toolchain-floors.json) (NEVER ambient `PATH`). Any toolchain older than the floor or failing digest verification refuses `CRYPTO_DIGEST_MISMATCH` or `BOUNDARY_VERSION_BELOW_FLOOR`.
- `PR-BLDG-005` (`decided`) **Posture-Scoped OS Containment (`A-06`):** `build-driver/1` MUST execute `go build` with network disabled (`GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, `GOWORK=off`, `CGO_ENABLED=0`), read-only source tree, and writable ephemeral `GOCACHE`/`GOMODCACHE`/`TMPDIR` inside `0700` staging. OS-level containment is **MANDATORY in `hardened` posture** (refusing `CONTAINMENT_UNAVAILABLE` if unavailable or failing post-start) and **best-effort in `standard` posture** (applying OS containment whenever available and emitting `"os-contained"` ONLY when live-probed and enforced; explicitly omitting the claim per `SPEC-07 CR-CLI-002` when unconfined).

---

## 5. Exact Refusal Precedence Order

1. `MODULE_UNSUPPORTED` — `build-go-v1` disabled.
2. `SCOPE_SOURCE_INVALID` / `TREE_UNSAFE` — escaping `go.mod` `replace`, symlink, or invalid `source_dir`.
3. `MANIFEST_INVALID` — missing `go.mod`, `cgo`/`.c`/`.syso` files, or overlapping build roots.
4. `ARTIFACT_POLICY_DENIED` — unapproved assembly (`.s`) or `//go:linkname` outside audited vendored exceptions (`G12-C01`).
5. `BOUNDARY_VERSION_BELOW_FLOOR` / `CRYPTO_DIGEST_MISMATCH` — Go toolchain below floor or digest mismatch.
6. `CONTAINMENT_UNAVAILABLE` — OS build containment unavailable or failed post-start.
7. `PROVIDER_PROTOCOL_ERROR` / `PROTECTED_CMD_COLLISION` — driver failure or exported binary name collision.

---

## 6. Conformance & Vector Mapping

- **Required For:** Optional (`build-go-v1` module).
- **Legacy P1 Vector Coverage:**
  - `G12-C01`: `build-go-admit-audited-vendor-xsys-asm-g12-c01` and `build-go-refuse-unapproved-asm-g12-c01` in `vectors/security-conformance.json`.
  - `G12-C17`: `build-go-scan-surface-refuse-escaping-replace-g12-c17` and `build-go-scan-surface-admit-closed-dir-g12-c17` in `vectors/security-conformance.json`.
