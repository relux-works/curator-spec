# PROFILE-build-go-v1: Verified Go Source Builds (`go-v1` / `go-repository-v1`)

- **Version:** `2.0.0-draft.6`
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
  1. Walk strictly inside `source_dir` using the `SPEC-03` `CR-LOCK-005` safe-tree walker — validating Unicode 15.1.0 NFC, segment safety, `mode ∈ {"0644", "0755"}`, zero ignorable OS segments, and full CaseFolding + `$UpCase` + ancestor-prefix collisions on EVERY `scan_files` entry **BEFORE** pin or extension checks (refusing symlinks, hardlinks, `.git`, Unicode `Cf` / `Default_Ignorable_Code_Point`, Windows 8.3, case-fold/NFC-NFD collisions, `./vendor/...`, uppercase `UNIX` lookalikes, and `..` escapes with `TREE_UNSAFE` / `RESOURCE_LIMIT_EXCEEDED`).
  2. Include EVERY regular file matching (case-insensitively on extension!) `go.mod`, `go.sum`, `vendor/modules.txt`, `*.go`, `*.s`, `*.sx`, `*.c`, `*.h`, `*.cc`, `*.cpp`, `*.cxx`, `*.hh`, `*.hpp`, `*.hxx`, `*.m`, `*.mm`, `*.f`, `*.for`, `*.f90`, `*.swig`, `*.swigcxx`, `*.syso`, every file matched by any `//go:embed` directive (rejecting quotes `"`, `'`, `` ` ``, whitespace/controls, and multi-patterns, and stripping any single leading **`all:`** prefix before validating that every pattern stays strictly inside `source_dir`, refusing `..`, absolute paths, backslashes, colons, or symlinks with `SCOPE_SOURCE_INVALID`!), PLUS **every direct non-recursive regular file inside any audited vendored `package_rel_dir`** as materialized by `go mod vendor` (zero extension filter — matching all `319` files of `x/sys/unix`, `11` of `x/crypto/sha3`, and `61` of `x/sys/cpu`; verified pinned package metadata files such as `.gitignore`, `README.md`, and `*.sh` are admitted strictly when `package_tree_sha256` matches [`data/go-audited-vendor-asm.json`](../data/go-audited-vendor-asm.json)!).
  3. Parse Go source files with a full Go syntax parser (`go/parser` AST + comment groups — NEVER regex heuristics!) to extract every `import "C"`, `import "unsafe"`, `//go:linkname`, and `//go:embed` directive. Any `replace` directive in `go.mod` pointing outside `source_dir`, containing quotes (`"`, `'`, `` ` ``), whitespace/controls, `:` (blocking `file:` URI schemes and Windows drive letters `C:`!), using Windows backslashes (`\`), or using an absolute/parent path MUST refuse `SCOPE_SOURCE_INVALID` (`reason: "replace_escape_forbidden"`); any `go.mod` `tool` directive (`Go 1.24+`) MUST refuse `MANIFEST_INVALID`.
  4. The lexicographically sorted `(path, kind, mode, sha256)` list defines `scan_surface_digest` verbatim via the domain-tagged **`curator-go-scan-surface/2`** formula in `SPEC-01 §3.4.3` (`sha256:<hex(SHA256("curator-go-scan-surface/2\x00" || JCS(sorted_by_utf8_path(entries))))>`, NEVER filenames alone and NEVER synthetic filename hashes); build drivers MUST reject any package file absent from this verified scan set.
- `PR-BLDG-003` (`decided`) **Unified Whole-Package Vendored Assembly, `unsafe`, `x/sys`, Hermetic Env & Arg-Injection Policy (`G12-C01`, `CRIT-08`, `N-W8`):**
  1. **Mandatory Hermetic `build_env` (Fail-Closed), `gc`-Only Compiler & `./`-Rooted Non-Wildcard `package_target`:** `build_env` is **MANDATORY** (omitting `build_env` or passing a non-object fails closed with `ARTIFACT_POLICY_DENIED`; implementations MUST NEVER default `CGO_ENABLED=0` when `build_env` is absent!). Every mandatory environment key MUST be set explicitly in `build_env`: `CGO_ENABLED=0`, `GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, `GOWORK=off`, `GOFLAGS=`, and `GOENV=off`; any key outside the closed hermetic build allowlist (`HOME`, `PATH`, `TMPDIR`, `TEMP`, `TMP`, `GOCACHE`, `GOMODCACHE`, `GOOS`, `GOARCH`, `GOARM`, `GOAMD64`, `GO386`, `GOMIPS`, `GOPPC64`, `GORISCV64`, `GOWORK`, `GOFLAGS`, `GOENV`, `CGO_ENABLED`, `GOPROXY`, `GOSUMDB`, `GOTOOLCHAIN`, `LC_ALL`, `LANG`, `TZ`, `SystemRoot`, `WINDIR` — explicitly banning `GOCACHEPROG`, `GOAUTH`, `CC`, `CXX`, `CGO_*`, `PKG_CONFIG`, `GOROOT`, `GOTOOLDIR`, `GONOPROXY`, `GONOSUMDB`, `GOPRIVATE`) MUST refuse **`ARTIFACT_POLICY_DENIED`**. Only the standard **`gc`** Go compiler is admitted (`go_compiler != "gc"`, e.g. `gccgo`, refuses `ARTIFACT_POLICY_DENIED` unconditionally!). `-mod=vendor` (mandatory for v2.0 reproducibility; non-vendored remote module resolution is forbidden), `-trimpath`, and `-buildvcs=false` are MANDATORY. `package_target` MUST match the RE2-safe schema grammar (`^(\.|\./[A-Za-z0-9_][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)*(/[A-Za-z0-9_][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)*)*)$`): exact `.` or `./`-rooted (`./<rel-pkg>`) with NO Go meta-patterns (`all`, `std`, `cmd`), NO `"..."` substring anywhere (closing `./cmd...`), NO backslashes (`\`), NO leading `-`, NO `..`, and NO leading/trailing dots (`MANIFEST_INVALID`), AND `build-driver/1` MUST pass explicit `--` before `<package_target>` (`go build -mod=vendor -trimpath -buildvcs=false -o <out> -- <package_target>`, preventing `-toolexec=...` flag injection!).
  2. Case-insensitive `.h`/`.cc`/`.cpp`/`.cxx`/`.hh`/`.hpp`/`.hxx`/`.m`/`.mm`/`.f`/`.for`/`.f90`/`.swig`/`.swigcxx`/`.sx`/`.syso` files and AST-parsed `import "C"` are unconditionally refused (`MANIFEST_INVALID`). Case-insensitive `.c` files are likewise unconditionally refused (`MANIFEST_INVALID`) EXCEPT a `//go:build gccgo` file inside a whole-package `package_tree_sha256`-verified vendored package entry in [`data/go-audited-vendor-asm.json`](../data/go-audited-vendor-asm.json) declaring `"allows_gccgo_c": true` (admitted ONLY when `allow_audited_vendor_asm == true`, verified `build_env["CGO_ENABLED"] == "0"`, and `go_compiler == "gc"`).
  3. **Exclusive Whole-Package Pinning (NO Per-File Fallback):** Case-insensitive `.s` assembly files, `//go:linkname` directives, AND `import "unsafe"` are refused (`ARTIFACT_POLICY_DENIED`) UNLESS `build.allow_audited_vendor_asm == true` (default `true` in `standard`, `false` in `hardened`) AND the exact audited whole-package tuple **`(module_path, module_version, package_rel_dir, package_tree_sha256)`** in [`data/go-audited-vendor-asm.json`](../data/go-audited-vendor-asm.json)`#packages[]` matches — where `module_path` and `module_version` are verified from `vendor/modules.txt`, `package_tree_sha256` is computed via `curator-dir-tree-sha256/2` directly from **every direct non-recursive regular file inside `package_rel_dir`** as materialized by `go mod vendor` (relative filenames directly beneath `package_rel_dir`, zero extension filter — matching all `319` files of `x/sys/unix`, `11` of `x/crypto/sha3`, and `61` of `x/sys/cpu`), `file_count` matches, and `allows_asm: true` / `allows_unsafe: true` permits the observed usage. Every entry in `unsafe_files` and `linkname_files` MUST be checked directly against `scan_files` (including case-folded paths), refusing `ARTIFACT_POLICY_DENIED` if any listed file is absent from `scan_files` or outside a verified audited package! Verified `package_tree_sha256` pins used are recorded as `TaggedDigest` entries in `build_receipt.vendored_exceptions_used[]`. Per-file `entries[]` in `data/go-audited-vendor-asm.json` is strictly non-normative audit provenance and MUST NEVER be used as a fallback! Any modified, missing, or extra direct file (such as an injected `.go` stub) inside an audited vendored package changes `package_tree_sha256` and MUST immediately refuse `ARTIFACT_POLICY_DENIED`!
- `PR-BLDG-004` (`decided`) **Pinned Go Toolchain Custody:** Core resolves the Go toolchain strictly from the Core-managed toolchain store pinned against [`registry/toolchain-floors.json`](../registry/toolchain-floors.json) (NEVER ambient `PATH`). Any toolchain older than the floor or failing digest verification refuses `CRYPTO_DIGEST_MISMATCH` or `BOUNDARY_VERSION_BELOW_FLOOR`.
- `PR-BLDG-005` (`decided`) **Posture-Scoped OS Containment (`A-06`):** `build-driver/1` MUST execute `go build` with network disabled (`GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, `GOWORK=off`, `CGO_ENABLED=0`), read-only source tree, and writable ephemeral `GOCACHE`/`GOMODCACHE`/`TMPDIR` inside `0700` staging. OS-level containment is **MANDATORY in `hardened` posture** (refusing `CONTAINMENT_UNAVAILABLE` if unavailable or failing post-start) and **best-effort in `standard` posture** (applying OS containment whenever available and emitting `"os-contained"` ONLY when live-probed and enforced; explicitly omitting the claim per `SPEC-07 CR-CLI-002` when unconfined). The live pre-build containment probe (`build-driver/1 probe`) MUST verify at least four negative properties inside the sandbox before returning `contained: true`: (a) outbound TCP/UDP `connect()` (both external and loopback) fails with `EPERM`/`EACCES`/`ENETUNREACH`, (b) `AF_UNIX` `connect()`/`bind()` outside `containment.rw_paths[]` fails with `EPERM`/`EACCES`, (c) reading a host canary file outside `ro_paths[]`/`rw_paths[]` fails with `EPERM`/`EACCES`/`ENOENT`, and (d) creating or modifying a canary file outside `containment.rw_paths[]` (including inside `ro_paths[]`) fails with `EPERM`/`EACCES`/`EROFS`.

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
