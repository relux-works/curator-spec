# Curator Specification v2 Governance

- **Version:** `2.0.0-draft.6`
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
- **`open`** — unresolved design choice tracked in [`OPEN-QUESTIONS.md`](OPEN-QUESTIONS.md). Conforming implementations MUST fail closed on any unprofiled `open` construct. Zero `open` Core rules may remain before tagging `v2.0.0-rc1`.

Each normative document tracks empirical maturity:
1. **`prose`** — normative prose, registries, and closed Draft 2020-12 schemas pass `tools/speclint.py`.
2. **`vectors`** — deterministic positive/negative and adversarial vectors execute with 100% refusal-code coverage, hash-seed determinism (`PYTHONHASHSEED=1` vs `42`), and 4-mode AST mutation audit meeting `conformance/floor.json`.
3. **`multi-impl`** (`v2.0.0-rc1` gate) — independent implementations (**Go `curator`**, **Python `cocoaskills`**, and **Rust Core**) pass 100% of their claimed conformance class `vectors/*.json` with byte-identical canonical NDJSON (`canonical_ndjson_sha256`) AND pass live black-box differential scenarios (`tools/differential_gate.py`), attested by independent keys in `conformance/implementer-signers`.
4. **`live-qualified`** — real-world end-to-end verification across supported OS targets (macOS and Linux) and external providers (`runtime-provider/1`, `build-driver/1`, `session-host/1`, `trust-verifier/1`).

---

## 3. Release Freeze (`v2.0.0-rc1` -> `v2.0.0`) and Post-Freeze Evolution

### 3.1 Candidate Freeze Policy
Once `v2.0.0-rc1` is tagged:
- Any normative change to `spec/`, decided `profiles/PROFILE-*.md`, `registry/`, `schemas/`, `data/`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, `vectors/RUNNERS.md`, or `vectors/*.json` invalidates `normative_tree_sha256` / `vectors_tree_sha256` and **MUST** cut a new candidate (`v2.0.0-rc2`, ...) with fresh dual-implementation re-qualification before tagging `v2.0.0`.
- Strictly editorial changes outside those trees may land before `v2.0.0` only if all normative and vector digests remain byte-identical.

### 3.2 Three-Tier Post-Freeze Governance (After `v2.0.0`)
1. **Lightweight `Registry Update`:** Additive, non-breaking entries in `registry/capabilities.json`, `data/protected-commands.json` (data additions), or `reserved_optional_module` slots in `registry/crypto-algorithms.json` / `registry/artifact-schemes.json` MAY land via a reviewed PR + vectors without opening a Core CIP.
2. **Optional Module CIP:** Adding a new Standard Profile (`profiles/PROFILE-<name>-vN.md`), activating a new wire signature algorithm, or adding a new optional provider role requires a numbered CIP (`CIP-TEMPLATE.md`) shipping prose, closed schemas, registry entries, and vectors synchronously. Implementations without the module enabled MUST fail closed (`MODULE_UNSUPPORTED`).
3. **Core CIP:** Breaking wire-format changes, Core MTI cryptography changes, new Core refusal codes, or changes to Core `SPEC-00..07` invariants require a numbered Core CIP, a major/minor specification version bump, and dual-implementation re-qualification.

---

## 4. Cryptographic Provenance & Signing

- Release tags are immutable; defective releases are superseded, never rewritten.
- Transitional release signing uses SSH signatures verified against [`maintainers.allowed_signers`](maintainers.allowed_signers) (source provenance via [`source.allowed_signers`](source.allowed_signers)).
- Prior to `v2.0.0-rc1`, release artifacts and `SHA256SUMS` MUST additionally carry **PQC detached attestations** (`ml-dsa-87`, `slh-dsa-sha2-128s`, or `slh-dsa-sha2-192s` per `registry/crypto-algorithms.json`) so specification provenance does not rely solely on 256-bit elliptic curves.
