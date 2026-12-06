# CIP-NNNN: <Short Descriptive Title>

- **CIP:** `NNNN`
- **Tier:** `Registry Update` | `Optional Module CIP` | `Core CIP`
- **Status:** `Draft` | `Review` | `Accepted` | `Rejected` | `Withdrawn` | `Superseded`
- **Authors:** <Name(s)>
- **Created:** `YYYY-MM-DD`
- **Target Spec Version:** `2.x.y`
- **Affects:** `spec/SPEC-XX`, `profiles/PROFILE-...`, `registry/...`, `schemas/...`, `vectors/...`

---

## 1. Summary & Motivation

Concise problem statement and user/operator value.

## 2. Explicit Non-Goals

What this proposal deliberately does NOT cover.

## 3. Security & Threat Model Impact

- Attack surfaces added or narrowed
- Cryptographic / PQC posture impact (`registry/crypto-algorithms.json`)
- Fail-closed behavior and 3-valued verdict (`Admit | Refuse | Close`) analysis

## 4. Exact Specification Changes

- **Owning Chapter / Profile:** Exact `CR-<AREA>-<NNN>` rules added or modified (remember `One Fact, One Home` — no stacked amendment files).
- **Registries:** Exact additions to `registry/*.json`.
- **Schemas:** Closed Draft 2020-12 schema diffs (`additionalProperties: false`).
- **Crash-Point / State-Transition Impact:** Required if any durable file, lock, marker, or lease changes.

## 5. Compatibility & Fail-Closed Migration

How older implementations or disabled-module implementations behave (MUST fail closed with `MODULE_UNSUPPORTED` / `WIRE_TYPE` / `WIRE_MEMBER`).

## 6. Conformance Vector Plan

Positive, negative, refusal-code, boundary, and live differential scenarios to be committed synchronously with this CIP.

## 7. Alternatives Considered & Open Questions

Key rejected alternatives and numbered decision-ready questions (if any).
