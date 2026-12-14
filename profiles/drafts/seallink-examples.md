# Exploratory compute and wallet examples

These historical proposals are non-normative. They create no conformance requirements. See [the preserved examples](seallink-examples.json) and OQ-002 / OQ-003.

- `PR-SLNK-006` (`open`) **Pattern 2b `seallink-session-open/1` Exploratory `compute` Alignment (tracked in `OPEN-QUESTIONS.md`):**
  1. **Revocable Seal-Mode Backing Grant:** The backing `seallink-grant/1` MUST use `revocation.mode = "seal"` (`kind = "revocable"`, NEVER `window_only` or `single_use`). Any SealLink `SESSION_INVALID` condition MUST map fail-closed to **`DELEGATION_VERIFICATION_FAILED`** (`reason: "seallink_session_invalid"`).
  2. **`op = "open"`:** `session_id` is FORBIDDEN; enforce **`iat <= decision_now < exp <= min(decision_now + 3600, not_after_unix)`**, active `not_after_unix` (`delegation_expired` on expiry), matching **`slot_binding`**, and complete coverage of **`required_quotas`** (`seallink/tokens`, `seallink/cost`) with **`resource == target`**.
  3. **`op = "extend"` (Strict 4-Step Verification Order):** `session_id` is REQUIRED; execute strictly in this order:
     1. Target session referenced by `session_id` MUST exist, MUST NOT be closed, and MUST be **non-expired** (`decision_now < current_session.exp`);
     2. Verify ALL **opener/root seals and `member_class` seals** from the backing grant remain unrevoked and preserved (bound opener/grant identity unchanged) **STRICTLY BEFORE** re-verifying the backing grant (`DELEGATION_VERIFICATION_FAILED`, `reason: "delegation_revoked"`);
     3. Re-verify the backing grant and enforce ALL `open` checks (`iat`/`exp`/`not_after_unix`/`slot_binding`/`required_quotas`/`resource == target`);
     4. **Strict Quota-Tuple Preservation & Non-Widening:** EVERY previously declared **`(kind, resource, unit, window)`** tuple in `current_session.quotas` MUST remain present in `extend.quotas` (omitting or dropping any previously declared quota tuple refuses **`DELEGATION_VERIFICATION_FAILED`**, `reason: "seallink_session_invalid"`) AND every ceiling in `extend.quotas` MUST be monotonically `<=` the existing session's active ceiling (forbidding widening existing quotas or adding unauthorized quota budgets).
  4. **`op = "close"`:** `session_id` is REQUIRED; exempt from `+3600`, `not_after_unix`, and required-quota coverage, passing **`quotas: []`** to satisfy schema.
  5. **`token_sha256` Non-Reuse Rule:** `token_sha256` MUST equal `SHA256(UTF8(bearer_token))`. Reusing ANY historical `token_sha256` digest across sessions or rotations is strictly forbidden (`DELEGATION_VERIFICATION_FAILED`, `reason: "seallink_session_invalid"`), with the **SOLE permitted exception** of a non-rotating `extend` presenting that same session's currently active token.
  6. **Session-Use (`compute`) & `:p1` Bearer Isolation:** `(action, target, arguments)` are passed on session-use; re-verify proof path, seals, and quotas on EVERY call with atomic session, own, and row accounting. The real 64-hex `bearer_token` stays strictly inside `:p1` outside Tier 2, while the sandbox receives strictly a prefix-bound `brokered_placeholder` (`PROFILE-network-gateway-v1`).

- `PR-SLNK-007` (`open`) **Sovereign Local `wallet` Exploratory Execution (tracked in `OPEN-QUESTIONS.md`):**
  - Sovereign local `wallet` execution MUST unconditionally forbid bearer sessions (`DELEGATION_VERIFICATION_FAILED`, `reason: "seallink_session_invalid"`) and MUST independently execute all 12 verification steps locally without trusting remote session delegation.
