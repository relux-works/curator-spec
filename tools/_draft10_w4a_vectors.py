#!/usr/bin/env python3
"""Curator v2 Draft.10 Wave 4A conformance & regression vectors.

Covers:
- CLI Envelope DEC-22 parity, split refuse/OUTCOME_UNKNOWN obligations, close/pending_close bans,
  "profile exec" -> CliDataExecOrRun, classified_as const "child_exit", SESSION_LIVENESS_UNKNOWN exit-6 pin
  (A-B01, A-B02, A-S01, F-C1B-04, XC-04)
- child_exit_classify strict bounds (1..127 signal, 1..6 refusal_exit_code, 0..4294967295 child_exit_code)
  (A-B11, B-T05)
- attended_ssh unified OpenSSH version parsing (u32 components, 10.6p1/10.6p2, optional 10.6.0, >u32::MAX refused)
  (A-B16, B-T05, NEW-C1A-L1)
- RunOperationRecord top-level result_envelope.fencing_token parity (F-C3-01)
- ConsumedLaunches len>4096 WIRE_MEMBER, force_prune Step 2 RESOURCE_LIMIT_EXCEEDED, and 2-expired-bucket eviction
  (F-C3-03, G9-4, D9-N2)
- session_host_op reconcile(session_exists=False) tombstone/digest/hat!=ct checks, env_secret_channel allowlist
  strictly on spawn (banning duplicate_handle and non-spawn scm_rights/scm_num_fds), expected_fencing_token<=MAX_UINT53
  (F-C3-04, F-C3-05, A-B09)
- credential-broker/1#health optional binding parity (A-B08)
- gateway_and_passthrough env_secret_vars syntax-first check order (A-B12)
- run_crash_recover worktree_create committed staging_file_id_matches checks (F-C3-06)
"""

from __future__ import annotations

import hashlib
from typing import Any, Callable

import _vector_expectations as vx
from fixture_migration import HISTORICAL_INPUT_VERSION


def build_draft10_w4a_security_cases(
    ctx: vx.FixtureContext,
    case_fn: Callable[..., dict[str, Any]],
    *,
    d_a: str,
    d_b: str,
    h_a: str,
    h_b: str,
) -> list[dict[str, Any]]:
    spec_ver = HISTORICAL_INPUT_VERSION
    sid_1 = "ses-" + "a" * 16
    lid_1 = "1" * 32
    op_id_32 = "a" * 32
    tok_hat = "9" * 64
    tok_ct = "2" * 64

    base_obl_cli = {
        "kind": "durable_close",
        "closure_scope": f"log:{h_a}",
        "refusal_code": "TRUST_LOG_COMPROMISED",
    }

    def _cli_env(
        verb: str,
        data: Any,
        *,
        verdict: str = "admit",
        exit_code: int = 0,
        refusal_code: str | None = None,
        recovery_class: str | None = None,
        obligations: list[dict[str, Any]] | None = None,
        fencing_token: int | None = None,
    ) -> dict[str, Any]:
        env: dict[str, Any] = {
            "type": "curator-cli-envelope/2",
            "spec_version": spec_ver,
            "verb": verb,
            "verdict": verdict,
            "exit_code": exit_code,
            "refusal_code": refusal_code,
            "evidence_class": "observed",
            "complete": True,
            "obligations": list(obligations) if obligations is not None else [],
            "warnings": [],
            "data": data,
        }
        if recovery_class is not None:
            env["recovery_class"] = recovery_class
        if fencing_token is not None:
            env["fencing_token"] = fencing_token
        return env

    def _run_result_digest(env: dict[str, Any]) -> str:
        return "sha256:" + hashlib.sha256(
            b"curator-run-result-digest/2\x00" + vx.jcs_encode(env).encode("utf-8")
        ).hexdigest()

    run_op_key = "run-" + hashlib.sha256(
        b"curator-run-op/2\x00operator\x00" + op_id_32.encode("utf-8")
    ).hexdigest()[:32]

    # RunOperationRecord envelopes for F-C3-01 top-level fencing_token parity tests
    res_env_top_ft_only = _cli_env(
        "run",
        {
            "session_id": sid_1,
            "launch_id": lid_1,
            "lease_state": "released", "realized_custody_tier": "tier0_ephemeral_memory", "realized_containment_tier": "tier0_uncontained",
            "operation_id": op_id_32,
        },
        fencing_token=1,
    )
    res_dig_top_ft_only = _run_result_digest(res_env_top_ft_only)

    res_env_refused_with_ft = _cli_env(
        "run",
        None,
        verdict="refuse",
        exit_code=4,
        refusal_code="LEASE_CONFLICT",
        fencing_token=1,
    )
    res_dig_refused_with_ft = _run_result_digest(res_env_refused_with_ft)

    # 4097 entries for F-C3-03 ConsumedLaunches cap test
    ce_4097 = [{"launch_id": f"l{i:04d}", "issued_at_unix": 100 + (i // 4)} for i in range(4097)]

    cases: list[dict[str, Any]] = [
        # =====================================================================
        # 1. CLI Envelope DEC-22, split OUTCOME_UNKNOWN refuse, close/pending_close,
        #    "profile exec", classified_as, SESSION_LIVENESS_UNKNOWN exit-6 pin
        # =====================================================================
        case_fn(
            "sec-d10-w4a-cli-outcome-unknown-commit-failed-admit",
            "wire_validate",
            "Draft.10 W4A (A-B01): CLI envelope verdict='refuse' OUTCOME_UNKNOWN exit=6 with commit_failed obligation admits",
            {
                "doc": _cli_env(
                    "run",
                    None,
                    verdict="refuse",
                    exit_code=6,
                    refusal_code="OUTCOME_UNKNOWN",
                    recovery_class="reconcile_first",
                    obligations=[{**base_obl_cli, "status": "commit_failed"}],
                )
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"type": "curator-cli-envelope/2"}},
            rule_ids=["CR-CLI-002", "CR-WIRE-008"],
        ),
        case_fn(
            "sec-d10-w4a-cli-outcome-unknown-committed-obl-refused",
            "wire_validate",
            "Draft.10 W4A (A-B01): CLI envelope verdict='refuse' OUTCOME_UNKNOWN with status='committed' obligation refuses WIRE_MEMBER",
            {
                "doc": _cli_env(
                    "run",
                    None,
                    verdict="refuse",
                    exit_code=6,
                    refusal_code="OUTCOME_UNKNOWN",
                    recovery_class="reconcile_first",
                    obligations=[{**base_obl_cli, "status": "committed"}],
                )
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-CLI-002", "CR-WIRE-008"],
            positive_control_id="sec-d10-w4a-cli-outcome-unknown-commit-failed-admit",
        ),
        case_fn(
            "sec-d10-w4a-cli-close-committed-admit",
            "wire_validate",
            "Draft.10 W4A (XC-04): CLI envelope verdict='close' with all-committed durable_close obligation admits",
            {
                "doc": _cli_env(
                    "run",
                    None,
                    verdict="close",
                    exit_code=3,
                    refusal_code="TRUST_LOG_COMPROMISED",
                    obligations=[{**base_obl_cli, "status": "committed"}],
                )
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"type": "curator-cli-envelope/2"}},
            rule_ids=["CR-CLI-002", "CR-WIRE-008"],
        ),
        case_fn(
            "sec-d10-w4a-cli-close-pending-close-obl-refused",
            "wire_validate",
            "Draft.10 W4A (XC-04): CLI envelope verdict='close' with obligation status='pending_close' refuses WIRE_MEMBER",
            {
                "doc": _cli_env(
                    "run",
                    None,
                    verdict="close",
                    exit_code=3,
                    refusal_code="TRUST_LOG_COMPROMISED",
                    obligations=[{**base_obl_cli, "status": "pending_close"}],
                )
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-CLI-002", "CR-WIRE-008"],
            positive_control_id="sec-d10-w4a-cli-close-committed-admit",
        ),
        case_fn(
            "sec-d10-w4a-cli-close-pending-readonly-obl-refused",
            "wire_validate",
            "Draft.10 W4A (XC-04): CLI envelope verdict='close' with obligation status='pending_readonly' refuses WIRE_MEMBER",
            {
                "doc": _cli_env(
                    "run",
                    None,
                    verdict="close",
                    exit_code=3,
                    refusal_code="TRUST_LOG_COMPROMISED",
                    obligations=[{**base_obl_cli, "status": "pending_readonly"}],
                )
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-CLI-002", "CR-WIRE-008"],
            positive_control_id="sec-d10-w4a-cli-close-committed-admit",
        ),
        case_fn(
            "sec-d10-w4a-cli-profile-exec-child-exit-admit",
            "wire_validate",
            "Draft.10 W4A (A-B02/DEC-22): CLI envelope verb='profile exec' with CliDataExecOrRun child_exit_code=42 and exit_code=42 admits",
            {
                "doc": _cli_env(
                    "profile exec",
                    {
                        "session_id": sid_1,
                        "launch_id": lid_1,
                        "lease_state": "released", "realized_custody_tier": "tier0_ephemeral_memory", "realized_containment_tier": "tier0_uncontained",
                        "classified_as": "child_exit",
                        "child_exit_code": 42,
                    },
                    exit_code=42,
                )
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"type": "curator-cli-envelope/2"}},
            rule_ids=["CR-CLI-002", "CR-CLI-005"],
        ),
        case_fn(
            "sec-d10-w4a-cli-profile-exec-unknown-data-field-refused",
            "wire_validate",
            "Draft.10 W4A (A-S01): CLI envelope verb='profile exec' enforces closed CliDataExecOrRun schema and refuses unknown data member",
            {
                "doc": _cli_env(
                    "profile exec",
                    {
                        "session_id": sid_1,
                        "launch_id": lid_1,
                        "lease_state": "released", "realized_custody_tier": "tier0_ephemeral_memory", "realized_containment_tier": "tier0_uncontained",
                        "unexpected_extra": True,
                    },
                    exit_code=0,
                )
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-CLI-002"],
            positive_control_id="sec-d10-w4a-cli-profile-exec-child-exit-admit",
        ),
        case_fn(
            "sec-d10-w4a-cli-profile-exec-exit-mismatch-refused",
            "wire_validate",
            "Draft.10 W4A (A-B02/DEC-22): CLI envelope verb='profile exec' child_exit with exit_code != data.child_exit_code refuses WIRE_MEMBER",
            {
                "doc": _cli_env(
                    "profile exec",
                    {
                        "session_id": sid_1,
                        "launch_id": lid_1,
                        "lease_state": "released", "realized_custody_tier": "tier0_ephemeral_memory", "realized_containment_tier": "tier0_uncontained",
                        "classified_as": "child_exit",
                        "child_exit_code": 42,
                    },
                    exit_code=41,
                )
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-CLI-002", "CR-CLI-005"],
            positive_control_id="sec-d10-w4a-cli-profile-exec-child-exit-admit",
        ),
        case_fn(
            "sec-d10-w4a-cli-exec-classified-curator-refusal-refused",
            "wire_validate",
            "Draft.10 W4A (A-S01): CLI envelope admit verb='exec' rejects CliDataExecOrRun classified_as='curator_refusal' with WIRE_MEMBER",
            {
                "doc": _cli_env(
                    "exec",
                    {
                        "session_id": sid_1,
                        "launch_id": lid_1,
                        "lease_state": "released", "realized_custody_tier": "tier0_ephemeral_memory", "realized_containment_tier": "tier0_uncontained",
                        "classified_as": "curator_refusal",
                    },
                    exit_code=0,
                )
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-CLI-002"],
            positive_control_id="sec-d10-w4a-cli-profile-exec-child-exit-admit",
        ),
        case_fn(
            "sec-d10-w4a-cli-session-liveness-unknown-exit6-admit",
            "wire_validate",
            "Draft.10 W4A (F-C1B-04): CLI envelope refusal_code='SESSION_LIVENESS_UNKNOWN' with exit_code=6 admits",
            {
                "doc": _cli_env(
                    "session stop",
                    None,
                    verdict="refuse",
                    exit_code=6,
                    refusal_code="SESSION_LIVENESS_UNKNOWN",
                    recovery_class="reconcile_first",
                    obligations=[],
                )
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"type": "curator-cli-envelope/2"}},
            rule_ids=["CR-CLI-002", "CR-CLI-005"],
        ),
        case_fn(
            "sec-d10-w4a-cli-session-liveness-unknown-exit3-refused",
            "wire_validate",
            "Draft.10 W4A (F-C1B-04): CLI envelope refusal_code='SESSION_LIVENESS_UNKNOWN' with exit_code=3 (!= 6) refuses WIRE_MEMBER",
            {
                "doc": _cli_env(
                    "session stop",
                    None,
                    verdict="refuse",
                    exit_code=3,
                    refusal_code="SESSION_LIVENESS_UNKNOWN",
                    recovery_class="reconcile_first",
                    obligations=[],
                )
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-CLI-002", "CR-CLI-005"],
            positive_control_id="sec-d10-w4a-cli-session-liveness-unknown-exit6-admit",
        ),

        # =====================================================================
        # 2. child_exit_classify strict bounds (A-B11 / B-T05)
        # =====================================================================
        case_fn(
            "sec-d10-w4a-child-exit-signal-1-admit",
            "cli_contract_gate",
            "Draft.10 W4A (A-B11): child_exit_classify admits minimum POSIX signal=1 (128+1=129)",
            {"op": "child_exit_classify", "child_signal": 1},
            {"verdict": "admit", "refusal_code": None, "outputs": {"classified_as": "child_exit", "exit_code": 129}},
            rule_ids=["CR-CLI-005"],
        ),
        case_fn(
            "sec-d10-w4a-child-exit-signal-127-admit",
            "cli_contract_gate",
            "Draft.10 W4A (A-B11): child_exit_classify admits maximum POSIX signal=127 (128+127=255)",
            {"op": "child_exit_classify", "child_signal": 127},
            {"verdict": "admit", "refusal_code": None, "outputs": {"classified_as": "child_exit", "exit_code": 255}},
            rule_ids=["CR-CLI-005"],
        ),
        case_fn(
            "sec-d10-w4a-child-exit-signal-128-refused",
            "cli_contract_gate",
            "Draft.10 W4A (A-B11): child_exit_classify refuses child_signal=128 (> 127) with WIRE_MEMBER",
            {"op": "child_exit_classify", "child_signal": 128},
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-CLI-005"],
            positive_control_id="sec-d10-w4a-child-exit-signal-127-admit",
        ),
        case_fn(
            "sec-d10-w4a-child-exit-refusal-exit-1-refused",
            "cli_contract_gate",
            "Draft.10 W4A (A-B11): child_exit_classify accepts minimum Curator refusal_exit_code=1",
            {
                "op": "child_exit_classify",
                "has_refusal_envelope": True,
                "refusal_code": "PROVIDER_PROTOCOL_ERROR",
                "refusal_exit_code": 1,
            },
            {"verdict": "refuse", "refusal_code": "PROVIDER_PROTOCOL_ERROR", "outputs": {"classified_as": "curator_refusal", "exit_code": 1}},
            rule_ids=["CR-CLI-005"],
            positive_control_id="sec-d10-w4a-child-exit-signal-1-admit",
        ),
        case_fn(
            "sec-d10-w4a-child-exit-refusal-exit-6-refused",
            "cli_contract_gate",
            "Draft.10 W4A (A-B11): child_exit_classify accepts maximum Curator refusal_exit_code=6",
            {
                "op": "child_exit_classify",
                "has_refusal_envelope": True,
                "refusal_code": "OUTCOME_UNKNOWN",
                "refusal_exit_code": 6,
            },
            {"verdict": "refuse", "refusal_code": "OUTCOME_UNKNOWN", "outputs": {"classified_as": "curator_refusal", "exit_code": 6}},
            rule_ids=["CR-CLI-005"],
            positive_control_id="sec-d10-w4a-child-exit-signal-1-admit",
        ),
        case_fn(
            "sec-d10-w4a-child-exit-refusal-exit-7-refused",
            "cli_contract_gate",
            "Draft.10 W4A (A-B11): child_exit_classify refuses refusal_exit_code=7 (> 6) with WIRE_MEMBER",
            {
                "op": "child_exit_classify",
                "has_refusal_envelope": True,
                "refusal_code": "OUTCOME_UNKNOWN",
                "refusal_exit_code": 7,
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-CLI-005"],
            positive_control_id="sec-d10-w4a-child-exit-signal-1-admit",
        ),
        case_fn(
            "sec-d10-w4a-child-exit-win-u32-max-admit",
            "cli_contract_gate",
            "Draft.10 W4A (A-B11): child_exit_classify admits maximum uint32 Windows DWORD child_exit_code=4294967295",
            {"op": "child_exit_classify", "child_exit_code": 4294967295},
            {"verdict": "admit", "refusal_code": None, "outputs": {"classified_as": "child_exit", "exit_code": 4294967295}},
            rule_ids=["CR-CLI-005"],
        ),
        case_fn(
            "sec-d10-w4a-child-exit-win-u32-overflow-refused",
            "cli_contract_gate",
            "Draft.10 W4A (A-B11): child_exit_classify refuses child_exit_code=4294967296 (> uint32::MAX) with WIRE_MEMBER",
            {"op": "child_exit_classify", "child_exit_code": 4294967296},
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-CLI-005"],
            positive_control_id="sec-d10-w4a-child-exit-win-u32-max-admit",
        ),

        # =====================================================================
        # 3. attended_ssh unified OpenSSH version parsing (A-B16, B-T05, NEW-C1A-L1)
        # =====================================================================
        case_fn(
            "sec-d10-w4a-attended-ssh-10-6p2-admit",
            "profile_gate",
            "Draft.10 W4A (A-B16): attended_ssh admits portable OpenSSH version '10.6p2'",
            {
                "op": "attended_ssh",
                "policy_enabled": True,
                "headless": False,
                "tty_available": True,
                "builtin_fido_provider": True,
                "openssh_version": "10.6p2",
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"attended_ssh_admitted": True}},
            module="attended-ssh-v1",
            rule_ids=["PR-ASSH-003"],
        ),
        case_fn(
            "sec-d10-w4a-attended-ssh-10-6-0-admit",
            "profile_gate",
            "Draft.10 W4A (A-B16): attended_ssh admits optional 3-part OpenSSH version '10.6.0'",
            {
                "op": "attended_ssh",
                "policy_enabled": True,
                "headless": False,
                "tty_available": True,
                "builtin_fido_provider": True,
                "openssh_version": "10.6.0",
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"attended_ssh_admitted": True}},
            module="attended-ssh-v1",
            rule_ids=["PR-ASSH-003"],
        ),
        case_fn(
            "sec-d10-w4a-attended-ssh-u32-max-admit",
            "profile_gate",
            "Draft.10 W4A (A-B16): attended_ssh admits exact u32::MAX portable component '10.6p4294967295'",
            {
                "op": "attended_ssh",
                "policy_enabled": True,
                "headless": False,
                "tty_available": True,
                "builtin_fido_provider": True,
                "openssh_version": "10.6p4294967295",
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"attended_ssh_admitted": True}},
            module="attended-ssh-v1",
            rule_ids=["PR-ASSH-003"],
        ),
        case_fn(
            "sec-d10-w4a-attended-ssh-u32-overflow-refused",
            "profile_gate",
            "Draft.10 W4A (A-B16): attended_ssh refuses portable component > u32::MAX ('10.6p4294967296') with QUALIFICATION_REQUIRED",
            {
                "op": "attended_ssh",
                "policy_enabled": True,
                "headless": False,
                "tty_available": True,
                "builtin_fido_provider": True,
                "openssh_version": "10.6p4294967296",
            },
            {"verdict": "refuse", "refusal_code": "QUALIFICATION_REQUIRED"},
            module="attended-ssh-v1",
            rule_ids=["PR-ASSH-003"],
            positive_control_id="sec-d10-w4a-attended-ssh-u32-max-admit",
        ),
        case_fn(
            "sec-d10-w4a-attended-ssh-10-5p9-refused",
            "profile_gate",
            "Draft.10 W4A (A-B16): attended_ssh refuses portable version '10.5p9' (< 10.6) with QUALIFICATION_REQUIRED",
            {
                "op": "attended_ssh",
                "policy_enabled": True,
                "headless": False,
                "tty_available": True,
                "builtin_fido_provider": True,
                "openssh_version": "10.5p9",
            },
            {"verdict": "refuse", "refusal_code": "QUALIFICATION_REQUIRED"},
            module="attended-ssh-v1",
            rule_ids=["PR-ASSH-003"],
            positive_control_id="sec-d10-w4a-attended-ssh-10-6p2-admit",
        ),
        case_fn(
            "sec-d10-w4a-attended-ssh-leading-zero-p01-refused",
            "profile_gate",
            "Draft.10 W4A (A-B16): attended_ssh refuses leading-zero portable version '10.6p01' with QUALIFICATION_REQUIRED",
            {
                "op": "attended_ssh",
                "policy_enabled": True,
                "headless": False,
                "tty_available": True,
                "builtin_fido_provider": True,
                "openssh_version": "10.6p01",
            },
            {"verdict": "refuse", "refusal_code": "QUALIFICATION_REQUIRED"},
            module="attended-ssh-v1",
            rule_ids=["PR-ASSH-003"],
            positive_control_id="sec-d10-w4a-attended-ssh-10-6p2-admit",
        ),

        # =====================================================================
        # 4. RunOperationRecord top-level fencing_token parity (F-C3-01)
        # =====================================================================
        case_fn(
            "sec-d10-w4a-runop-top-fencing-mismatch-refused",
            "wire_validate",
            "Draft.10 W4A (F-C3-01): curator-run-operation/2 refuses top-level result_envelope.fencing_token != obj.fencing_token even when data omits fencing_token",
            {
                "doc": {
                    "type": "curator-run-operation/2",
                    "operation_id": op_id_32,
                    "owner": "operator",
                    "run_op_key": run_op_key,
                    "request_digest": d_a,
                    "state": "completed",
                    "created_at_unix": 1765000000,
                    "updated_at_unix": 1765000001,
                    "session_id": sid_1,
                    "launch_id": lid_1,
                    "fencing_token": 2,
                    "result_envelope": res_env_top_ft_only,
                    "result_digest": res_dig_top_ft_only,
                }
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-HOME-006"],
            positive_control_id="sec-d9-w4-wv-runop-eq-timestamps-admit",
        ),
        case_fn(
            "sec-d10-w4a-runop-top-fencing-without-obj-fencing-refused",
            "wire_validate",
            "Draft.10 W4A (F-C3-01): curator-run-operation/2 state='refused' refuses top-level result_envelope.fencing_token when record omits fencing_token",
            {
                "doc": {
                    "type": "curator-run-operation/2",
                    "operation_id": op_id_32,
                    "owner": "operator",
                    "run_op_key": run_op_key,
                    "request_digest": d_a,
                    "state": "refused",
                    "created_at_unix": 1765000000,
                    "updated_at_unix": 1765000001,
                    "result_envelope": res_env_refused_with_ft,
                    "result_digest": res_dig_refused_with_ft,
                }
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-HOME-006"],
            positive_control_id="sec-d9-w4-wv-runop-eq-timestamps-admit",
        ),

        # =====================================================================
        # 5. ConsumedLaunches len>4096, force_prune Step 2, 2-expired-bucket (F-C3-03, G9-4, D9-N2)
        # =====================================================================
        case_fn(
            "sec-d10-w4a-consumed-two-expired-buckets-evict-all-admit",
            "home_launch_gate",
            "Draft.10 W4A (D9-N2): ConsumedLaunches Step 1 evicts ALL expired buckets (100 and 200) at once advancing pruned_before_unix=200",
            {
                "op": "lease_and_exec",
                "now_utc": 2000,
                "pruned_before_unix": 0,
                "consumed_capacity": 3,
                "consumed_entries": [
                    {"launch_id": "l1", "issued_at_unix": 100},
                    {"launch_id": "l2", "issued_at_unix": 200},
                    {"launch_id": "l3", "issued_at_unix": 1950},
                ],
            },
            {
                "verdict": "admit",
                "refusal_code": None,
                "outputs": {
                    "transition": "start_requested",
                    "fencing_token": 1,
                    "pruned_before_unix": 200,
                    "evicted_count": 2,
                    "remaining_count": 1,
                },
            },
            conformance_class="core-launch",
            rule_ids=["CR-HOME-009"],
        ),
        case_fn(
            "sec-d10-w4a-consumed-4097-entries-refused",
            "home_launch_gate",
            "Draft.10 W4A (F-C3-03): ConsumedLaunches with 4097 entries (> maxItems 4096) refuses WIRE_MEMBER",
            {
                "op": "lease_and_exec",
                "now_utc": 200000,
                "pruned_before_unix": 0,
                "consumed_entries": ce_4097,
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            conformance_class="core-launch",
            rule_ids=["CR-HOME-009"],
            positive_control_id="sec-d10-w4a-consumed-two-expired-buckets-evict-all-admit",
        ),
        case_fn(
            "sec-d10-w4a-consumed-force-prune-zero-evictable-refused",
            "home_launch_gate",
            "Draft.10 W4A (G9-4): force_prune=true with len < capacity and zero evictable (< now_utc) entries executes Step 2 and refuses RESOURCE_LIMIT_EXCEEDED",
            {
                "op": "lease_and_exec",
                "now_utc": 2000,
                "pruned_before_unix": 0,
                "consumed_capacity": 4096,
                "force_prune": True,
                "consumed_entries": [
                    {"launch_id": "l1", "issued_at_unix": 2000},
                    {"launch_id": "l2", "issued_at_unix": 2000},
                ],
            },
            {"verdict": "refuse", "refusal_code": "RESOURCE_LIMIT_EXCEEDED"},
            conformance_class="core-launch",
            rule_ids=["CR-HOME-009"],
            positive_control_id="sec-d10-w4a-consumed-two-expired-buckets-evict-all-admit",
        ),
        case_fn(
            "sec-d10-w4a-consumed-force-prune-unexpired-oldest-admit",
            "home_launch_gate",
            "Draft.10 W4A (G9-4): force_prune=true with 0 expired entries executes Step 2 evicting oldest unexpired bucket < now_utc",
            {
                "op": "lease_and_exec",
                "now_utc": 2000,
                "pruned_before_unix": 0,
                "consumed_capacity": 4096,
                "force_prune": True,
                "consumed_entries": [
                    {"launch_id": "l1", "issued_at_unix": 1900},
                    {"launch_id": "l2", "issued_at_unix": 2000},
                ],
            },
            {
                "verdict": "admit",
                "refusal_code": None,
                "outputs": {
                    "transition": "start_requested",
                    "fencing_token": 1,
                    "pruned_before_unix": 1900,
                    "evicted_count": 1,
                    "remaining_count": 1,
                },
            },
            conformance_class="core-launch",
            rule_ids=["CR-HOME-009"],
        ),

        # =====================================================================
        # 6. session_host_op reconcile(session_exists=False), env_secret_channel,
        #    scm_num_fds on non-spawn, expected_fencing_token <= MAX_UINT53 (F-C3-04, F-C3-05)
        # =====================================================================
        case_fn(
            "sec-d10-w4a-sh-reconcile-not-started-tombstoned-refused",
            "provider_gate",
            "Draft.10 W4A (F-C3-04): reconcile(session_exists=false) checks operation_tombstoned_or_expired BEFORE returning not_started",
            {
                "op": "session_host_op",
                "host_op": "reconcile",
                "session_exists": False,
                "enforce_auth": True,
                "expected_host_admin_token": tok_hat,
                "observed_host_admin_token": tok_hat,
                "control_capability_token": tok_ct,
                "operation_tombstoned_or_expired": True,
            },
            {"verdict": "refuse", "refusal_code": "SESSION_OPERATION_CONFLICT"},
            rule_ids=["CR-PROV-008"],
            positive_control_id="sec-d7-session-host-reconcile-missing-session-not-started-admit",
        ),
        case_fn(
            "sec-d10-w4a-sh-reconcile-not-started-digest-mismatch-refused",
            "provider_gate",
            "Draft.10 W4A (F-C3-04): reconcile(session_exists=false) checks previous_digest != request_digest BEFORE returning not_started",
            {
                "op": "session_host_op",
                "host_op": "reconcile",
                "session_exists": False,
                "enforce_auth": True,
                "expected_host_admin_token": tok_hat,
                "observed_host_admin_token": tok_hat,
                "control_capability_token": tok_ct,
                "previous_digest": d_a,
                "request_digest": d_b,
            },
            {"verdict": "refuse", "refusal_code": "SESSION_OPERATION_CONFLICT"},
            rule_ids=["CR-PROV-008"],
            positive_control_id="sec-d7-session-host-reconcile-missing-session-not-started-admit",
        ),
        case_fn(
            "sec-d10-w4a-sh-reconcile-not-started-hat-eq-ct-refused",
            "provider_gate",
            "Draft.10 W4A (F-C3-04): reconcile(session_exists=false) enforces host_admin_token != control_capability_token (PROVIDER_PROTOCOL_ERROR) BEFORE not_started",
            {
                "op": "session_host_op",
                "host_op": "reconcile",
                "session_exists": False,
                "enforce_auth": True,
                "expected_host_admin_token": tok_hat,
                "observed_host_admin_token": tok_hat,
                "control_capability_token": tok_hat,
            },
            {"verdict": "refuse", "refusal_code": "PROVIDER_PROTOCOL_ERROR"},
            rule_ids=["CR-PROV-008"],
            positive_control_id="sec-d7-session-host-reconcile-missing-session-not-started-admit",
        ),
        case_fn(
            "sec-d10-w4a-sh-spawn-duplicate-handle-refused",
            "provider_gate",
            "Draft.10 W4A (F-C3-05): session_host_op spawn refuses removed env_secret_channel='duplicate_handle' with WIRE_MEMBER",
            {
                "op": "session_host_op",
                "host_op": "spawn",
                "session_exists": False,
                "env_secret_channel": "duplicate_handle",
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-PROV-008"],
            positive_control_id="sec-d9-w3-session-host-scm-rights-linux-admit",
        ),
        case_fn(
            "sec-d10-w4a-sh-deliver-scm-rights-refused",
            "provider_gate",
            "Draft.10 W4A (F-C3-05): session_host_op deliver refuses non-spawn env_secret_channel='scm_rights' with PROVIDER_PROTOCOL_ERROR",
            {
                "op": "session_host_op",
                "host_op": "deliver",
                "env_secret_channel": "scm_rights",
            },
            {"verdict": "refuse", "refusal_code": "PROVIDER_PROTOCOL_ERROR"},
            rule_ids=["CR-PROV-008"],
            positive_control_id="sec-d9-w4-pg-sh-deliver-pfsize-1-and-ft1-admit",
        ),
        case_fn(
            "sec-d10-w4a-sh-deliver-scm-num-fds-refused",
            "provider_gate",
            "Draft.10 W4A (F-C3-05): session_host_op deliver refuses attached scm_num_fds=1 on non-spawn frame with PROVIDER_PROTOCOL_ERROR",
            {
                "op": "session_host_op",
                "host_op": "deliver",
                "scm_num_fds": 1,
            },
            {"verdict": "refuse", "refusal_code": "PROVIDER_PROTOCOL_ERROR"},
            rule_ids=["CR-PROV-008"],
            positive_control_id="sec-d9-w4-pg-sh-deliver-pfsize-1-and-ft1-admit",
        ),
        case_fn(
            "sec-d10-w4a-sh-deliver-scm-num-fds-nonint-refused",
            "provider_gate",
            "Draft.10 W4A (F-C3-05): session_host_op deliver refuses boolean scm_num_fds=true with WIRE_MEMBER",
            {
                "op": "session_host_op",
                "host_op": "deliver",
                "scm_num_fds": True,
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-PROV-008"],
            positive_control_id="sec-d9-w4-pg-sh-deliver-pfsize-1-and-ft1-admit",
        ),
        case_fn(
            "sec-d10-w4a-sh-fencing-token-gt-u53-refused",
            "provider_gate",
            "Draft.10 W4A (F-C3-05): session_host_op refuses expected_fencing_token > MAX_UINT53 (2^53) with WIRE_MEMBER",
            {
                "op": "session_host_op",
                "host_op": "deliver",
                "expected_fencing_token": 9007199254740992,
                "observed_fencing_token": 9007199254740992,
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            rule_ids=["CR-PROV-008"],
            positive_control_id="sec-d9-w4-pg-sh-deliver-pfsize-1-and-ft1-admit",
        ),

        # =====================================================================
        # 7. credential-broker/1#health optional binding parity (A-B08)
        # =====================================================================
        case_fn(
            "sec-d10-w4a-broker-health-optional-binding-admit",
            "wire_validate",
            "Draft.10 W4A (A-B08): credential-broker/1 health request with optional binding lacking request_digest admits per SPEC-05:114",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": "credential-broker/1",
                    "provider_id": "env-broker",
                    "operation": "health",
                    "operation_id": op_id_32,
                    "deadline_ms": 5000,
                    "binding": {"session_id": sid_1},
                    "payload": {},
                }
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"type": "curator-provider-envelope/2"}},
            conformance_class="core-launch",
            rule_ids=["CR-PROV-009"],
        ),
        case_fn(
            "sec-d10-w4a-broker-health-no-binding-admit",
            "wire_validate",
            "Draft.10 W4A (A-B08): credential-broker/1 health request omitting binding admits cleanly",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": "credential-broker/1",
                    "provider_id": "env-broker",
                    "operation": "health",
                    "operation_id": op_id_32,
                    "deadline_ms": 5000,
                    "payload": {},
                }
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"type": "curator-provider-envelope/2"}},
            conformance_class="core-launch",
            rule_ids=["CR-PROV-009"],
        ),

        # =====================================================================
        # 8. gateway_and_passthrough syntax-first check order (A-B12)
        # =====================================================================
        case_fn(
            "sec-d10-w4a-gateway-lowercase-env-secret-syntax-first-refused",
            "home_launch_gate",
            "Draft.10 W4A (A-B12): gateway_and_passthrough validates env_secret_vars syntax (SAFE_ENV_PASSTHROUGH_RE) FIRST, refusing lowercase 'no_proxy' with ENV_RESERVED_NAME",
            {
                "op": "gateway_and_passthrough",
                "network_route": "gateway",
                "route_qualified": True,
                "witness_present": True,
                "forbidden_env_vars": ["NO_PROXY"],
                "env_secret_vars": ["no_proxy"],
            },
            {"verdict": "refuse", "refusal_code": "ENV_RESERVED_NAME"},
            rule_ids=["CR-HOME-006"],
            positive_control_id="sec-d3-passthrough-arity1-eq-admit",
        ),

        # =====================================================================
        # 9. run_crash_recover worktree_create committed staging_file_id_matches (F-C3-06)
        # =====================================================================
        case_fn(
            "sec-d10-w4a-recover-wt-committed-top-staging-mismatch-retains",
            "crash_recover",
            "Draft.10 W4A (F-C3-06): worktree_create phase='committed' with staging_file_id_matches=false retains journal (LOCK_INTEGRITY_FAILED)",
            {
                "operation": "worktree_create",
                "phase": "committed",
                "target_present": True,
                "file_id_matches": True,
                "staging_file_id_matches": False,
                "nlink": 2,
            },
            {"verdict": "refuse", "refusal_code": "LOCK_INTEGRITY_FAILED", "outputs": {"journal_retained": True, "action": "retain_journal"}},
            conformance_class="core-launch",
            rule_ids=["CR-LOCK-013"],
            positive_control_id="sec-d9-b4-cr-wt-committed-step-clean-admit",
        ),
        case_fn(
            "sec-d10-w4a-recover-wt-committed-step-staging-mismatch-retains",
            "crash_recover",
            "Draft.10 W4A (F-C3-06): worktree_create phase='committed' multi-step replace with staging_file_id_matches=false retains journal (LOCK_INTEGRITY_FAILED)",
            {
                "operation": "worktree_create",
                "phase": "committed",
                "target_present": True,
                "file_id_matches": True,
                "nlink": 2,
                "linearization_step_index": 0,
                "steps": [
                    {"op": "create", "committed": True, "target_present": True, "file_id_matches": True, "nlink": 2},
                    {"op": "replace", "committed": True, "target_present": True, "file_id_matches": True, "staging_file_id_matches": False},
                ],
            },
            {"verdict": "refuse", "refusal_code": "LOCK_INTEGRITY_FAILED", "outputs": {"journal_retained": True, "action": "retain_journal"}},
            conformance_class="core-launch",
            rule_ids=["CR-LOCK-013"],
            positive_control_id="sec-d9-b4-cr-wt-committed-step-clean-admit",
        ),
    ]
    return cases
