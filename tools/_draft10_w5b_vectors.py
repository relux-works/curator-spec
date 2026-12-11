"""Draft 10 Wave 5B Conformance & Security Vectors (Curator Protocol Specification).

Covers:
- A-S05: session_import_policy target_vendor_unapproved (admit, refusal, strict boolean)
- A-W02: claims_check derive_key optional key parity & standalone canonical key validation
- A-W07: http_redirects remote-helper scheme refusal (TRANSPORT_ENDPOINT_DENIED) on initial URL & hop
- A-S07: missing positive-control admit vectors for wheel_entrypoint, compute_project_id,
  verify_owned_entry, and register_alias in security-conformance
"""

from __future__ import annotations

from typing import Any, Callable


def build_draft10_w5b_security_cases(
    ctx: Any,
    case_fn: Callable[..., dict[str, Any]],
    *,
    d_a: str,
) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    kfid_linux = {
        "platform": "linux",
        "volume_id": "10",
        "file_id": "20",
        "boot_id": "boot-w5b-1",
    }

    # --- A-S07: Positive-control admit vectors for sub-ops lacking admits in security-conformance ---
    cases.append(
        case_fn(
            "sec-d10-w5b-launcher-wheel-entrypoint-admit",
            "profile_gate",
            "Draft.10 W5B (A-S07): launcher_render kind=wheel_entrypoint with valid module and attribute admits with canonical LF script",
            {
                "op": "launcher_render",
                "kind": "wheel_entrypoint",
                "module_name": "demo_pkg.cli",
                "attr_name": "main",
            },
            {"verdict": "admit", "refusal_code": None},
            module="tool-provisioning-v1",
            rule_ids=["CR-LOCK-007", "PR-TOOL-001"],
        )
    )
    cases.append(
        case_fn(
            "sec-d10-w5b-mcp-compute-project-id-admit",
            "profile_gate",
            "Draft.10 W5B (A-S07): mcp_gate action=compute_project_id with non-empty id_seed admits with deterministic proj- ID",
            {
                "op": "mcp_gate",
                "action": "compute_project_id",
                "id_seed": "repo-demo-seed",
            },
            {"verdict": "admit", "refusal_code": None},
            module="mcp-v1",
            rule_ids=["PR-MCPV-001"],
        )
    )
    cases.append(
        case_fn(
            "sec-d10-w5b-mcp-verify-owned-entry-admit",
            "profile_gate",
            "Draft.10 W5B (A-S07 / PR-MCPV-003): mcp_gate action=verify_owned_entry with matching digests and inline_project_server=false admits",
            {
                "op": "mcp_gate",
                "action": "verify_owned_entry",
                "inline_project_server": False,
                "recorded_entry_digest": d_a,
                "observed_entry_digest": d_a,
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"entry_state": "active"}},
            module="mcp-v1",
            rule_ids=["PR-MCPV-003"],
        )
    )
    cases.append(
        case_fn(
            "sec-d10-w5b-cli-register-alias-admit",
            "cli_contract_gate",
            "Draft.10 W5B (A-S07): project_and_resume_parse action=register_alias admits non-reserved project alias",
            {
                "op": "project_and_resume_parse",
                "action": "register_alias",
                "alias": "acme-repo",
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"alias_admitted": "acme-repo"}},
            module="core",
            rule_ids=["CR-CLI-003"],
        )
    )

    # --- A-S05: session_import_policy target_vendor_unapproved? ---
    cases.append(
        case_fn(
            "sec-d10-w5b-import-policy-approved-gateway-admit",
            "policy_eval",
            "Draft.10 W5B (A-S05): session_import_policy admits network_sensitive_egress over gateway when target_vendor_unapproved is false",
            {
                "op": "session_import_policy",
                "network_sensitive_egress": True,
                "target_route": "gateway",
                "target_vendor_unapproved": False,
            },
            {"verdict": "admit", "refusal_code": None},
            module="session-import-v1",
            rule_ids=["PR-SIMP-001"],
        )
    )
    cases.append(
        case_fn(
            "sec-d10-w5b-import-policy-unapproved-vendor-gateway-refused",
            "policy_eval",
            "Draft.10 W5B (A-S05): session_import_policy refuses network_sensitive_egress over gateway when target_vendor_unapproved is true with SESSION_IMPORT_EGRESS_DENIED",
            {
                "op": "session_import_policy",
                "network_sensitive_egress": True,
                "target_route": "gateway",
                "target_vendor_unapproved": True,
            },
            {"verdict": "refuse", "refusal_code": "SESSION_IMPORT_EGRESS_DENIED"},
            module="session-import-v1",
            rule_ids=["PR-SIMP-001"],
            positive_control_id="sec-d10-w5b-import-policy-approved-gateway-admit",
        )
    )
    cases.append(
        case_fn(
            "sec-d10-w5b-import-policy-target-vendor-unapproved-nonbool-refused",
            "policy_eval",
            "Draft.10 W5B (A-S05): session_import_policy rejects non-boolean target_vendor_unapproved string with WIRE_MEMBER",
            {
                "op": "session_import_policy",
                "network_sensitive_egress": True,
                "target_route": "gateway",
                "target_vendor_unapproved": "true",
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            module="session-import-v1",
            rule_ids=["PR-SIMP-001"],
            positive_control_id="sec-d10-w5b-import-policy-approved-gateway-admit",
        )
    )

    # --- A-W02: claims_check derive_key optional key? ---
    cases.append(
        case_fn(
            "sec-d10-w5b-claims-derive-key-matching-key-admit",
            "cli_contract_gate",
            "Draft.10 W5B (A-W02): claims_check derive_key with matching workspace_file_id and explicit key admits with canonical key",
            {
                "op": "claims_check",
                "action": "derive_key",
                "key_kind": "file_id",
                "workspace_file_id": kfid_linux,
                "key": "file_id:linux:10:20",
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"key_kind": "file_id", "key": "file_id:linux:10:20"}},
            module="core",
            rule_ids=["CR-LOCK-012"],
        )
    )
    cases.append(
        case_fn(
            "sec-d10-w5b-claims-derive-key-standalone-key-admit",
            "cli_contract_gate",
            "Draft.10 W5B (A-W02): claims_check derive_key validates standalone canonical file_id key without raw workspace_file_id",
            {
                "op": "claims_check",
                "action": "derive_key",
                "key_kind": "file_id",
                "key": "file_id:linux:10:20",
            },
            {"verdict": "admit", "refusal_code": None, "outputs": {"key_kind": "file_id", "key": "file_id:linux:10:20"}},
            module="core",
            rule_ids=["CR-LOCK-012"],
        )
    )
    cases.append(
        case_fn(
            "sec-d10-w5b-claims-derive-key-mismatched-key-refused",
            "cli_contract_gate",
            "Draft.10 W5B (A-W02): claims_check derive_key refuses explicit key mismatching workspace_file_id with WIRE_MEMBER",
            {
                "op": "claims_check",
                "action": "derive_key",
                "key_kind": "file_id",
                "workspace_file_id": kfid_linux,
                "key": "file_id:linux:10:21",
            },
            {"verdict": "refuse", "refusal_code": "WIRE_MEMBER"},
            module="core",
            rule_ids=["CR-LOCK-012"],
            positive_control_id="sec-d10-w5b-claims-derive-key-matching-key-admit",
        )
    )

    # --- A-W07: http_redirects remote-helper refusal alignment ---
    cases.append(
        case_fn(
            "sec-d10-w5b-http-redirect-initial-remote-helper-refused",
            "http_redirects",
            "Draft.10 W5B (A-W07): http_redirects refuses Git remote-helper syntax https::https://... on initial_url with TRANSPORT_ENDPOINT_DENIED",
            {
                "initial_url": "https::https://example.com/tool.tgz",
                "initial_resolved_ip": "93.184.216.34",
                "hops": [],
            },
            {"verdict": "refuse", "refusal_code": "TRANSPORT_ENDPOINT_DENIED"},
            module="core",
            rule_ids=["CR-MNFT-009"],
            positive_control_id="http-redirect-admit-exact-9-hops-boundary",
        )
    )
    cases.append(
        case_fn(
            "sec-d10-w5b-http-redirect-hop-remote-helper-refused",
            "http_redirects",
            "Draft.10 W5B (A-W07): http_redirects refuses Git remote-helper syntax https::https://... on redirect hop location with TRANSPORT_ENDPOINT_DENIED",
            {
                "initial_url": "https://example.com/a",
                "initial_resolved_ip": "93.184.216.34",
                "hops": [
                    {
                        "status": 302,
                        "location": "https::https://cdn.example.com/b",
                        "resolved_ip": "93.184.216.34",
                    }
                ],
            },
            {"verdict": "refuse", "refusal_code": "TRANSPORT_ENDPOINT_DENIED"},
            module="core",
            rule_ids=["CR-MNFT-009"],
            positive_control_id="http-redirect-admit-exact-9-hops-boundary",
        )
    )

    return cases
