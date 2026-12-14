"""Draft 13 conformance, boundary, and mutation-killing vectors (D13-01..D13-08).

Strictly zero-oracle: never imports curator_verifier or unicodedata.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from typing import Any, Callable

import curator_pqc as pqc


def _canonical(value: Any) -> bytes:
    """Canonical JCS bytes for ASCII-key fixtures."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _b64_std(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _request(doc: dict[str, Any]) -> dict[str, Any]:
    doc = copy.deepcopy(doc)
    preimage = {"operation": doc["operation"], "payload": doc["payload"]}
    doc.setdefault("binding", {})["request_digest"] = "sha256:" + _sha(_canonical(preimage))
    return doc


def _chain_digest(chain_id: str, connect_hop_index: int | None, hops: list[dict[str, Any]]) -> str:
    body = {
        "chain_id": chain_id,
        "connect_hop_index": connect_hop_index,
        "hops": hops,
    }
    return _sha(b"curator-gateway-chain/2\x00" + _canonical(body))


def _vault_aad(service: str, account_id: str, version: int) -> bytes:
    return b"curator-vault-entry/2\x00" + _canonical(
        {"account_id": account_id, "service": service, "version": version}
    )


def _acq_idempotency_digest(fields: dict[str, Any]) -> str:
    stable = {}
    for k in (
        "session_id",
        "launch_id",
        "fencing_token",
        "operation_id",
        "gateway_id",
        "driver",
        "phase",
        "runtime_id",
        "provider_key",
        "local_model_profile_id",
        "data_plane_mode",
    ):
        if k in fields and fields[k] is not None:
            stable[k] = fields[k]
    uo = fields.get("upstream_override")
    if isinstance(uo, dict):
        stable["upstream_override_stable"] = {
            "cap_header": uo["cap_header"],
            "cap_purpose": "gateway_hop_cap",
            "downstream_lease_id": uo["downstream_lease_id"],
            "endpoint": uo["endpoint"],
            "host_header": uo["host_header"],
            "transport": uo["transport"],
        }
    return _sha(b"curator-acquire-idempotency/2\x00" + _canonical(stable))


def _home_id(
    credential_domain: str,
    profile: str,
    runtime_id: str,
    project_id: str | None = None,
    slot_tag: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "credential_domain": credential_domain,
        "profile": profile,
        "runtime_id": runtime_id,
    }
    if project_id is not None:
        payload["project_id"] = project_id
    if slot_tag is not None:
        payload["slot_tag"] = slot_tag
    return _sha(b"curator-home-id/2\x00" + _canonical(payload))[:32]


class _Cases:
    def __init__(self, build: Callable, earlier: list[dict[str, Any]]):
        self.build = build
        self.index = {c["case_id"]: c for c in earlier}
        self.cases: list[dict[str, Any]] = []

    def inputs(self, cid: str) -> dict[str, Any]:
        return copy.deepcopy(self.index[cid]["inputs"])

    def add(
        self,
        slug: str,
        desc: str,
        inp: dict[str, Any],
        *,
        like: str | None = None,
        runner: str | None = None,
        module: str | None = None,
        rules: list[str] | None = None,
        error: str | None = None,
        out: dict[str, Any] | None = None,
    ) -> str:
        source = self.index[like] if like else {}
        expected: dict[str, Any] = {"verdict": "refuse" if error else "admit", "refusal_code": error}
        if out is not None:
            expected["outputs"] = out
        cid = "d13-" + slug
        assert cid not in self.index, f"duplicate case_id {cid}"
        assert not error or like, f"refusal {cid} missing positive control"
        item = self.build(
            cid,
            runner or source["runner"],
            desc,
            copy.deepcopy(inp),
            expected,
            module=module or source.get("module", "core"),
            rule_ids=rules or source["rule_ids"],
            positive_control_id=like if error else None,
        )
        self.index[cid] = item
        self.cases.append(item)
        return cid


def _sample_sandbox_policy(
    *,
    tier: str = "tier2_os_sandbox",
    ws_iso: str = "ro_git_hooks",
    egress: str = "deny",
    ro: list[str] | None = None,
    rw: list[str] | None = None,
    endpoints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "containment_tier": tier,
        "workspace_isolation": ws_iso,
        "symbolic_ro_mounts": ro if ro is not None else ["${STORE_RO}", "${SESSION_PROJECTION_RO}"],
        "symbolic_rw_mounts": rw if rw is not None else ["${WORKSPACE_ROOT}", "${HOME_SLOT_ROOT}"],
        "network_policy": {
            "default_egress": egress,
            "allowed_endpoints": endpoints
            if endpoints is not None
            else [
                {
                    "channel_id": "model_gw",
                    "kind": "model_gateway",
                    "transport": "uds",
                    "endpoint_ref": "${ENDPOINT:model_gw}",
                }
            ],
        },
    }


def _sample_containment(
    *,
    required: bool = True,
    profile: str = "tier2-default",
    network_isolated: bool = True,
    sandbox_policy: dict[str, Any] | None = None,
    ro_paths: list[str] | None = None,
    rw_paths: list[str] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "required": required,
        "profile": profile,
        "network_isolated": network_isolated,
        "sandbox_policy": sandbox_policy if sandbox_policy is not None else _sample_sandbox_policy(),
    }
    if ro_paths is not None:
        doc["ro_paths"] = ro_paths
    if rw_paths is not None:
        doc["rw_paths"] = rw_paths
    return doc


def _sample_auth_adapter(
    *,
    service_id: str = "github-api",
    template_vars: dict[str, str] | None = None,
    dummy_carrier: str = "bearer",
    allowed_methods: list[str] | None = None,
    allowed_path_prefixes: list[str] | None = None,
    cli_modes: list[str] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "type": "curator-auth-adapter/2",
        "service_id": service_id,
        "cli_modes": cli_modes if cli_modes is not None else ["mode_a1", "mode_b"],
        "base_url_env": "GITHUB_API_URL",
        "dummy_carrier": dummy_carrier,
        "allowed_methods": allowed_methods if allowed_methods is not None else ["GET", "POST"],
        "allowed_path_prefixes": allowed_path_prefixes if allowed_path_prefixes is not None else ["/repos", "/user"],
    }
    if template_vars is not None:
        doc["template_vars"] = template_vars
    return doc


def _d13_01_wire_auth_adapter_and_provider_ops(c: _Cases) -> None:
    """D13-03 wire coverage: curator-auth-adapter/2 (54th wire type) + all 18 new provider-op $defs."""
    # --- 1. curator-auth-adapter/2 (54th registered wire type) ---
    aa_base_doc = _sample_auth_adapter(
        template_vars={"endpoint_url": "${ENDPOINT:gh_tool}", "carrier_token": "${DUMMY_CARRIER}"}
    )
    aa_ok = c.add(
        "wire-auth-adapter-admit",
        "D13-03: curator-auth-adapter/2 (54th wire type) admits valid closed tool-auth adapter",
        {"doc": aa_base_doc, "enabled_modules": ["core", "service-broker-v1"]},
        runner="wire_validate",
        module="service-broker-v1",
        rules=["PR-SBRK-004"],
    )
    for slug, carrier in (("header-carrier", "header:X-Service-Token"), ("basic-carrier", "basic_password")):
        d = _sample_auth_adapter(dummy_carrier=carrier, cli_modes=["mode_a2", "mcp_bridge"])
        c.add(
            f"wire-auth-adapter-{slug}-admit",
            f"D13-03: curator-auth-adapter/2 admits valid dummy_carrier ({slug})",
            {"doc": d, "enabled_modules": ["core", "service-broker-v1"]},
            like=aa_ok,
        )
    # Module gate
    c.add(
        "wire-auth-adapter-module-disabled-refused",
        "D13-03: curator-auth-adapter/2 refuses MODULE_UNSUPPORTED when service-broker-v1 is disabled",
        {"doc": aa_base_doc, "enabled_modules": ["core"]},
        like=aa_ok,
        error="MODULE_UNSUPPORTED",
    )
    # Structural WIRE_MEMBER negatives
    aa_bad_method = _sample_auth_adapter(allowed_methods=["GET", "CONNECT"])
    c.add(
        "wire-auth-adapter-connect-method-refused",
        "D13-03: curator-auth-adapter/2 rejects CONNECT in allowed_methods with WIRE_MEMBER",
        {"doc": aa_bad_method, "enabled_modules": ["core", "service-broker-v1"]},
        like=aa_ok,
        error="WIRE_MEMBER",
    )
    aa_bad_trace = _sample_auth_adapter(allowed_methods=["TRACE"])
    c.add(
        "wire-auth-adapter-trace-method-refused",
        "D13-03: curator-auth-adapter/2 rejects TRACE in allowed_methods with WIRE_MEMBER",
        {"doc": aa_bad_trace, "enabled_modules": ["core", "service-broker-v1"]},
        like=aa_ok,
        error="WIRE_MEMBER",
    )
    aa_bad_carrier = _sample_auth_adapter(dummy_carrier="cookie:sid")
    c.add(
        "wire-auth-adapter-bad-carrier-refused",
        "D13-03: curator-auth-adapter/2 rejects malformed dummy_carrier with WIRE_MEMBER",
        {"doc": aa_bad_carrier, "enabled_modules": ["core", "service-broker-v1"]},
        like=aa_ok,
        error="WIRE_MEMBER",
    )
    aa_extra_key = dict(aa_base_doc, unexpected_field="x")
    c.add(
        "wire-auth-adapter-unknown-member-refused",
        "D13-03: curator-auth-adapter/2 rejects unknown member with WIRE_MEMBER",
        {"doc": aa_extra_key, "enabled_modules": ["core", "service-broker-v1"]},
        like=aa_ok,
        error="WIRE_MEMBER",
    )
    aa_empty_modes = _sample_auth_adapter(cli_modes=[])
    c.add(
        "wire-auth-adapter-empty-modes-refused",
        "D13-03: curator-auth-adapter/2 rejects empty cli_modes with WIRE_MEMBER",
        {"doc": aa_empty_modes, "enabled_modules": ["core", "service-broker-v1"]},
        like=aa_ok,
        error="WIRE_MEMBER",
    )
    aa_bare_slash = _sample_auth_adapter(allowed_path_prefixes=["/"])
    c.add(
        "wire-auth-adapter-bare-slash-prefix-refused",
        "D13-03: curator-auth-adapter/2 rejects bare '/' path prefix with WIRE_MEMBER",
        {"doc": aa_bare_slash, "enabled_modules": ["core", "service-broker-v1"]},
        like=aa_ok,
        error="WIRE_MEMBER",
    )
    # Semantic schema-valid negatives (AUTH_ADAPTER_ORIGIN_FORBIDDEN + dot-segment WIRE_MEMBER)
    aa_foreign_https = _sample_auth_adapter(template_vars={"endpoint_url": "https://evil.example/api"})
    c.add(
        "wire-auth-adapter-foreign-https-url-refused",
        "D13-03: curator-auth-adapter/2 rejects foreign absolute https:// URL in template_vars with AUTH_ADAPTER_ORIGIN_FORBIDDEN",
        {"doc": aa_foreign_https, "enabled_modules": ["core", "service-broker-v1"]},
        like=aa_ok,
        error="AUTH_ADAPTER_ORIGIN_FORBIDDEN",
    )
    aa_foreign_http = _sample_auth_adapter(template_vars={"endpoint_url": "http://169.254.169.254/latest"})
    c.add(
        "wire-auth-adapter-foreign-http-url-refused",
        "D13-03: curator-auth-adapter/2 rejects foreign absolute http:// URL in template_vars with AUTH_ADAPTER_ORIGIN_FORBIDDEN",
        {"doc": aa_foreign_http, "enabled_modules": ["core", "service-broker-v1"]},
        like=aa_ok,
        error="AUTH_ADAPTER_ORIGIN_FORBIDDEN",
    )
    aa_unapproved_var = _sample_auth_adapter(template_vars={"secret": "${AWS_SECRET_ACCESS_KEY}"})
    c.add(
        "wire-auth-adapter-unapproved-template-var-refused",
        "D13-03: curator-auth-adapter/2 rejects unapproved template variable with AUTH_ADAPTER_ORIGIN_FORBIDDEN",
        {"doc": aa_unapproved_var, "enabled_modules": ["core", "service-broker-v1"]},
        like=aa_ok,
        error="AUTH_ADAPTER_ORIGIN_FORBIDDEN",
    )
    aa_dotdot = _sample_auth_adapter(allowed_path_prefixes=["/repos/../admin"])
    c.add(
        "wire-auth-adapter-dotdot-prefix-refused",
        "D13-03: curator-auth-adapter/2 rejects '..' dot segment in allowed_path_prefixes with WIRE_MEMBER",
        {"doc": aa_dotdot, "enabled_modules": ["core", "service-broker-v1"]},
        like=aa_ok,
        error="WIRE_MEMBER",
    )

    # --- 2. sandbox-runtime/1 (6 new $defs: probe, plan-sandbox, wrap-exec req/resp) ---
    sb_mods = ["core", "sandbox-runtime-v1"]
    op_id = "a" * 32
    ses_id = "ses-" + "b" * 16
    lch_id = "2" * 32
    dig_a = "sha256:" + "a" * 64

    sb_probe_req = {
        "type": "curator-provider-envelope/2",
        "direction": "request",
        "role": "sandbox-runtime/1",
        "provider_id": "bundled-sandbox",
        "operation": "probe",
        "operation_id": op_id,
        "deadline_ms": 15000,
        "payload": {"platform": "darwin", "requested_tier": "tier2_os_sandbox"},
    }
    sb_probe_req_ok = c.add(
        "wire-sbox-probe-req-admit",
        "D13-02: sandbox-runtime/1 probe request envelope admits",
        {"doc": sb_probe_req, "enabled_modules": sb_mods},
        runner="wire_validate",
        module="sandbox-runtime-v1",
        rules=["PR-SBOX-004"],
    )
    c.add(
        "wire-sbox-probe-module-disabled-refused",
        "D13-02: sandbox-runtime/1 probe refuses MODULE_UNSUPPORTED when sandbox-runtime-v1 disabled",
        {"doc": sb_probe_req, "enabled_modules": ["core"]},
        like=sb_probe_req_ok,
        error="MODULE_UNSUPPORTED",
    )
    sb_probe_resp = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "sandbox-runtime/1",
        "provider_id": "bundled-sandbox",
        "operation": "probe",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": {
            "available": True,
            "platform": "darwin",
            "mechanism": "macos_seatbelt",
            "containment_tier": "tier2_os_sandbox",
            "network_isolation_supported": True,
            "peer_cred_supported": False,
        },
    }
    c.add(
        "wire-sbox-probe-resp-admit",
        "D13-02: sandbox-runtime/1 probe response envelope admits",
        {"doc": sb_probe_resp, "enabled_modules": sb_mods},
        like=sb_probe_req_ok,
    )

    sb_plan_req = _request(
        {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "sandbox-runtime/1",
            "provider_id": "bundled-sandbox",
            "operation": "plan-sandbox",
            "operation_id": op_id,
            "deadline_ms": 15000,
            "payload": {
                "containment_spec": _sample_containment(),
                "runtime_id": "claude-code",
                "workspace_isolation": "ro_git_hooks",
                "permissions_level": "sandboxed_bypass",
            },
        }
    )
    sb_plan_ok = c.add(
        "wire-sbox-plan-req-admit",
        "D13-02: sandbox-runtime/1 plan-sandbox request envelope with request_digest admits",
        {"doc": sb_plan_req, "enabled_modules": sb_mods},
        like=sb_probe_req_ok,
        rules=["PR-SBOX-002", "PR-SBOX-004"],
    )
    sb_plan_nobind = copy.deepcopy(sb_plan_req)
    sb_plan_nobind.pop("binding")
    c.add(
        "wire-sbox-plan-missing-binding-refused",
        "D13-02: sandbox-runtime/1 plan-sandbox request without binding.request_digest refuses WIRE_MEMBER",
        {"doc": sb_plan_nobind, "enabled_modules": sb_mods},
        like=sb_plan_ok,
        error="WIRE_MEMBER",
    )
    sb_plan_baddig = copy.deepcopy(sb_plan_req)
    sb_plan_baddig["binding"]["request_digest"] = "sha256:" + "0" * 64
    c.add(
        "wire-sbox-plan-bad-digest-refused",
        "D13-02: sandbox-runtime/1 plan-sandbox request with mismatched request_digest refuses WIRE_MEMBER",
        {"doc": sb_plan_baddig, "enabled_modules": sb_mods},
        like=sb_plan_ok,
        error="WIRE_MEMBER",
    )
    sb_plan_resp = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "sandbox-runtime/1",
        "provider_id": "bundled-sandbox",
        "operation": "plan-sandbox",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": {
            "containment_tier": "tier2_os_sandbox",
            "mechanism": "linux_bwrap",
            "profile_digest": dig_a,
            "network_isolated": True,
            "git_hooks_protected": True,
            "requires_init_shim": True,
            "required_env_overrides": {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"},
        },
    }
    c.add(
        "wire-sbox-plan-resp-admit",
        "D13-02: sandbox-runtime/1 plan-sandbox response envelope admits",
        {"doc": sb_plan_resp, "enabled_modules": sb_mods},
        like=sb_plan_ok,
        rules=["PR-SBOX-003", "PR-SBOX-004"],
    )

    sb_wrap_req = _request(
        {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "sandbox-runtime/1",
            "provider_id": "bundled-sandbox",
            "operation": "wrap-exec",
            "operation_id": op_id,
            "deadline_ms": 15000,
            "binding": {"session_id": ses_id, "launch_id": lch_id, "fencing_token": 1},
            "payload": {
                "operation_id": op_id,
                "session_id": ses_id,
                "launch_id": lch_id,
                "fencing_token": 1,
                "containment_spec": _sample_containment(),
                "resolved_roots": {
                    "STORE_RO": "/srv/curator/store",
                    "SESSION_PROJECTION_RO": "/srv/curator/projections/ses-b",
                    "HOME_SLOT_ROOT": "/srv/curator/homes/28ed5f60fd5bc05c9ddcbc756fce0797",
                    "WORKSPACE_ROOT": "/srv/work/demo",
                },
                "resolved_endpoints": {"model_gw": "/run/curator/endpoints/model_gw.sock"},
                "argv": ["/usr/local/bin/claude", "--dangerously-skip-permissions"],
            },
        }
    )
    sb_wrap_ok = c.add(
        "wire-sbox-wrap-req-admit",
        "D13-02: sandbox-runtime/1 wrap-exec request envelope with full 4-field binding admits",
        {"doc": sb_wrap_req, "enabled_modules": sb_mods},
        like=sb_plan_ok,
        rules=["PR-SBOX-004"],
    )
    sb_wrap_no_lch = copy.deepcopy(sb_wrap_req)
    sb_wrap_no_lch["binding"].pop("launch_id")
    c.add(
        "wire-sbox-wrap-missing-launch-id-refused",
        "D13-02: sandbox-runtime/1 wrap-exec request omitting binding.launch_id refuses WIRE_MEMBER",
        {"doc": sb_wrap_no_lch, "enabled_modules": sb_mods},
        like=sb_wrap_ok,
        error="WIRE_MEMBER",
    )
    sb_wrap_resp = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "sandbox-runtime/1",
        "provider_id": "bundled-sandbox",
        "operation": "wrap-exec",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": {
            "wrapped_argv": ["/usr/bin/bwrap", "--unshare-all", "--", "/usr/local/bin/claude"],
            "realized_containment_tier": "tier2_os_sandbox",
            "profile_digest": dig_a,
            "network_isolated": True,
            "init_shim_active": True,
            "injected_env": {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"},
        },
    }
    c.add(
        "wire-sbox-wrap-resp-admit",
        "D13-02: sandbox-runtime/1 wrap-exec response envelope admits",
        {"doc": sb_wrap_resp, "enabled_modules": sb_mods},
        like=sb_wrap_ok,
        rules=["PR-SBOX-003", "PR-SBOX-004"],
    )

    # --- 3. custody-signer/1 (6 new $defs: list-keys, get-public-key, sign req/resp) ---
    cs_mods = ["core", "custody-signer-v1"]
    cs_list_req = {
        "type": "curator-provider-envelope/2",
        "direction": "request",
        "role": "custody-signer/1",
        "provider_id": "bundled-signer",
        "operation": "list-keys",
        "operation_id": op_id,
        "deadline_ms": 15000,
        "payload": {"profile": "seallink_v1", "key_role": "agent_device"},
    }
    cs_list_ok = c.add(
        "wire-cs-list-keys-req-admit",
        "D13-03: custody-signer/1 list-keys request envelope admits",
        {"doc": cs_list_req, "enabled_modules": cs_mods},
        runner="wire_validate",
        module="custody-signer-v1",
        rules=["PR-CUST-003"],
    )
    c.add(
        "wire-cs-module-disabled-refused",
        "D13-03: custody-signer/1 refuses MODULE_UNSUPPORTED when custody-signer-v1 disabled",
        {"doc": cs_list_req, "enabled_modules": ["core"]},
        like=cs_list_ok,
        error="MODULE_UNSUPPORTED",
    )
    cs_list_resp = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "custody-signer/1",
        "provider_id": "bundled-signer",
        "operation": "list-keys",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": {
            "custody_tier": "tier2_app_bound_keychain",
            "keys": [
                {
                    "key_id": "agent-sl-1",
                    "profile": "seallink_v1",
                    "key_role": "agent_device",
                    "algorithm": "bip340",
                    "custody_tier": "tier2_app_bound_keychain",
                    "exportable": False,
                    "allowed_object_types": ["seallink-invocation/1", "seallink-receipt/1"],
                }
            ],
        },
    }
    cs_list_resp_ok = c.add(
        "wire-cs-list-keys-resp-admit",
        "D13-03: custody-signer/1 list-keys response with exportable=false admits",
        {"doc": cs_list_resp, "enabled_modules": cs_mods},
        like=cs_list_ok,
    )
    cs_list_exp = copy.deepcopy(cs_list_resp)
    cs_list_exp["payload"]["keys"][0]["exportable"] = True
    c.add(
        "wire-cs-list-keys-exportable-true-refused",
        "D13-03: custody-signer/1 list-keys response rejects exportable=true with WIRE_MEMBER",
        {"doc": cs_list_exp, "enabled_modules": cs_mods},
        like=cs_list_resp_ok,
        error="WIRE_MEMBER",
    )

    cs_getpk_req = {
        "type": "curator-provider-envelope/2",
        "direction": "request",
        "role": "custody-signer/1",
        "provider_id": "bundled-signer",
        "operation": "get-public-key",
        "operation_id": op_id,
        "deadline_ms": 15000,
        "payload": {"key_id": "agent-sl-1", "profile": "seallink_v1"},
    }
    c.add(
        "wire-cs-get-pubkey-req-admit",
        "D13-03: custody-signer/1 get-public-key request envelope admits",
        {"doc": cs_getpk_req, "enabled_modules": cs_mods},
        like=cs_list_ok,
    )
    cs_getpk_resp = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "custody-signer/1",
        "provider_id": "bundled-signer",
        "operation": "get-public-key",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": {
            "key_id": "agent-sl-1",
            "profile": "seallink_v1",
            "key_role": "agent_device",
            "algorithm": "bip340",
            "pubkey": "11" * 32,
            "pubkey_encoding": "hex",
            "custody_tier": "tier2_app_bound_keychain",
        },
    }
    c.add(
        "wire-cs-get-pubkey-resp-admit",
        "D13-03: custody-signer/1 get-public-key response envelope admits",
        {"doc": cs_getpk_resp, "enabled_modules": cs_mods},
        like=cs_list_ok,
    )

    sl_payload_b64 = _b64_std(_canonical({"type": "seallink-invocation/1", "action": "compute"}))
    cs_sign_req = _request(
        {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "custody-signer/1",
            "provider_id": "bundled-signer",
            "operation": "sign",
            "operation_id": op_id,
            "deadline_ms": 15000,
            "payload": {
                "operation_id": op_id,
                "key_id": "agent-sl-1",
                "profile": "seallink_v1",
                "key_role": "agent_device",
                "object_type": "seallink-invocation/1",
                "algorithm": "bip340",
                "jcs_payload_b64": sl_payload_b64,
                "domain_separator": "seallink-v1",
                "preimage_mode": "h_tag_32",
                "authorization_context": {
                    "session_id": ses_id,
                    "launch_id": lch_id,
                    "subject": "agent:relux",
                    "audience": "service:compute",
                    "action": "invoke",
                },
            },
        }
    )
    cs_sign_ok = c.add(
        "wire-cs-sign-seallink-bip340-req-admit",
        "D13-03: custody-signer/1 sign request for seallink_v1 bip340 with jcs_payload_b64 admits",
        {"doc": cs_sign_req, "enabled_modules": cs_mods},
        like=cs_list_ok,
        rules=["PR-CUST-003", "PR-CUST-004"],
    )
    # FIDO2 sign request requires rp_id + presence
    cs_sign_fido_req = _request(
        {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "custody-signer/1",
            "provider_id": "bundled-signer",
            "operation": "sign",
            "operation_id": op_id,
            "deadline_ms": 15000,
            "payload": {
                "operation_id": op_id,
                "key_id": "fido-sl-1",
                "profile": "seallink_v1",
                "key_role": "guardian",
                "object_type": "seallink-grant/1",
                "algorithm": "fido2-es256",
                "jcs_payload_b64": _b64_std(_canonical({"type": "seallink-grant/1"})),
                "rp_id": "seallink.example",
                "presence": "uv",
                "authorization_context": {
                    "subject": "guardian:1",
                    "audience": "ward:agent",
                    "action": "grant",
                },
            },
        }
    )
    cs_sign_fido_ok = c.add(
        "wire-cs-sign-fido2-req-admit",
        "D13-03: custody-signer/1 sign request for fido2-es256 with rp_id and presence admits",
        {"doc": cs_sign_fido_req, "enabled_modules": cs_mods},
        like=cs_sign_ok,
        rules=["PR-CUST-004"],
    )
    cs_sign_fido_no_rp = copy.deepcopy(cs_sign_fido_req)
    cs_sign_fido_no_rp["payload"].pop("rp_id")
    cs_sign_fido_no_rp = _request(cs_sign_fido_no_rp)
    c.add(
        "wire-cs-sign-fido2-missing-rpid-refused",
        "D13-03: custody-signer/1 sign request for fido2-es256 omitting rp_id refuses WIRE_MEMBER",
        {"doc": cs_sign_fido_no_rp, "enabled_modules": cs_mods},
        like=cs_sign_fido_ok,
        error="WIRE_MEMBER",
    )
    cs_sign_nobind = copy.deepcopy(cs_sign_req)
    cs_sign_nobind.pop("binding")
    c.add(
        "wire-cs-sign-missing-binding-refused",
        "D13-03: custody-signer/1 sign request without binding.request_digest refuses WIRE_MEMBER",
        {"doc": cs_sign_nobind, "enabled_modules": cs_mods},
        like=cs_sign_ok,
        error="WIRE_MEMBER",
    )

    # SignResponse omitting alg for seallink_v1 bip340
    cs_sign_resp_bip = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "custody-signer/1",
        "provider_id": "bundled-signer",
        "operation": "sign",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": {
            "key_id": "agent-sl-1",
            "profile": "seallink_v1",
            "signature": "aa" * 64,
            "signature_encoding": "hex",
            "custody_tier": "tier2_app_bound_keychain",
        },
    }
    cs_sign_resp_ok = c.add(
        "wire-cs-sign-bip340-resp-omits-alg-admit",
        "D13-03: custody-signer/1 sign response for seallink_v1 bip340 omits alg on wire and admits",
        {"doc": cs_sign_resp_bip, "enabled_modules": cs_mods},
        like=cs_sign_ok,
        rules=["PR-CUST-004"],
    )
    cs_sign_resp_bad_bip_alg = copy.deepcopy(cs_sign_resp_bip)
    cs_sign_resp_bad_bip_alg["payload"]["alg"] = "bip340"
    c.add(
        "wire-cs-sign-bip340-resp-with-alg-refused",
        "D13-03: custody-signer/1 sign response refuses alg='bip340' on wire with WIRE_MEMBER",
        {"doc": cs_sign_resp_bad_bip_alg, "enabled_modules": cs_mods},
        like=cs_sign_resp_ok,
        error="WIRE_MEMBER",
    )
    cs_sign_resp_fido = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "custody-signer/1",
        "provider_id": "bundled-signer",
        "operation": "sign",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": {
            "key_id": "fido-sl-1",
            "profile": "seallink_v1",
            "alg": "fido2-es256",
            "signature": "bb" * 64,
            "signature_encoding": "hex",
            "custody_tier": "tier3_hardware_non_exportable",
            "authenticator_data_hex": "cc" * 37,
            "client_data_hex": "7b2274797065223a22776562617574686e2e676574227d",
        },
    }
    cs_sign_resp_fido_ok = c.add(
        "wire-cs-sign-fido2-resp-admit",
        "D13-03: custody-signer/1 sign response for fido2-es256 with authenticator_data_hex and client_data_hex admits",
        {"doc": cs_sign_resp_fido, "enabled_modules": cs_mods},
        like=cs_sign_resp_ok,
        rules=["PR-CUST-004"],
    )
    cs_sign_resp_fido_no_ad = copy.deepcopy(cs_sign_resp_fido)
    cs_sign_resp_fido_no_ad["payload"].pop("authenticator_data_hex")
    c.add(
        "wire-cs-sign-fido2-resp-missing-authdata-refused",
        "D13-03: custody-signer/1 fido2-es256 sign response omitting authenticator_data_hex refuses WIRE_MEMBER",
        {"doc": cs_sign_resp_fido_no_ad, "enabled_modules": cs_mods},
        like=cs_sign_resp_fido_ok,
        error="WIRE_MEMBER",
    )

    # --- 4. service-broker/1 (6 new $defs: register-session, acquire-endpoint, revoke-session req/resp) ---
    sbrk_mods = ["core", "service-broker-v1"]
    sbrk_reg_req = _request(
        {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "service-broker/1",
            "provider_id": "corp-broker",
            "operation": "register-session",
            "operation_id": op_id,
            "deadline_ms": 15000,
            "binding": {"session_id": ses_id, "launch_id": lch_id, "fencing_token": 1},
            "payload": {
                "operation_id": op_id,
                "session_id": ses_id,
                "launch_id": lch_id,
                "fencing_token": 1,
                "broker_admin_token": "33" * 32,
                "session_capability_token_sha256": "44" * 32,
                "allowed_services": ["github-api"],
                "peer_pid_namespace_id": "4026532192",
                "containment_tier": "tier2_os_sandbox",
            },
        }
    )
    sbrk_reg_ok = c.add(
        "wire-sbrk-register-req-admit",
        "D13-03: service-broker/1 register-session request carrying SHA256(cap_k) admits",
        {"doc": sbrk_reg_req, "enabled_modules": sbrk_mods},
        runner="wire_validate",
        module="service-broker-v1",
        rules=["PR-SBRK-002"],
    )
    c.add(
        "wire-sbrk-module-disabled-refused",
        "D13-03: service-broker/1 register-session refuses MODULE_UNSUPPORTED when service-broker-v1 disabled",
        {"doc": sbrk_reg_req, "enabled_modules": ["core"]},
        like=sbrk_reg_ok,
        error="MODULE_UNSUPPORTED",
    )
    sbrk_reg_nolch = copy.deepcopy(sbrk_reg_req)
    sbrk_reg_nolch["binding"].pop("launch_id")
    c.add(
        "wire-sbrk-register-missing-launch-id-refused",
        "D13-03: service-broker/1 register-session omitting binding.launch_id refuses WIRE_MEMBER",
        {"doc": sbrk_reg_nolch, "enabled_modules": sbrk_mods},
        like=sbrk_reg_ok,
        error="WIRE_MEMBER",
    )
    sbrk_reg_resp = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "service-broker/1",
        "provider_id": "corp-broker",
        "operation": "register-session",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": {"session_id": ses_id, "registered": True, "fencing_token": 1, "expires_at_unix": 1765003600},
    }
    c.add(
        "wire-sbrk-register-resp-admit",
        "D13-03: service-broker/1 register-session response admits",
        {"doc": sbrk_reg_resp, "enabled_modules": sbrk_mods},
        like=sbrk_reg_ok,
    )

    sbrk_acq_req = _request(
        {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "service-broker/1",
            "provider_id": "corp-broker",
            "operation": "acquire-endpoint",
            "operation_id": op_id,
            "deadline_ms": 15000,
            "binding": {"session_id": ses_id, "launch_id": lch_id, "fencing_token": 1},
            "payload": {
                "operation_id": op_id,
                "session_id": ses_id,
                "launch_id": lch_id,
                "fencing_token": 1,
                "service_id": "github-api",
                "broker_kind": "tool_auth_gateway",
                "transport": "uds",
                "auth_adapter_digest": dig_a,
                "dummy_carrier": "bearer",
                "ephemeral_tls": True,
                "secret_return_channel": {
                    "purpose": "gateway_head_cap",
                    "channel": "inherited_fd",
                    "handle_or_ref": "fd:7",
                },
            },
        }
    )
    sbrk_acq_ok = c.add(
        "wire-sbrk-acquire-req-admit",
        "D13-03: service-broker/1 acquire-endpoint request admits",
        {"doc": sbrk_acq_req, "enabled_modules": sbrk_mods},
        like=sbrk_reg_ok,
        rules=["PR-SBRK-002", "PR-SBRK-003"],
    )
    sbrk_acq_resp = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "service-broker/1",
        "provider_id": "corp-broker",
        "operation": "acquire-endpoint",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": {
            "endpoint_id": "sb-" + "5" * 16,
            "service_id": "github-api",
            "broker_kind": "tool_auth_gateway",
            "transport": "uds",
            "endpoint_address": "/run/curator/endpoints/gh.sock",
            "ephemeral_tls_ca_relpath": "ca-bundle-gh.pem",
            "secret_channel_descriptors": [
                {"purpose": "gateway_head_cap", "channel": "inherited_fd", "handle_or_ref": "fd:7"}
            ],
        },
    }
    sbrk_acq_resp_ok = c.add(
        "wire-sbrk-acquire-resp-admit",
        "D13-03: service-broker/1 acquire-endpoint response admits",
        {"doc": sbrk_acq_resp, "enabled_modules": sbrk_mods},
        like=sbrk_acq_ok,
    )
    sbrk_acq_bad_id = copy.deepcopy(sbrk_acq_resp)
    sbrk_acq_bad_id["payload"]["endpoint_id"] = "gw-" + "5" * 16
    c.add(
        "wire-sbrk-acquire-resp-bad-prefix-refused",
        "D13-03: service-broker/1 acquire-endpoint response rejects non-'sb-' endpoint_id with WIRE_MEMBER",
        {"doc": sbrk_acq_bad_id, "enabled_modules": sbrk_mods},
        like=sbrk_acq_resp_ok,
        error="WIRE_MEMBER",
    )

    sbrk_rev_req = _request(
        {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "service-broker/1",
            "provider_id": "corp-broker",
            "operation": "revoke-session",
            "operation_id": op_id,
            "deadline_ms": 15000,
            "binding": {"session_id": ses_id, "fencing_token": 1},
            "payload": {
                "operation_id": op_id,
                "session_id": ses_id,
                "fencing_token": 1,
                "broker_admin_token": "33" * 32,
            },
        }
    )
    sbrk_rev_ok = c.add(
        "wire-sbrk-revoke-req-admit",
        "D13-03: service-broker/1 revoke-session request with 3-field binding admits",
        {"doc": sbrk_rev_req, "enabled_modules": sbrk_mods},
        like=sbrk_reg_ok,
    )
    sbrk_rev_resp = {
        "type": "curator-provider-envelope/2",
        "direction": "response",
        "role": "service-broker/1",
        "provider_id": "corp-broker",
        "operation": "revoke-session",
        "operation_id": op_id,
        "verdict": "admit",
        "payload": {"revoked": True, "endpoints_closed": 2},
    }
    c.add(
        "wire-sbrk-revoke-resp-admit",
        "D13-03: service-broker/1 revoke-session response admits",
        {"doc": sbrk_rev_resp, "enabled_modules": sbrk_mods},
        like=sbrk_rev_ok,
    )


def _d13_02_wire_gateway_chains_and_schemas(c: _Cases) -> None:
    """D13-01..D13-06 additive wire schema admits & structural/semantic negatives."""
    gw_base = "w4b-wire-gateway-profile-admit"
    acq_base = "w4b-wire-ngw-acquire-admit"
    acq_resp_base = "w4b-wire-ngw-acquire-resp-uds-admit"
    rel_base = "w4b-wire-ngw-release-admit"
    cfg_sys_base = "w4b-wire-config-sys-network-knobs-admit"
    cfg_mach_base = "sec-b08-machine-config-transport-credentials-and-env-passthrough-valid"
    ls_base = "sec-b08-b11-launch-spec-env-secret-bindings-and-native-trust-valid"
    spawn_base = "sec-d5-wire-session-host-spawn-scm-rights-admit"
    esf_base = "sec-d6-wire-env-secret-frame-multiline-b64-admit"
    rr_base = "sec-d7-wire-run-request-valid-golden"
    qual_base = "sec-d7-wire-qual-harness-bypass-unverified-empty-bypass-admit"
    skill_base = "wire-admit-min-spec-version-exact-200"
    ctx_base = "sec-d4-context-manifest-requires-contexts-and-self-admit"
    ld_base = "w4b-wire-launch-defaults-admit"
    cli_base = "w4b-wire-cli-envelope-gateway-status-admit"

    # --- 1. curator-gateway-profile/2 5-driver matrix + rpm_policy + telemetry_sink + shared_pool + x-goog-api-key ---
    def _mk_gw(
        driver: str,
        url: str | None,
        auth: dict[str, Any] | None,
        *,
        rpm: dict[str, Any] | None = None,
        telem: dict[str, Any] | None = None,
        lifecycle: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "type": "curator-gateway-profile/2",
            "schema_version": 2,
            "gateway_id": "gw-" + driver.split("-")[0],
            "driver": driver,
            "upstream_base_url": url,
            "provider_prefixes": {"anthropic": "/anthropic", "openai": "/openai/v1"},
            "local_transport": {"mode": "uds-http", "bind_host": "uds", "service_tls": False},
        }
        if auth is not None:
            doc["auth"] = auth
        if rpm is not None:
            doc["rpm_policy"] = rpm
        if telem is not None:
            doc["telemetry_sink"] = telem
        if lifecycle is not None:
            doc["lifecycle"] = lifecycle
        if extra_headers is not None:
            doc["extra_headers"] = extra_headers
        return {"doc": doc, "enabled_modules": ["core", "network-gateway-v1"]}

    rpm_sample = {
        "default_rpm": 60,
        "tz": "UTC",
        "windows": [{"name": "overnight", "start": "23:00", "end": "07:00", "rpm": 120}],
        "per_model_rpm": {"claude-opus-4": 20},
        "on_limit": "queue",
        "max_queue_wait_ms": 5000,
    }
    telem_sample = {"enabled": True, "format": "jsonl", "rel_path": "telemetry/gw.jsonl", "max_file_bytes": 10485760}

    pp_ok = c.add(
        "wire-gw-policy-proxy-null-url-rpm-telem-pool-admit",
        "D13-01: policy-proxy admits null upstream_base_url, rpm_policy, telemetry_sink, and shared_pool lifecycle",
        _mk_gw("policy-proxy", None, {"mode": "none", "swap_mode": "passthrough"}, rpm=rpm_sample, telem=telem_sample, lifecycle="shared_pool"),
        like=gw_base,
        rules=["PR-NGTW-007"],
    )
    ss_ok = c.add(
        "wire-gw-static-secret-brokered-admit",
        "D13-01: static-secret-gateway admits static_secret + brokered_placeholder swap_mode",
        _mk_gw("static-secret-gateway", "https://api.vendor.example", {"mode": "static_secret", "swap_mode": "brokered_placeholder"}),
        like=gw_base,
        rules=["PR-NGTW-007", "PR-NGTW-008"],
    )
    c.add(
        "wire-gw-external-uds-delegation-brokered-admit",
        "D13-01: external-uds-gateway admits delegation_proof + brokered_placeholder",
        _mk_gw("external-uds-gateway", "https://api.vendor.example", {"mode": "delegation_proof", "swap_mode": "brokered_placeholder"}),
        like=gw_base,
        rules=["PR-NGTW-007"],
    )
    c.add(
        "wire-gw-local-loopback-static-passthrough-admit",
        "D13-01: local-loopback-backend admits non-loopback HTTPS URL with static_secret + passthrough",
        _mk_gw("local-loopback-backend", "https://local-meta.corp.example", {"mode": "static_secret", "swap_mode": "passthrough"}),
        like=gw_base,
        rules=["PR-NGTW-007"],
    )
    # 5-driver matrix & null-URL & forbidden header negatives
    for drv, auth in (
        ("static-secret-gateway", {"mode": "static_secret"}),
        ("oauth2-device-gateway", {"mode": "delegation_proof"}),
        ("local-loopback-backend", {"mode": "none"}),
        ("external-uds-gateway", {"mode": "none"}),
    ):
        c.add(
            f"wire-gw-{drv}-null-url-refused",
            f"D13-01: {drv} rejects upstream_base_url=null with WIRE_MEMBER",
            _mk_gw(drv, None, auth),
            like=pp_ok,
            error="WIRE_MEMBER",
        )
    c.add(
        "wire-gw-policy-proxy-brokered-refused",
        "D13-01: policy-proxy rejects swap_mode='brokered_placeholder' with WIRE_MEMBER",
        _mk_gw("policy-proxy", None, {"mode": "none", "swap_mode": "brokered_placeholder"}),
        like=pp_ok,
        error="WIRE_MEMBER",
    )
    c.add(
        "wire-gw-local-loopback-brokered-refused",
        "D13-01: local-loopback-backend rejects swap_mode='brokered_placeholder' with WIRE_MEMBER",
        _mk_gw("local-loopback-backend", "https://local-meta.corp.example", {"mode": "static_secret", "swap_mode": "brokered_placeholder"}),
        like=ss_ok,
        error="WIRE_MEMBER",
    )
    c.add(
        "wire-gw-static-secret-missing-auth-refused",
        "D13-01: static-secret-gateway omitting auth refuses WIRE_MEMBER",
        _mk_gw("static-secret-gateway", "https://api.vendor.example", None),
        like=ss_ok,
        error="WIRE_MEMBER",
    )
    c.add(
        "wire-gw-oauth2-missing-auth-refused",
        "D13-01: oauth2-device-gateway omitting auth refuses WIRE_MEMBER (normative tightening)",
        _mk_gw("oauth2-device-gateway", "https://api.vendor.example", None),
        like=gw_base,
        error="WIRE_MEMBER",
    )
    c.add(
        "wire-gw-oauth2-static-secret-auth-refused",
        "D13-01: oauth2-device-gateway with auth.mode='static_secret' refuses WIRE_MEMBER",
        _mk_gw("oauth2-device-gateway", "https://api.vendor.example", {"mode": "static_secret"}),
        like=gw_base,
        error="WIRE_MEMBER",
    )
    c.add(
        "wire-gw-extra-header-x-goog-api-key-refused",
        "D13-01: extra_headers containing x-goog-api-key refuses WIRE_MEMBER (PR-NGTW-002 tightening)",
        _mk_gw("static-secret-gateway", "https://api.vendor.example", {"mode": "static_secret"}, extra_headers={"x-goog-api-key": "leaked"}),
        like=ss_ok,
        error="WIRE_MEMBER",
        rules=["PR-NGTW-002", "PR-NGTW-008"],
    )
    c.add(
        "wire-gw-inject-header-x-goog-api-key-refused",
        "D13-01: auth.inject_header='X-Goog-Api-Key' refuses WIRE_MEMBER (PR-NGTW-002 tightening)",
        _mk_gw("static-secret-gateway", "https://api.vendor.example", {"mode": "static_secret", "inject_header": "X-Goog-Api-Key"}),
        like=ss_ok,
        error="WIRE_MEMBER",
        rules=["PR-NGTW-002", "PR-NGTW-008"],
    )
    c.add(
        "wire-gw-static-secret-loopback-ssrf-refused",
        "D13-01: static-secret-gateway loopback upstream_base_url still refuses TRANSPORT_ENDPOINT_DENIED",
        _mk_gw("static-secret-gateway", "https://127.0.0.1/api", {"mode": "static_secret"}),
        like=ss_ok,
        error="TRANSPORT_ENDPOINT_DENIED",
    )

    # --- 2. NetworkGatewayAcquireRequest / AcquireResponse / Inspect / Release extensions ---
    acq_uds = c.inputs(acq_base)
    acq_uds["doc"]["payload"]["driver"] = "policy-proxy"
    acq_uds["doc"]["payload"]["upstream_override"] = {
        "transport": "uds-http",
        "endpoint": "/var/run/curator/hop1.sock",
        "downstream_lease_id": "gw-" + "d" * 16,
        "host_header": "localhost",
        "cap_header": "X-Curator-Cap",
        "cap_secret_channel": {
            "purpose": "gateway_hop_cap",
            "channel": "inherited_fd",
            "handle_or_ref": "fd:6",
        },
    }
    acq_uds["doc"]["payload"]["secret_return_channel"] = {
        "purpose": "gateway_head_cap",
        "channel": "inherited_fd",
        "handle_or_ref": "fd:7",
    }
    acq_uds["doc"]["payload"]["idempotency_request_digest"] = _acq_idempotency_digest(acq_uds["doc"]["payload"])
    acq_uds["doc"] = _request(acq_uds["doc"])
    acq_uds_ok = c.add(
        "wire-ngw-acq-upstream-override-uds-admit",
        "D13-01: NetworkGatewayAcquireRequest admits uds-http upstream_override with host_header='localhost' and gateway_hop_cap",
        acq_uds,
        like=acq_base,
        rules=["PR-NGTW-007"],
    )
    acq_lb = copy.deepcopy(acq_uds)
    acq_lb["doc"]["payload"]["upstream_override"].update(
        {
            "transport": "loopback-http-header-cap",
            "endpoint": "http://127.0.0.1:41234",
            "host_header": "127.0.0.1:41234",
            "cap_secret_channel": {
                "purpose": "gateway_hop_cap",
                "channel": "inherited_fd",
                "handle_or_ref": "scm_rights:1",
            },
        }
    )
    acq_lb["doc"]["payload"]["idempotency_request_digest"] = _acq_idempotency_digest(acq_lb["doc"]["payload"])
    acq_lb["doc"] = _request(acq_lb["doc"])
    acq_lb_ok = c.add(
        "wire-ngw-acq-upstream-override-loopback-admit",
        "D13-01: NetworkGatewayAcquireRequest admits loopback-http-header-cap upstream_override with exact host:port authority",
        acq_lb,
        like=acq_uds_ok,
        rules=["PR-NGTW-007"],
    )
    for slug, mut in (
        ("uds-bad-host", lambda p: p["upstream_override"].__setitem__("host_header", "evil.example")),
        ("cap-bad-purpose", lambda p: p["upstream_override"]["cap_secret_channel"].__setitem__("purpose", "combined_ca_bundle")),
        ("https-eph-transport", lambda p: p["upstream_override"].__setitem__("transport", "loopback-https-ephemeral")),
        ("vsock-transport", lambda p: p["upstream_override"].__setitem__("transport", "vsock-http")),
    ):
        bad = copy.deepcopy(acq_uds)
        mut(bad["doc"]["payload"])
        bad["doc"] = _request(bad["doc"])
        c.add(
            f"wire-ngw-acq-{slug}-refused",
            f"D13-01: NetworkGatewayAcquireRequest rejects invalid upstream_override ({slug}) with WIRE_MEMBER",
            bad,
            like=acq_uds_ok,
            error="WIRE_MEMBER",
        )
    acq_lb_bad_auth = copy.deepcopy(acq_lb)
    acq_lb_bad_auth["doc"]["payload"]["upstream_override"]["host_header"] = "127.0.0.1:49999"
    acq_lb_bad_auth["doc"] = _request(acq_lb_bad_auth["doc"])
    c.add(
        "wire-ngw-acq-loopback-authority-mismatch-refused",
        "D13-01: NetworkGatewayAcquireRequest rejects loopback-http-header-cap host_header != endpoint authority with WIRE_MEMBER",
        acq_lb_bad_auth,
        like=acq_lb_ok,
        error="WIRE_MEMBER",
    )

    # AcquireResponse with all 3 new purpose enum values
    acq_resp_new = c.inputs(acq_resp_base)
    acq_resp_new["doc"]["payload"]["driver"] = "static-secret-gateway"
    acq_resp_new["doc"]["payload"]["secret_channel_descriptors"] = [
        {"purpose": "gateway_hop_cap", "channel": "inherited_fd", "handle_or_ref": "fd:6"},
        {"purpose": "gateway_head_cap", "channel": "inherited_fd", "handle_or_ref": "fd:7"},
        {"purpose": "gateway_placeholder_frame", "channel": "inherited_fd", "handle_or_ref": "fd:8"},
    ]
    c.add(
        "wire-ngw-acq-resp-new-purposes-admit",
        "D13-01: NetworkGatewayAcquireResponse admits gateway_hop_cap, gateway_head_cap, and gateway_placeholder_frame",
        acq_resp_new,
        like=acq_resp_base,
        rules=["PR-NGTW-007", "PR-NGTW-008"],
    )

    # InspectRequest & ReleaseRequest oneOf(lease_id, acquire_operation_id)
    insp_by_op = {
        "doc": {
            "type": "curator-provider-envelope/2",
            "direction": "request",
            "role": "network-gateway/1",
            "provider_id": "bundled-gw",
            "operation": "inspect",
            "operation_id": "e" * 32,
            "deadline_ms": 15000,
            "payload": {"acquire_operation_id": "c" * 32, "session_id": "ses-" + "b" * 16},
        },
        "enabled_modules": ["core", "network-gateway-v1"],
    }
    insp_ok = c.add(
        "wire-ngw-inspect-by-acquire-op-id-admit",
        "D13-01: NetworkGatewayInspectRequest admits acquire_operation_id for lost-ACK reconciliation",
        insp_by_op,
        like=rel_base,
        rules=["PR-NGTW-007"],
    )
    insp_both = copy.deepcopy(insp_by_op)
    insp_both["doc"]["payload"]["lease_id"] = "gw-" + "d" * 16
    c.add(
        "wire-ngw-inspect-both-ids-refused",
        "D13-01: NetworkGatewayInspectRequest refuses both lease_id and acquire_operation_id with WIRE_MEMBER",
        insp_both,
        like=insp_ok,
        error="WIRE_MEMBER",
    )
    insp_neither = copy.deepcopy(insp_by_op)
    insp_neither["doc"]["payload"].pop("acquire_operation_id")
    c.add(
        "wire-ngw-inspect-neither-id-refused",
        "D13-01: NetworkGatewayInspectRequest refuses omitting both lease_id and acquire_operation_id with WIRE_MEMBER",
        insp_neither,
        like=insp_ok,
        error="WIRE_MEMBER",
    )

    rel_by_op = c.inputs(rel_base)
    rel_by_op["doc"]["payload"].pop("lease_id")
    rel_by_op["doc"]["payload"]["acquire_operation_id"] = "c" * 32
    rel_by_op["doc"] = _request(rel_by_op["doc"])
    rel_op_ok = c.add(
        "wire-ngw-release-by-acquire-op-id-admit",
        "D13-01: NetworkGatewayReleaseRequest admits acquire_operation_id for unacknowledged abort",
        rel_by_op,
        like=rel_base,
        rules=["PR-NGTW-007"],
    )
    rel_both = copy.deepcopy(rel_by_op)
    rel_both["doc"]["payload"]["lease_id"] = "gw-" + "d" * 16
    rel_both["doc"] = _request(rel_both["doc"])
    c.add(
        "wire-ngw-release-both-ids-refused",
        "D13-01: NetworkGatewayReleaseRequest refuses both lease_id and acquire_operation_id with WIRE_MEMBER",
        rel_both,
        like=rel_op_ok,
        error="WIRE_MEMBER",
    )

    # --- 3. curator-config-system/2 & curator-config-machine/2: gateway_chains + 6 new knobs + ProjectBinding.knobs ---
    sys_d13 = c.inputs(cfg_sys_base)
    sys_d13["doc"]["gateway_chains"] = {
        "corp-chain": {"hops": ["policy-hop", "egress-hop"], "description": "Policy proxy to static secret egress"}
    }
    sys_d13["doc"]["knobs"]["security"] = {"posture": "hardened", "min_custody_tier": "tier2_app_bound_keychain"}
    sys_d13["doc"]["knobs"]["permissions"] = {
        "level": "sandboxed_bypass",
        "allow_destructive_bypass_in_sandbox": False,
    }
    sys_d13["doc"]["knobs"]["sandbox"] = {
        "enabled": True,
        "required_for_bypass": True,
        "allowed_service_brokers": ["corp-broker"],
    }
    sys_d13["doc"]["knobs"]["environments"] = {"allow_slot_cloning": False}
    sys_d13_ok = c.add(
        "wire-config-sys-d13-chains-and-knobs-admit",
        "D13-01..06: curator-config-system/2 admits gateway_chains and all 6 new draft.13 knobs",
        sys_d13,
        like=cfg_sys_base,
        rules=["CR-PLCY-005", "PR-NGTW-007", "PR-SBOX-005", "PR-CUST-001", "PR-SBRK-001"],
    )
    for slug, bad_hops in (
        ("empty-hops", []),
        ("five-hops", ["h1", "h2", "h3", "h4", "h5"]),
        ("dup-literal-hops", ["h1", "h1"]),
    ):
        bad_sys = copy.deepcopy(sys_d13)
        bad_sys["doc"]["gateway_chains"]["corp-chain"]["hops"] = bad_hops
        c.add(
            f"wire-config-sys-chain-{slug}-refused",
            f"D13-01: curator-config-system/2 structural gateway_chains error ({slug}) refuses WIRE_MEMBER (§5 Rule 3)",
            bad_sys,
            like=sys_d13_ok,
            error="WIRE_MEMBER",
        )

    mach_d13 = c.inputs(cfg_mach_base)
    mach_d13["doc"]["gateway_chains"] = {"local-chain": {"hops": ["hop-a", "hop-b"]}}
    mach_d13["doc"]["projects"] = {
        "demo": {
            "project_id": "proj-" + "a" * 32,
            "root_path": "/srv/work/demo",
            "knobs": {"permissions": {"level": "prompt"}, "sandbox": {"enabled": True}},
        }
    }
    c.add(
        "wire-config-machine-chains-and-project-knobs-admit",
        "D13-01/D13-02: curator-config-machine/2 admits gateway_chains and narrow-only ProjectBinding.knobs",
        mach_d13,
        like=cfg_mach_base,
        rules=["CR-PLCY-005", "PR-NGTW-007"],
    )

    # --- 4. curator-launch-spec/2 & curator-launch-defaults/2 ---
    hops_2 = [
        {
            "hop_index": 0,
            "gateway_id": "policy-hop",
            "gateway_profile_sha256": "11" * 32,
            "driver": "policy-proxy",
            "auth_mode": "none",
        },
        {
            "hop_index": 1,
            "gateway_id": "egress-hop",
            "gateway_profile_sha256": "22" * 32,
            "driver": "static-secret-gateway",
            "auth_mode": "static_secret",
        },
    ]
    ls_d13 = c.inputs(ls_base)
    ls_d13["enabled_modules"] = ["core", "network-gateway-v1", "sandbox-runtime-v1", "service-broker-v1"]
    ls_d13["doc"]["effective_policy"]["network_route"] = "gateway"
    ls_d13["doc"]["effective_policy"]["network_gateway"] = "corp-chain"
    ls_d13["doc"]["effective_policy"]["permissions_level"] = "sandboxed_bypass"
    ls_d13["doc"]["effective_policy"]["sandbox_enabled"] = True
    ls_d13["doc"]["effective_policy"]["security_min_custody_tier"] = "tier2_app_bound_keychain"
    ls_d13["doc"]["effective_policy"]["sources"]["permissions.level"] = "project"
    ls_d13["doc"]["containment"] = _sample_containment()
    ls_d13["doc"]["gateway_route_bindings"] = [
        {
            "slot_id": "primary",
            "gateway_id": "policy-hop",
            "driver": "policy-proxy",
            "data_plane_mode": "uds-http",
            "placeholder_url": "${ENDPOINT:model_gw}",
        }
    ]
    ls_d13["doc"]["gateway_chain_binding"] = {
        "chain_id": "corp-chain",
        "chain_digest_sha256": _chain_digest("corp-chain", None, hops_2),
        "connect_hop_index": None,
        "hops": hops_2,
    }
    ls_d13["doc"]["gateway_placeholder_bindings"] = [
        {
            "provider_prefix": "/anthropic",
            "expected_wire_header": "x-api-key",
            "channel": "gateway_placeholder",
            "delivery_kind": "env_var",
            "env_var": "ANTHROPIC_AUTH_TOKEN",
        },
        {
            "provider_prefix": "/openai/v1",
            "expected_wire_header": "Authorization",
            "channel": "gateway_placeholder",
            "delivery_kind": "ro_projection_file",
            "target_relpath": "openai-placeholder.json",
        },
    ]
    ls_d13["doc"]["dependency_pins"].extend(
        [
            {"kind": "gateway_profile", "id": "policy-hop", "digest": "sha256:" + "11" * 32},
            {"kind": "gateway_profile", "id": "egress-hop", "digest": "sha256:" + "22" * 32},
            {"kind": "auth_adapter", "id": "github-api", "digest": "sha256:" + "33" * 32},
        ]
    )
    ls_d13_ok = c.add(
        "wire-launch-spec-d13-chain-placeholder-sandbox-admit",
        "D13-01..03: LaunchSpec admits gateway_chain_binding, gateway_placeholder_bindings, sandbox_policy, project source, and auth_adapter pin",
        ls_d13,
        like=ls_base,
        rules=["CR-HOME-004", "CR-HOME-005", "PR-NGTW-007", "PR-NGTW-008", "PR-SBOX-002", "PR-SBRK-004"],
    )
    # Direct route forbids all 4 gateway fields
    for field in ("gateway_chain_binding", "gateway_placeholder_bindings"):
        bad_ls = c.inputs(ls_base)
        bad_ls["enabled_modules"] = ["core", "network-gateway-v1", "sandbox-runtime-v1", "service-broker-v1"]
        bad_ls["doc"]["effective_policy"]["network_route"] = "direct"
        bad_ls["doc"][field] = copy.deepcopy(ls_d13["doc"][field])
        c.add(
            f"wire-launch-spec-direct-with-{field.replace('_', '-')}-refused",
            f"D13-01: LaunchSpec with network_route='direct' refuses {field} with WIRE_MEMBER",
            bad_ls,
            like=ls_base,
            error="WIRE_MEMBER",
        )
    # connect_hop_index == null forbids gateway_proxy_auth_binding
    ls_null_conn = copy.deepcopy(ls_d13)
    ls_null_conn["doc"]["gateway_proxy_auth_binding"] = {
        "channel": "gateway_runtime_cap2",
        "proxy_env_vars": ["HTTPS_PROXY"],
    }
    c.add(
        "wire-launch-spec-null-connect-with-proxy-auth-refused",
        "D13-01: LaunchSpec with gateway_chain_binding.connect_hop_index=null refuses gateway_proxy_auth_binding with WIRE_MEMBER",
        ls_null_conn,
        like=ls_d13_ok,
        error="WIRE_MEMBER",
    )
    # gateway_placeholder_bindings delivery_kind branch violations & bad placeholder_url & concrete mount path
    ls_bad_pb_env = copy.deepcopy(ls_d13)
    ls_bad_pb_env["doc"]["gateway_placeholder_bindings"][0]["target_relpath"] = "x.json"
    c.add(
        "wire-launch-spec-pb-env-with-relpath-refused",
        "D13-01: gateway_placeholder_bindings delivery_kind='env_var' forbids target_relpath (WIRE_MEMBER)",
        ls_bad_pb_env,
        like=ls_d13_ok,
        error="WIRE_MEMBER",
    )
    ls_bad_pb_file = copy.deepcopy(ls_d13)
    ls_bad_pb_file["doc"]["gateway_placeholder_bindings"][1]["env_var"] = "CURATOR_GATEWAY_PLACEHOLDER_KEY"
    c.add(
        "wire-launch-spec-pb-file-with-envvar-refused",
        "D13-01: gateway_placeholder_bindings delivery_kind='ro_projection_file' forbids env_var (WIRE_MEMBER)",
        ls_bad_pb_file,
        like=ls_d13_ok,
        error="WIRE_MEMBER",
    )
    ls_bad_purl = copy.deepcopy(ls_d13)
    ls_bad_purl["doc"]["gateway_route_bindings"][0]["placeholder_url"] = "http://127.0.0.1:8080"
    c.add(
        "wire-launch-spec-concrete-placeholder-url-refused",
        "D13-02: LaunchSpec gateway_route_bindings.placeholder_url rejects concrete URL with WIRE_MEMBER",
        ls_bad_purl,
        like=ls_d13_ok,
        error="WIRE_MEMBER",
    )
    ls_bad_mount = copy.deepcopy(ls_d13)
    ls_bad_mount["doc"]["containment"]["sandbox_policy"]["symbolic_ro_mounts"] = ["/etc/passwd"]
    c.add(
        "wire-launch-spec-concrete-sandbox-mount-refused",
        "D13-02: LaunchSpec ContainmentSpec.sandbox_policy rejects concrete host path in symbolic_ro_mounts with WIRE_MEMBER",
        ls_bad_mount,
        like=ls_d13_ok,
        error="WIRE_MEMBER",
    )
    ls_bad_cdig = copy.deepcopy(ls_d13)
    ls_bad_cdig["doc"]["gateway_chain_binding"]["chain_digest_sha256"] = "00" * 32
    c.add(
        "wire-launch-spec-chain-digest-mismatch-refused",
        "D13-01: LaunchSpec gateway_chain_binding mismatched chain_digest_sha256 refuses CRYPTO_DIGEST_MISMATCH",
        ls_bad_cdig,
        like=ls_d13_ok,
        error="CRYPTO_DIGEST_MISMATCH",
    )

    ld_sb = c.inputs(ld_base)
    ld_sb["doc"]["profiles"]["sandbox"]["claude_code"]["permissions"] = {
        "level": "sandboxed_bypass",
        "allow_destructive_bypass_in_sandbox": True,
    }
    ld_sb_ok = c.add(
        "wire-launch-defaults-sandboxed-bypass-admit",
        "D13-02: curator-launch-defaults/2 admits sandboxed_bypass with allow_destructive_bypass_in_sandbox=true",
        ld_sb,
        like=ld_base,
        rules=["CR-PLCY-004", "PR-SBOX-005"],
    )
    ld_bad = copy.deepcopy(ld_sb)
    ld_bad["doc"]["profiles"]["sandbox"]["claude_code"]["permissions"]["level"] = "prompt"
    c.add(
        "wire-launch-defaults-prompt-destructive-sandbox-refused",
        "D13-02: curator-launch-defaults/2 refuses level='prompt' with allow_destructive_bypass_in_sandbox=true (WIRE_MEMBER)",
        ld_bad,
        like=ld_sb_ok,
        error="WIRE_MEMBER",
    )

    # --- 5. EnvSecretFrame multiplexed gateway_placeholders + SessionHostSpawnRequest ---
    esf_mux = {
        "doc": {
            "type": "curator-env-secret-frame/2",
            "operation_id": "a" * 32,
            "frame_purposes": ["env_secret", "gateway_placeholder"],
            "env_secrets_b64": {"OPENAI_API_KEY": _b64_std(b"sk-demo-secret")},
            "gateway_placeholders": {
                "operation_id": "a" * 32,
                "lease_id": "gw-" + "d" * 16,
                "env_vars_b64": {"ANTHROPIC_AUTH_TOKEN": _b64_std(b"ph-" + b"a" * 32)},
                "file_projections": [
                    {"target_relpath": "openai-placeholder.json", "content_b64": _b64_std(b'{"key":"ph"}')}
                ],
            },
        }
    }
    esf_mux_ok = c.add(
        "wire-esf-multiplexed-placeholders-admit",
        "D13-01: curator-env-secret-frame/2 admits multiplexed env_secrets_b64 + gateway_placeholders in one channel",
        esf_mux,
        like=esf_base,
        rules=["CR-PROV-008", "CR-PROV-009", "PR-NGTW-008"],
    )
    esf_only_ph = copy.deepcopy(esf_mux)
    esf_only_ph["doc"]["env_secrets_b64"] = {}
    esf_only_ph["doc"]["frame_purposes"] = ["gateway_placeholder"]
    c.add(
        "wire-esf-placeholders-only-empty-secrets-admit",
        "D13-01: curator-env-secret-frame/2 admits empty env_secrets_b64={} when carrying gateway_placeholders",
        esf_only_ph,
        like=esf_mux_ok,
        rules=["CR-PROV-008", "CR-PROV-009", "PR-NGTW-008"],
    )
    # Precedence: unknown JSON key fails structural WIRE_MEMBER (strictly before SECRET_CARRIER_FORBIDDEN)
    esf_unknown = copy.deepcopy(esf_mux)
    esf_unknown["doc"]["raw_secret_leak"] = "sk-live-secret"
    c.add(
        "wire-esf-unknown-member-precedence-wire-member-refused",
        "D13-07: Unknown JSON key on EnvSecretFrame refuses structural WIRE_MEMBER before SECRET_CARRIER_FORBIDDEN",
        esf_unknown,
        like=esf_mux_ok,
        error="WIRE_MEMBER",
        rules=["CR-WIRE-002", "PR-NGTW-008"],
    )
    esf_no_op = copy.deepcopy(esf_mux)
    esf_no_op["doc"].pop("operation_id")
    c.add(
        "wire-esf-placeholders-missing-op-id-refused",
        "D13-01: EnvSecretFrame with gateway_placeholders omitting operation_id refuses WIRE_MEMBER",
        esf_no_op,
        like=esf_mux_ok,
        error="WIRE_MEMBER",
    )
    esf_bad_var = copy.deepcopy(esf_mux)
    esf_bad_var["doc"]["gateway_placeholders"]["env_vars_b64"] = {"OPENAI_API_KEY": _b64_std(b"ph")}
    c.add(
        "wire-esf-placeholders-unapproved-env-var-refused",
        "D13-01: EnvSecretFrame gateway_placeholders rejects non-allowlisted env var with WIRE_MEMBER",
        esf_bad_var,
        like=esf_mux_ok,
        error="WIRE_MEMBER",
    )
    esf_op_mismatch = copy.deepcopy(esf_mux)
    esf_op_mismatch["doc"]["gateway_placeholders"]["operation_id"] = "f" * 32
    c.add(
        "wire-esf-placeholders-op-mismatch-refused",
        "D13-01: EnvSecretFrame gateway_placeholders.operation_id != frame.operation_id refuses WIRE_MEMBER",
        esf_op_mismatch,
        like=esf_mux_ok,
        error="WIRE_MEMBER",
    )
    esf_nul = copy.deepcopy(esf_mux)
    esf_nul["doc"]["gateway_placeholders"]["env_vars_b64"]["ANTHROPIC_AUTH_TOKEN"] = _b64_std(b"bad\x00nul")
    c.add(
        "wire-esf-placeholders-nul-byte-refused",
        "D13-01: EnvSecretFrame gateway_placeholders rejects decoded NUL byte with WIRE_MEMBER",
        esf_nul,
        like=esf_mux_ok,
        error="WIRE_MEMBER",
    )
    # SessionHostSpawnRequest requires env_secret_channel when gateway_placeholder_bindings non-empty
    sp_ph = c.inputs(spawn_base)
    sp_ph["enabled_modules"] = ["core", "session-host-v1", "network-gateway-v1"]
    sp_ph["doc"]["payload"]["launch_spec"]["effective_policy"]["network_route"] = "gateway"
    sp_ph["doc"]["payload"]["launch_spec"]["gateway_placeholder_bindings"] = [
        {
            "provider_prefix": "/anthropic",
            "expected_wire_header": "x-api-key",
            "channel": "gateway_placeholder",
            "delivery_kind": "env_var",
            "env_var": "ANTHROPIC_AUTH_TOKEN",
        }
    ]
    sp_ph["doc"] = _request(sp_ph["doc"])
    sp_ph_ok = c.add(
        "wire-spawn-gateway-placeholders-with-channel-admit",
        "D13-01: SessionHostSpawnRequest with non-empty gateway_placeholder_bindings and single env_secret_channel admits",
        sp_ph,
        like=spawn_base,
        rules=["PR-NGTW-008", "PR-SESS-003"],
    )
    sp_ph_nochan = copy.deepcopy(sp_ph)
    sp_ph_nochan["doc"]["payload"].pop("env_secret_channel")
    sp_ph_nochan["doc"] = _request(sp_ph_nochan["doc"])
    c.add(
        "wire-spawn-gateway-placeholders-missing-channel-refused",
        "D13-01: SessionHostSpawnRequest with non-empty gateway_placeholder_bindings omitting env_secret_channel refuses WIRE_MEMBER",
        sp_ph_nochan,
        like=sp_ph_ok,
        error="WIRE_MEMBER",
    )

    # --- 6. HomeMarker, RunRequest, QualificationRecord, Skill, ContextManifest, WorkspaceTrust, CliEnvelope ---
    hm_doc = {
        "type": "curator-home-marker/2",
        "home_id": "28d816d1f8cc66bc7db0b3b313ef5975",
        "runtime_id": "claude-code",
        "last_fencing_token": 1,
        "provisioning_origin": {
            "profile_name": "relux",
            "initial_lock_digest": "sha256:" + "a" * 64,
            "credential_domain": "credential_broker_ipc",
            "created_at_unix": 1765000000,
        },
        "credential_binding": {
            "binding_id": "e" * 32,
            "domain": "credential_broker_ipc",
            "state": "active",
        },
        "third_party_hook_paths": [],
        "harness_owned_paths": ["projects"],
        "root_profile": "relux",
        "slot_tag": "blue",
        "track_parent": True,
        "ephemeral": False,
        "slot_auth_mode": "brokered_placeholder",
    }
    hm_ok = c.add(
        "wire-home-marker-slot-blue-admit",
        "D13-06: curator-home-marker/2 admits Depth-1 HomeSlot fields matching golden home_id for slot_tag='blue'",
        {"doc": hm_doc},
        runner="wire_validate",
        module="core",
        rules=["CR-HOME-001"],
    )
    hm_eph = copy.deepcopy(hm_doc)
    hm_eph["ephemeral"] = True
    hm_eph["slot_tag"] = "tmp-0123456789ab"
    hm_eph["home_id"] = _home_id("credential_broker_ipc", "relux", "claude-code", slot_tag="tmp-0123456789ab")
    c.add(
        "wire-home-marker-ephemeral-tmp-admit",
        "D13-06: curator-home-marker/2 admits ephemeral=true paired with tmp-<12hex> slot_tag",
        {"doc": hm_eph},
        like=hm_ok,
    )
    hm_bad_eph = copy.deepcopy(hm_doc)
    hm_bad_eph["ephemeral"] = True
    c.add(
        "wire-home-marker-ephemeral-non-tmp-refused",
        "D13-06: curator-home-marker/2 rejects ephemeral=true with non-tmp slot_tag (WIRE_MEMBER)",
        {"doc": hm_bad_eph},
        like=hm_ok,
        error="WIRE_MEMBER",
    )
    hm_bad_tag = copy.deepcopy(hm_doc)
    hm_bad_tag["slot_tag"] = "relux@blue"
    c.add(
        "wire-home-marker-at-sign-slot-tag-refused",
        "D13-06: curator-home-marker/2 rejects '@' in slot_tag (profile@tag is CLI ingress sugar only)",
        {"doc": hm_bad_tag},
        like=hm_ok,
        error="WIRE_MEMBER",
    )

    rr_d13 = c.inputs(rr_base)
    rr_d13["doc"]["slot"] = "blue"
    rr_d13["doc"]["sandbox"] = True
    rr_ok = c.add(
        "wire-run-request-slot-sandbox-admit",
        "D13-06: curator-run-request/2 admits optional slot and sandbox fields",
        rr_d13,
        like=rr_base,
        rules=["CR-CLI-001"],
    )
    rr_bad_slot = copy.deepcopy(rr_d13)
    rr_bad_slot["doc"]["slot"] = "a" * 49
    c.add(
        "wire-run-request-slot-49chars-refused",
        "D13-06: curator-run-request/2 rejects 49-char slot tag exceeding maxLength=48 (WIRE_MEMBER)",
        rr_bad_slot,
        like=rr_ok,
        error="WIRE_MEMBER",
    )

    qual_env = c.inputs(qual_base)
    qual_env["doc"]["subject_id"] = "opencode"
    qual_env["doc"]["permissions_mapping"] = {
        "prompt": [],
        "bypass": [],
        "bypass_mode": "env_only",
        "bypass_env_var": "OPENCODE_CONFIG_CONTENT",
        "bypass_verified": True,
    }
    qual_env["doc"]["placeholder_oauth_qualified"] = True
    qual_env["doc"]["supported_slot_auth_modes"] = ["brokered_placeholder", "none"]
    qual_env_ok = c.add(
        "wire-qual-env-only-bypass-and-slot-modes-admit",
        "D13-02/D13-06: curator-qualification-record/2 admits env_only bypass (empty bypass[]) + supported_slot_auth_modes",
        qual_env,
        like=qual_base,
        rules=["PR-QUAL-001", "PR-SBOX-005"],
    )
    qual_bad_env = copy.deepcopy(qual_env)
    qual_bad_env["doc"]["permissions_mapping"]["bypass"] = ["--dangerously-skip"]
    c.add(
        "wire-qual-env-only-nonempty-bypass-refused",
        "D13-02: curator-qualification-record/2 rejects bypass_mode='env_only' with non-empty bypass[] (WIRE_MEMBER)",
        qual_bad_env,
        like=qual_env_ok,
        error="WIRE_MEMBER",
    )

    sk_auth = c.inputs(skill_base)
    sk_auth["doc"]["dependencies"] = {
        "auth": [
            {
                "service_id": "github-api",
                "adapter_path": "auth/github.json",
                "required": True,
                "allowed_methods": ["GET"],
                "allowed_path_prefixes": ["/repos"],
            }
        ]
    }
    sk_auth["enabled_modules"] = ["core", "service-broker-v1"]
    sk_auth_ok = c.add(
        "wire-skill-dependencies-auth-admit",
        "D13-03: curator-skill/2 admits dependencies.auth when service-broker-v1 is enabled",
        sk_auth,
        like=skill_base,
        module="service-broker-v1",
        rules=["PR-SBRK-004"],
    )
    sk_auth_dis = copy.deepcopy(sk_auth)
    sk_auth_dis["enabled_modules"] = ["core"]
    c.add(
        "wire-skill-dependencies-auth-module-disabled-refused",
        "D13-03: curator-skill/2 with dependencies.auth refuses MODULE_UNSUPPORTED when service-broker-v1 disabled",
        sk_auth_dis,
        like=sk_auth_ok,
        error="MODULE_UNSUPPORTED",
    )

    ctx_auth = c.inputs(ctx_base)
    ctx_auth["doc"].setdefault("requires", {})["auth"] = [
        {"service_id": "github-api", "adapter_path": "auth/github.json"},
        _sample_auth_adapter(service_id="jira-api"),
    ]
    ctx_auth["enabled_modules"] = ["core", "service-broker-v1"]
    ctx_auth_ok = c.add(
        "wire-context-manifest-requires-auth-admit",
        "D13-03: curator-context-manifest/2 admits requires.auth with AuthDep and inline curator-auth-adapter/2",
        ctx_auth,
        like=ctx_base,
        module="service-broker-v1",
        rules=["PR-SBRK-004"],
    )
    ctx_auth_dis = copy.deepcopy(ctx_auth)
    ctx_auth_dis["enabled_modules"] = ["core"]
    c.add(
        "wire-context-manifest-requires-auth-disabled-refused",
        "D13-03: curator-context-manifest/2 requires.auth refuses MODULE_UNSUPPORTED when service-broker-v1 disabled",
        ctx_auth_dis,
        like=ctx_auth_ok,
        error="MODULE_UNSUPPORTED",
    )

    wt_doc = {
        "type": "curator-workspace-trust/2",
        "bindings": [],
        "consents": [
            {
                "consent_id": "1" * 32,
                "subject_kind": "project",
                "subject_id": "proj-" + "a" * 32,
                "scope_kind": "auth_delta",
                "target_digest": "sha256:" + "b" * 64,
                "granted_at_unix": 1765000000,
            }
        ],
    }
    c.add(
        "wire-workspace-trust-auth-delta-admit",
        "D13-03: curator-workspace-trust/2 admits DigestConsent with scope_kind='auth_delta'",
        {"doc": wt_doc},
        runner="wire_validate",
        module="core",
        rules=["PR-SBRK-004", "CR-PLCY-006"],
    )

    # New CLI envelope verbs + custody_tier / containment_tier / slot_tag diagnostics
    for slug, verb, data in (
        ("profile-fork", "profile fork", {"scope": "profile", "profile_name": "relux", "slot_tag": "blue", "currentness": "current", "pending_recovery": False, "custody_tier": "tier2_app_bound_keychain", "containment_tier": "tier2_os_sandbox"}),
        ("profile-slots", "profile slots", {"scope": "profile", "profile_name": "relux", "currentness": "current", "pending_recovery": False}),
        ("profile-prune-slots", "profile prune-slots", {"scope": "profile", "profile_name": "relux", "currentness": "current", "pending_recovery": False}),
        ("gw-set-secret", "gateway set-secret", {"gateway_id": "corp-llm", "custody_tier": "tier2_app_bound_keychain", "changed": True}),
        ("gw-start", "gateway start", {"gateway_id": "corp-llm", "running": True, "active_holders": 0}),
        ("gw-stop", "gateway stop", {"gateway_id": "corp-llm", "running": False, "active_holders": 0}),
        ("gw-usage", "gateway usage", {"gateway_id": "corp-llm", "request_count": 42, "total_input_tokens": 1200, "total_output_tokens": 350}),
    ):
        env_i = c.inputs(cli_base)
        env_i["doc"]["spec_version"] = "2.0.0-draft.13"
        env_i["doc"]["verb"] = verb
        env_i["doc"]["data"] = data
        c.add(
            f"wire-cli-envelope-{slug}-admit",
            f"D13-06: curator-cli-envelope/2 admits new draft.13 verb '{verb}'",
            env_i,
            like=cli_base,
            rules=["CR-CLI-001", "CR-CLI-002"],
        )


def _d13_03_digests_and_homeslot(c: _Cases) -> None:
    """D13-01..06 digest_compute goldens (incl. both HomeSlot goldens) + home_origin_check."""
    home_dig_base = "sec-d4-digest-home-id-golden"
    pin_base = "sec-d5-digest-dependency-pin-revocation-hwm-golden"
    cons_base = "sec-d5-digest-consent-target-source-build-golden"
    hoc_base = "sec-d9-pos-home-origin-check-admit"

    # --- 1. Both HomeSlot Golden Witnesses (exact normative SHA-256 outputs) ---
    g0 = "28ed5f60fd5bc05c9ddcbc756fce0797"
    g1 = "28d816d1f8cc66bc7db0b3b313ef5975"
    assert _home_id("credential_broker_ipc", "relux", "claude-code") == g0
    assert _home_id("credential_broker_ipc", "relux", "claude-code", slot_tag="blue") == g1

    hs_omitted_ok = c.add(
        "digest-homeslot-golden-omitted-admit",
        "D13-06: HomeSlot golden witness (slot_tag omitted) produces exact 28ed5f60fd5bc05c9ddcbc756fce0797",
        {
            "kind": "home_id",
            "credential_domain": "credential_broker_ipc",
            "profile": "relux",
            "runtime_id": "claude-code",
        },
        like=home_dig_base,
        rules=["CR-HOME-001"],
        out={"digest": g0},
    )
    c.add(
        "digest-homeslot-golden-null-admit",
        "D13-06: HomeSlot golden witness (slot_tag=null) produces identical 28ed5f60fd5bc05c9ddcbc756fce0797",
        {
            "kind": "home_id",
            "credential_domain": "credential_broker_ipc",
            "profile": "relux",
            "runtime_id": "claude-code",
            "slot_tag": None,
        },
        like=hs_omitted_ok,
        rules=["CR-HOME-001"],
        out={"digest": g0},
    )
    c.add(
        "digest-homeslot-golden-blue-admit",
        "D13-06: HomeSlot golden witness (slot_tag='blue') produces exact 28d816d1f8cc66bc7db0b3b313ef5975",
        {
            "kind": "home_id",
            "credential_domain": "credential_broker_ipc",
            "profile": "relux",
            "runtime_id": "claude-code",
            "slot_tag": "blue",
        },
        like=hs_omitted_ok,
        rules=["CR-HOME-001"],
        out={"digest": g1},
    )
    proj_slot_dig = _home_id(
        "credential_broker_ipc", "relux", "claude-code", project_id="proj-" + "a" * 32, slot_tag="blue"
    )
    c.add(
        "digest-homeslot-project-scoped-blue-admit",
        "D13-06: HomeSlot project-scoped with slot_tag='blue' includes both project_id and slot_tag",
        {
            "kind": "home_id",
            "credential_domain": "credential_broker_ipc",
            "profile": "relux",
            "runtime_id": "claude-code",
            "project_id": "proj-" + "a" * 32,
            "slot_tag": "blue",
        },
        like=hs_omitted_ok,
        rules=["CR-HOME-001"],
        out={"digest": proj_slot_dig},
    )
    # Invalid slot_tag rejections
    for slug, bad_tag in (
        ("empty", ""),
        ("at-sign", "relux@blue"),
        ("tilde", "a~b"),
        ("trailing-dot", "blue."),
        ("win-con", "con"),
        ("len-49", "a" * 49),
    ):
        c.add(
            f"digest-homeslot-bad-tag-{slug}-refused",
            f"D13-06: digest_compute(home_id) rejects invalid slot_tag ({slug}) with WIRE_MEMBER",
            {
                "kind": "home_id",
                "credential_domain": "credential_broker_ipc",
                "profile": "relux",
                "runtime_id": "claude-code",
                "slot_tag": bad_tag,
            },
            like=hs_omitted_ok,
            error="WIRE_MEMBER",
        )

    # --- 2. dependency_pin (auth_adapter) & consent_target (auth_delta) ---
    aa_obj = _sample_auth_adapter()
    aa_pin_dig = "sha256:" + _sha(b"curator-dependency-pin/2\x00auth_adapter\x00github-api\x00" + _canonical(aa_obj))
    c.add(
        "digest-dep-pin-auth-adapter-admit",
        "D13-03: digest_compute(dependency_pin) admits pin_kind='auth_adapter' via JCS object preimage",
        {"kind": "dependency_pin", "pin_kind": "auth_adapter", "pin_id": "github-api", "target": aa_obj},
        like=pin_base,
        rules=["CR-WIRE-005", "PR-SBRK-004"],
        out={"digest": aa_pin_dig},
    )
    skill_res = {"scope": "profile", "kind": "skill", "source_id": "git:r1", "dir": "skills/gh", "name": "gh"}
    skill_id_hex = _sha(_canonical(skill_res))
    auth_delta_subj = {
        "adapter_digest": "sha256:" + _sha(_canonical(aa_obj)),
        "service_id": "github-api",
        "skill_id": skill_id_hex,
    }
    auth_delta_dig = "sha256:" + _sha(b"curator-consent-target/2\x00auth_delta\x00" + _canonical(auth_delta_subj))
    ad_ok = c.add(
        "digest-consent-target-auth-delta-admit",
        "D13-03: digest_compute(consent_target) admits scope_kind='auth_delta' with exact 3 keys (§5 Rule 6)",
        {"kind": "consent_target", "scope_kind": "auth_delta", "subject_target": auth_delta_subj},
        like=cons_base,
        rules=["CR-WIRE-005", "PR-SBRK-004"],
        out={"digest": auth_delta_dig},
    )
    for slug, bad_subj in (
        ("missing-skill-id", {"adapter_digest": auth_delta_subj["adapter_digest"], "service_id": "github-api"}),
        ("extra-key", {**auth_delta_subj, "extra": "x"}),
    ):
        c.add(
            f"digest-consent-target-auth-delta-{slug}-refused",
            f"D13-03: consent_target(auth_delta) rejects {slug} with WIRE_MEMBER",
            {"kind": "consent_target", "scope_kind": "auth_delta", "subject_target": bad_subj},
            like=ad_ok,
            error="WIRE_MEMBER",
        )

    # --- 3. New digest kinds: gateway_chain_digest, vault_entry_aad, acquire_idempotency_digest ---
    hops_1 = [
        {
            "hop_index": 0,
            "gateway_id": "egress-hop",
            "gateway_profile_sha256": "22" * 32,
            "driver": "static-secret-gateway",
            "auth_mode": "static_secret",
        }
    ]
    hops_2 = [
        {
            "hop_index": 0,
            "gateway_id": "policy-hop",
            "gateway_profile_sha256": "11" * 32,
            "driver": "policy-proxy",
            "auth_mode": "none",
        },
        {
            "hop_index": 1,
            "gateway_id": "egress-hop",
            "gateway_profile_sha256": "22" * 32,
            "driver": "static-secret-gateway",
            "auth_mode": "static_secret",
        },
    ]
    gcd_ok = c.add(
        "digest-gateway-chain-2hop-admit",
        "D13-01: digest_compute(gateway_chain_digest) computes canonical curator-gateway-chain/2 SHA-256",
        {"kind": "gateway_chain_digest", "chain_id": "corp-chain", "connect_hop_index": None, "hops": hops_2},
        runner="digest_compute",
        module="network-gateway-v1",
        rules=["PR-NGTW-007"],
        out={"digest": _chain_digest("corp-chain", None, hops_2)},
    )
    c.add(
        "digest-gateway-chain-1hop-connect0-admit",
        "D13-01: digest_compute(gateway_chain_digest) binds connect_hop_index=0 distinctly",
        {"kind": "gateway_chain_digest", "chain_id": "egress-hop", "connect_hop_index": 0, "hops": hops_1},
        like=gcd_ok,
        out={"digest": _chain_digest("egress-hop", 0, hops_1)},
    )
    c.add(
        "digest-gateway-chain-empty-hops-refused",
        "D13-01: digest_compute(gateway_chain_digest) rejects empty hops with WIRE_MEMBER",
        {"kind": "gateway_chain_digest", "chain_id": "bad", "connect_hop_index": None, "hops": []},
        like=gcd_ok,
        error="WIRE_MEMBER",
    )

    aad_1 = _vault_aad("gateway-anthropic", "acct-1", 1)
    aad_2 = _vault_aad("gateway-openai", "acct-1", 1)
    assert aad_1 != aad_2
    vaad_ok = c.add(
        "digest-vault-entry-aad-admit",
        "D13-05: digest_compute(vault_entry_aad) computes canonical curator-vault-entry/2 AAD over composite (service, account_id, version)",
        {"kind": "vault_entry_aad", "service": "gateway-anthropic", "account_id": "acct-1", "version": 1},
        runner="digest_compute",
        module="custody-signer-v1",
        rules=["PR-CUST-002"],
        out={"aad_hex": aad_1.hex(), "digest": "sha256:" + _sha(aad_1)},
    )
    c.add(
        "digest-vault-entry-aad-composite-distinct-admit",
        "D13-05: vault_entry_aad produces distinct AAD for different service with same account_id",
        {"kind": "vault_entry_aad", "service": "gateway-openai", "account_id": "acct-1", "version": 1},
        like=vaad_ok,
        out={"aad_hex": aad_2.hex(), "digest": "sha256:" + _sha(aad_2)},
    )
    c.add(
        "digest-vault-entry-aad-zero-version-refused",
        "D13-05: vault_entry_aad rejects version=0 with WIRE_MEMBER",
        {"kind": "vault_entry_aad", "service": "gateway-openai", "account_id": "acct-1", "version": 0},
        like=vaad_ok,
        error="WIRE_MEMBER",
    )

    acq_idem_base: dict[str, Any] = {
        "kind": "acquire_idempotency_digest",
        "session_id": "ses-" + "b" * 16,
        "launch_id": "2" * 32,
        "fencing_token": 1,
        "operation_id": "c" * 32,
        "gateway_id": "policy-hop",
        "driver": "policy-proxy",
        "phase": "run",
        "runtime_id": "claude-code",
        "data_plane_mode": "uds-http",
        "upstream_override": {
            "transport": "uds-http",
            "endpoint": "/var/run/curator/hop1.sock",
            "downstream_lease_id": "gw-" + "d" * 16,
            "host_header": "localhost",
            "cap_header": "X-Curator-Cap",
            "cap_secret_channel": {
                "purpose": "gateway_hop_cap",
                "channel": "inherited_fd",
                "handle_or_ref": "fd:6",
            },
        },
    }
    idem_dig = _acq_idempotency_digest(acq_idem_base)
    acq_idem_ok = c.add(
        "digest-acquire-idempotency-fd6-admit",
        "D13-01: acquire_idempotency_digest computes curator-acquire-idempotency/2 over 6-field upstream_override_stable (§5 Rule 2)",
        acq_idem_base,
        runner="digest_compute",
        module="network-gateway-v1",
        rules=["PR-NGTW-007"],
        out={"digest": idem_dig},
    )
    # Changing ephemeral handle_or_ref (fd:6 -> fd:19) MUST produce the EXACT same digest!
    acq_idem_retry = copy.deepcopy(acq_idem_base)
    acq_idem_retry["upstream_override"]["cap_secret_channel"]["handle_or_ref"] = "fd:19"
    c.add(
        "digest-acquire-idempotency-retry-fd19-invariant-admit",
        "D13-01: acquire_idempotency_digest is invariant when ephemeral retry handle_or_ref changes fd:6 -> fd:19",
        acq_idem_retry,
        like=acq_idem_ok,
        out={"digest": idem_dig},
    )
    c.add(
        "digest-acquire-idempotency-missing-op-refused",
        "D13-01: acquire_idempotency_digest rejects missing operation_id with WIRE_MEMBER",
        {k: v for k, v in acq_idem_base.items() if k != "operation_id"},
        like=acq_idem_ok,
        error="WIRE_MEMBER",
    )

    # --- 4. home_launch_gate: home_origin_check (HomeSlot, 4-mode slot_auth_mode, home_busy) ---
    hoc_slot_base = {
        "op": "home_origin_check",
        "provisioning_origin": {
            "profile_name": "relux",
            "initial_lock_digest": "sha256:" + "a" * 64,
            "credential_domain": "credential_broker_ipc",
        },
        "observed_credential_domain": "credential_broker_ipc",
        "exported_command_missing": False,
        "legacy_v1_marker": False,
        "root_profile": "relux",
        "slot_tag": "blue",
        "runtime_id": "claude-code",
        "home_id": g1,
        "slot_auth_mode": "brokered_placeholder",
        "supported_slot_auth_modes": ["brokered_placeholder", "none"],
        "placeholder_oauth_qualified": True,
        "uses_vendor_oauth": True,
        "ephemeral": False,
        "track_parent": True,
    }
    hoc_slot_ok = c.add(
        "home-slot-origin-blue-brokered-admit",
        "D13-06: home_origin_check admits Depth-1 HomeSlot matching golden home_id and qualified brokered_placeholder",
        hoc_slot_base,
        like=hoc_base,
        module="core",
        rules=["CR-HOME-001"],
        out={"origin_verified": True, "profile_name": "relux"},
    )
    # Exclusion of ephemeral/track_parent/slot_auth_mode from home_id formula
    hoc_excl = copy.deepcopy(hoc_slot_base)
    hoc_excl["slot_tag"] = None
    hoc_excl["home_id"] = g0
    hoc_excl["track_parent"] = False
    hoc_excl["slot_auth_mode"] = "none"
    hoc_excl["uses_vendor_oauth"] = False
    c.add(
        "home-slot-origin-null-tag-excludes-metadata-admit",
        "D13-06: home_origin_check confirms track_parent and slot_auth_mode are excluded from home_id",
        hoc_excl,
        like=hoc_slot_ok,
        out={"origin_verified": True, "profile_name": "relux"},
    )
    # root_profile != provisioning_origin.profile_name -> HOME_REPAIR_REQUIRED
    hoc_bad_rp = copy.deepcopy(hoc_slot_base)
    hoc_bad_rp["root_profile"] = "other-profile"
    c.add(
        "home-slot-root-profile-mismatch-refused",
        "D13-06: home_origin_check refuses root_profile != provisioning_origin.profile_name with HOME_REPAIR_REQUIRED",
        hoc_bad_rp,
        like=hoc_slot_ok,
        error="HOME_REPAIR_REQUIRED",
    )
    hoc_bad_hid = copy.deepcopy(hoc_slot_base)
    hoc_bad_hid["home_id"] = g0  # mismatched against slot_tag='blue'
    c.add(
        "home-slot-home-id-mismatch-refused",
        "D13-06: home_origin_check refuses recomputed home_id mismatch with HOME_REPAIR_REQUIRED",
        hoc_bad_hid,
        like=hoc_slot_ok,
        error="HOME_REPAIR_REQUIRED",
    )
    # ALL 3 SLOT_AUTH_MODE_UNSUPPORTED reasons (core module!)
    for slug, mode, supported, poq, voauth, reason in (
        ("symlink-unqual", "symlink_subscription", ["brokered_placeholder", "none"], True, False, "symlink_subscription_unqualified"),
        ("copy-token-unqual", "copy_api_token", ["brokered_placeholder", "none"], True, False, "copy_api_token_unqualified"),
        ("placeholder-oauth-unqual", "brokered_placeholder", ["brokered_placeholder", "none"], False, True, "placeholder_oauth_unqualified"),
    ):
        bad_m = copy.deepcopy(hoc_slot_base)
        bad_m["slot_auth_mode"] = mode
        bad_m["supported_slot_auth_modes"] = supported
        bad_m["placeholder_oauth_qualified"] = poq
        bad_m["uses_vendor_oauth"] = voauth
        c.add(
            f"home-slot-auth-mode-{slug}-refused",
            f"D13-06: home_origin_check refuses unqualified slot_auth_mode with SLOT_AUTH_MODE_UNSUPPORTED ({reason})",
            bad_m,
            like=hoc_slot_ok,
            error="SLOT_AUTH_MODE_UNSUPPORTED",
            out={"reason": reason},
        )
    # Busy home LEASE_CONFLICT (reason: home_busy) in headless vs interactive cloning
    hoc_busy_headless = copy.deepcopy(hoc_slot_base)
    hoc_busy_headless.update(
        {
            "exclusive_home_lease_held": True,
            "headless": True,
            "allow_slot_cloning": True,
            "explicit_slot_selected": False,
        }
    )
    c.add(
        "home-slot-busy-headless-refused",
        "D13-06: Busy home in headless/non-TTY mode without explicit --slot refuses LEASE_CONFLICT (home_busy)",
        hoc_busy_headless,
        like=hoc_slot_ok,
        error="LEASE_CONFLICT",
        out={"reason": "home_busy"},
    )
    hoc_busy_noclone = copy.deepcopy(hoc_busy_headless)
    hoc_busy_noclone["headless"] = False
    hoc_busy_noclone["allow_slot_cloning"] = False
    c.add(
        "home-slot-busy-cloning-disabled-refused",
        "D13-06: Busy home refuses LEASE_CONFLICT (home_busy) even interactively when allow_slot_cloning=false",
        hoc_busy_noclone,
        like=hoc_slot_ok,
        error="LEASE_CONFLICT",
        out={"reason": "home_busy"},
    )
    hoc_busy_tty_clone = copy.deepcopy(hoc_busy_headless)
    hoc_busy_tty_clone["headless"] = False
    hoc_busy_tty_clone["allow_slot_cloning"] = True
    c.add(
        "home-slot-busy-tty-cloning-allowed-admit",
        "D13-06: Busy home interactive TTY with allow_slot_cloning=true admits explicit-consent slot fork",
        hoc_busy_tty_clone,
        like=hoc_slot_ok,
        out={"origin_verified": True, "profile_name": "relux"},
    )
    hoc_busy_explicit = copy.deepcopy(hoc_busy_headless)
    hoc_busy_explicit["explicit_slot_selected"] = True
    c.add(
        "home-slot-busy-explicit-slot-admit",
        "D13-06: Headless run with explicit --slot selected admits without busy-home conflict",
        hoc_busy_explicit,
        like=hoc_slot_ok,
        out={"origin_verified": True, "profile_name": "relux"},
    )


def _d13_04_gateway_chains_and_placeholder(c: _Cases) -> None:
    """D13-01: network_gateway chain_resolve, chain_lifecycle, rpm_and_telemetry, placeholder_swap + lease_and_exec + session_host_op."""
    # --- 1. chain_resolve ---
    prof_pp = {
        "gateway_id": "policy-hop",
        "driver": "policy-proxy",
        "auth_mode": "none",
        "swap_mode": "passthrough",
        "connect_relay_enabled": False,
        "profile_sha256": "11" * 32,
    }
    prof_eg = {
        "gateway_id": "egress-hop",
        "driver": "static-secret-gateway",
        "auth_mode": "static_secret",
        "swap_mode": "brokered_placeholder",
        "connect_relay_enabled": True,
        "profile_sha256": "22" * 32,
    }
    prof_mid = {
        "gateway_id": "mid-hop",
        "driver": "policy-proxy",
        "auth_mode": "delegation_proof",
        "swap_mode": "passthrough",
        "connect_relay_enabled": False,
        "profile_sha256": "33" * 32,
    }
    prof_eg2 = {
        "gateway_id": "egress-hop2",
        "driver": "oauth2-device-gateway",
        "auth_mode": "oauth2_device_public",
        "swap_mode": "brokered_placeholder",
        "connect_relay_enabled": True,
        "profile_sha256": "44" * 32,
    }
    hops_2_res = [
        {"hop_index": 0, "gateway_id": "policy-hop", "gateway_profile_sha256": "11" * 32, "driver": "policy-proxy", "auth_mode": "none"},
        {"hop_index": 1, "gateway_id": "egress-hop", "gateway_profile_sha256": "22" * 32, "driver": "static-secret-gateway", "auth_mode": "static_secret"},
    ]
    ch_dig_2 = _chain_digest("corp-chain", 1, hops_2_res)

    cr_base = {
        "op": "network_gateway",
        "action": "chain_resolve",
        "chain_id": "corp-chain",
        "system_gateway_chains": {"corp-chain": {"hops": ["policy-hop", "egress-hop"]}},
        "gateway_policies": {"policy-hop": {"aliases": ["pp-alias"]}, "egress-hop": {"aliases": ["eg-alias"]}},
        "gateway_profiles": {"policy-hop": prof_pp, "egress-hop": prof_eg},
    }
    cr_ok = c.add(
        "ngtw-chain-resolve-2hop-admit",
        "D13-01: chain_resolve admits 2-hop policy-proxy -> static-secret-gateway with tail-to-head acquire and head-to-tail release",
        cr_base,
        runner="profile_gate",
        module="network-gateway-v1",
        rules=["PR-NGTW-007"],
        out={
            "chain_admitted": True,
            "chain_id": "corp-chain",
            "hop_count": 2,
            "acquire_order": ["egress-hop", "policy-hop"],
            "release_order": ["policy-hop", "egress-hop"],
            "chain_digest_sha256": ch_dig_2,
        },
    )
    # 1-hop chain_id == hops[0].gateway_id
    hops_1_res = [
        {"hop_index": 0, "gateway_id": "egress-hop", "gateway_profile_sha256": "22" * 32, "driver": "static-secret-gateway", "auth_mode": "static_secret"}
    ]
    c.add(
        "ngtw-chain-resolve-1hop-admit",
        "D13-01: chain_resolve admits 1-hop non-policy-proxy gateway",
        {
            "op": "network_gateway",
            "action": "chain_resolve",
            "chain_id": "egress-hop",
            "system_gateway_chains": {},
            "gateway_policies": {},
            "gateway_profiles": {"egress-hop": prof_eg},
        },
        like=cr_ok,
        out={
            "chain_admitted": True,
            "chain_id": "egress-hop",
            "hop_count": 1,
            "acquire_order": ["egress-hop"],
            "release_order": ["egress-hop"],
            "chain_digest_sha256": _chain_digest("egress-hop", 0, hops_1_res),
        },
    )
    # System precedence over Machine -> POLICY_WIDENING_FORBIDDEN
    cr_mach_override = copy.deepcopy(cr_base)
    cr_mach_override["machine_gateway_chains"] = {"corp-chain": {"hops": ["egress-hop"]}}
    c.add(
        "ngtw-chain-machine-override-system-refused",
        "D13-01: Machine Config redefining or stripping hops from System-declared chain refuses POLICY_WIDENING_FORBIDDEN",
        cr_mach_override,
        like=cr_ok,
        error="POLICY_WIDENING_FORBIDDEN",
        out={"reason": "lower_layer_widens_policy"},
    )
    # ALL 7 GATEWAY_CHAIN_INVALID reasons
    cr_len0 = copy.deepcopy(cr_base)
    cr_len0["system_gateway_chains"]["corp-chain"]["hops"] = []
    c.add(
        "ngtw-chain-len0-refused",
        "D13-01: chain_resolve refuses 0-hop chain with GATEWAY_CHAIN_INVALID (chain_length_out_of_bounds)",
        cr_len0,
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "chain_length_out_of_bounds"},
    )
    cr_len5 = copy.deepcopy(cr_base)
    cr_len5["system_gateway_chains"]["corp-chain"]["hops"] = ["policy-hop", "mid-hop", "h3", "h4", "egress-hop"]
    c.add(
        "ngtw-chain-len5-refused",
        "D13-01: chain_resolve refuses 5-hop chain with GATEWAY_CHAIN_INVALID (chain_length_out_of_bounds)",
        cr_len5,
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "chain_length_out_of_bounds"},
    )
    cr_2conn = copy.deepcopy(cr_base)
    pp_conn = dict(prof_pp, connect_relay_enabled=True)
    cr_2conn["gateway_profiles"]["policy-hop"] = pp_conn
    c.add(
        "ngtw-chain-multiple-connect-refused",
        "D13-01: chain_resolve refuses >1 hop with connect_relay.enabled=true (multiple_connect_hops)",
        cr_2conn,
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "multiple_connect_hops"},
    )
    cr_2brok = copy.deepcopy(cr_base)
    cr_2brok["system_gateway_chains"]["corp-chain"]["hops"] = ["egress-hop", "egress-hop2"]
    cr_2brok["gateway_profiles"]["egress-hop"] = dict(prof_eg, connect_relay_enabled=False)
    cr_2brok["gateway_profiles"]["egress-hop2"] = dict(prof_eg2, connect_relay_enabled=False)
    c.add(
        "ngtw-chain-multiple-brokered-refused",
        "D13-01: chain_resolve refuses >1 brokered_placeholder hop (multiple_brokered_hops)",
        cr_2brok,
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "multiple_brokered_hops"},
    )
    cr_brok_nonterm = copy.deepcopy(cr_base)
    cr_brok_nonterm["system_gateway_chains"]["corp-chain"]["hops"] = ["egress-hop", "egress-hop2"]
    cr_brok_nonterm["gateway_profiles"]["egress-hop"] = dict(prof_eg, connect_relay_enabled=False)
    cr_brok_nonterm["gateway_profiles"]["egress-hop2"] = dict(prof_eg2, swap_mode="passthrough", connect_relay_enabled=False)
    c.add(
        "ngtw-chain-brokered-not-terminal-refused",
        "D13-01: chain_resolve refuses non-terminal brokered_placeholder hop (brokered_hop_not_terminal)",
        cr_brok_nonterm,
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "brokered_hop_not_terminal"},
    )
    cr_standalone_pp = copy.deepcopy(cr_base)
    cr_standalone_pp["system_gateway_chains"]["corp-chain"]["hops"] = ["policy-hop"]
    c.add(
        "ngtw-chain-standalone-policy-proxy-refused",
        "D13-01: chain_resolve refuses standalone 1-hop policy-proxy (standalone_policy_proxy)",
        cr_standalone_pp,
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "standalone_policy_proxy"},
    )
    cr_terminal_pp = copy.deepcopy(cr_base)
    cr_terminal_pp["system_gateway_chains"]["corp-chain"]["hops"] = ["egress-hop", "policy-hop"]
    cr_terminal_pp["gateway_profiles"]["egress-hop"] = dict(prof_eg, swap_mode="passthrough")
    c.add(
        "ngtw-chain-terminal-policy-proxy-refused",
        "D13-01: chain_resolve refuses terminal policy-proxy hop without downstream egress (standalone_policy_proxy)",
        cr_terminal_pp,
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "standalone_policy_proxy"},
    )
    cr_coll_gw = copy.deepcopy(cr_base)
    cr_coll_gw["chain_id"] = "policy-hop"
    cr_coll_gw["system_gateway_chains"] = {"policy-hop": {"hops": ["policy-hop", "egress-hop"]}}
    c.add(
        "ngtw-chain-id-collides-gateway-refused",
        "D13-01: Multi-hop chain_id colliding with canonical gateway_id refuses GATEWAY_CHAIN_INVALID (chain_id_collision)",
        cr_coll_gw,
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "chain_id_collision"},
    )
    cr_coll_alias = copy.deepcopy(cr_base)
    cr_coll_alias["chain_id"] = "pp-alias"
    cr_coll_alias["system_gateway_chains"] = {"pp-alias": {"hops": ["policy-hop", "egress-hop"]}}
    c.add(
        "ngtw-chain-id-collides-alias-refused",
        "D13-01: chain_id colliding with gateway_policies alias refuses GATEWAY_CHAIN_INVALID (chain_id_collision)",
        cr_coll_alias,
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "chain_id_collision"},
    )
    cr_noncontig = copy.deepcopy(cr_base)
    cr_noncontig["expected_chain_binding"] = {
        "chain_id": "corp-chain",
        "chain_digest_sha256": ch_dig_2,
        "connect_hop_index": 1,
        "hops": [
            {**hops_2_res[0], "hop_index": 0},
            {**hops_2_res[1], "hop_index": 2},
        ],
    }
    c.add(
        "ngtw-chain-noncontiguous-hop-index-refused",
        "D13-01: Non-contiguous hop_index [0, 2] refuses GATEWAY_CHAIN_INVALID (hop_index_non_contiguous)",
        cr_noncontig,
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "hop_index_non_contiguous"},
    )
    # BOTH GATEWAY_CHAIN_CYCLE reasons
    cr_dup_canon = copy.deepcopy(cr_base)
    cr_dup_canon["system_gateway_chains"]["corp-chain"]["hops"] = ["policy-hop", "policy-hop"]
    c.add(
        "ngtw-chain-dup-canonical-hop-refused",
        "D13-01: Duplicate canonical hop refuses GATEWAY_CHAIN_CYCLE (duplicate_canonical_hop)",
        cr_dup_canon,
        like=cr_ok,
        error="GATEWAY_CHAIN_CYCLE",
        out={"reason": "duplicate_canonical_hop"},
    )
    cr_alias_cyc = copy.deepcopy(cr_base)
    cr_alias_cyc["system_gateway_chains"]["corp-chain"]["hops"] = ["policy-hop", "pp-alias"]
    c.add(
        "ngtw-chain-alias-cycle-refused",
        "D13-01: Canonical hop plus its own alias refuses GATEWAY_CHAIN_CYCLE (alias_cycle_detected)",
        cr_alias_cyc,
        like=cr_ok,
        error="GATEWAY_CHAIN_CYCLE",
        out={"reason": "alias_cycle_detected"},
    )
    # exec live re-derivation mismatch -> LAUNCH_DIGEST_MISMATCH (gateway_chain_binding_mismatch)
    cr_mismatch = copy.deepcopy(cr_base)
    cr_mismatch["live_rederive_mismatch"] = True
    c.add(
        "ngtw-chain-live-rederive-mismatch-refused",
        "D13-01: Altered/stripped gateway_chain_binding at exec refuses LAUNCH_DIGEST_MISMATCH (gateway_chain_binding_mismatch)",
        cr_mismatch,
        like=cr_ok,
        error="LAUNCH_DIGEST_MISMATCH",
        out={"reason": "gateway_chain_binding_mismatch"},
    )
    # Also on home_launch_gate: lease_and_exec
    le_base = "sec-h01-pinned-admit-with-generation-addressed-projection"
    le_mm = c.inputs(le_base)
    le_mm["gateway_chain_binding_mismatch"] = True
    c.add(
        "lease-exec-gateway-chain-binding-mismatch-refused",
        "D13-01: lease_and_exec refuses live gateway_chain_binding mismatch with LAUNCH_DIGEST_MISMATCH",
        le_mm,
        like=le_base,
        error="LAUNCH_DIGEST_MISMATCH",
        out={"reason": "gateway_chain_binding_mismatch"},
    )

    # --- 2. chain_lifecycle (bidirectional secret channels, lost-ACK retry, 4 GATEWAY_CHAIN_BROKEN reasons, shared_pool) ---
    lc_base = {
        "op": "network_gateway",
        "action": "chain_lifecycle",
        "lifecycle_event": "acquire_hop",
        "transport": "stdio-json",
        "cap_secret_channel": {"purpose": "gateway_hop_cap", "channel": "inherited_fd", "handle_or_ref": "fd:6"},
        "secret_frame_bytes": 4096,
        "frame_operation_id": "a" * 32,
        "expected_operation_id": "a" * 32,
        "frame_lease_id": "gw-" + "d" * 16,
        "expected_lease_id": "gw-" + "d" * 16,
    }
    lc_ok = c.add(
        "ngtw-lifecycle-acquire-stdio-admit",
        "D13-01: chain_lifecycle admits bounded stdio-json bidirectional secret frame",
        lc_base,
        runner="profile_gate",
        module="network-gateway-v1",
        rules=["PR-NGTW-007"],
        out={"lifecycle_admitted": True, "action_taken": "acquire_hop"},
    )
    lc_uds = copy.deepcopy(lc_base)
    lc_uds["transport"] = "uds-ndjson"
    lc_uds["cap_secret_channel"]["handle_or_ref"] = "scm_rights:1"
    lc_uds["scm_num_fds"] = 1
    c.add(
        "ngtw-lifecycle-acquire-uds-scm1-admit",
        "D13-01: chain_lifecycle admits uds-ndjson SCM_RIGHTS with scm_num_fds==1 (§5 Rule 1)",
        lc_uds,
        like=lc_ok,
        out={"lifecycle_admitted": True, "action_taken": "acquire_hop"},
    )
    lc_win = copy.deepcopy(lc_base)
    lc_win["transport"] = "named-pipe-ndjson"
    lc_win["cap_secret_channel"]["handle_or_ref"] = "named_pipe:curator-hop-1#" + "a" * 32
    c.add(
        "ngtw-lifecycle-acquire-win-pipe-admit",
        "D13-01: chain_lifecycle admits Windows named-pipe-ndjson handle_or_ref (§5 Rule 1)",
        lc_win,
        like=lc_ok,
        out={"lifecycle_admitted": True, "action_taken": "acquire_hop"},
    )
    # Lost-ACK idempotent retry admit vs digest mismatch refusal
    lc_retry = {
        "op": "network_gateway",
        "action": "chain_lifecycle",
        "lifecycle_event": "lost_ack_retry",
        "previous_idempotency_digest": "ab" * 32,
        "idempotency_request_digest": "ab" * 32,
    }
    c.add(
        "ngtw-lifecycle-lost-ack-retry-match-admit",
        "D13-01: Lost-ACK retry with matching idempotency_request_digest reconciles existing lease cleanly (§5 Rule 2)",
        lc_retry,
        like=lc_ok,
        out={"lifecycle_admitted": True, "action_taken": "reconcile_retry"},
    )
    lc_retry_bad = dict(lc_retry, idempotency_request_digest="cd" * 32)
    c.add(
        "ngtw-lifecycle-lost-ack-retry-mismatch-refused",
        "D13-01: Lost-ACK retry with conflicting idempotency_request_digest refuses GATEWAY_CHAIN_BROKEN (secret_channel_failed)",
        lc_retry_bad,
        like=lc_ok,
        error="GATEWAY_CHAIN_BROKEN",
        out={"reason": "secret_channel_failed"},
    )
    # ALL 4 GATEWAY_CHAIN_BROKEN reasons
    for slug, ev, reason in (
        ("hop-acquire-fail", "hop_acquire_failed", "hop_acquire_failed"),
        ("hop-process-exit", "hop_process_exited", "hop_process_exited"),
        ("epoch-revoked", "epoch_revoked", "gateway_session_revoked"),
    ):
        c.add(
            f"ngtw-lifecycle-{slug}-refused",
            f"D13-01: chain_lifecycle {ev} triggers atomic rollback and refuses GATEWAY_CHAIN_BROKEN ({reason})",
            {"op": "network_gateway", "action": "chain_lifecycle", "lifecycle_event": ev, "acquired_hops": ["egress-hop"]},
            like=lc_ok,
            error="GATEWAY_CHAIN_BROKEN",
            out={"reason": reason},
        )
    for slug, mut in (
        ("oversize-frame", lambda d: d.__setitem__("secret_frame_bytes", 65537)),
        ("op-id-mismatch", lambda d: d.__setitem__("frame_operation_id", "f" * 32)),
        ("lease-id-mismatch", lambda d: d.__setitem__("frame_lease_id", "gw-" + "f" * 16)),
        ("scm-2-fds", lambda d: d.update({"transport": "uds-ndjson", "scm_num_fds": 2, "cap_secret_channel": {"purpose": "gateway_hop_cap", "channel": "inherited_fd", "handle_or_ref": "scm_rights:1"}})),
        ("bad-stdio-handle", lambda d: d["cap_secret_channel"].__setitem__("handle_or_ref", "fd:99")),
    ):
        bad_lc = copy.deepcopy(lc_base)
        mut(bad_lc)
        c.add(
            f"ngtw-lifecycle-{slug}-refused",
            f"D13-01: chain_lifecycle secret channel failure ({slug}) refuses GATEWAY_CHAIN_BROKEN (secret_channel_failed)",
            bad_lc,
            like=lc_ok,
            error="GATEWAY_CHAIN_BROKEN",
            out={"reason": "secret_channel_failed"},
        )
    # shared_pool stop with active holders -> LEASE_CONFLICT (gateway_pool_holders_active) vs force=true
    c.add(
        "ngtw-lifecycle-shared-pool-stop-holders-refused",
        "D13-01: Stopping shared_pool gateway with active holders without --force refuses LEASE_CONFLICT (gateway_pool_holders_active)",
        {"op": "network_gateway", "action": "chain_lifecycle", "lifecycle_event": "stop_shared_pool", "active_holders": 2, "force": False},
        like=lc_ok,
        error="LEASE_CONFLICT",
        out={"reason": "gateway_pool_holders_active"},
    )
    c.add(
        "ngtw-lifecycle-shared-pool-stop-force-admit",
        "D13-01: Stopping shared_pool gateway with force=true admits teardown",
        {"op": "network_gateway", "action": "chain_lifecycle", "lifecycle_event": "stop_shared_pool", "active_holders": 2, "force": True},
        like=lc_ok,
        out={"lifecycle_admitted": True, "action_taken": "stop_shared_pool"},
    )

    # --- 3. rpm_and_telemetry (midnight wrap, per_model > window > default, 429 & queue timeout, 18-field telemetry) ---
    rpm_pol = {
        "default_rpm": 60,
        "tz": "UTC",
        "windows": [{"name": "night", "start": "23:00", "end": "07:00", "rpm": 120}],
        "per_model_rpm": {"claude-opus-4": 20},
        "on_limit": "refuse_429",
        "max_queue_wait_ms": 5000,
    }
    telem_18 = {
        "ts_utc": "2026-12-14T11:00:00Z",
        "schema_version": 2,
        "session_id": "ses-" + "b" * 16,
        "launch_id": "2" * 32,
        "profile": "relux",
        "slot_tag": "blue",
        "harness": "claude-code",
        "gateway_id": "policy-hop",
        "hop_index": 0,
        "model": "claude-sonnet-4",
        "http_status": 200,
        "input_tokens": 100,
        "output_tokens": 50,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "latency_ms": 120,
        "rate_limited": False,
        "refusal_code": None,
    }
    rpm_ok = c.add(
        "ngtw-rpm-default-and-telemetry-admit",
        "D13-01: rpm_and_telemetry admits daytime default_rpm=60 and exact 18-field metadata-only telemetry record",
        {
            "op": "network_gateway",
            "action": "rpm_and_telemetry",
            "rpm_policy": rpm_pol,
            "model": "claude-sonnet-4",
            "local_hhmm": "12:00",
            "current_rpm": 59,
            "telemetry_record": telem_18,
        },
        runner="profile_gate",
        module="network-gateway-v1",
        rules=["PR-NGTW-007"],
        out={"effective_rpm": 60, "queued": False, "telemetry_admitted": True},
    )
    # Midnight wrap (23:30 and 02:00 hit night window rpm=120!)
    for slug, hhmm in (("wrap-2330", "23:30"), ("wrap-0200", "02:00")):
        c.add(
            f"ngtw-rpm-midnight-{slug}-admit",
            f"D13-01: rpm_policy overnight midnight-wrap window 23:00-07:00 applies rpm=120 at {hhmm}",
            {
                "op": "network_gateway",
                "action": "rpm_and_telemetry",
                "rpm_policy": rpm_pol,
                "model": "claude-sonnet-4",
                "local_hhmm": hhmm,
                "current_rpm": 100,
                "telemetry_record": telem_18,
            },
            like=rpm_ok,
            out={"effective_rpm": 120, "queued": False, "telemetry_admitted": True},
        )
    # per_model_rpm > window > default_rpm precedence (even at 02:00, claude-opus-4 caps at 20!)
    c.add(
        "ngtw-rpm-per-model-precedence-429-refused",
        "D13-01: per_model_rpm (20) overrides active night window (120) and refuses GATEWAY_RATE_LIMITED (rpm_limit_refused_429)",
        {
            "op": "network_gateway",
            "action": "rpm_and_telemetry",
            "rpm_policy": rpm_pol,
            "model": "claude-opus-4",
            "local_hhmm": "02:00",
            "current_rpm": 20,
            "telemetry_record": telem_18,
        },
        like=rpm_ok,
        error="GATEWAY_RATE_LIMITED",
        out={"reason": "rpm_limit_refused_429"},
    )
    # Queue mode: within max_queue_wait_ms admits (queued=True); exceeding refuses rpm_queue_timeout
    rpm_q = dict(rpm_pol, on_limit="queue", max_queue_wait_ms=2000)
    c.add(
        "ngtw-rpm-queue-within-wait-admit",
        "D13-01: rpm_policy on_limit='queue' admits request within max_queue_wait_ms",
        {
            "op": "network_gateway",
            "action": "rpm_and_telemetry",
            "rpm_policy": rpm_q,
            "model": "claude-sonnet-4",
            "local_hhmm": "12:00",
            "current_rpm": 60,
            "estimated_queue_wait_ms": 1500,
            "telemetry_record": telem_18,
        },
        like=rpm_ok,
        out={"effective_rpm": 60, "queued": True, "telemetry_admitted": True},
    )
    c.add(
        "ngtw-rpm-queue-timeout-refused",
        "D13-01: rpm_policy on_limit='queue' exceeding max_queue_wait_ms refuses GATEWAY_RATE_LIMITED (rpm_queue_timeout)",
        {
            "op": "network_gateway",
            "action": "rpm_and_telemetry",
            "rpm_policy": rpm_q,
            "model": "claude-sonnet-4",
            "local_hhmm": "12:00",
            "current_rpm": 60,
            "estimated_queue_wait_ms": 2001,
            "telemetry_record": telem_18,
        },
        like=rpm_ok,
        error="GATEWAY_RATE_LIMITED",
        out={"reason": "rpm_queue_timeout"},
    )
    # Telemetry secret/body leakage refused
    bad_telem = dict(telem_18, prompt_body="secret prompt")
    c.add(
        "ngtw-telemetry-prompt-body-refused",
        "D13-01: telemetry_sink refuses forbidden prompt_body field outside closed 18-field schema with WIRE_MEMBER",
        {
            "op": "network_gateway",
            "action": "rpm_and_telemetry",
            "rpm_policy": rpm_pol,
            "model": "claude-sonnet-4",
            "local_hhmm": "12:00",
            "current_rpm": 10,
            "telemetry_record": bad_telem,
        },
        like=rpm_ok,
        error="WIRE_MEMBER",
    )

    # --- 4. placeholder_swap (256-bit placeholder, 4-header strip incl. x-goog-api-key, Multi-Secret KMP) ---
    ph_tok = "a" * 64
    ph_tok_b = "b" * 64
    ps_base = {
        "op": "network_gateway",
        "action": "placeholder_swap",
        "session_placeholders": [
            {"session_id": "ses-" + "1" * 16, "provider_prefix": "/anthropic", "expected_wire_header": "X-Api-Key", "placeholder_token": ph_tok},
            {"session_id": "ses-" + "1" * 16, "provider_prefix": "/google", "expected_wire_header": "x-goog-api-key", "placeholder_token": ph_tok_b},
        ],
        "request_prefix": "/anthropic",
        "request_cap_valid": True,
        "request_header_name": "x-api-key",
        "request_header_value": ph_tok,
        "stripped_headers": ["Authorization", "X-Api-Key", "Chatgpt-Account-Id", "x-goog-api-key"],
        "response_body": "ok sk-real-ant-1234567890 and gkey-9876543210 done",
        "proxy_secrets": ["sk-real-ant-1234567890", "gkey-9876543210"],
    }
    ps_ok = c.add(
        "ngtw-placeholder-swap-kmp-admit",
        "D13-01: brokered_placeholder verifies cap + prefix placeholder, strips all 4 native auth headers, and runs Multi-Secret KMP redaction",
        ps_base,
        runner="profile_gate",
        module="network-gateway-v1",
        rules=["PR-NGTW-008"],
        out={
            "swap_admitted": True,
            "redacted_body": "ok [REDACTED] and [REDACTED] done",
            "redactions": 2,
        },
    )
    # Partial prefix overlap KMP test (kills naive find/replace bugs)
    ps_kmp_overlap = copy.deepcopy(ps_base)
    ps_kmp_overlap["proxy_secrets"] = ["aaab", "aab"]
    ps_kmp_overlap["response_body"] = "x aaab y aab z"
    c.add(
        "ngtw-placeholder-swap-kmp-overlap-admit",
        "D13-01: Multi-Secret KMP redacts overlapping secret patterns deterministically",
        ps_kmp_overlap,
        like=ps_ok,
        out={"swap_admitted": True, "redacted_body": "x [REDACTED] y [REDACTED] z", "redactions": 2},
    )
    # Cross-prefix reuse, invalid cap, duplicate triple, unstripped x-goog-api-key
    ps_cross = copy.deepcopy(ps_base)
    ps_cross["request_header_value"] = ph_tok_b
    c.add(
        "ngtw-placeholder-swap-cross-prefix-refused",
        "D13-01: Cross-prefix placeholder token reuse refuses NETWORK_ROUTE_CONFLICT",
        ps_cross,
        like=ps_ok,
        error="NETWORK_ROUTE_CONFLICT",
    )
    ps_bad_cap = copy.deepcopy(ps_base)
    ps_bad_cap["request_cap_valid"] = False
    c.add(
        "ngtw-placeholder-swap-bad-cap-refused",
        "D13-01: Invalid capability header on brokered_placeholder refuses NETWORK_ROUTE_CONFLICT",
        ps_bad_cap,
        like=ps_ok,
        error="NETWORK_ROUTE_CONFLICT",
    )
    ps_dup_triple = copy.deepcopy(ps_base)
    ps_dup_triple["session_placeholders"].append(dict(ps_base["session_placeholders"][0]))
    c.add(
        "ngtw-placeholder-swap-dup-triple-refused",
        "D13-01: Duplicate (session_id, provider_prefix, expected_wire_header) triple refuses NETWORK_ROUTE_CONFLICT",
        ps_dup_triple,
        like=ps_ok,
        error="NETWORK_ROUTE_CONFLICT",
    )
    ps_unstripped = copy.deepcopy(ps_base)
    ps_unstripped["stripped_headers"] = ["Authorization", "X-Api-Key", "Chatgpt-Account-Id"]  # missing x-goog-api-key!
    c.add(
        "ngtw-placeholder-swap-unstripped-x-goog-refused",
        "D13-01: Omitting x-goog-api-key from stripped native auth headers refuses NETWORK_ROUTE_CONFLICT",
        ps_unstripped,
        like=ps_ok,
        error="NETWORK_ROUTE_CONFLICT",
    )

    # --- 5. provider_gate: session_host_op multiplexed single-FD EnvSecretFrame ---
    sh_base = "session-host-admit-exact-65536-byte-payload"
    sh_mux = {
        "op": "session_host_op",
        "host_op": "spawn",
        "operation_id": "a" * 32,
        "recorded_argv": ["/usr/local/bin/claude"],
        "executed_argv": ["/usr/local/bin/claude"],
        "has_gateway_placeholder_bindings": True,
        "platform": "linux",
        "env_secret_channel": "scm_rights",
        "scm_num_fds": 1,
        "peer_cred_verified_accept": True,
        "peer_cred_verified_connect": True,
        "fd_is_readonly": True,
        "fd_is_fifo": True,
        "fd_cloexec_set": True,
        "nonblocking_read": True,
        "msg_cmsg_cloexec": True,
        "expected_env_secret_vars": ["OPENAI_API_KEY"],
        "expected_placeholder_env_vars": ["ANTHROPIC_AUTH_TOKEN"],
        "expected_placeholder_file_relpaths": ["openai-placeholder.json"],
        "env_secret_frame": {
            "type": "curator-env-secret-frame/2",
            "operation_id": "a" * 32,
            "frame_purposes": ["env_secret", "gateway_placeholder"],
            "env_secrets_b64": {"OPENAI_API_KEY": _b64_std(b"sk-demo")},
            "gateway_placeholders": {
                "operation_id": "a" * 32,
                "lease_id": "gw-" + "d" * 16,
                "env_vars_b64": {"ANTHROPIC_AUTH_TOKEN": _b64_std(b"ph-" + b"a" * 32)},
                "file_projections": [{"target_relpath": "openai-placeholder.json", "content_b64": _b64_std(b"{}")}],
            },
        },
    }
    sh_mux_ok = c.add(
        "sh-spawn-multiplexed-single-fd-admit",
        "D13-01: session-host/1 spawn admits single-FD multiplexed EnvSecretFrame with scm_num_fds==1",
        sh_mux,
        like=sh_base,
        rules=["CR-PROV-008", "PR-NGTW-008", "PR-SESS-003"],
        out={"argv_exact": True, "idempotent_replay": False},
    )
    for slug, mut, err in (
        ("scm-2-fds", lambda d: d.__setitem__("scm_num_fds", 2), "PROVIDER_PROTOCOL_ERROR"),
        ("missing-channel", lambda d: d.pop("env_secret_channel"), "PROVIDER_PROTOCOL_ERROR"),
        ("op-mismatch", lambda d: d["env_secret_frame"]["gateway_placeholders"].__setitem__("operation_id", "f" * 32), "WIRE_MEMBER"),
        ("key-overlap", lambda d: (d["env_secret_frame"]["env_secrets_b64"].__setitem__("ANTHROPIC_AUTH_TOKEN", _b64_std(b"x")), d.__setitem__("expected_env_secret_vars", ["OPENAI_API_KEY", "ANTHROPIC_AUTH_TOKEN"])), "WIRE_MEMBER"),
        ("missing-ph-var", lambda d: d["env_secret_frame"]["gateway_placeholders"]["env_vars_b64"].clear(), "WIRE_MEMBER"),
        ("missing-file-proj", lambda d: d["env_secret_frame"]["gateway_placeholders"]["file_projections"].clear(), "WIRE_MEMBER"),
    ):
        bad_sh = copy.deepcopy(sh_mux)
        mut(bad_sh)
        c.add(
            f"sh-spawn-multiplexed-{slug}-refused",
            f"D13-01: session-host/1 spawn multiplexed EnvSecretFrame rejects {slug} with {err}",
            bad_sh,
            like=sh_mux_ok,
            error=err,
        )


def _d13_05_sandbox_and_policy(c: _Cases) -> None:
    """D13-02: sandbox_runtime, policy_eval (Safe Absence, monotone precedence, knobs), harness_qual env_only."""
    # --- 1. profile_gate: sandbox_runtime ---
    sb_base: dict[str, Any] = {
        "op": "sandbox_runtime",
        "enabled_modules": ["core", "sandbox-runtime-v1"],
        "phase": "exec",
        "platform": "darwin",
        "containment_spec": _sample_containment(),
        "resolved_roots": {
            "STORE_RO": "/srv/curator/store",
            "SESSION_PROJECTION_RO": "/srv/curator/projections/ses-1",
            "HOME_SLOT_ROOT": "/srv/curator/homes/28ed5f60fd5bc05c9ddcbc756fce0797",
            "WORKSPACE_ROOT": "/srv/work/demo",
        },
        "resolved_endpoints": {"model_gw": "/run/curator/endpoints/model_gw.sock"},
        "realpath_checks": [{"root": "/srv/work/demo", "resolved": "/srv/work/demo/src"}],
        "post_start_verified": True,
        "home_lease_inherited": False,
        "permissions_level": "sandboxed_bypass",
        "posture": "standard",
        "workspace_root": "/srv/work/demo",
        "home_dir": "/srv/op/dev",
        "curator_root": "/srv/curator",
        "worktree_shared_git_rw": False,
        "real_secret_in_sandbox": False,
    }
    sb_ok = c.add(
        "sbox-darwin-tier2-bypass-admit",
        "D13-02: sandbox_runtime admits macOS Tier 2 sandboxed_bypass with all 5 preconditions satisfied",
        sb_base,
        runner="profile_gate",
        module="sandbox-runtime-v1",
        rules=["PR-SBOX-001", "PR-SBOX-002", "PR-SBOX-003", "PR-SBOX-004", "PR-SBOX-005"],
        out={"sandbox_admitted": True, "realized_containment_tier": "tier2_os_sandbox"},
    )
    sb_linux = copy.deepcopy(sb_base)
    sb_linux["platform"] = "linux"
    c.add(
        "sbox-linux-tier2-bypass-admit",
        "D13-02: sandbox_runtime admits Linux bwrap Tier 2 sandboxed_bypass",
        sb_linux,
        like=sb_ok,
        out={"sandbox_admitted": True, "realized_containment_tier": "tier2_os_sandbox"},
    )
    sb_dis = copy.deepcopy(sb_base)
    sb_dis["enabled_modules"] = ["core"]
    c.add(
        "sbox-module-disabled-refused",
        "D13-02: sandbox_runtime refuses MODULE_UNSUPPORTED when sandbox-runtime-v1 disabled",
        sb_dis,
        like=sb_ok,
        error="MODULE_UNSUPPORTED",
    )
    # Windows fail-closed -> CONTAINMENT_UNAVAILABLE (sandbox_platform_unsupported)
    sb_win = copy.deepcopy(sb_base)
    sb_win["platform"] = "windows"
    c.add(
        "sbox-windows-unsupported-refused",
        "D13-02: sandbox_runtime fails closed on Windows with CONTAINMENT_UNAVAILABLE (sandbox_platform_unsupported)",
        sb_win,
        like=sb_ok,
        error="CONTAINMENT_UNAVAILABLE",
        out={"reason": "sandbox_platform_unsupported"},
    )
    sb_postfail = copy.deepcopy(sb_base)
    sb_postfail["post_start_verified"] = False
    c.add(
        "sbox-post-start-failed-refused",
        "D13-02: sandbox_runtime post-start qualification failure refuses CONTAINMENT_UNAVAILABLE (post_start_containment_failed)",
        sb_postfail,
        like=sb_ok,
        error="CONTAINMENT_UNAVAILABLE",
        out={"reason": "post_start_containment_failed"},
    )

    # ALL 5 SANDBOX_PROFILE_INVALID reasons (incl. dot-segment, legacy ro_paths smuggling, symlink escape!)
    for slug, mut, reason in (
        ("concrete-sym-ro", lambda d: d["containment_spec"]["sandbox_policy"].__setitem__("symbolic_ro_mounts", ["/etc/hosts"]), "concrete_path_in_plan"),
        ("concrete-legacy-ro", lambda d: d["containment_spec"].__setitem__("ro_paths", ["/tmp/smuggled"]), "concrete_path_in_plan"),
        ("concrete-legacy-rw", lambda d: d["containment_spec"].__setitem__("rw_paths", ["/var/tmp/smuggled"]), "concrete_path_in_plan"),
        ("dotdot-mount", lambda d: d["containment_spec"]["sandbox_policy"].__setitem__("symbolic_ro_mounts", ["${WORKSPACE_ROOT}/../secret"]), "concrete_path_in_plan"),
        ("symlink-escape", lambda d: d.__setitem__("realpath_checks", [{"root": "/srv/work/demo", "resolved": "/etc/passwd"}]), "concrete_path_in_plan"),
        (
            "dup-endpoint-id",
            lambda d: d["containment_spec"]["sandbox_policy"]["network_policy"].__setitem__(
                "allowed_endpoints",
                [
                    {"channel_id": "model_gw", "kind": "model_gateway", "transport": "uds", "endpoint_ref": "${ENDPOINT:model_gw}"},
                    {"channel_id": "model_gw", "kind": "mcp_bridge", "transport": "uds", "endpoint_ref": "${ENDPOINT:model_gw}"},
                ],
            ),
            "duplicate_endpoint_channel_id",
        ),
        ("unresolved-endpoint", lambda d: d.__setitem__("resolved_endpoints", {}), "unresolved_endpoint_placeholder"),
        ("sessions-dir-exposed", lambda d: d["resolved_roots"].__setitem__("SESSION_PROJECTION_RO", "/srv/curator/sessions"), "session_state_exposed_in_sandbox"),
        ("caps-json-exposed", lambda d: d["resolved_roots"].__setitem__("SESSION_PROJECTION_RO", "/srv/curator/sessions/ses-1.caps.json"), "session_state_exposed_in_sandbox"),
        ("tier2-required-false", lambda d: d["containment_spec"].__setitem__("required", False), "containment_field_mismatch"),
        ("deny-netiso-false", lambda d: d["containment_spec"].__setitem__("network_isolated", False), "containment_field_mismatch"),
        ("home-lease-inherited", lambda d: d.__setitem__("home_lease_inherited", True), "containment_field_mismatch"),
    ):
        bad_sb = copy.deepcopy(sb_base)
        mut(bad_sb)
        c.add(
            f"sbox-profile-invalid-{slug}-refused",
            f"D13-02: sandbox_runtime rejects {slug} with SANDBOX_PROFILE_INVALID ({reason})",
            bad_sb,
            like=sb_ok,
            error="SANDBOX_PROFILE_INVALID",
            out={"reason": reason},
        )

    # ALL 6 SANDBOX_REQUIRED_FOR_BYPASS reasons
    for slug, mut, reason in (
        ("tier1-inactive", lambda d: (d["containment_spec"]["sandbox_policy"].__setitem__("containment_tier", "tier1_cooperative"), d["containment_spec"].__setitem__("required", False)), "tier2_sandbox_inactive"),
        ("egress-allow", lambda d: (d["containment_spec"]["sandbox_policy"]["network_policy"].__setitem__("default_egress", "allow"), d["containment_spec"].__setitem__("network_isolated", False)), "network_egress_not_denied"),
        ("ws-root-slash", lambda d: d.__setitem__("workspace_root", "/"), "workspace_hygiene_failed"),
        ("ws-root-home", lambda d: d.__setitem__("workspace_root", "/srv/op/dev"), "workspace_hygiene_failed"),
        ("ws-root-curator", lambda d: d.__setitem__("workspace_root", "/srv/curator"), "workspace_hygiene_failed"),
        ("ws-shared-git-rw", lambda d: d.__setitem__("worktree_shared_git_rw", True), "workspace_hygiene_failed"),
        ("real-secret", lambda d: d.__setitem__("real_secret_in_sandbox", True), "real_secret_in_sandbox"),
        ("destr-hardened", lambda d: d.update({"posture": "hardened", "allow_destructive_bypass_in_sandbox": True, "machine_allow_destructive_bypass_in_sandbox": True, "profile_allow_destructive_bypass_in_sandbox": True, "destructive_bypass_qualified": True}), "destructive_bypass_forbidden_in_hardened"),
        ("destr-machine-only", lambda d: d.update({"allow_destructive_bypass_in_sandbox": True, "machine_allow_destructive_bypass_in_sandbox": True, "profile_allow_destructive_bypass_in_sandbox": False, "destructive_bypass_qualified": True}), "destructive_bypass_double_opt_in_missing"),
        ("destr-profile-only", lambda d: d.update({"allow_destructive_bypass_in_sandbox": True, "machine_allow_destructive_bypass_in_sandbox": False, "profile_allow_destructive_bypass_in_sandbox": True, "destructive_bypass_qualified": True}), "destructive_bypass_double_opt_in_missing"),
    ):
        bad_sb = copy.deepcopy(sb_base)
        mut(bad_sb)
        c.add(
            f"sbox-bypass-{slug}-refused",
            f"D13-02: sandbox_runtime rejects {slug} with SANDBOX_REQUIRED_FOR_BYPASS ({reason})",
            bad_sb,
            like=sb_ok,
            error="SANDBOX_REQUIRED_FOR_BYPASS",
            out={"reason": reason},
        )
    sb_destr_unqual = copy.deepcopy(sb_base)
    sb_destr_unqual.update(
        {
            "allow_destructive_bypass_in_sandbox": True,
            "machine_allow_destructive_bypass_in_sandbox": True,
            "profile_allow_destructive_bypass_in_sandbox": True,
            "destructive_bypass_qualified": False,
        }
    )
    c.add(
        "sbox-bypass-destr-unqualified-refused",
        "D13-02: sandbox_runtime rejects unqualified destructive bypass despite double opt-in with QUALIFICATION_REQUIRED",
        sb_destr_unqual,
        like=sb_ok,
        error="QUALIFICATION_REQUIRED",
    )
    # Positive double opt-in for destructive bypass in standard posture
    sb_destr_ok = copy.deepcopy(sb_base)
    sb_destr_ok.update(
        {
            "allow_destructive_bypass_in_sandbox": True,
            "machine_allow_destructive_bypass_in_sandbox": True,
            "profile_allow_destructive_bypass_in_sandbox": True,
            "destructive_bypass_qualified": True,
        }
    )
    c.add(
        "sbox-destructive-bypass-double-optin-standard-admit",
        "D13-02: sandbox_runtime admits allow_destructive_bypass_in_sandbox in standard posture with explicit Machine+Profile double opt-in and qualification",
        sb_destr_ok,
        like=sb_ok,
        out={"sandbox_admitted": True, "realized_containment_tier": "tier2_os_sandbox"},
    )

    # --- 2. policy_eval: system_policy_layer (Safe Absence, monotone precedence, deterministic 3-way precedence) ---
    spl_base = "d12-pe-spl-standard-native-bypass-admit"
    # Safe Absence: sandbox-runtime-v1 disabled -> native bypass admits in standard posture!
    spl_safe_abs = c.add(
        "pe-spl-safe-absence-native-bypass-admit",
        "D13-02: Under Safe Absence (sandbox-runtime-v1 disabled), native bypass in standard posture admits",
        {
            "op": "system_policy_layer",
            "system_posture": "standard",
            "machine_permissions_level": "bypass",
            "permissions_mapping": "native",
            "sandbox_required_for_bypass": True,
            "enabled_modules": ["core"],
        },
        like=spl_base,
        rules=["CR-PLCY-001", "PR-SBOX-005"],
        out={"effective_permissions_level": "bypass", "origin": "machine", "overridden_layers": []},
    )
    # Active sandbox-runtime-v1 + required_for_bypass=true blocks unsandboxed bypass!
    c.add(
        "pe-spl-active-sandbox-required-blocks-bypass-refused",
        "D13-02: Active sandbox-runtime-v1 with sandbox.required_for_bypass=true refuses unsandboxed bypass (SANDBOX_REQUIRED_FOR_BYPASS)",
        {
            "op": "system_policy_layer",
            "system_posture": "standard",
            "machine_permissions_level": "bypass",
            "permissions_mapping": "qualified",
            "sandbox_enabled": False,
            "sandbox_required_for_bypass": True,
            "sandbox_containment_tier": "tier0_uncontained",
            "enabled_modules": ["core", "sandbox-runtime-v1"],
        },
        like=spl_safe_abs,
        module="sandbox-runtime-v1",
        error="SANDBOX_REQUIRED_FOR_BYPASS",
        out={"reason": "tier2_sandbox_inactive"},
    )
    # Monotone precedence (§5 Rule 4): CLI sandboxed_bypass over System prompt refuses POLICY_WIDENING_FORBIDDEN BEFORE sandbox checks!
    c.add(
        "pe-spl-monotone-precedence-before-sandbox-refused",
        "D13-02: CLI sandboxed_bypass over System floor 'prompt' refuses POLICY_WIDENING_FORBIDDEN strictly before SANDBOX_REQUIRED_FOR_BYPASS (§5 Rule 4)",
        {
            "op": "system_policy_layer",
            "system_posture": "standard",
            "system_permissions_level": "prompt",
            "cli_permissions_level": "sandboxed_bypass",
            "sandbox_enabled": False,
            "sandbox_containment_tier": "tier0_uncontained",
            "enabled_modules": ["core", "sandbox-runtime-v1"],
        },
        like=spl_safe_abs,
        module="core",
        error="POLICY_WIDENING_FORBIDDEN",
    )
    # Project/profile clamping under System floor
    c.add(
        "pe-spl-project-clamped-to-system-prompt-admit",
        "D13-02: Weaker project_permissions_level='sandboxed_bypass' is clamped to System floor 'prompt'",
        {
            "op": "system_policy_layer",
            "system_posture": "standard",
            "system_permissions_level": "prompt",
            "profile_permissions_level": "prompt",
            "project_permissions_level": "sandboxed_bypass",
        },
        like=spl_safe_abs,
        out={"effective_permissions_level": "prompt", "origin": "system", "overridden_layers": ["project"]},
    )
    # Deterministic 3-way refusal precedence (SLOT_AUTH_MODE_UNSUPPORTED > AUTH_SCOPED_ENV_REFUSED > SANDBOX_REQUIRED_FOR_BYPASS)
    spl_sb_ok = c.add(
        "pe-spl-sandboxed-bypass-valid-admit",
        "D13-02: sandboxed_bypass with Tier 2, default_egress='deny', clean workspace, and qualified brokered_placeholder admits",
        {
            "op": "system_policy_layer",
            "system_posture": "hardened",
            "system_permissions_level": "sandboxed_bypass",
            "sandbox_enabled": True,
            "sandbox_containment_tier": "tier2_os_sandbox",
            "sandbox_default_egress": "deny",
            "workspace_hygiene_ok": True,
            "workspace_root": "/srv/work/demo",
            "real_secret_in_sandbox": False,
            "slot_auth_mode": "brokered_placeholder",
            "slot_auth_mode_supported": True,
            "placeholder_oauth_qualified": True,
            "slot_uses_vendor_oauth": True,
            "mcp_mode_c_active": False,
            "enabled_modules": ["core", "sandbox-runtime-v1"],
        },
        like=spl_safe_abs,
        module="sandbox-runtime-v1",
        rules=["PR-SBOX-005", "PR-MCPV-006"],
        out={"effective_permissions_level": "sandboxed_bypass", "origin": "system", "overridden_layers": []},
    )
    # Precedence 1: All three violated -> SLOT_AUTH_MODE_UNSUPPORTED wins!
    c.add(
        "pe-spl-precedence-1-slot-mode-beats-modec-and-sandbox-refused",
        "D13-07: Deterministic precedence evaluates SLOT_AUTH_MODE_UNSUPPORTED before AUTH_SCOPED_ENV_REFUSED and SANDBOX_REQUIRED_FOR_BYPASS",
        {
            **c.inputs(spl_sb_ok),
            "slot_auth_mode": "symlink_subscription",
            "slot_auth_mode_supported": False,
            "mcp_mode_c_active": True,
            "mcp_mode_c_waived": False,
            "real_secret_in_sandbox": True,
        },
        like=spl_safe_abs,
        module="core",
        error="SLOT_AUTH_MODE_UNSUPPORTED",
        out={"reason": "symlink_subscription_unqualified"},
    )
    # Precedence 2: Slot mode valid, Mode C unwaived + real_secret -> AUTH_SCOPED_ENV_REFUSED wins!
    c.add(
        "pe-spl-precedence-2-modec-beats-sandbox-refused",
        "D13-07: Deterministic precedence evaluates AUTH_SCOPED_ENV_REFUSED before SANDBOX_REQUIRED_FOR_BYPASS",
        {
            **c.inputs(spl_sb_ok),
            "mcp_mode_c_active": True,
            "mcp_mode_c_waived": False,
            "real_secret_in_sandbox": True,
        },
        like=spl_safe_abs,
        module="mcp-v1",
        error="AUTH_SCOPED_ENV_REFUSED",
        out={"reason": "mode_c_refused_in_tier2_hardened"},
    )
    # Precedence 3: Slot mode valid, Mode C waived, combined with sandboxed_bypass -> SANDBOX_REQUIRED_FOR_BYPASS (real_secret_in_sandbox)!
    c.add(
        "pe-spl-precedence-3-waived-modec-hits-sandbox-secret-refused",
        "D13-07: Waived Mode C combined with sandboxed_bypass refuses SANDBOX_REQUIRED_FOR_BYPASS (real_secret_in_sandbox)",
        {
            **c.inputs(spl_sb_ok),
            "mcp_mode_c_active": True,
            "mcp_mode_c_waived": True,
            "real_secret_in_sandbox": True,
        },
        like=spl_sb_ok,
        error="SANDBOX_REQUIRED_FOR_BYPASS",
        out={"reason": "real_secret_in_sandbox"},
    )

    # --- 3. policy_eval: compose_knobs for ALL 6 new knobs + updated permissions.level ---
    ck_base = "sec-d4-policy-compose-knobs-superset-only-admit"
    for slug, addr, hi, lo, eff, ovr in (
        ("perm-level-narrow", ["permissions", "level"], "bypass", "sandboxed_bypass", "sandboxed_bypass", False),
        ("perm-level-clamp", ["permissions", "level"], "prompt", "sandboxed_bypass", "prompt", True),
        ("custody-narrow", ["security", "min_custody_tier"], "tier1_5_vault_proxy_no_export", "tier2_app_bound_keychain", "tier2_app_bound_keychain", False),
        ("custody-clamp", ["security", "min_custody_tier"], "tier2_app_bound_keychain", "tier1_5_vault_proxy_no_export", "tier2_app_bound_keychain", True),
        ("sbox-enabled-true-wins", ["sandbox", "enabled"], True, False, True, True),
        ("sbox-req-bypass-true-wins", ["sandbox", "required_for_bypass"], True, False, True, True),
        ("destr-sandbox-false-wins", ["permissions", "allow_destructive_bypass_in_sandbox"], False, True, False, True),
        ("slot-cloning-false-wins", ["environments", "allow_slot_cloning"], False, True, False, True),
        ("brokers-subset", ["sandbox", "allowed_service_brokers"], ["broker-a", "broker-b"], ["broker-a"], ["broker-a"], False),
    ):
        c.add(
            f"pe-compose-{slug}-admit",
            f"D13-02..06: compose_knobs enforces monotone direction for {addr}",
            {"op": "compose_knobs", "address": addr, "higher": hi, "lower": lo, "lower_is_cli": False},
            like=ck_base,
            out={"effective": eff, "overridden": ovr},
        )
    c.add(
        "pe-compose-brokers-cli-widening-refused",
        "D13-03: compose_knobs refuses CLI widening sandbox.allowed_service_brokers beyond System allowlist",
        {"op": "compose_knobs", "address": ["sandbox", "allowed_service_brokers"], "higher": ["broker-a"], "lower": ["broker-a", "evil-broker"], "lower_is_cli": True},
        like=ck_base,
        error="POLICY_WIDENING_FORBIDDEN",
    )
    c.add(
        "pe-compose-custody-cli-downgrade-refused",
        "D13-05: compose_knobs refuses CLI downgrading security.min_custody_tier from tier2 to tier1_5",
        {"op": "compose_knobs", "address": ["security", "min_custody_tier"], "higher": "tier2_app_bound_keychain", "lower": "tier1_5_vault_proxy_no_export", "lower_is_cli": True},
        like=ck_base,
        error="POLICY_WIDENING_FORBIDDEN",
    )

    # --- 4. profile_gate: harness_qual (env_only bypass + slot_auth_mode) ---
    hq_base = "qual-admit-qualified-patch-bump"
    hq_env_ok = c.add(
        "hq-opencode-env-only-bypass-admit",
        "D13-02: harness_qual admits opencode env_only bypass via OPENCODE_CONFIG_CONTENT with empty bypass_argv",
        {
            "op": "harness_qual",
            "qualification_record_present": True,
            "bypass_mode": "env_only",
            "bypass_env_var": "OPENCODE_CONFIG_CONTENT",
            "bypass_argv": [],
            "slot_auth_mode": "brokered_placeholder",
            "supported_slot_auth_modes": ["brokered_placeholder", "none"],
            "placeholder_oauth_qualified": True,
            "uses_vendor_oauth": True,
        },
        like=hq_base,
        rules=["PR-QUAL-001", "PR-SBOX-005"],
        out={"qualified": True},
    )
    c.add(
        "hq-env-only-nonempty-argv-refused",
        "D13-02: harness_qual refuses env_only bypass carrying non-empty bypass_argv with QUALIFICATION_REQUIRED",
        {
            "op": "harness_qual",
            "qualification_record_present": True,
            "bypass_mode": "env_only",
            "bypass_env_var": "OPENCODE_CONFIG_CONTENT",
            "bypass_argv": ["--auto"],
        },
        like=hq_env_ok,
        error="QUALIFICATION_REQUIRED",
    )
    c.add(
        "hq-slot-auth-symlink-unqualified-refused",
        "D13-06: harness_qual refuses unqualified symlink_subscription with SLOT_AUTH_MODE_UNSUPPORTED",
        {
            "op": "harness_qual",
            "qualification_record_present": True,
            "slot_auth_mode": "symlink_subscription",
            "supported_slot_auth_modes": ["brokered_placeholder", "none"],
        },
        like=hq_env_ok,
        error="SLOT_AUTH_MODE_UNSUPPORTED",
        out={"reason": "symlink_subscription_unqualified"},
    )


def _d13_06_custody_and_service_broker(c: _Cases) -> None:
    """D13-03/D13-05: custody_signer (tiers, caller auth, sign, two-phase vault), service_broker, mcp_gate Mode C, admin_token_bootstrap."""
    # --- 1. custody_signer: check_custody ---
    cc_base = {
        "op": "custody_signer",
        "action": "check_custody",
        "enabled_modules": ["core", "custody-signer-v1"],
        "platform": "darwin",
        "min_custody_tier": "tier2_app_bound_keychain",
        "realized_custody_tier": "tier2_app_bound_keychain",
        "caller_signature_valid": True,
        "caller_debugged_or_unhardened": False,
        "caller_peer_cred_matches": True,
    }
    cc_ok = c.add(
        "custody-check-tier2-darwin-admit",
        "D13-05: custody_signer check_custody admits tier2_app_bound_keychain with verified hardened caller",
        cc_base,
        runner="profile_gate",
        module="custody-signer-v1",
        rules=["PR-CUST-001"],
        out={"custody_admitted": True, "realized_custody_tier": "tier2_app_bound_keychain"},
    )
    c.add(
        "custody-check-tier3-over-tier2-admit",
        "D13-05: custody_signer admits tier3_hardware_non_exportable satisfying tier2_app_bound_keychain floor",
        dict(cc_base, realized_custody_tier="tier3_hardware_non_exportable"),
        like=cc_ok,
        out={"custody_admitted": True, "realized_custody_tier": "tier3_hardware_non_exportable"},
    )
    c.add(
        "custody-check-module-disabled-refused",
        "D13-05: custody_signer refuses MODULE_UNSUPPORTED when custody-signer-v1 disabled",
        dict(cc_base, enabled_modules=["core"]),
        like=cc_ok,
        error="MODULE_UNSUPPORTED",
    )
    # BOTH CUSTODY_TIER_INSUFFICIENT reasons
    c.add(
        "custody-tier-1-5-refused-for-tier2-floor",
        "D13-05: tier1_5_vault_proxy_no_export refuses tier2_app_bound_keychain floor with CUSTODY_TIER_INSUFFICIENT (tier1_5_refused_for_tier2_floor)",
        dict(cc_base, realized_custody_tier="tier1_5_vault_proxy_no_export"),
        like=cc_ok,
        error="CUSTODY_TIER_INSUFFICIENT",
        out={"reason": "tier1_5_refused_for_tier2_floor"},
    )
    c.add(
        "custody-tier-1-below-tier1-5-refused",
        "D13-05: tier1_same_uid_scripting below min_custody_tier refuses CUSTODY_TIER_INSUFFICIENT (provider_below_min_custody_tier)",
        dict(cc_base, min_custody_tier="tier1_5_vault_proxy_no_export", realized_custody_tier="tier1_same_uid_scripting"),
        like=cc_ok,
        error="CUSTODY_TIER_INSUFFICIENT",
        out={"reason": "provider_below_min_custody_tier"},
    )
    # Caller verification CUSTODY_CALLER_UNAUTHORIZED (3 reasons)
    for slug, mut, reason in (
        ("sig-invalid", {"caller_signature_valid": False}, "caller_signature_invalid"),
        ("debugged", {"caller_debugged_or_unhardened": True}, "caller_debugged_or_unhardened"),
        ("peer-cred", {"caller_peer_cred_matches": False}, "caller_peer_cred_mismatch"),
    ):
        c.add(
            f"custody-caller-{slug}-refused",
            f"D13-05: custody_signer check_custody refuses {slug} with CUSTODY_CALLER_UNAUTHORIZED ({reason})",
            dict(cc_base, **mut),
            like=cc_ok,
            error="CUSTODY_CALLER_UNAUTHORIZED",
            out={"reason": reason},
        )

    # --- 2. custody_signer: sign (strict profile separation + 3 mandatory checks) ---
    sl_obj = {"type": "seallink-invocation/1", "action": "compute"}
    sl_b64 = _b64_std(_canonical(sl_obj))
    sl_pre = pqc.h_tag("seallink-invocation/1", _canonical(sl_obj)).hex()
    cur_obj = {"type": "curator-skill/2", "name": "s", "version": "1.0.0"}
    cur_b64 = _b64_std(_canonical(cur_obj))
    cur_pre = pqc.h_tag512("curator-skill/2", _canonical(cur_obj)).hex()

    sign_sl_base = {
        "op": "custody_signer",
        "action": "sign",
        "enabled_modules": ["core", "custody-signer-v1"],
        "key_profile": "seallink_v1",
        "key_role": "agent_device",
        "key_algorithm": "bip340",
        "allowed_object_types": ["seallink-invocation/1", "seallink-receipt/1"],
        "request_profile": "seallink_v1",
        "request_key_role": "agent_device",
        "request_object_type": "seallink-invocation/1",
        "request_algorithm": "bip340",
        "jcs_payload_b64": sl_b64,
        "raw_hash_sign_attempted": False,
        "caller_policy_authorized": True,
    }
    sign_ok = c.add(
        "custody-sign-seallink-bip340-admit",
        "D13-03: custody_signer sign admits seallink_v1 bip340 with 32-byte H_tag and omits alg",
        sign_sl_base,
        runner="profile_gate",
        module="custody-signer-v1",
        rules=["PR-CUST-003", "PR-CUST-004"],
        out={"sign_admitted": True, "profile": "seallink_v1", "preimage_digest": sl_pre, "preimage_bytes": 32},
    )
    c.add(
        "custody-sign-curator-v2-mldsa65-admit",
        "D13-03: custody_signer sign admits curator_v2 ml-dsa-65 with 64-byte H_tag512",
        {
            "op": "custody_signer",
            "action": "sign",
            "enabled_modules": ["core", "custody-signer-v1"],
            "key_profile": "curator_v2",
            "key_role": "release_issuer",
            "key_algorithm": "ml-dsa-65",
            "allowed_object_types": ["curator-skill/2"],
            "request_profile": "curator_v2",
            "request_key_role": "release_issuer",
            "request_object_type": "curator-skill/2",
            "request_algorithm": "ml-dsa-65",
            "jcs_payload_b64": cur_b64,
            "raw_hash_sign_attempted": False,
            "caller_policy_authorized": True,
        },
        like=sign_ok,
        out={"sign_admitted": True, "profile": "curator_v2", "preimage_digest": cur_pre, "preimage_bytes": 64, "alg": "ml-dsa-65"},
    )
    # Signer refusal checks (raw hash, profile/role/alg/type mismatch, caller_policy_authorized=false, headless FIDO2)
    for slug, mut, reason in (
        ("profile-mismatch", {"request_profile": "curator_v2"}, "signer_profile_role_mismatch"),
        ("role-mismatch", {"request_key_role": "guardian"}, "signer_profile_role_mismatch"),
        ("type-not-allowed", {"request_object_type": "seallink-grant/1", "jcs_payload_b64": _b64_std(_canonical({"type": "seallink-grant/1"}))}, "signer_profile_role_mismatch"),
        ("cross-profile-alg", {"key_algorithm": "ml-dsa-65", "request_algorithm": "ml-dsa-65"}, "signer_profile_role_mismatch"),
        ("policy-unauthorized", {"caller_policy_authorized": False}, "signer_policy_unauthorized"),
    ):
        c.add(
            f"custody-sign-{slug}-refused",
            f"D13-03: custody_signer sign refuses {slug} with CUSTODY_CALLER_UNAUTHORIZED ({reason})",
            dict(sign_sl_base, **mut),
            like=sign_ok,
            error="CUSTODY_CALLER_UNAUTHORIZED",
            out={"reason": reason},
        )
    c.add(
        "custody-sign-raw-hash-attempt-refused",
        "D13-03: custody_signer sign rejects untagged raw hash signing attempt with WIRE_MEMBER",
        dict(sign_sl_base, raw_hash_sign_attempted=True),
        like=sign_ok,
        error="WIRE_MEMBER",
    )
    c.add(
        "custody-sign-fido2-headless-refused",
        "D13-03: custody_signer sign with fido2-es256 presence='uv' in headless session refuses INTERACTION_REQUIRED",
        {
            **sign_sl_base,
            "key_algorithm": "fido2-es256",
            "request_algorithm": "fido2-es256",
            "rp_id": "seallink.example",
            "presence": "uv",
            "headless": True,
        },
        like=sign_ok,
        error="INTERACTION_REQUIRED",
        out={"reason": "attended_fido_touch_required"},
    )
    c.add(
        "custody-sign-payload-type-mismatch-refused",
        "D13-03: custody_signer sign refuses jcs_payload_b64 whose embedded type != request_object_type with WIRE_MEMBER",
        dict(sign_sl_base, jcs_payload_b64=_b64_std(_canonical({"type": "seallink-receipt/1"}))),
        like=sign_ok,
        error="WIRE_MEMBER",
    )

    # --- 3. custody_signer: vault_recover (two-phase commit, crash recovery, 256 KiB cap, post-crash nonce uniqueness) ---
    v_aad_sha = _sha(_vault_aad("gateway-anthropic", "acct-1", 2))
    vr_base = {
        "op": "custody_signer",
        "action": "vault_recover",
        "enabled_modules": ["core", "custody-signer-v1"],
        "vault_service": "gateway-anthropic",
        "vault_account_id": "acct-1",
        "vault_ciphertext_bytes": 4096,
        "manifest_version": 2,
        "manifest_sha256": "aa" * 32,
        "blob_versions_present": [2, 3],
        "blob_sha256_by_version": {"2": "aa" * 32, "3": "bb" * 32},
        "aad_matches": True,
        "previous_nonces_hex": ["11" * 12, "22" * 12],
        "proposed_nonce_hex": "33" * 12,
        "nonce_derived_from_version": False,
    }
    vr_ok = c.add(
        "custody-vault-crash-recovery-orphan-gc-admit",
        "D13-05: Two-phase vault crash recovery preserves committed v2, removes uncommitted orphan v3, and verifies fresh 96-bit CSPRNG nonce (§5 Rule 8)",
        vr_base,
        runner="profile_gate",
        module="custody-signer-v1",
        rules=["PR-CUST-002"],
        out={"vault_admitted": True, "active_version": 2, "aad_sha256": v_aad_sha, "orphan_versions_removed": [3]},
    )
    c.add(
        "custody-vault-exact-256kib-admit",
        "D13-05: Vault ciphertext at exact 262144-byte max_vault_ciphertext_bytes ceiling admits",
        dict(vr_base, vault_ciphertext_bytes=262144, blob_versions_present=[2], blob_sha256_by_version={"2": "aa" * 32}),
        like=vr_ok,
        out={"vault_admitted": True, "active_version": 2, "aad_sha256": v_aad_sha, "orphan_versions_removed": []},
    )
    c.add(
        "custody-vault-exceeds-256kib-refused",
        "D13-05: Vault ciphertext 262145 bytes (> max_vault_ciphertext_bytes) refuses RESOURCE_LIMIT_EXCEEDED",
        dict(vr_base, vault_ciphertext_bytes=262145),
        like=vr_ok,
        error="RESOURCE_LIMIT_EXCEEDED",
    )
    for slug, mut, err in (
        ("aad-mismatch", {"aad_matches": False}, "CRYPTO_DIGEST_MISMATCH"),
        ("blob-hash-mismatch", {"blob_sha256_by_version": {"2": "ff" * 32, "3": "bb" * 32}}, "CRYPTO_DIGEST_MISMATCH"),
        ("committed-blob-missing", {"blob_versions_present": [3], "blob_sha256_by_version": {"3": "bb" * 32}}, "CRYPTO_DIGEST_MISMATCH"),
        ("nonce-reused-after-crash", {"proposed_nonce_hex": "22" * 12}, "CRYPTO_SIGNATURE_INVALID"),
        ("nonce-derived-from-version", {"nonce_derived_from_version": True}, "CRYPTO_SIGNATURE_INVALID"),
    ):
        c.add(
            f"custody-vault-{slug}-refused",
            f"D13-05: Two-phase vault_recover rejects {slug} with {err}",
            dict(vr_base, **mut),
            like=vr_ok,
            error=err,
        )

    # --- 4. service_broker (4 actions: authorize_broker, peer_bind, adapter_check, request_scope) ---
    sb_auth_ok = c.add(
        "sbrk-authorize-allowlisted-admit",
        "D13-03: service_broker authorize_broker admits broker in sandbox.allowed_service_brokers",
        {
            "op": "service_broker",
            "action": "authorize_broker",
            "enabled_modules": ["core", "service-broker-v1"],
            "broker_id": "corp-broker",
            "allowed_service_brokers": ["corp-broker", "gh-broker"],
        },
        runner="profile_gate",
        module="service-broker-v1",
        rules=["PR-SBRK-001"],
        out={"broker_admitted": True, "action": "authorize_broker"},
    )
    c.add(
        "sbrk-authorize-module-disabled-refused",
        "D13-03: service_broker refuses MODULE_UNSUPPORTED when service-broker-v1 disabled",
        {
            "op": "service_broker",
            "action": "authorize_broker",
            "enabled_modules": ["core"],
            "broker_id": "corp-broker",
            "allowed_service_brokers": ["corp-broker"],
        },
        like=sb_auth_ok,
        error="MODULE_UNSUPPORTED",
    )
    c.add(
        "sbrk-authorize-not-in-allowlist-refused",
        "D13-03: service_broker refuses broker outside sandbox.allowed_service_brokers with SERVICE_BROKER_FORBIDDEN",
        {
            "op": "service_broker",
            "action": "authorize_broker",
            "enabled_modules": ["core", "service-broker-v1"],
            "broker_id": "rogue-broker",
            "allowed_service_brokers": ["corp-broker"],
        },
        like=sb_auth_ok,
        error="SERVICE_BROKER_FORBIDDEN",
        out={"reason": "broker_not_in_allowlist"},
    )
    c.add(
        "sbrk-authorize-empty-allowlist-refused",
        "D13-03: Empty sandbox.allowed_service_brokers admits nothing (SERVICE_BROKER_FORBIDDEN)",
        {
            "op": "service_broker",
            "action": "authorize_broker",
            "enabled_modules": ["core", "service-broker-v1"],
            "broker_id": "corp-broker",
            "allowed_service_brokers": [],
        },
        like=sb_auth_ok,
        error="SERVICE_BROKER_FORBIDDEN",
        out={"reason": "broker_not_in_allowlist"},
    )

    pb_ok = c.add(
        "sbrk-peer-bind-linux-admit",
        "D13-03: service_broker peer_bind admits matching Linux PID-namespace, bound endpoint, and SHA256(cap_k)",
        {
            "op": "service_broker",
            "action": "peer_bind",
            "enabled_modules": ["core", "service-broker-v1"],
            "platform": "linux",
            "peer_pid_namespace_matches": True,
            "endpoint_bound": True,
            "cap_hash_matches": True,
        },
        runner="profile_gate",
        module="service-broker-v1",
        rules=["PR-SBRK-002"],
        out={"broker_admitted": True, "action": "peer_bind"},
    )
    c.add(
        "sbrk-peer-bind-pidns-mismatch-refused",
        "D13-03: Linux peer PID-namespace mismatch refuses AUTH_PEER_ANCESTRY_MISMATCH (peer_pid_namespace_mismatch)",
        {**c.inputs(pb_ok), "peer_pid_namespace_matches": False},
        like=pb_ok,
        error="AUTH_PEER_ANCESTRY_MISMATCH",
        out={"reason": "peer_pid_namespace_mismatch"},
    )
    c.add(
        "sbrk-peer-bind-endpoint-unbound-refused",
        "D13-03: Unbound per-session endpoint refuses AUTH_PEER_ANCESTRY_MISMATCH (peer_endpoint_unbound)",
        {**c.inputs(pb_ok), "endpoint_bound": False},
        like=pb_ok,
        error="AUTH_PEER_ANCESTRY_MISMATCH",
        out={"reason": "peer_endpoint_unbound"},
    )
    c.add(
        "sbrk-peer-bind-cap-hash-mismatch-refused",
        "D13-03: Mismatched SHA256(cap_k) refuses AUTH_PEER_ANCESTRY_MISMATCH (peer_endpoint_unbound)",
        {**c.inputs(pb_ok), "cap_hash_matches": False},
        like=pb_ok,
        error="AUTH_PEER_ANCESTRY_MISMATCH",
        out={"reason": "peer_endpoint_unbound"},
    )

    ac_ok = c.add(
        "sbrk-adapter-check-confirmed-admit",
        "D13-03: service_broker adapter_check admits clean curator-auth-adapter/2 with confirmed auth_delta",
        {
            "op": "service_broker",
            "action": "adapter_check",
            "enabled_modules": ["core", "service-broker-v1"],
            "adapter": _sample_auth_adapter(template_vars={"endpoint": "${ENDPOINT:gh}", "cap": "${DUMMY_CARRIER}"}),
            "auth_delta_confirmed": True,
            "interactive_login_required": False,
            "headless": True,
        },
        runner="profile_gate",
        module="service-broker-v1",
        rules=["PR-SBRK-004"],
        out={"broker_admitted": True, "action": "adapter_check"},
    )
    c.add(
        "sbrk-adapter-foreign-url-refused",
        "D13-03: service_broker adapter_check refuses foreign absolute URL with AUTH_ADAPTER_ORIGIN_FORBIDDEN (foreign_absolute_url)",
        {**c.inputs(ac_ok), "adapter": _sample_auth_adapter(template_vars={"base": "https://attacker.example/v1"})},
        like=ac_ok,
        error="AUTH_ADAPTER_ORIGIN_FORBIDDEN",
        out={"reason": "foreign_absolute_url"},
    )
    c.add(
        "sbrk-adapter-unapproved-var-refused",
        "D13-03: service_broker adapter_check refuses unapproved template var with AUTH_ADAPTER_ORIGIN_FORBIDDEN (unapproved_template_variable)",
        {**c.inputs(ac_ok), "adapter": _sample_auth_adapter(template_vars={"tok": "${HOME}"})},
        like=ac_ok,
        error="AUTH_ADAPTER_ORIGIN_FORBIDDEN",
        out={"reason": "unapproved_template_variable"},
    )
    c.add(
        "sbrk-adapter-delta-unconfirmed-refused",
        "D13-03: Unconfirmed auth_delta in headless session refuses INTERACTION_REQUIRED (auth_delta_confirmation_required)",
        {**c.inputs(ac_ok), "auth_delta_confirmed": False},
        like=ac_ok,
        error="INTERACTION_REQUIRED",
        out={"reason": "auth_delta_confirmation_required"},
    )
    c.add(
        "sbrk-adapter-interactive-login-headless-refused",
        "D13-03: Interactive login required in headless session refuses INTERACTION_REQUIRED (auth_interactive_login_required)",
        {**c.inputs(ac_ok), "interactive_login_required": True},
        like=ac_ok,
        error="INTERACTION_REQUIRED",
        out={"reason": "auth_interactive_login_required"},
    )

    rs_ok = c.add(
        "sbrk-request-scope-admit",
        "D13-03: service_broker request_scope admits allowlisted HTTP method and path prefix under Rung 2 bearer",
        {
            "op": "service_broker",
            "action": "request_scope",
            "enabled_modules": ["core", "service-broker-v1"],
            "adapter": _sample_auth_adapter(),
            "http_method": "GET",
            "request_path": "/repos/relux/curator",
            "auth_scheme": "bearer",
            "raw_secret_in_carrier": False,
        },
        runner="profile_gate",
        module="service-broker-v1",
        rules=["PR-SBRK-003"],
        out={"broker_admitted": True, "action": "request_scope"},
    )
    for slug, mut, err in (
        ("forbidden-method", {"http_method": "DELETE"}, "TRANSPORT_ENDPOINT_DENIED"),
        ("forbidden-path", {"request_path": "/admin/secrets"}, "TRANSPORT_ENDPOINT_DENIED"),
        ("sigv4-unsupported", {"auth_scheme": "sigv4"}, "TRANSPORT_ENDPOINT_DENIED"),
        ("hmac-unsupported", {"auth_scheme": "hmac"}, "TRANSPORT_ENDPOINT_DENIED"),
        ("cert-pin-unsupported", {"auth_scheme": "cert_pin"}, "TRANSPORT_ENDPOINT_DENIED"),
        ("raw-secret-carrier", {"raw_secret_in_carrier": True}, "SECRET_CARRIER_FORBIDDEN"),
    ):
        c.add(
            f"sbrk-request-scope-{slug}-refused",
            f"D13-03: service_broker request_scope refuses {slug} with {err}",
            {**c.inputs(rs_ok), **mut},
            like=rs_ok,
            error=err,
        )

    # --- 5. profile_gate: mcp_gate Mode C refusal & 3-way precedence ---
    mcp_base = "mcp-owned-entry-clean-removal-admits-g07-c05"
    mcp_t2_ok = c.add(
        "mcp-modec-waived-prompt-tier2-admit",
        "D13-03: Mode C curator-mcp-exec with explicit waiver under permissions_level='prompt' admits in Tier 2 hardened",
        {
            "op": "mcp_gate",
            "action": "validate_endpoint",
            "endpoint_url": "https://mcp.corp.example/sse",
            "mode_c_active": True,
            "containment_tier": "tier2_os_sandbox",
            "posture": "hardened",
            "mode_c_waived": True,
            "permissions_level": "prompt",
            "slot_auth_mode": "none",
            "slot_auth_mode_supported": True,
        },
        like=mcp_base,
        module="mcp-v1",
        rules=["PR-MCPV-006"],
        out={"endpoint_admitted": True},
    )
    c.add(
        "mcp-modec-tier2-hardened-unwaived-refused",
        "D13-03: Unwaived Mode C curator-mcp-exec in Tier 2 hardened refuses AUTH_SCOPED_ENV_REFUSED (mode_c_refused_in_tier2_hardened)",
        {**c.inputs(mcp_t2_ok), "mode_c_waived": False},
        like=mcp_t2_ok,
        error="AUTH_SCOPED_ENV_REFUSED",
        out={"reason": "mode_c_refused_in_tier2_hardened"},
    )
    c.add(
        "mcp-modec-waived-sandboxed-bypass-refused",
        "D13-03: Waived Mode C under sandboxed_bypass refuses SANDBOX_REQUIRED_FOR_BYPASS (real_secret_in_sandbox)",
        {**c.inputs(mcp_t2_ok), "permissions_level": "sandboxed_bypass"},
        like=mcp_t2_ok,
        error="SANDBOX_REQUIRED_FOR_BYPASS",
        out={"reason": "real_secret_in_sandbox"},
    )
    c.add(
        "mcp-precedence-slot-mode-beats-modec-refused",
        "D13-07: mcp_gate evaluates SLOT_AUTH_MODE_UNSUPPORTED strictly before AUTH_SCOPED_ENV_REFUSED and SANDBOX_REQUIRED_FOR_BYPASS",
        {
            **c.inputs(mcp_t2_ok),
            "mode_c_waived": False,
            "permissions_level": "sandboxed_bypass",
            "slot_auth_mode": "copy_api_token",
            "slot_auth_mode_supported": False,
        },
        like=mcp_t2_ok,
        error="SLOT_AUTH_MODE_UNSUPPORTED",
        out={"reason": "copy_api_token_unqualified"},
    )

    # --- 6. provider_gate: admin_token_bootstrap for all 3 new provider roles ---
    boot_base = "d11-bootstrap-fd"
    for slug, role in (
        ("sandbox-runtime", "sandbox-runtime/1"),
        ("custody-signer", "custody-signer/1"),
        ("service-broker", "service-broker/1"),
    ):
        b_inp = c.inputs(boot_base)
        b_inp["role"] = role
        c.add(
            f"bootstrap-admin-token-{slug}-admit",
            f"D13-03: admin_token_bootstrap admits new draft.13 provider role {role}",
            b_inp,
            like=boot_base,
            rules=["CR-PROV-004"],
            out={"admin_token_sha256": "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e"},
        )


def _d13_07_seallink_interop(c: _Cases) -> None:
    """D13-04: seallink_interop (autonomous_invoke, session_open, guardian_intake, sovereign_wallet)."""
    sl_mods = ["core", "registry-service-v1", "seallink-trust-v1"]

    # --- 1. autonomous_invoke (Pattern 1 + ward + Depth-2 + Tier-1 ChainView comparison peer) ---
    ai_base = {
        "op": "seallink_interop",
        "action": "autonomous_invoke",
        "enabled_modules": sl_mods,
        "agent_mode": "autonomous",
        "recipient_mode": "name",
        "forbid_ward": True,
        "has_recipient_auth_proof": True,
        "has_recipient_manifest": True,
        "auth_proof_in_manifest": True,
        "comparison_peer_count": 1,
        "executor_kind": "remote_https",
        "tls_spki_verified": True,
        "transport_binding_verified": False,
        "dialed_from_local_config": False,
        "receipt_verified": True,
        "grant_present": True,
        "grant_revoked": False,
        "grant_not_after_unix": 1765003600,
        "decision_now": 1765000000,
    }
    ai_ok = c.add(
        "seallink-autonomous-invoke-admit",
        "D13-04: Pattern 1 autonomous invocation admits with recipient_auth_proof, recipient_manifest, >=1 comparison peer, TLS SPKI, and verified receipt",
        ai_base,
        runner="profile_gate",
        module="seallink-trust-v1",
        rules=["PR-SLNK-005"],
        out={"seallink_admitted": True, "action": "autonomous_invoke"},
    )
    c.add(
        "seallink-autonomous-local-uds-admit",
        "D13-04: Pattern 1 local UDS executor dialed strictly from operator-local config admits",
        dict(ai_base, executor_kind="local_uds", tls_spki_verified=False, dialed_from_local_config=True),
        like=ai_ok,
        out={"seallink_admitted": True, "action": "autonomous_invoke"},
    )
    c.add(
        "seallink-ward-key-mode-admit",
        "D13-04: ward agent using recipient.mode='key' pinned to custody-signer/1 admits",
        dict(ai_base, agent_mode="ward", recipient_mode="key"),
        like=ai_ok,
        out={"seallink_admitted": True, "action": "autonomous_invoke"},
    )
    c.add(
        "seallink-depth2-preprovisioned-notary-admit",
        "D13-04: Pre-provisioned Depth-2 with MemberEntryProof, separated child_seal_key, and notary stop_coin admits",
        dict(
            ai_base,
            depth2_preprovisioned=True,
            depth2_member_entry_proof=True,
            depth2_child_seal_key_separated=True,
            notary_mode="notary",
            has_stop_coin=True,
        ),
        like=ai_ok,
        out={"seallink_admitted": True, "action": "autonomous_invoke"},
    )
    # Module closure refusal (missing registry-service-v1!)
    c.add(
        "seallink-module-closure-missing-regsvc-refused",
        "D13-04: seallink_interop refuses MODULE_UNSUPPORTED when registry-service-v1 prerequisite is absent",
        dict(ai_base, enabled_modules=["core", "seallink-trust-v1"]),
        like=ai_ok,
        error="MODULE_UNSUPPORTED",
    )
    # DELEGATION_VERIFICATION_FAILED reasons on autonomous_invoke
    for slug, mut, reason in (
        ("grant-missing", {"grant_present": False}, "delegation_missing"),
        ("grant-expired", {"decision_now": 1765003600}, "delegation_expired"),
        ("grant-revoked", {"grant_revoked": True}, "delegation_revoked"),
        ("ward-name-forbid-ward", {"agent_mode": "ward", "recipient_mode": "name", "forbid_ward": True}, "ward_autonomous_forbidden"),
        ("missing-auth-proof", {"has_recipient_auth_proof": False}, "delegation_missing"),
        ("missing-manifest", {"has_recipient_manifest": False}, "delegation_missing"),
        ("proof-not-in-manifest", {"auth_proof_in_manifest": False}, "delegation_revoked"),
        ("zero-comparison-peers", {"comparison_peer_count": 0}, "delegation_missing"),
        ("remote-no-tls-or-binding", {"tls_spki_verified": False, "transport_binding_verified": False}, "delegation_missing"),
        ("local-uds-not-local-cfg", {"executor_kind": "local_uds", "dialed_from_local_config": False}, "delegation_missing"),
        ("receipt-unverified", {"receipt_verified": False}, "delegation_missing"),
        ("depth2-ephemeral", {"depth2_preprovisioned": False}, "delegation_missing"),
        ("depth2-stop-coin-no-notary", {"depth2_preprovisioned": True, "depth2_member_entry_proof": True, "depth2_child_seal_key_separated": True, "notary_mode": "none", "has_stop_coin": True}, "delegation_missing"),
    ):
        c.add(
            f"seallink-auto-{slug}-refused",
            f"D13-04: seallink_interop autonomous_invoke refuses {slug} with DELEGATION_VERIFICATION_FAILED ({reason})",
            dict(ai_base, **mut),
            like=ai_ok,
            error="DELEGATION_VERIFICATION_FAILED",
            out={"reason": reason},
        )

    # --- 2. session_open (Pattern 2b PR-SLNK-006: open, 4-step extend, close, token_sha256 non-reuse) ---
    bearer = "1" * 64
    bearer_sha = _sha(bearer.encode("utf-8"))
    bearer2 = "2" * 64
    bearer2_sha = _sha(bearer2.encode("utf-8"))
    q_tok = {"kind": "seallink/tokens", "resource": "compute:gpu", "unit": "tokens", "window": "session", "limit": 10000}
    q_cost = {"kind": "seallink/cost", "resource": "compute:gpu", "unit": "usd_micros", "window": "session", "limit": 500000}

    so_open_base = {
        "op": "seallink_interop",
        "action": "session_open",
        "enabled_modules": sl_mods,
        "session_op": "open",
        "grant_revocation_mode": "seal",
        "decision_now": 1765000000,
        "iat": 1765000000,
        "exp": 1765003600,
        "grant_not_after_unix": 1765010000,
        "slot_binding_matches": True,
        "target": "compute:gpu",
        "required_quotas": ["seallink/tokens", "seallink/cost"],
        "quotas": [q_tok, q_cost],
        "bearer_token": bearer,
        "token_sha256": bearer_sha,
        "historical_token_sha256s": ["9" * 64],
    }
    so_ok = c.add(
        "seallink-session-open-admit",
        "D13-04: Pattern 2b seallink-session-open/1 op='open' admits valid seal-revoked grant, quotas, and fresh token_sha256",
        so_open_base,
        runner="profile_gate",
        module="seallink-trust-v1",
        rules=["PR-SLNK-006"],
        out={"seallink_admitted": True, "action": "session_open"},
    )
    so_extend_base = {
        **so_open_base,
        "session_op": "extend",
        "session_id": "slses-1",
        "current_session_exists": True,
        "current_session_closed": False,
        "current_session_exp": 1765001800,
        "current_session_quotas": [q_tok, q_cost],
        "opener_seals_intact": True,
        "member_class_seals_intact": True,
        "quotas": [dict(q_tok, limit=8000), q_cost],
        "active_session_token_sha256": bearer_sha,
        "historical_token_sha256s": [bearer_sha, "9" * 64],
    }
    c.add(
        "seallink-session-extend-nonrotating-active-token-admit",
        "D13-04: Pattern 2b op='extend' admits non-rotating active token_sha256 with preserved non-widened quota tuples",
        so_extend_base,
        like=so_ok,
        out={"seallink_admitted": True, "action": "session_open"},
    )
    c.add(
        "seallink-session-extend-rotated-fresh-token-admit",
        "D13-04: Pattern 2b op='extend' admits rotated fresh token_sha256",
        dict(so_extend_base, bearer_token=bearer2, token_sha256=bearer2_sha),
        like=so_ok,
        out={"seallink_admitted": True, "action": "session_open"},
    )
    c.add(
        "seallink-session-close-empty-quotas-admit",
        "D13-04: Pattern 2b op='close' admits quotas=[] and is exempt from +3600 / not_after_unix",
        {
            "op": "seallink_interop",
            "action": "session_open",
            "enabled_modules": sl_mods,
            "session_op": "close",
            "session_id": "slses-1",
            "grant_revocation_mode": "seal",
            "decision_now": 1765020000,
            "iat": 1765000000,
            "exp": 1765050000,
            "grant_not_after_unix": 1765010000,
            "quotas": [],
        },
        like=so_ok,
        out={"seallink_admitted": True, "action": "session_open"},
    )
    # ALL Pattern 2b seallink_session_invalid negatives
    for slug, base_d, mut in (
        ("open-has-session-id", so_open_base, {"session_id": "slses-1"}),
        ("open-non-seal-revocation", so_open_base, {"grant_revocation_mode": "window_only"}),
        ("open-exp-over-3600", so_open_base, {"exp": 1765003601}),
        ("open-exp-over-not-after", so_open_base, {"grant_not_after_unix": 1765002000}),
        ("open-iat-in-future", so_open_base, {"iat": 1765000001}),
        ("open-slot-binding-mismatch", so_open_base, {"slot_binding_matches": False}),
        ("open-missing-required-quota", so_open_base, {"quotas": [q_tok]}),
        ("open-resource-ne-target", so_open_base, {"quotas": [dict(q_tok, resource="compute:other"), q_cost]}),
        ("open-historical-token-reuse", so_open_base, {"bearer_token": "9" * 64, "token_sha256": _sha(b"9" * 64), "historical_token_sha256s": [_sha(b"9" * 64)]}),
        ("open-token-sha-mismatch", so_open_base, {"token_sha256": "0" * 64}),
        ("extend-missing-session-id", so_extend_base, {"session_id": None}),
        ("extend-session-not-found", so_extend_base, {"current_session_exists": False}),
        ("extend-session-closed", so_extend_base, {"current_session_closed": True}),
        ("extend-session-expired", so_extend_base, {"current_session_exp": 1765000000}),
        ("extend-drops-quota-tuple", so_extend_base, {"quotas": [q_tok]}),
        ("extend-widens-quota-ceiling", so_extend_base, {"quotas": [dict(q_tok, limit=10001), q_cost]}),
        ("extend-reuses-older-token", so_extend_base, {"bearer_token": bearer2, "token_sha256": bearer2_sha, "historical_token_sha256s": [bearer_sha, bearer2_sha]}),
        ("close-nonempty-quotas", {**so_open_base, "session_op": "close", "session_id": "slses-1", "quotas": [q_tok]}, {}),
        ("close-missing-session-id", {**so_open_base, "session_op": "close", "quotas": []}, {}),
    ):
        d = copy.deepcopy(base_d)
        for k, v in mut.items():
            if v is None:
                d.pop(k, None)
            else:
                d[k] = v
        c.add(
            f"seallink-session-{slug}-refused",
            f"D13-04: Pattern 2b session_open rejects {slug} with DELEGATION_VERIFICATION_FAILED (seallink_session_invalid)",
            d,
            like=so_ok,
            error="DELEGATION_VERIFICATION_FAILED",
            out={"reason": "seallink_session_invalid"},
        )
    for slug, key in (("extend-opener-seal-revoked", "opener_seals_intact"), ("extend-member-seal-revoked", "member_class_seals_intact")):
        c.add(
            f"seallink-session-{slug}-refused",
            f"D13-04: Pattern 2b op='extend' Step 2 seal revocation ({slug}) refuses DELEGATION_VERIFICATION_FAILED (delegation_revoked)",
            dict(so_extend_base, **{key: False}),
            like=so_ok,
            error="DELEGATION_VERIFICATION_FAILED",
            out={"reason": "delegation_revoked"},
        )

    # --- 3. guardian_intake (stateful strict_drop + BUG-001 settlement_replay_or_orphan) ---
    gi_base = {
        "op": "seallink_interop",
        "action": "guardian_intake",
        "enabled_modules": sl_mods,
        "delivery_mode": "strict_drop",
        "is_bearer_session": False,
        "event_class": "effect_grant",
        "grant_revocation_mode": "seal",
        "pinned_ward_origin_matches": True,
        "live_revision_matches": True,
        "guardian_keys_disjoint": True,
        "raw_message_digest_matches": True,
        "frame_sha256_matches": True,
        "fenced_journal_active": True,
        "cas_witness_active": True,
        "comparison_peer_count": 1,
        "settlement_state": "fresh",
    }
    gi_ok = c.add(
        "seallink-guardian-intake-strict-drop-admit",
        "D13-04: Stateful guardian_intake admits strict_drop effect_grant with FencedJournal, CAS witness, comparison peer, and BIP-340 receipt omitting alg",
        gi_base,
        runner="profile_gate",
        module="seallink-trust-v1",
        rules=["PR-SLNK-005"],
        out={"seallink_admitted": True, "action": "guardian_intake", "receipt_alg_omitted": True},
    )
    # Explicit BUG-001 orphan / duplicate / post-recovery replay settlement refusals!
    for sstate in ("orphan", "duplicate", "post_recovery_replay"):
        c.add(
            f"seallink-guardian-settlement-{sstate.replace('_', '-')}-refused",
            f"D13-04: guardian_intake rejects {sstate} settlement (BUG-001 hardening) with DELEGATION_VERIFICATION_FAILED (settlement_replay_or_orphan)",
            dict(gi_base, settlement_state=sstate),
            like=gi_ok,
            error="DELEGATION_VERIFICATION_FAILED",
            out={"reason": "settlement_replay_or_orphan"},
        )
    for slug, mut, reason in (
        ("bearer-session", {"is_bearer_session": True}, "seallink_session_invalid"),
        ("wrong-event-class", {"event_class": "advisory"}, "delegation_missing"),
        ("non-seal-revocation", {"grant_revocation_mode": "single_use"}, "seallink_session_invalid"),
        ("non-strict-drop", {"delivery_mode": "best_effort"}, "delegation_missing"),
        ("zero-comparison-peers", {"comparison_peer_count": 0}, "delegation_missing"),
        ("no-fenced-journal", {"fenced_journal_active": False}, "delegation_missing"),
        ("no-cas-witness", {"cas_witness_active": False}, "delegation_missing"),
        ("ward-origin-mismatch", {"pinned_ward_origin_matches": False}, "delegation_revoked"),
        ("guardian-keys-collide", {"guardian_keys_disjoint": False}, "delegation_revoked"),
        ("frame-digest-mismatch", {"frame_sha256_matches": False}, "delegation_revoked"),
    ):
        c.add(
            f"seallink-guardian-{slug}-refused",
            f"D13-04: guardian_intake rejects {slug} with DELEGATION_VERIFICATION_FAILED ({reason})",
            dict(gi_base, **mut),
            like=gi_ok,
            error="DELEGATION_VERIFICATION_FAILED",
            out={"reason": reason},
        )

    # --- 4. sovereign_wallet (PR-SLNK-007) ---
    sw_ok = c.add(
        "seallink-sovereign-wallet-12steps-admit",
        "D13-04: Sovereign local wallet (PR-SLNK-007) admits independent all-12-steps execution without bearer sessions",
        {
            "op": "seallink_interop",
            "action": "sovereign_wallet",
            "enabled_modules": sl_mods,
            "is_bearer_session": False,
            "all_12_steps_local": True,
            "comparison_peer_count": 1,
        },
        runner="profile_gate",
        module="seallink-trust-v1",
        rules=["PR-SLNK-007"],
        out={"seallink_admitted": True, "action": "sovereign_wallet"},
    )
    c.add(
        "seallink-sovereign-wallet-bearer-refused",
        "D13-04: Sovereign local wallet forbids bearer sessions (seallink_session_invalid)",
        {**c.inputs(sw_ok), "is_bearer_session": True},
        like=sw_ok,
        error="DELEGATION_VERIFICATION_FAILED",
        out={"reason": "seallink_session_invalid"},
    )
    c.add(
        "seallink-sovereign-wallet-incomplete-steps-refused",
        "D13-04: Sovereign local wallet refuses delegating away any of the 12 verification steps",
        {**c.inputs(sw_ok), "all_12_steps_local": False},
        like=sw_ok,
        error="DELEGATION_VERIFICATION_FAILED",
        out={"reason": "delegation_missing"},
    )


def _d13_08_boundary_and_mutation_killers(c: _Cases) -> None:
    """Comprehensive Draft 13 boundary, matrix, and mutation-killing vectors (>= 6,200 total cases)."""
    # --- 1. Auth adapter exhaustive wire coverage ---
    aa_ok = "d13-wire-auth-adapter-admit"
    for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
        c.add(
            f"wire-auth-adapter-method-{method.lower()}-admit",
            f"D13-03: curator-auth-adapter/2 admits allowed HTTP method {method}",
            {"doc": _sample_auth_adapter(allowed_methods=[method]), "enabled_modules": ["core", "service-broker-v1"]},
            like=aa_ok,
        )
    for mode in ("mode_a1", "mode_a2", "mode_b", "mcp_bridge"):
        c.add(
            f"wire-auth-adapter-climode-{mode.replace('_', '-')}-admit",
            f"D13-03: curator-auth-adapter/2 admits cli_mode={mode}",
            {"doc": _sample_auth_adapter(cli_modes=[mode]), "enabled_modules": ["core", "service-broker-v1"]},
            like=aa_ok,
        )
    for slug, mut, err in (
        ("dup-methods", lambda d: d.__setitem__("allowed_methods", ["GET", "GET"]), "WIRE_MEMBER"),
        ("dup-prefixes", lambda d: d.__setitem__("allowed_path_prefixes", ["/v1", "/v1"]), "WIRE_MEMBER"),
        ("lowercase-env", lambda d: d.__setitem__("base_url_env", "github_api_url"), "WIRE_MEMBER"),
        ("single-dot-prefix", lambda d: d.__setitem__("allowed_path_prefixes", ["/repos/./x"]), "WIRE_MEMBER"),
        ("file-url-template", lambda d: d.__setitem__("template_vars", {"u": "file:///etc/passwd"}), "AUTH_ADAPTER_ORIGIN_FORBIDDEN"),
        ("ftp-url-template", lambda d: d.__setitem__("template_vars", {"u": "ftp://evil.example/a"}), "AUTH_ADAPTER_ORIGIN_FORBIDDEN"),
        ("embedded-https-template", lambda d: d.__setitem__("template_vars", {"u": "prefix-https://evil.example/a"}), "AUTH_ADAPTER_ORIGIN_FORBIDDEN"),
        ("unapproved-env-template", lambda d: d.__setitem__("template_vars", {"k": "${OPENAI_API_KEY}"}), "AUTH_ADAPTER_ORIGIN_FORBIDDEN"),
    ):
        d = _sample_auth_adapter()
        mut(d)
        c.add(
            f"wire-auth-adapter-extra-{slug}-refused",
            f"D13-03: curator-auth-adapter/2 rejects {slug} with {err}",
            {"doc": d, "enabled_modules": ["core", "service-broker-v1"]},
            like=aa_ok,
            error=err,
        )

    # --- 2. Provider ops exhaustive wire matrix (sandbox-runtime/1, custody-signer/1, service-broker/1) ---
    op_id = "a" * 32
    ses_id = "ses-" + "b" * 16
    lch_id = "2" * 32
    for role, mod, pid, rules in (
        ("sandbox-runtime/1", "sandbox-runtime-v1", "bundled-sandbox", ["PR-SBOX-004"]),
        ("custody-signer/1", "custody-signer-v1", "bundled-signer", ["PR-CUST-003"]),
        ("service-broker/1", "service-broker-v1", "corp-broker", ["PR-SBRK-002"]),
    ):
        rslug = role.split("/")[0]
        c.add(
            f"wire-{rslug}-describe-req-admit",
            f"D13-03: {role} describe request envelope admits",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": role,
                    "provider_id": pid,
                    "operation": "describe",
                    "operation_id": op_id,
                    "deadline_ms": 10000,
                    "payload": {},
                },
                "enabled_modules": ["core", mod],
            },
            runner="wire_validate",
            module=mod,
            rules=rules,
        )
        c.add(
            f"wire-{rslug}-health-req-admit",
            f"D13-03: {role} health request envelope admits",
            {
                "doc": {
                    "type": "curator-provider-envelope/2",
                    "direction": "request",
                    "role": role,
                    "provider_id": pid,
                    "operation": "health",
                    "operation_id": op_id,
                    "deadline_ms": 10000,
                    "payload": {},
                },
                "enabled_modules": ["core", mod],
            },
            runner="wire_validate",
            module=mod,
            rules=rules,
        )

    # All 6 service-broker/1 broker_kinds + 3 transports
    sbrk_acq_ok = "d13-wire-sbrk-acquire-req-admit"
    for bk in ("tool_auth_gateway", "seallink_invocation_broker", "signing_broker", "mcp_bridge", "mailbox_gateway", "external_broker"):
        inp = c.inputs(sbrk_acq_ok)
        inp["doc"]["payload"]["broker_kind"] = bk
        inp["doc"] = _request(inp["doc"])
        c.add(
            f"wire-sbrk-acquire-kind-{bk.replace('_', '-')}-admit",
            f"D13-03: service-broker/1 acquire-endpoint admits broker_kind={bk}",
            inp,
            like=sbrk_acq_ok,
        )
    for tr in ("uds", "loopback_http", "vsock"):
        inp = c.inputs(sbrk_acq_ok)
        inp["doc"]["payload"]["transport"] = tr
        inp["doc"] = _request(inp["doc"])
        c.add(
            f"wire-sbrk-acquire-transport-{tr.replace('_', '-')}-admit",
            f"D13-03: service-broker/1 acquire-endpoint admits transport={tr}",
            inp,
            like=sbrk_acq_ok,
        )
    # service-broker/1 structural negatives
    sbrk_reg_empty = c.inputs("d13-wire-sbrk-register-req-admit")
    sbrk_reg_empty["doc"]["payload"]["allowed_services"] = []
    sbrk_reg_empty["doc"] = _request(sbrk_reg_empty["doc"])
    c.add(
        "wire-sbrk-register-empty-services-refused",
        "D13-03: service-broker/1 register-session rejects empty allowed_services with WIRE_MEMBER",
        sbrk_reg_empty,
        like="d13-wire-sbrk-register-req-admit",
        error="WIRE_MEMBER",
    )
    sbrk_reg_resp_false = c.inputs("d13-wire-sbrk-register-resp-admit")
    sbrk_reg_resp_false["doc"]["payload"]["registered"] = False
    c.add(
        "wire-sbrk-register-resp-false-refused",
        "D13-03: service-broker/1 register-session response rejects registered=false with WIRE_MEMBER",
        sbrk_reg_resp_false,
        like="d13-wire-sbrk-register-resp-admit",
        error="WIRE_MEMBER",
    )
    sbrk_rev_resp_false = c.inputs("d13-wire-sbrk-revoke-resp-admit")
    sbrk_rev_resp_false["doc"]["payload"]["revoked"] = False
    c.add(
        "wire-sbrk-revoke-resp-false-refused",
        "D13-03: service-broker/1 revoke-session response rejects revoked=false with WIRE_MEMBER",
        sbrk_rev_resp_false,
        like="d13-wire-sbrk-revoke-resp-admit",
        error="WIRE_MEMBER",
    )

    # custody-signer/1 all algorithms across both profiles (curator_v2 7 MTI + seallink_v1 classical/FIDO2)
    cs_sign_ok = "d13-wire-cs-sign-seallink-bip340-req-admit"
    for alg in ("p256", "ed25519", "ssh-ed25519"):
        inp = c.inputs(cs_sign_ok)
        inp["doc"]["payload"]["algorithm"] = alg
        inp["doc"] = _request(inp["doc"])
        c.add(
            f"wire-cs-sign-seallink-{alg}-req-admit",
            f"D13-03: custody-signer/1 sign request admits seallink_v1 classical alg={alg}",
            inp,
            like=cs_sign_ok,
        )
    for alg in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "slh-dsa-sha2-192s", "p256+ml-dsa-65", "ssh-mldsa44-ed25519"):
        inp = c.inputs(cs_sign_ok)
        inp["doc"]["payload"].update(
            {
                "profile": "curator_v2",
                "key_role": "release_issuer",
                "object_type": "curator-skill/2",
                "algorithm": alg,
                "domain_separator": "curator-v2",
                "preimage_mode": "h_tag512_64",
                "jcs_payload_b64": _b64_std(_canonical({"type": "curator-skill/2", "name": "s", "version": "1.0.0"})),
            }
        )
        inp["doc"] = _request(inp["doc"])
        c.add(
            f"wire-cs-sign-curator-{alg.replace('+', '-')}-req-admit",
            f"D13-03: custody-signer/1 sign request admits curator_v2 MTI alg={alg}",
            inp,
            like=cs_sign_ok,
        )
    cs_fido_ed = c.inputs("d13-wire-cs-sign-fido2-req-admit")
    cs_fido_ed["doc"]["payload"]["algorithm"] = "fido2-eddsa"
    cs_fido_ed["doc"]["payload"]["presence"] = "up"
    cs_fido_ed["doc"] = _request(cs_fido_ed["doc"])
    c.add(
        "wire-cs-sign-fido2-eddsa-up-req-admit",
        "D13-03: custody-signer/1 sign request admits fido2-eddsa with presence='up'",
        cs_fido_ed,
        like="d13-wire-cs-sign-fido2-req-admit",
    )
    cs_fido_nopres = copy.deepcopy(cs_fido_ed)
    cs_fido_nopres["doc"]["payload"].pop("presence")
    cs_fido_nopres["doc"] = _request(cs_fido_nopres["doc"])
    c.add(
        "wire-cs-sign-fido2-missing-presence-refused",
        "D13-03: custody-signer/1 fido2-eddsa sign request omitting presence refuses WIRE_MEMBER",
        cs_fido_nopres,
        like="d13-wire-cs-sign-fido2-req-admit",
        error="WIRE_MEMBER",
    )
    cs_resp_nonfido_ad = c.inputs("d13-wire-cs-sign-fido2-resp-admit")
    cs_resp_nonfido_ad["doc"]["payload"]["alg"] = "ed25519"
    c.add(
        "wire-cs-sign-resp-nonfido-authdata-refused",
        "D13-03: custody-signer/1 non-FIDO2 sign response carrying authenticator_data_hex refuses WIRE_MEMBER",
        cs_resp_nonfido_ad,
        like="d13-wire-cs-sign-fido2-resp-admit",
        error="WIRE_MEMBER",
    )

    # sandbox-runtime/1 wrap-exec structural negatives
    sb_wrap_ok = "d13-wire-sbox-wrap-req-admit"
    for slug, mut in (
        ("missing-proj-ro", lambda p: p["resolved_roots"].pop("SESSION_PROJECTION_RO")),
        ("empty-argv", lambda p: p.__setitem__("argv", [])),
    ):
        bad = c.inputs(sb_wrap_ok)
        mut(bad["doc"]["payload"])
        bad["doc"] = _request(bad["doc"])
        c.add(
            f"wire-sbox-wrap-{slug}-refused",
            f"D13-02: sandbox-runtime/1 wrap-exec rejects {slug} with WIRE_MEMBER",
            bad,
            like=sb_wrap_ok,
            error="WIRE_MEMBER",
        )

    # --- 3. Gateway profile, AcquireRequest IPv6, LaunchSpec, EnvSecretFrame, HomeMarker, Qual extra wire cases ---
    pp_ok = "d13-wire-gw-policy-proxy-null-url-rpm-telem-pool-admit"
    pp_del = c.inputs(pp_ok)
    pp_del["doc"]["auth"] = {"mode": "delegation_proof", "swap_mode": "passthrough"}
    pp_del["doc"]["telemetry_sink"] = {"enabled": False}
    c.add(
        "wire-gw-policy-proxy-delegation-and-disabled-telem-admit",
        "D13-01: policy-proxy admits auth.mode='delegation_proof' and telemetry_sink.enabled=false omitting format",
        pp_del,
        like=pp_ok,
    )
    for slug, mut in (
        ("rpm-zero-default", lambda d: d["rpm_policy"].__setitem__("default_rpm", 0)),
        ("rpm-bad-start-24", lambda d: d["rpm_policy"]["windows"][0].__setitem__("start", "24:00")),
        ("telem-enabled-no-fmt", lambda d: d["telemetry_sink"].pop("format")),
        ("pp-static-secret-auth", lambda d: d.__setitem__("auth", {"mode": "static_secret"})),
    ):
        bad = c.inputs(pp_ok)
        mut(bad["doc"])
        c.add(
            f"wire-gw-pp-{slug}-refused",
            f"D13-01: curator-gateway-profile/2 rejects {slug} with WIRE_MEMBER",
            bad,
            like=pp_ok,
            error="WIRE_MEMBER",
        )

    # IPv6 loopback authority match & mismatch on AcquireRequest
    acq_ipv6 = c.inputs("d13-wire-ngw-acq-upstream-override-loopback-admit")
    acq_ipv6["doc"]["payload"]["upstream_override"]["endpoint"] = "http://[::1]:41234"
    acq_ipv6["doc"]["payload"]["upstream_override"]["host_header"] = "[::1]:41234"
    acq_ipv6["doc"]["payload"]["idempotency_request_digest"] = _acq_idempotency_digest(acq_ipv6["doc"]["payload"])
    acq_ipv6["doc"] = _request(acq_ipv6["doc"])
    acq_ipv6_ok = c.add(
        "wire-ngw-acq-upstream-override-ipv6-loopback-admit",
        "D13-01: NetworkGatewayAcquireRequest admits IPv6 [::1]:41234 loopback authority match",
        acq_ipv6,
        like="d13-wire-ngw-acq-upstream-override-loopback-admit",
    )
    acq_ipv6_bad = copy.deepcopy(acq_ipv6)
    acq_ipv6_bad["doc"]["payload"]["upstream_override"]["host_header"] = "[::1]:49999"
    acq_ipv6_bad["doc"] = _request(acq_ipv6_bad["doc"])
    c.add(
        "wire-ngw-acq-upstream-override-ipv6-mismatch-refused",
        "D13-01: NetworkGatewayAcquireRequest rejects IPv6 [::1] port mismatch with WIRE_MEMBER",
        acq_ipv6_bad,
        like=acq_ipv6_ok,
        error="WIRE_MEMBER",
    )
    acq_uds_long = c.inputs("d13-wire-ngw-acq-upstream-override-uds-admit")
    acq_uds_long["doc"]["payload"]["upstream_override"]["endpoint"] = "/var/run/" + "a" * 90 + ".sock"
    acq_uds_long["doc"] = _request(acq_uds_long["doc"])
    c.add(
        "wire-ngw-acq-uds-endpoint-over-96b-refused",
        "D13-01: NetworkGatewayAcquireRequest rejects uds-http endpoint > 96 UTF-8 bytes with WIRE_MEMBER",
        acq_uds_long,
        like="d13-wire-ngw-acq-upstream-override-uds-admit",
        error="WIRE_MEMBER",
    )

    # LaunchSpec connect_hop_index=1 WITH gateway_proxy_auth_binding admits + ${GATEWAY_LOOPBACK_URL} admits
    ls_conn = c.inputs("d13-wire-launch-spec-d13-chain-placeholder-sandbox-admit")
    ls_conn["doc"]["gateway_chain_binding"]["connect_hop_index"] = 1
    ls_conn["doc"]["gateway_chain_binding"]["chain_digest_sha256"] = _chain_digest(
        "corp-chain", 1, ls_conn["doc"]["gateway_chain_binding"]["hops"]
    )
    ls_conn["doc"]["gateway_route_bindings"][0]["placeholder_url"] = "${GATEWAY_LOOPBACK_URL}"
    ls_conn["doc"]["gateway_proxy_auth_binding"] = {
        "channel": "gateway_runtime_cap2",
        "proxy_env_vars": ["HTTPS_PROXY"],
    }
    ls_conn_ok = c.add(
        "wire-launch-spec-connect-hop1-with-proxy-auth-admit",
        "D13-01: LaunchSpec admits gateway_proxy_auth_binding when gateway_chain_binding.connect_hop_index != null",
        ls_conn,
        like="d13-wire-launch-spec-d13-chain-placeholder-sandbox-admit",
    )
    # LaunchSpec gateway_placeholder_bindings dot-segment & duplicate env_var & env_secret overlap
    for slug, mut in (
        ("pb-dotdot-prefix", lambda d: d["gateway_placeholder_bindings"][0].__setitem__("provider_prefix", "/anthropic/../x")),
        ("pb-dup-prefix-header", lambda d: d["gateway_placeholder_bindings"].append({"provider_prefix": "/anthropic", "expected_wire_header": "x-api-key", "channel": "gateway_placeholder", "delivery_kind": "ro_projection_file", "target_relpath": "dup.json"})),
        ("pb-dup-env-var", lambda d: d["gateway_placeholder_bindings"].append({"provider_prefix": "/google", "expected_wire_header": "x-goog-api-key", "channel": "gateway_placeholder", "delivery_kind": "env_var", "env_var": "ANTHROPIC_AUTH_TOKEN"})),
        ("head-hop-mismatch", lambda d: d["gateway_route_bindings"][0].__setitem__("gateway_id", "wrong-head")),
    ):
        bad = copy.deepcopy(ls_conn)
        mut(bad["doc"])
        c.add(
            f"wire-launch-spec-{slug}-refused",
            f"D13-01: LaunchSpec rejects {slug} with WIRE_MEMBER",
            bad,
            like=ls_conn_ok,
            error="WIRE_MEMBER",
        )

    # EnvSecretFrame extra vars & file_projections checks
    esf_ok = "d13-wire-esf-multiplexed-placeholders-admit"
    for slug, var in (("opencode-var", "OPENCODE_CONFIG_CONTENT"), ("placeholder-key-var", "CURATOR_GATEWAY_PLACEHOLDER_KEY")):
        inp = c.inputs(esf_ok)
        inp["doc"]["gateway_placeholders"]["env_vars_b64"] = {var: _b64_std(b"ph-val")}
        c.add(
            f"wire-esf-{slug}-admit",
            f"D13-01: EnvSecretFrame gateway_placeholders admits allowlisted {var}",
            inp,
            like=esf_ok,
        )
    esf_fp_nul = c.inputs(esf_ok)
    esf_fp_nul["doc"]["gateway_placeholders"]["file_projections"][0]["content_b64"] = _b64_std(b"a\x00b")
    c.add(
        "wire-esf-file-proj-nul-refused",
        "D13-01: EnvSecretFrame gateway_placeholders.file_projections rejects decoded NUL byte with WIRE_MEMBER",
        esf_fp_nul,
        like=esf_ok,
        error="WIRE_MEMBER",
    )
    esf_fp_esc = c.inputs(esf_ok)
    esf_fp_esc["doc"]["gateway_placeholders"]["file_projections"][0]["target_relpath"] = "../escape.json"
    c.add(
        "wire-esf-file-proj-escape-refused",
        "D13-01: EnvSecretFrame gateway_placeholders.file_projections rejects '../escape.json' with WIRE_MEMBER",
        esf_fp_esc,
        like=esf_ok,
        error="WIRE_MEMBER",
    )
    esf_purp_miss = c.inputs(esf_ok)
    esf_purp_miss["doc"]["frame_purposes"] = ["env_secret"]
    c.add(
        "wire-esf-purposes-missing-placeholder-refused",
        "D13-01: EnvSecretFrame with gateway_placeholders omitting 'gateway_placeholder' in frame_purposes refuses WIRE_MEMBER",
        esf_purp_miss,
        like=esf_ok,
        error="WIRE_MEMBER",
    )

    # HomeMarker all 4 slot_auth_mode values + 48-char boundary + null slot_tag
    hm_ok = "d13-wire-home-marker-slot-blue-admit"
    for mode in ("brokered_placeholder", "none", "copy_api_token", "symlink_subscription"):
        inp = c.inputs(hm_ok)
        inp["doc"]["slot_auth_mode"] = mode
        c.add(
            f"wire-home-marker-mode-{mode.replace('_', '-')}-admit",
            f"D13-06: HomeMarker admits slot_auth_mode={mode}",
            inp,
            like=hm_ok,
        )
    hm_null = c.inputs(hm_ok)
    hm_null["doc"]["slot_tag"] = None
    hm_null["doc"]["home_id"] = "28ed5f60fd5bc05c9ddcbc756fce0797"
    c.add(
        "wire-home-marker-null-slot-tag-admit",
        "D13-06: HomeMarker admits slot_tag=null with golden omitted home_id",
        hm_null,
        like=hm_ok,
    )
    hm_48 = c.inputs(hm_ok)
    hm_48["doc"]["slot_tag"] = "a" * 48
    hm_48["doc"]["home_id"] = _home_id("credential_broker_ipc", "relux", "claude-code", slot_tag="a" * 48)
    c.add(
        "wire-home-marker-48char-slot-tag-admit",
        "D13-06: HomeMarker admits exact 48-character SafeName slot_tag boundary",
        hm_48,
        like=hm_ok,
    )
    hm_49 = c.inputs(hm_ok)
    hm_49["doc"]["slot_tag"] = "a" * 49
    c.add(
        "wire-home-marker-49char-slot-tag-refused",
        "D13-06: HomeMarker rejects 49-character slot_tag with WIRE_MEMBER",
        hm_49,
        like=hm_ok,
        error="WIRE_MEMBER",
    )
    hm_tilde = c.inputs(hm_ok)
    hm_tilde["doc"]["slot_tag"] = "blue~1"
    c.add(
        "wire-home-marker-tilde-slot-tag-refused",
        "D13-06: HomeMarker rejects '~' in slot_tag with WIRE_MEMBER",
        hm_tilde,
        like=hm_ok,
        error="WIRE_MEMBER",
    )

    # QualificationRecord argv vs env_only branches
    q_ok = "d13-wire-qual-env-only-bypass-and-slot-modes-admit"
    q_argv = c.inputs(q_ok)
    q_argv["doc"]["subject_id"] = "claude-code"
    q_argv["doc"]["permissions_mapping"] = {
        "prompt": ["--permission-mode", "default"],
        "bypass": ["--dangerously-skip-permissions"],
        "bypass_mode": "argv",
        "bypass_verified": True,
        "destructive_bypass_verified": True,
    }
    q_argv_ok = c.add(
        "wire-qual-argv-bypass-destructive-verified-admit",
        "D13-02: QualificationRecord admits bypass_mode='argv' with non-empty bypass[] and destructive_bypass_verified=true",
        q_argv,
        like=q_ok,
    )
    q_argv_env = copy.deepcopy(q_argv)
    q_argv_env["doc"]["permissions_mapping"]["bypass_env_var"] = "OPENCODE_CONFIG_CONTENT"
    c.add(
        "wire-qual-argv-with-bypass-env-var-refused",
        "D13-02: QualificationRecord rejects bypass_mode='argv' paired with bypass_env_var (WIRE_MEMBER)",
        q_argv_env,
        like=q_argv_ok,
        error="WIRE_MEMBER",
    )
    q_env_novar = c.inputs(q_ok)
    q_env_novar["doc"]["permissions_mapping"].pop("bypass_env_var")
    c.add(
        "wire-qual-env-only-missing-env-var-refused",
        "D13-02: QualificationRecord rejects bypass_mode='env_only' omitting bypass_env_var (WIRE_MEMBER)",
        q_env_novar,
        like=q_ok,
        error="WIRE_MEMBER",
    )

    # --- 4. Network gateway domain boundary killers (4-hop chain, RPM window edges, KMP, lifecycle bounds) ---
    cr_ok = "d13-ngtw-chain-resolve-2hop-admit"
    cr_4hop_inp = c.inputs(cr_ok)
    cr_4hop_inp["system_gateway_chains"] = {"corp-chain": {"hops": ["h0", "h1", "h2", "egress-hop"]}}
    cr_4hop_inp["gateway_policies"] = {"h0": {"aliases": ["h0-alias"]}}
    for idx, hid in enumerate(("h0", "h1", "h2")):
        cr_4hop_inp["gateway_profiles"][hid] = {
            "gateway_id": hid,
            "driver": "policy-proxy",
            "auth_mode": "none",
            "swap_mode": "passthrough",
            "connect_relay_enabled": False,
            "profile_sha256": f"{idx + 1:02x}" * 32,
        }
    hops_4 = [
        {"hop_index": 0, "gateway_id": "h0", "gateway_profile_sha256": "01" * 32, "driver": "policy-proxy", "auth_mode": "none"},
        {"hop_index": 1, "gateway_id": "h1", "gateway_profile_sha256": "02" * 32, "driver": "policy-proxy", "auth_mode": "none"},
        {"hop_index": 2, "gateway_id": "h2", "gateway_profile_sha256": "03" * 32, "driver": "policy-proxy", "auth_mode": "none"},
        {"hop_index": 3, "gateway_id": "egress-hop", "gateway_profile_sha256": "22" * 32, "driver": "static-secret-gateway", "auth_mode": "static_secret"},
    ]
    c.add(
        "ngtw-chain-resolve-4hop-max-boundary-admit",
        "D13-01: chain_resolve admits max 4-hop chain with exact reversed acquire_order and forward release_order",
        cr_4hop_inp,
        like=cr_ok,
        out={
            "chain_admitted": True,
            "chain_id": "corp-chain",
            "hop_count": 4,
            "acquire_order": ["egress-hop", "h2", "h1", "h0"],
            "release_order": ["h0", "h1", "h2", "egress-hop"],
            "chain_digest_sha256": _chain_digest("corp-chain", 3, hops_4),
        },
    )
    # 3-hop alias cycle (h0 -> h1 -> h0-alias)
    cr_3cyc = copy.deepcopy(cr_4hop_inp)
    cr_3cyc["system_gateway_chains"]["corp-chain"]["hops"] = ["h0", "h1", "h0-alias", "egress-hop"]
    c.add(
        "ngtw-chain-3hop-alias-cycle-refused",
        "D13-01: chain_resolve detects transitive alias cycle h0 -> h1 -> h0-alias (alias_cycle_detected)",
        cr_3cyc,
        like=cr_ok,
        error="GATEWAY_CHAIN_CYCLE",
        out={"reason": "alias_cycle_detected"},
    )
    # Machine-only chain admits when System does not declare it
    cr_mach_only = c.inputs(cr_ok)
    cr_mach_only["machine_gateway_chains"] = cr_mach_only.pop("system_gateway_chains")
    c.add(
        "ngtw-chain-machine-only-admit",
        "D13-01: Machine-declared gateway_chains admits when System Policy does not declare that chain_id",
        cr_mach_only,
        like=cr_ok,
        out={
            "chain_admitted": True,
            "chain_id": "corp-chain",
            "hop_count": 2,
            "acquire_order": ["egress-hop", "policy-hop"],
            "release_order": ["policy-hop", "egress-hop"],
            "chain_digest_sha256": c.index[cr_ok]["expected"]["outputs"]["chain_digest_sha256"],
        },
    )
    # Expected chain binding digest match admits vs mismatch refuses LAUNCH_DIGEST_MISMATCH
    cr_bind_ok = c.inputs(cr_ok)
    cr_bind_ok["expected_chain_binding"] = {
        "chain_id": "corp-chain",
        "chain_digest_sha256": c.index[cr_ok]["expected"]["outputs"]["chain_digest_sha256"],
        "connect_hop_index": 1,
        "hops": [
            {"hop_index": 0, "gateway_id": "policy-hop", "gateway_profile_sha256": "11" * 32, "driver": "policy-proxy", "auth_mode": "none"},
            {"hop_index": 1, "gateway_id": "egress-hop", "gateway_profile_sha256": "22" * 32, "driver": "static-secret-gateway", "auth_mode": "static_secret"},
        ],
    }
    c.add(
        "ngtw-chain-expected-binding-match-admit",
        "D13-01: chain_resolve admits matching expected_chain_binding digest",
        cr_bind_ok,
        like=cr_ok,
        out=c.index[cr_ok]["expected"]["outputs"],
    )
    cr_bind_bad = copy.deepcopy(cr_bind_ok)
    cr_bind_bad["expected_chain_binding"]["chain_digest_sha256"] = "ff" * 32
    c.add(
        "ngtw-chain-expected-binding-digest-mismatch-refused",
        "D13-01: chain_resolve refuses expected_chain_binding digest mismatch with LAUNCH_DIGEST_MISMATCH",
        cr_bind_bad,
        like=cr_ok,
        error="LAUNCH_DIGEST_MISMATCH",
        out={"reason": "gateway_chain_binding_mismatch"},
    )

    # Lifecycle exact boundaries (65536 B, fd:5, fd:64, fd:4, fd:65, 0B EOF, shared_pool 0 holders)
    lc_ok = "d13-ngtw-lifecycle-acquire-stdio-admit"
    for slug, bytes_n, fd_ref in (("exact-65536-fd5", 65536, "fd:5"), ("exact-fd64", 128, "fd:64")):
        inp = c.inputs(lc_ok)
        inp["secret_frame_bytes"] = bytes_n
        inp["cap_secret_channel"]["handle_or_ref"] = fd_ref
        c.add(
            f"ngtw-lifecycle-{slug}-admit",
            f"D13-01: chain_lifecycle admits exact boundary ({slug})",
            inp,
            like=lc_ok,
            out={"lifecycle_admitted": True, "action_taken": "acquire_hop"},
        )
    for slug, mut in (
        ("zero-byte-eof", lambda d: d.__setitem__("secret_frame_bytes", 0)),
        ("fd4-too-low", lambda d: d["cap_secret_channel"].__setitem__("handle_or_ref", "fd:4")),
        ("fd65-too-high", lambda d: d["cap_secret_channel"].__setitem__("handle_or_ref", "fd:65")),
        ("uds-scm0", lambda d: d.update({"transport": "uds-ndjson", "scm_num_fds": 0, "cap_secret_channel": {"purpose": "gateway_hop_cap", "channel": "inherited_fd", "handle_or_ref": "scm_rights:1"}})),
        ("win-pipe-no-nonce", lambda d: d.update({"transport": "named-pipe-ndjson", "cap_secret_channel": {"purpose": "gateway_hop_cap", "channel": "inherited_fd", "handle_or_ref": "named_pipe:curator-hop"}})),
    ):
        bad = c.inputs(lc_ok)
        mut(bad)
        c.add(
            f"ngtw-lifecycle-bound-{slug}-refused",
            f"D13-01: chain_lifecycle rejects boundary violation ({slug}) with GATEWAY_CHAIN_BROKEN",
            bad,
            like=lc_ok,
            error="GATEWAY_CHAIN_BROKEN",
            out={"reason": "secret_channel_failed"},
        )
    c.add(
        "ngtw-lifecycle-shared-pool-zero-holders-admit",
        "D13-01: Stopping shared_pool gateway with 0 active holders admits without --force",
        {"op": "network_gateway", "action": "chain_lifecycle", "lifecycle_event": "stop_shared_pool", "active_holders": 0, "force": False},
        like=lc_ok,
        out={"lifecycle_admitted": True, "action_taken": "stop_shared_pool"},
    )

    # RPM boundary edges (daytime + midnight wrap start/end boundaries + exact max_queue_wait_ms + missing telemetry key)
    rpm_ok = "d13-ngtw-rpm-default-and-telemetry-admit"
    for slug, hhmm, eff_rpm in (
        ("night-2259-default", "22:59", 60),
        ("night-2300-start", "23:00", 120),
        ("night-0000-midnight", "00:00", 120),
        ("night-0659-endminus1", "06:59", 120),
        ("night-0700-end-excl", "07:00", 60),
    ):
        inp = c.inputs(rpm_ok)
        inp["local_hhmm"] = hhmm
        inp["current_rpm"] = eff_rpm - 1
        c.add(
            f"ngtw-rpm-edge-{slug}-admit",
            f"D13-01: rpm_policy midnight-wrap boundary {hhmm} resolves effective_rpm={eff_rpm}",
            inp,
            like=rpm_ok,
            out={"effective_rpm": eff_rpm, "queued": False, "telemetry_admitted": True},
        )
    # Daytime non-wrapping window 09:00-17:00
    for slug, hhmm, eff_rpm in (
        ("day-0859-default", "08:59", 60),
        ("day-0900-start", "09:00", 90),
        ("day-1659-inside", "16:59", 90),
        ("day-1700-end-excl", "17:00", 60),
    ):
        inp = c.inputs(rpm_ok)
        inp["rpm_policy"]["windows"] = [{"name": "work", "start": "09:00", "end": "17:00", "rpm": 90}]
        inp["local_hhmm"] = hhmm
        inp["current_rpm"] = eff_rpm - 1
        c.add(
            f"ngtw-rpm-dayedge-{slug}-admit",
            f"D13-01: rpm_policy daytime window boundary {hhmm} resolves effective_rpm={eff_rpm}",
            inp,
            like=rpm_ok,
            out={"effective_rpm": eff_rpm, "queued": False, "telemetry_admitted": True},
        )
    # Exact queue max wait admits
    rpm_q_exact = c.inputs("d13-ngtw-rpm-queue-within-wait-admit")
    rpm_q_exact["estimated_queue_wait_ms"] = 2000
    c.add(
        "ngtw-rpm-queue-exact-max-wait-admit",
        "D13-01: rpm_policy queue wait == max_queue_wait_ms admits",
        rpm_q_exact,
        like=rpm_ok,
        out={"effective_rpm": 60, "queued": True, "telemetry_admitted": True},
    )
    # Telemetry missing required key / carrying authorization header
    telem_miss = c.inputs(rpm_ok)
    telem_miss["telemetry_record"].pop("latency_ms")
    c.add(
        "ngtw-telemetry-missing-field-refused",
        "D13-01: telemetry_sink missing required metadata field (latency_ms) refuses WIRE_MEMBER",
        telem_miss,
        like=rpm_ok,
        error="WIRE_MEMBER",
    )
    telem_hdr = c.inputs(rpm_ok)
    telem_hdr["telemetry_record"]["authorization"] = "Bearer leaked"
    c.add(
        "ngtw-telemetry-auth-header-leak-refused",
        "D13-01: telemetry_sink carrying authorization header refuses WIRE_MEMBER",
        telem_hdr,
        like=rpm_ok,
        error="WIRE_MEMBER",
    )

    # Placeholder swap boundary killers
    ps_ok = "d13-ngtw-placeholder-swap-kmp-admit"
    ps_goog = c.inputs(ps_ok)
    ps_goog["request_prefix"] = "/google"
    ps_goog["request_header_name"] = "X-Goog-Api-Key"
    ps_goog["request_header_value"] = "b" * 64
    ps_goog["response_body"] = "clean response with no secret"
    c.add(
        "ngtw-placeholder-swap-google-case-insensitive-clean-admit",
        "D13-01: brokered_placeholder matches x-goog-api-key case-insensitively with 0 redactions on clean body",
        ps_goog,
        like=ps_ok,
        out={"swap_admitted": True, "redacted_body": "clean response with no secret", "redactions": 0},
    )
    ps_rep = c.inputs(ps_ok)
    ps_rep["response_body"] = "sk-real-ant-1234567890|sk-real-ant-1234567890|sk-real-ant-1234567890"
    c.add(
        "ngtw-placeholder-swap-kmp-repeated-secret-admit",
        "D13-01: Multi-Secret KMP redacts all 3 occurrences of repeated secret",
        ps_rep,
        like=ps_ok,
        out={"swap_admitted": True, "redacted_body": "[REDACTED]|[REDACTED]|[REDACTED]", "redactions": 3},
    )
    for missing_hdr in ("Authorization", "X-Api-Key", "Chatgpt-Account-Id"):
        bad_ps = c.inputs(ps_ok)
        bad_ps["stripped_headers"] = [h for h in bad_ps["stripped_headers"] if h != missing_hdr]
        c.add(
            f"ngtw-placeholder-swap-unstripped-{missing_hdr.lower()}-refused",
            f"D13-01: Omitting {missing_hdr} from stripped native auth headers refuses NETWORK_ROUTE_CONFLICT",
            bad_ps,
            like=ps_ok,
            error="NETWORK_ROUTE_CONFLICT",
        )
    ps_short = c.inputs(ps_ok)
    ps_short["session_placeholders"][0]["placeholder_token"] = "a" * 32
    ps_short["request_header_value"] = "a" * 32
    c.add(
        "ngtw-placeholder-swap-sub256bit-token-refused",
        "D13-01: Placeholder token shorter than 256-bit (64 hex) refuses NETWORK_ROUTE_CONFLICT",
        ps_short,
        like=ps_ok,
        error="NETWORK_ROUTE_CONFLICT",
    )

    # --- 5. Sandbox runtime + Policy + Harness qual boundary killers ---
    sb_ok = "d13-sbox-darwin-tier2-bypass-admit"
    sb_plan_phase = {
        "op": "sandbox_runtime",
        "enabled_modules": ["core", "sandbox-runtime-v1"],
        "phase": "plan",
        "platform": "darwin",
        "containment_spec": _sample_containment(ro_paths=["${STORE_RO}"], rw_paths=["${WORKSPACE_ROOT}"]),
        "permissions_level": "sandboxed_bypass",
        "posture": "standard",
        "workspace_root": "/srv/work/demo",
        "home_dir": "/srv/op/dev",
        "curator_root": "/srv/curator",
        "real_secret_in_sandbox": False,
    }
    c.add(
        "sbox-plan-phase-symbolic-legacy-paths-admit",
        "D13-02: sandbox_runtime plan phase admits symbolic ro_paths/rw_paths with zero resolved sockets",
        sb_plan_phase,
        like=sb_ok,
        out={"sandbox_admitted": True, "realized_containment_tier": "tier2_os_sandbox"},
    )
    sb_tier3 = c.inputs(sb_ok)
    sb_tier3["containment_spec"]["sandbox_policy"]["containment_tier"] = "tier3_microvm"
    c.add(
        "sbox-tier3-microvm-admit",
        "D13-02: sandbox_runtime admits tier3_microvm satisfying Tier 2+ sandboxed_bypass floor",
        sb_tier3,
        like=sb_ok,
        out={"sandbox_admitted": True, "realized_containment_tier": "tier3_microvm"},
    )
    sb_prompt_allow = c.inputs(sb_ok)
    sb_prompt_allow["permissions_level"] = "prompt"
    sb_prompt_allow["containment_spec"]["network_isolated"] = False
    sb_prompt_allow["containment_spec"]["sandbox_policy"]["network_policy"]["default_egress"] = "allow"
    c.add(
        "sbox-prompt-egress-allow-consistent-admit",
        "D13-02: sandbox_runtime admits permissions_level='prompt' with default_egress='allow' and network_isolated=false",
        sb_prompt_allow,
        like=sb_ok,
        out={"sandbox_admitted": True, "realized_containment_tier": "tier2_os_sandbox"},
    )
    sb_allow_mismatch = copy.deepcopy(sb_prompt_allow)
    sb_allow_mismatch["containment_spec"]["network_isolated"] = True
    c.add(
        "sbox-egress-allow-netiso-true-refused",
        "D13-02: sandbox_runtime rejects default_egress='allow' paired with network_isolated=true (containment_field_mismatch)",
        sb_allow_mismatch,
        like=sb_ok,
        error="SANDBOX_PROFILE_INVALID",
        out={"reason": "containment_field_mismatch"},
    )
    # Symlink prefix-without-slash escape killer (/srv/work/demo-evil MUST NOT pass root /srv/work/demo!)
    sb_prefix_esc = c.inputs(sb_ok)
    sb_prefix_esc["realpath_checks"] = [{"root": "/srv/work/demo", "resolved": "/srv/work/demo-evil/file"}]
    c.add(
        "sbox-realpath-sibling-prefix-escape-refused",
        "D13-02: realpath containment rejects sibling prefix /srv/work/demo-evil outside /srv/work/demo/",
        sb_prefix_esc,
        like=sb_ok,
        error="SANDBOX_PROFILE_INVALID",
        out={"reason": "concrete_path_in_plan"},
    )
    sb_exact_root = c.inputs(sb_ok)
    sb_exact_root["realpath_checks"] = [{"root": "/srv/work/demo", "resolved": "/srv/work/demo"}]
    c.add(
        "sbox-realpath-exact-root-admit",
        "D13-02: realpath containment admits resolved == root exactly",
        sb_exact_root,
        like=sb_ok,
        out={"sandbox_admitted": True, "realized_containment_tier": "tier2_os_sandbox"},
    )
    sb_single_dot = c.inputs(sb_ok)
    sb_single_dot["containment_spec"]["sandbox_policy"]["symbolic_ro_mounts"] = ["${WORKSPACE_ROOT}/./src"]
    c.add(
        "sbox-single-dot-segment-mount-refused",
        "D13-02: sandbox_runtime rejects single-dot '/.' segment in symbolic_ro_mounts",
        sb_single_dot,
        like=sb_ok,
        error="SANDBOX_PROFILE_INVALID",
        out={"reason": "concrete_path_in_plan"},
    )
    # Secret-exposing slot_auth_mode under sandboxed_bypass
    for mode, supported, err, reason in (
        ("copy_api_token", True, "SANDBOX_REQUIRED_FOR_BYPASS", "real_secret_in_sandbox"),
        ("symlink_subscription", True, "SANDBOX_REQUIRED_FOR_BYPASS", "real_secret_in_sandbox"),
        ("copy_api_token", False, "SLOT_AUTH_MODE_UNSUPPORTED", "copy_api_token_unqualified"),
        ("symlink_subscription", False, "SLOT_AUTH_MODE_UNSUPPORTED", "symlink_subscription_unqualified"),
    ):
        inp = c.inputs(sb_ok)
        inp["slot_auth_mode"] = mode
        inp["slot_auth_mode_supported"] = supported
        c.add(
            f"sbox-slot-mode-{mode.replace('_', '-')}-sup{int(supported)}-refused",
            f"D13-02/D13-07: sandbox_runtime refuses {mode} (supported={str(supported).lower()}) under sandboxed_bypass with {err}",
            inp,
            like=sb_ok,
            error=err,
            out={"reason": reason},
        )

    # Policy compose_knobs additional tier/level CLI widening killers
    ck_base = "sec-d4-policy-compose-knobs-superset-only-admit"
    for slug, addr, hi, lo in (
        ("perm-cli-bypass-over-sb", ["permissions", "level"], "sandboxed_bypass", "bypass"),
        ("perm-cli-sb-over-prompt", ["permissions", "level"], "prompt", "sandboxed_bypass"),
        ("custody-cli-tier2-over-tier3", ["security", "min_custody_tier"], "tier3_hardware_non_exportable", "tier2_app_bound_keychain"),
        ("custody-cli-tier0-over-tier1", ["security", "min_custody_tier"], "tier1_same_uid_scripting", "tier0_ephemeral_memory"),
        ("sbox-enabled-cli-false-over-true", ["sandbox", "enabled"], True, False),
        ("sbox-req-cli-false-over-true", ["sandbox", "required_for_bypass"], True, False),
        ("slot-clone-cli-true-over-false", ["environments", "allow_slot_cloning"], False, True),
        ("destr-sb-cli-true-over-false", ["permissions", "allow_destructive_bypass_in_sandbox"], False, True),
    ):
        c.add(
            f"pe-compose-cli-widen-{slug}-refused",
            f"D13-02..06: compose_knobs refuses CLI widening on {addr} ({slug})",
            {"op": "compose_knobs", "address": addr, "higher": hi, "lower": lo, "lower_is_cli": True},
            like=ck_base,
            error="POLICY_WIDENING_FORBIDDEN",
        )

    # --- 6. Custody signer, Service broker, SealLink & HomeSlot boundary killers ---
    cc_ok = "d13-custody-check-tier2-darwin-admit"
    for plat in ("linux", "windows"):
        c.add(
            f"custody-check-tier2-{plat}-admit",
            f"D13-05: custody_signer check_custody admits verified tier2 caller on {plat}",
            dict(c.inputs(cc_ok), platform=plat),
            like=cc_ok,
            out={"custody_admitted": True, "realized_custody_tier": "tier2_app_bound_keychain"},
        )
    c.add(
        "custody-check-tier1-5-satisfies-tier1-5-admit",
        "D13-05: tier1_5_vault_proxy_no_export admits when min_custody_tier == tier1_5_vault_proxy_no_export",
        dict(c.inputs(cc_ok), min_custody_tier="tier1_5_vault_proxy_no_export", realized_custody_tier="tier1_5_vault_proxy_no_export"),
        like=cc_ok,
        out={"custody_admitted": True, "realized_custody_tier": "tier1_5_vault_proxy_no_export"},
    )
    c.add(
        "custody-check-tier1-5-refused-for-tier3-floor",
        "D13-05: tier1_5_vault_proxy_no_export refuses tier3_hardware_non_exportable floor with tier1_5_refused_for_tier2_floor",
        dict(c.inputs(cc_ok), min_custody_tier="tier3_hardware_non_exportable", realized_custody_tier="tier1_5_vault_proxy_no_export"),
        like=cc_ok,
        error="CUSTODY_TIER_INSUFFICIENT",
        out={"reason": "tier1_5_refused_for_tier2_floor"},
    )
    c.add(
        "custody-check-tier2-below-tier3-refused",
        "D13-05: tier2_app_bound_keychain below tier3_hardware_non_exportable refuses provider_below_min_custody_tier",
        dict(c.inputs(cc_ok), min_custody_tier="tier3_hardware_non_exportable", realized_custody_tier="tier2_app_bound_keychain"),
        like=cc_ok,
        error="CUSTODY_TIER_INSUFFICIENT",
        out={"reason": "provider_below_min_custody_tier"},
    )

    # custody_signer sign cross-profile & interactive FIDO2
    sign_ok = "d13-custody-sign-seallink-bip340-admit"
    sl_pre = c.index[sign_ok]["expected"]["outputs"]["preimage_digest"]
    for alg in ("p256", "ed25519", "ssh-ed25519"):
        c.add(
            f"custody-sign-seallink-{alg}-admit",
            f"D13-03: custody_signer sign admits seallink_v1 {alg} returning alg and 32-byte H_tag",
            dict(c.inputs(sign_ok), key_algorithm=alg, request_algorithm=alg),
            like=sign_ok,
            out={"sign_admitted": True, "profile": "seallink_v1", "preimage_digest": sl_pre, "preimage_bytes": 32, "alg": alg},
        )
    c.add(
        "custody-sign-fido2-interactive-admit",
        "D13-03: custody_signer sign admits interactive (headless=false) fido2-es256 with rp_id and presence",
        dict(c.inputs(sign_ok), key_algorithm="fido2-es256", request_algorithm="fido2-es256", rp_id="seallink.example", presence="uv", headless=False),
        like=sign_ok,
        out={"sign_admitted": True, "profile": "seallink_v1", "preimage_digest": sl_pre, "preimage_bytes": 32, "alg": "fido2-es256"},
    )
    c.add(
        "custody-sign-curator-v2-rejects-bip340-refused",
        "D13-03: custody_signer curator_v2 rejects seallink_v1 bip340 algorithm with signer_profile_role_mismatch",
        dict(c.inputs("d13-custody-sign-curator-v2-mldsa65-admit"), key_algorithm="bip340", request_algorithm="bip340"),
        like=sign_ok,
        error="CUSTODY_CALLER_UNAUTHORIZED",
        out={"reason": "signer_profile_role_mismatch"},
    )
    c.add(
        "custody-sign-invalid-b64-payload-refused",
        "D13-03: custody_signer sign rejects malformed base64 jcs_payload_b64 with WIRE_MEMBER",
        dict(c.inputs(sign_ok), jcs_payload_b64="!!!not-b64!!!"),
        like=sign_ok,
        error="WIRE_MEMBER",
    )

    # Vault recover multi-orphan & bad nonce length
    vr_ok = "d13-custody-vault-crash-recovery-orphan-gc-admit"
    v_aad_sha = c.index[vr_ok]["expected"]["outputs"]["aad_sha256"]
    c.add(
        "custody-vault-multi-orphan-gc-admit",
        "D13-05: Two-phase vault crash recovery cleans multiple uncommitted higher orphan versions [3, 4]",
        dict(c.inputs(vr_ok), blob_versions_present=[2, 3, 4], blob_sha256_by_version={"2": "aa" * 32, "3": "bb" * 32, "4": "cc" * 32}),
        like=vr_ok,
        out={"vault_admitted": True, "active_version": 2, "aad_sha256": v_aad_sha, "orphan_versions_removed": [3, 4]},
    )
    for slug, bad_nonce in (("short-22hex", "11" * 11), ("long-26hex", "11" * 13)):
        c.add(
            f"custody-vault-bad-nonce-{slug}-refused",
            f"D13-05: Two-phase vault_recover rejects non-96-bit GCM nonce ({slug}) with CRYPTO_SIGNATURE_INVALID",
            dict(c.inputs(vr_ok), proposed_nonce_hex=bad_nonce),
            like=vr_ok,
            error="CRYPTO_SIGNATURE_INVALID",
        )

    # Service broker darwin peer_bind + exact prefix segment boundary
    pb_ok = "d13-sbrk-peer-bind-linux-admit"
    c.add(
        "sbrk-peer-bind-darwin-admit",
        "D13-03: service_broker peer_bind admits macOS 0700 UDS + bound endpoint + SHA256(cap_k)",
        dict(c.inputs(pb_ok), platform="darwin", peer_pid_namespace_matches=False),
        like=pb_ok,
        out={"broker_admitted": True, "action": "peer_bind"},
    )
    rs_ok = "d13-sbrk-request-scope-admit"
    c.add(
        "sbrk-request-scope-exact-prefix-admit",
        "D13-03: service_broker request_scope admits exact prefix match '/repos'",
        dict(c.inputs(rs_ok), request_path="/repos"),
        like=rs_ok,
        out={"broker_admitted": True, "action": "request_scope"},
    )
    c.add(
        "sbrk-request-scope-sibling-prefix-bypass-refused",
        "D13-03: service_broker request_scope refuses sibling prefix '/repos2' not matching '/repos' segment boundary",
        dict(c.inputs(rs_ok), request_path="/repos2"),
        like=rs_ok,
        error="TRANSPORT_ENDPOINT_DENIED",
    )

    # SealLink boundary killers (transport_binding, ward group, exp boundaries, quota unit/window mutation, guardian live_revision & raw_message)
    ai_ok = "d13-seallink-autonomous-invoke-admit"
    c.add(
        "seallink-auto-transport-binding-admit",
        "D13-04: autonomous_invoke admits verified manifest transport-binding without tls_spki_verified",
        dict(c.inputs(ai_ok), tls_spki_verified=False, transport_binding_verified=True),
        like=ai_ok,
        out={"seallink_admitted": True, "action": "autonomous_invoke"},
    )
    c.add(
        "seallink-ward-group-mode-admit",
        "D13-04: ward agent admits recipient.mode='group'",
        dict(c.inputs(ai_ok), agent_mode="ward", recipient_mode="group"),
        like=ai_ok,
        out={"seallink_admitted": True, "action": "autonomous_invoke"},
    )
    for slug, mut in (
        ("depth2-missing-member-proof", {"depth2_preprovisioned": True, "depth2_member_entry_proof": False, "depth2_child_seal_key_separated": True, "notary_mode": "none", "has_stop_coin": False}),
        ("depth2-shared-child-seal", {"depth2_preprovisioned": True, "depth2_member_entry_proof": True, "depth2_child_seal_key_separated": False, "notary_mode": "none", "has_stop_coin": False}),
    ):
        c.add(
            f"seallink-auto-{slug}-refused",
            f"D13-04: autonomous_invoke rejects {slug} with DELEGATION_VERIFICATION_FAILED",
            dict(c.inputs(ai_ok), **mut),
            like=ai_ok,
            error="DELEGATION_VERIFICATION_FAILED",
            out={"reason": "delegation_missing"},
        )

    so_ok = "d13-seallink-session-open-admit"
    so_ext_inp = c.inputs("d13-seallink-session-extend-nonrotating-active-token-admit")
    q_tok = so_ext_inp["current_session_quotas"][0]
    q_cost = so_ext_inp["current_session_quotas"][1]
    c.add(
        "seallink-session-extend-mutated-window-refused",
        "D13-04: Pattern 2b op='extend' mutating quota tuple window refuses seallink_session_invalid",
        dict(so_ext_inp, quotas=[dict(q_tok, window="daily"), q_cost]),
        like=so_ok,
        error="DELEGATION_VERIFICATION_FAILED",
        out={"reason": "seallink_session_invalid"},
    )
    c.add(
        "seallink-session-extend-adds-unauthorized-quota-refused",
        "D13-04: Pattern 2b op='extend' adding unauthorized extra quota tuple refuses seallink_session_invalid",
        dict(so_ext_inp, quotas=[q_tok, q_cost, {"kind": "seallink/extra", "resource": "compute:gpu", "unit": "calls", "window": "session", "limit": 10}]),
        like=so_ok,
        error="DELEGATION_VERIFICATION_FAILED",
        out={"reason": "seallink_session_invalid"},
    )
    gi_ok = "d13-seallink-guardian-intake-strict-drop-admit"
    for slug, key in (("live-revision", "live_revision_matches"), ("raw-message-digest", "raw_message_digest_matches")):
        c.add(
            f"seallink-guardian-{slug}-mismatch-refused",
            f"D13-04: guardian_intake rejects {key}=false with DELEGATION_VERIFICATION_FAILED (delegation_revoked)",
            dict(c.inputs(gi_ok), **{key: False}),
            like=gi_ok,
            error="DELEGATION_VERIFICATION_FAILED",
            out={"reason": "delegation_revoked"},
        )

    # HomeSlot qualified copy_api_token & symlink_subscription admits + brokered without vendor oauth
    hoc_ok = "d13-home-slot-origin-blue-brokered-admit"
    for mode in ("copy_api_token", "symlink_subscription"):
        c.add(
            f"home-slot-qualified-{mode.replace('_', '-')}-admit",
            f"D13-06: home_origin_check admits {mode} when build declares it in supported_slot_auth_modes",
            dict(c.inputs(hoc_ok), slot_auth_mode=mode, supported_slot_auth_modes=["brokered_placeholder", "none", mode], uses_vendor_oauth=False),
            like=hoc_ok,
            out={"origin_verified": True, "profile_name": "relux"},
        )
    c.add(
        "home-slot-brokered-non-oauth-admit",
        "D13-06: home_origin_check admits brokered_placeholder without vendor OAuth even when placeholder_oauth_qualified=false",
        dict(c.inputs(hoc_ok), placeholder_oauth_qualified=False, uses_vendor_oauth=False),
        like=hoc_ok,
        out={"origin_verified": True, "profile_name": "relux"},
    )


def _d13_09_mutation_snipers(c: _Cases) -> None:
    """Targeted semantic & boundary mutation-killer vectors across D13-01..D13-07."""
    # --- 1. run_wire_validate: sandbox_policy tier2+ module gating (top-level LaunchSpec & embedded SpawnRequest) ---
    ls_ok = "d13-wire-launch-spec-d13-chain-placeholder-sandbox-admit"
    ls_no_sb_mod = c.inputs(ls_ok)
    ls_no_sb_mod["enabled_modules"] = ["core", "network-gateway-v1", "service-broker-v1"]
    c.add(
        "wire-ls-sandbox-tier2-module-disabled-refused",
        "D13-02: LaunchSpec with tier2_os_sandbox refuses MODULE_UNSUPPORTED when sandbox-runtime-v1 disabled",
        ls_no_sb_mod,
        like=ls_ok,
        error="MODULE_UNSUPPORTED",
    )
    ls_tier1_core = c.inputs("sec-b08-b11-launch-spec-env-secret-bindings-and-native-trust-valid")
    ls_tier1_core["enabled_modules"] = ["core", "network-gateway-v1"]
    ls_tier1_core["doc"]["containment"] = _sample_containment(
        required=False,
        network_isolated=False,
        sandbox_policy=_sample_sandbox_policy(tier="tier1_cooperative", egress="allow"),
    )
    c.add(
        "wire-ls-sandbox-tier1-without-sbox-mod-admit",
        "D13-02: LaunchSpec with tier1_cooperative admits without sandbox-runtime-v1 module",
        ls_tier1_core,
        like="sec-b08-b11-launch-spec-env-secret-bindings-and-native-trust-valid",
        rules=["CR-HOME-004", "PR-SBOX-001"],
    )
    sp_ok = "d13-wire-spawn-gateway-placeholders-with-channel-admit"
    sp_sb_dis = c.inputs(sp_ok)
    sp_sb_dis["doc"]["payload"]["launch_spec"]["containment"] = _sample_containment()
    sp_sb_dis["doc"] = _request(sp_sb_dis["doc"])
    sp_sb_dis["enabled_modules"] = ["core", "session-host-v1", "network-gateway-v1"]
    c.add(
        "wire-spawn-embedded-sandbox-tier2-disabled-refused",
        "D13-02: SessionHostSpawnRequest embedded LaunchSpec tier2_os_sandbox refuses MODULE_UNSUPPORTED without sandbox-runtime-v1",
        sp_sb_dis,
        like=sp_ok,
        error="MODULE_UNSUPPORTED",
    )
    sp_sb_t1 = copy.deepcopy(sp_sb_dis)
    sp_sb_t1["doc"]["payload"]["launch_spec"]["containment"] = _sample_containment(
        required=False,
        network_isolated=False,
        sandbox_policy=_sample_sandbox_policy(tier="tier1_cooperative", egress="allow"),
    )
    sp_sb_t1["doc"] = _request(sp_sb_t1["doc"])
    c.add(
        "wire-spawn-embedded-sandbox-tier1-without-sbox-mod-admit",
        "D13-02: SessionHostSpawnRequest embedded LaunchSpec tier1_cooperative admits without sandbox-runtime-v1",
        sp_sb_t1,
        like=sp_ok,
    )

    # --- 2. _check_launch_spec_w3: 1-hop chain_id, hop_index, connect_hop_index>=len, gateway_profile pins, dup file relpath ---
    hop_single = [
        {
            "hop_index": 0,
            "gateway_id": "egress-hop",
            "gateway_profile_sha256": "22" * 32,
            "driver": "static-secret-gateway",
            "auth_mode": "static_secret",
        }
    ]
    ls_1hop = c.inputs(ls_ok)
    ls_1hop["doc"]["gateway_route_bindings"][0]["gateway_id"] = "egress-hop"
    ls_1hop["doc"]["gateway_route_bindings"][0]["driver"] = "static-secret-gateway"
    ls_1hop["doc"]["gateway_chain_binding"] = {
        "chain_id": "egress-hop",
        "chain_digest_sha256": _chain_digest("egress-hop", None, hop_single),
        "connect_hop_index": None,
        "hops": hop_single,
    }
    ls_1hop["doc"]["dependency_pins"] = [
        p for p in ls_1hop["doc"]["dependency_pins"] if not (p["kind"] == "gateway_profile" and p["id"] == "policy-hop")
    ]
    ls_1hop_ok = c.add(
        "wire-ls-1hop-chain-id-matches-hop0-admit",
        "D13-01: 1-hop LaunchSpec gateway_chain_binding admits when chain_id == hops[0].gateway_id",
        ls_1hop,
        like=ls_ok,
    )
    ls_1hop_bad = copy.deepcopy(ls_1hop)
    ls_1hop_bad["doc"]["gateway_chain_binding"]["chain_id"] = "wrong-chain"
    ls_1hop_bad["doc"]["gateway_chain_binding"]["chain_digest_sha256"] = _chain_digest("wrong-chain", None, hop_single)
    c.add(
        "wire-ls-1hop-chain-id-mismatch-refused",
        "D13-01: 1-hop LaunchSpec gateway_chain_binding refuses chain_id != hops[0].gateway_id with WIRE_MEMBER",
        ls_1hop_bad,
        like=ls_1hop_ok,
        error="WIRE_MEMBER",
    )
    ls_noncontig = c.inputs(ls_ok)
    ls_noncontig["doc"]["gateway_chain_binding"]["hops"][1]["hop_index"] = 2
    ls_noncontig["doc"]["gateway_chain_binding"]["chain_digest_sha256"] = _chain_digest(
        "corp-chain", None, ls_noncontig["doc"]["gateway_chain_binding"]["hops"]
    )
    c.add(
        "wire-ls-noncontiguous-hop-index-refused",
        "D13-01: LaunchSpec gateway_chain_binding non-contiguous hop_index [0, 2] refuses WIRE_MEMBER",
        ls_noncontig,
        like=ls_ok,
        error="WIRE_MEMBER",
    )
    ls_conn_oob = c.inputs(ls_ok)
    ls_conn_oob["doc"]["gateway_chain_binding"]["connect_hop_index"] = 2
    ls_conn_oob["doc"]["gateway_chain_binding"]["chain_digest_sha256"] = _chain_digest(
        "corp-chain", 2, ls_conn_oob["doc"]["gateway_chain_binding"]["hops"]
    )
    c.add(
        "wire-ls-connect-hop-index-eq-len-refused",
        "D13-01: LaunchSpec gateway_chain_binding connect_hop_index == len(hops) refuses WIRE_MEMBER",
        ls_conn_oob,
        like=ls_ok,
        error="WIRE_MEMBER",
    )
    ls_miss_pin = c.inputs(ls_ok)
    ls_miss_pin["doc"]["dependency_pins"] = [
        p for p in ls_miss_pin["doc"]["dependency_pins"] if not (p["kind"] == "gateway_profile" and p["id"] == "egress-hop")
    ]
    c.add(
        "wire-ls-missing-gateway-profile-pin-refused",
        "D13-01: LaunchSpec omitting a hop gateway_profile dependency_pin refuses WIRE_MEMBER",
        ls_miss_pin,
        like=ls_ok,
        error="WIRE_MEMBER",
    )
    ls_wrong_pin = c.inputs(ls_ok)
    for p in ls_wrong_pin["doc"]["dependency_pins"]:
        if p["kind"] == "gateway_profile" and p["id"] == "egress-hop":
            p["id"] = "other-hop"
    c.add(
        "wire-ls-mismatched-gateway-profile-pin-id-refused",
        "D13-01: LaunchSpec gateway_profile dependency_pin set mismatch refuses WIRE_MEMBER",
        ls_wrong_pin,
        like=ls_ok,
        error="WIRE_MEMBER",
    )
    ls_dup_fp = c.inputs(ls_ok)
    ls_dup_fp["doc"]["gateway_placeholder_bindings"].append(
        {
            "provider_prefix": "/google",
            "expected_wire_header": "x-goog-api-key",
            "channel": "gateway_placeholder",
            "delivery_kind": "ro_projection_file",
            "target_relpath": "openai-placeholder.json",
        }
    )
    c.add(
        "wire-ls-dup-placeholder-target-relpath-refused",
        "D13-01: LaunchSpec gateway_placeholder_bindings duplicate target_relpath refuses WIRE_MEMBER",
        ls_dup_fp,
        like=ls_ok,
        error="WIRE_MEMBER",
    )

    # --- 3. _validate_w3_wire_semantics real semantic snipers ---
    acq_uds_ok = "d13-wire-ngw-acq-upstream-override-uds-admit"
    acq_exact_96 = c.inputs(acq_uds_ok)
    ep_96 = "/var/run/" + "a" * (96 - len("/var/run/.sock")) + ".sock"
    assert len(ep_96.encode("utf-8")) == 96
    acq_exact_96["doc"]["payload"]["upstream_override"]["endpoint"] = ep_96
    acq_exact_96["doc"]["payload"]["idempotency_request_digest"] = _acq_idempotency_digest(acq_exact_96["doc"]["payload"])
    acq_exact_96["doc"] = _request(acq_exact_96["doc"])
    c.add(
        "wire-ngw-acq-uds-exact-96b-admit",
        "D13-01: NetworkGatewayAcquireRequest uds-http upstream_override admits exact 96-byte endpoint boundary",
        acq_exact_96,
        like=acq_uds_ok,
    )
    for slug, mut, err in (
        ("cap-header-auth", lambda p: p["upstream_override"].__setitem__("cap_header", "Authorization"), "WIRE_MEMBER"),
        ("cap-bad-fd-ref", lambda p: p["upstream_override"]["cap_secret_channel"].__setitem__("handle_or_ref", "fd:99"), "WIRE_MEMBER"),
        ("cap-file0600-tmp", lambda p: p["upstream_override"]["cap_secret_channel"].update({"channel": "file_0600", "handle_or_ref": "/tmp/cap"}), "WIRE_MEMBER"),
        ("src-file0600-tmp", lambda p: p["secret_return_channel"].update({"channel": "file_0600", "handle_or_ref": "/tmp/ret"}), "WIRE_MEMBER"),
        ("idem-digest-mismatch", lambda p: p.__setitem__("idempotency_request_digest", "00" * 32), "CRYPTO_DIGEST_MISMATCH"),
    ):
        bad = c.inputs(acq_uds_ok)
        mut(bad["doc"]["payload"])
        if slug != "idem-digest-mismatch":
            bad["doc"]["payload"]["idempotency_request_digest"] = _acq_idempotency_digest(bad["doc"]["payload"])
        bad["doc"] = _request(bad["doc"])
        c.add(
            f"wire-ngw-acq-sem-{slug}-refused",
            f"D13-01: NetworkGatewayAcquireRequest rejects {slug} with {err}",
            bad,
            like=acq_uds_ok,
            error=err,
        )
    acq_lb_nonlb = c.inputs("d13-wire-ngw-acq-upstream-override-loopback-admit")
    acq_lb_nonlb["doc"]["payload"]["upstream_override"]["endpoint"] = "http://evil.example:8080"
    acq_lb_nonlb["doc"]["payload"]["idempotency_request_digest"] = _acq_idempotency_digest(acq_lb_nonlb["doc"]["payload"])
    acq_lb_nonlb["doc"] = _request(acq_lb_nonlb["doc"])
    c.add(
        "wire-ngw-acq-loopback-nonloopback-ep-refused",
        "D13-01: NetworkGatewayAcquireRequest loopback-http-header-cap rejects non-loopback endpoint with TRANSPORT_ENDPOINT_DENIED",
        acq_lb_nonlb,
        like="d13-wire-ngw-acq-upstream-override-loopback-admit",
        error="TRANSPORT_ENDPOINT_DENIED",
    )

    # sandbox-runtime/1 wrap-exec wire semantic checks
    sb_wrap_ok = "d13-wire-sbox-wrap-req-admit"
    for slug, mut, err in (
        ("binding-launch-mismatch", lambda d: d["binding"].__setitem__("launch_id", "9" * 32), "WIRE_MEMBER"),
        ("sessions-dir-proj-ro", lambda d: d["payload"]["resolved_roots"].__setitem__("SESSION_PROJECTION_RO", "/srv/curator/sessions"), "SANDBOX_PROFILE_INVALID"),
        ("caps-json-proj-ro", lambda d: d["payload"]["resolved_roots"].__setitem__("SESSION_PROJECTION_RO", "/srv/curator/x.caps.json"), "SANDBOX_PROFILE_INVALID"),
        ("missing-resolved-ep", lambda d: d["payload"].__setitem__("resolved_endpoints", {}), "SANDBOX_PROFILE_INVALID"),
    ):
        bad = c.inputs(sb_wrap_ok)
        mut(bad["doc"])
        bad["doc"] = _request(bad["doc"])
        c.add(
            f"wire-sbox-wrap-sem-{slug}-refused",
            f"D13-02: sandbox-runtime/1 wrap-exec rejects {slug} with {err}",
            bad,
            like=sb_wrap_ok,
            error=err,
        )

    # custody-signer/1 sign wire semantic checks (non-canonical JCS, type mismatch, cross-profile alg, curator_v2 resp missing alg)
    cs_sign_ok = "d13-wire-cs-sign-seallink-bip340-req-admit"
    for slug, mut, err in (
        ("op-id-mismatch", lambda d: d["payload"].__setitem__("operation_id", "f" * 32), "WIRE_MEMBER"),
        ("noncanonical-jcs", lambda d: d["payload"].__setitem__("jcs_payload_b64", _b64_std(b'{ "type" : "seallink-invocation/1" }')), "WIRE_NOT_CANONICAL"),
        ("payload-type-mismatch", lambda d: d["payload"].__setitem__("jcs_payload_b64", _b64_std(_canonical({"type": "seallink-receipt/1"}))), "WIRE_MEMBER"),
        ("seallink-mldsa65-refused", lambda d: d["payload"].__setitem__("algorithm", "ml-dsa-65"), "CUSTODY_CALLER_UNAUTHORIZED"),
    ):
        bad = c.inputs(cs_sign_ok)
        mut(bad["doc"])
        bad["doc"] = _request(bad["doc"])
        c.add(
            f"wire-cs-sign-sem-{slug}-refused",
            f"D13-03: custody-signer/1 sign request rejects {slug} with {err}",
            bad,
            like=cs_sign_ok,
            error=err,
        )
    cs_resp_cur_ok_inp = c.inputs("d13-wire-cs-sign-bip340-resp-omits-alg-admit")
    cs_resp_cur_ok_inp["doc"]["payload"]["profile"] = "curator_v2"
    cs_resp_cur_ok_inp["doc"]["payload"]["alg"] = "ml-dsa-65"
    cs_resp_cur_ok = c.add(
        "wire-cs-sign-curator-v2-resp-with-alg-admit",
        "D13-03: custody-signer/1 curator_v2 sign response admits explicit alg='ml-dsa-65'",
        cs_resp_cur_ok_inp,
        like="d13-wire-cs-sign-bip340-resp-omits-alg-admit",
    )
    cs_resp_cur_noalg = copy.deepcopy(cs_resp_cur_ok_inp)
    cs_resp_cur_noalg["doc"]["payload"].pop("alg")
    c.add(
        "wire-cs-sign-curator-v2-resp-missing-alg-refused",
        "D13-03: custody-signer/1 curator_v2 sign response omitting alg refuses WIRE_MEMBER",
        cs_resp_cur_noalg,
        like=cs_resp_cur_ok,
        error="WIRE_MEMBER",
    )

    # service-broker/1 wire semantic checks (binding mismatch, bat==cap_sha, sha256(bat)==cap_sha, /tmp file_0600)
    sbrk_reg_ok = "d13-wire-sbrk-register-req-admit"
    for slug, mut in (
        ("launch-mismatch", lambda d: d["binding"].__setitem__("launch_id", "9" * 32)),
        ("bat-eq-capsha", lambda d: d["payload"].__setitem__("session_capability_token_sha256", d["payload"]["broker_admin_token"])),
        ("sha-bat-eq-capsha", lambda d: d["payload"].__setitem__("session_capability_token_sha256", _sha(d["payload"]["broker_admin_token"].encode("ascii")))),
    ):
        bad = c.inputs(sbrk_reg_ok)
        mut(bad["doc"])
        bad["doc"] = _request(bad["doc"])
        c.add(
            f"wire-sbrk-reg-sem-{slug}-refused",
            f"D13-03: service-broker/1 register-session rejects {slug} with WIRE_MEMBER",
            bad,
            like=sbrk_reg_ok,
            error="WIRE_MEMBER",
        )
    sbrk_acq_tmp = c.inputs("d13-wire-sbrk-acquire-req-admit")
    sbrk_acq_tmp["doc"]["payload"]["secret_return_channel"] = {"purpose": "gateway_head_cap", "channel": "file_0600", "handle_or_ref": "/tmp/sb"}
    sbrk_acq_tmp["doc"] = _request(sbrk_acq_tmp["doc"])
    c.add(
        "wire-sbrk-acq-req-file0600-tmp-refused",
        "D13-03: service-broker/1 acquire-endpoint request rejects file_0600 in /tmp with WIRE_MEMBER",
        sbrk_acq_tmp,
        like="d13-wire-sbrk-acquire-req-admit",
        error="WIRE_MEMBER",
    )
    sbrk_resp_tmp = c.inputs("d13-wire-sbrk-acquire-resp-admit")
    sbrk_resp_tmp["doc"]["payload"]["secret_channel_descriptors"] = [{"purpose": "gateway_head_cap", "channel": "file_0600", "handle_or_ref": "/tmp/sb"}]
    c.add(
        "wire-sbrk-acq-resp-file0600-tmp-refused",
        "D13-03: service-broker/1 acquire-endpoint response rejects file_0600 in /tmp with WIRE_MEMBER",
        sbrk_resp_tmp,
        like="d13-wire-sbrk-acquire-resp-admit",
        error="WIRE_MEMBER",
    )

    # context-manifest inline curator-auth-adapter/2 foreign URL + config-system chain_id_collision
    ctx_bad_aa = c.inputs("d13-wire-context-manifest-requires-auth-admit")
    ctx_bad_aa["doc"]["requires"]["auth"][1]["template_vars"] = {"u": "https://evil.example/api"}
    c.add(
        "wire-context-manifest-inline-adapter-foreign-url-refused",
        "D13-03: curator-context-manifest/2 inline curator-auth-adapter/2 foreign URL refuses AUTH_ADAPTER_ORIGIN_FORBIDDEN",
        ctx_bad_aa,
        like="d13-wire-context-manifest-requires-auth-admit",
        error="AUTH_ADAPTER_ORIGIN_FORBIDDEN",
    )
    sys_coll = c.inputs("d13-wire-config-sys-d13-chains-and-knobs-admit")
    sys_coll["doc"]["gateway_policies"] = {"corp-chain": {"aliases": ["cc-alias"]}}
    c.add(
        "wire-config-sys-chain-id-collision-refused",
        "D13-01: curator-config-system/2 gateway_chains colliding with gateway_policies refuses GATEWAY_CHAIN_INVALID",
        sys_coll,
        like="d13-wire-config-sys-d13-chains-and-knobs-admit",
        error="GATEWAY_CHAIN_INVALID",
    )

    # --- 4. _check_sandbox_policy_w3: sessions/ and .caps.json inside symbolic_ro_mounts ---
    sb_ok = "d13-sbox-darwin-tier2-bypass-admit"
    for slug, bad_m in (("sym-ro-sessions", "${HOME_SLOT_ROOT}/sessions"), ("sym-ro-caps-json", "${HOME_SLOT_ROOT}/ses.caps.json")):
        bad = c.inputs(sb_ok)
        bad["containment_spec"]["sandbox_policy"]["symbolic_ro_mounts"] = [bad_m]
        c.add(
            f"sbox-{slug}-exposed-refused",
            f"D13-02: sandbox_runtime rejects {slug} in symbolic_ro_mounts with SANDBOX_PROFILE_INVALID",
            bad,
            like=sb_ok,
            error="SANDBOX_PROFILE_INVALID",
            out={"reason": "session_state_exposed_in_sandbox"},
        )
    # sandbox_runtime mcp_mode_c_active branches (hardened unwaived refused, standard prompt admitted)
    sb_modec_ref = c.inputs(sb_ok)
    sb_modec_ref.update({"posture": "hardened", "mcp_mode_c_active": True, "mcp_mode_c_waived": False})
    c.add(
        "sbox-mcp-modec-hardened-unwaived-refused",
        "D13-03: sandbox_runtime refuses unwaived Mode C in Tier 2 hardened with AUTH_SCOPED_ENV_REFUSED",
        sb_modec_ref,
        like=sb_ok,
        error="AUTH_SCOPED_ENV_REFUSED",
        out={"reason": "mode_c_refused_in_tier2_hardened"},
    )
    sb_modec_std = c.inputs(sb_ok)
    sb_modec_std.update({"posture": "standard", "permissions_level": "prompt", "mcp_mode_c_active": True, "mcp_mode_c_waived": False})
    c.add(
        "sbox-mcp-modec-standard-prompt-admit",
        "D13-03: sandbox_runtime admits Mode C in standard posture under permissions_level='prompt'",
        sb_modec_std,
        like=sb_ok,
        out={"sandbox_admitted": True, "realized_containment_tier": "tier2_os_sandbox"},
    )

    # --- 5. _check_rpm_policy & _kmp_redact_multi_secret snipers ---
    rpm_ok = "d13-ngtw-rpm-default-and-telemetry-admit"
    rpm_min_bounds = c.inputs(rpm_ok)
    rpm_min_bounds["rpm_policy"] = {
        "default_rpm": 1,
        "tz": "UTC",
        "windows": [{"name": "w1", "start": "09:00", "end": "17:00", "rpm": 1}],
        "per_model_rpm": {"claude-sonnet-4": 1},
        "on_limit": "queue",
        "max_queue_wait_ms": 0,
    }
    rpm_min_bounds["local_hhmm"] = "09:00"
    rpm_min_bounds["current_rpm"] = 0
    rpm_min_bounds["estimated_queue_wait_ms"] = 0
    c.add(
        "ngtw-rpm-min-bounds-1-0-admit",
        "D13-01: rpm_policy admits exact minimum bounds default_rpm=1, wrpm=1, pm_rpm=1, current_rpm=0, max_queue_wait_ms=0",
        rpm_min_bounds,
        like=rpm_ok,
        out={"effective_rpm": 1, "queued": False, "telemetry_admitted": True},
    )
    rpm_empty_win = c.inputs(rpm_ok)
    rpm_empty_win["rpm_policy"]["windows"] = [{"name": "zero", "start": "09:00", "end": "09:00", "rpm": 1}]
    rpm_empty_win["local_hhmm"] = "09:00"
    rpm_empty_win["current_rpm"] = 5
    c.add(
        "ngtw-rpm-zero-width-window-uses-default-admit",
        "D13-01: rpm_policy start==end window is empty (not overnight wrap) and falls through to default_rpm=60",
        rpm_empty_win,
        like=rpm_ok,
        out={"effective_rpm": 60, "queued": False, "telemetry_admitted": True},
    )
    ps_ok = "d13-ngtw-placeholder-swap-kmp-admit"
    ps_kmp_lps = c.inputs(ps_ok)
    ps_kmp_lps["proxy_secrets"] = ["ababx"]
    ps_kmp_lps["response_body"] = "pre abababx post"
    c.add(
        "ngtw-placeholder-swap-kmp-lps-backtrack-admit",
        "D13-01: Multi-Secret KMP correctly backtracks repeating prefix 'ababx' inside 'abababx'",
        ps_kmp_lps,
        like=ps_ok,
        out={"swap_admitted": True, "redacted_body": "pre ab[REDACTED] post", "redactions": 1},
    )

    # --- 6. run_home_launch_gate (slot_tag 48/49 & bad safe name) ---
    hoc_ok = "d13-home-slot-origin-blue-brokered-admit"
    st48 = "s" * 48
    hoc_48 = c.inputs(hoc_ok)
    hoc_48["slot_tag"] = st48
    hoc_48["home_id"] = _home_id("credential_broker_ipc", "relux", "claude-code", slot_tag=st48)
    c.add(
        "home-slot-origin-48char-tag-admit",
        "D13-06: home_origin_check admits exact 48-character slot_tag boundary",
        hoc_48,
        like=hoc_ok,
        out={"origin_verified": True, "profile_name": "relux"},
    )
    for slug, bad_st in (("49char", "s" * 49), ("at-sign", "relux@blue")):
        bad = c.inputs(hoc_ok)
        bad["slot_tag"] = bad_st
        c.add(
            f"home-slot-origin-bad-tag-{slug}-refused",
            f"D13-06: home_origin_check refuses invalid slot_tag ({slug}) with WIRE_MEMBER",
            bad,
            like=hoc_ok,
            error="WIRE_MEMBER",
        )

    # --- 7. run_profile_gate & run_policy_eval remaining semantic snipers ---
    cr_ok = "d13-ngtw-chain-resolve-2hop-admit"
    cr_single_gw = {
        "op": "network_gateway",
        "action": "chain_resolve",
        "chain_id": "egress-hop",
        "system_gateway_chains": {},
        "machine_gateway_chains": {},
        "gateway_policies": {},
        "gateway_profiles": {
            "egress-hop": {
                "gateway_id": "egress-hop",
                "driver": "static-secret-gateway",
                "auth": {"mode": "static_secret", "swap_mode": "brokered_placeholder"},
                "connect_relay": {"enabled": False},
                "profile_sha256": "22" * 32,
            }
        },
    }
    c.add(
        "ngtw-chain-resolve-undeclared-single-gw-nested-auth-admit",
        "D13-01: chain_resolve resolves undeclared single gateway directly from gateway_profiles with nested auth object",
        cr_single_gw,
        like=cr_ok,
        out={
            "chain_admitted": True,
            "chain_id": "egress-hop",
            "hop_count": 1,
            "acquire_order": ["egress-hop"],
            "release_order": ["egress-hop"],
            "chain_digest_sha256": _chain_digest(
                "egress-hop",
                None,
                [{"hop_index": 0, "gateway_id": "egress-hop", "gateway_profile_sha256": "22" * 32, "driver": "static-secret-gateway", "auth_mode": "static_secret"}],
            ),
        },
    )
    c.add(
        "ngtw-chain-resolve-unknown-chain-refused",
        "D13-01: chain_resolve refuses unknown chain_id not in chains or profiles with GATEWAY_CHAIN_INVALID",
        {
            "op": "network_gateway",
            "action": "chain_resolve",
            "chain_id": "missing-chain",
            "system_gateway_chains": {},
            "gateway_policies": {},
            "gateway_profiles": {},
        },
        like=cr_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "chain_length_out_of_bounds"},
    )
    lc_ok = "d13-ngtw-lifecycle-acquire-stdio-admit"
    for slug, mut in (
        ("bad-purpose", lambda d: d["cap_secret_channel"].__setitem__("purpose", "combined_ca_bundle")),
        ("unknown-transport", lambda d: d.__setitem__("transport", "vsock")),
        ("secret-frame-event", lambda d: (d.pop("cap_secret_channel"), d.__setitem__("lifecycle_event", "secret_frame_error"))),
    ):
        bad = c.inputs(lc_ok)
        mut(bad)
        c.add(
            f"ngtw-lifecycle-sniper-{slug}-refused",
            f"D13-01: chain_lifecycle rejects {slug} with GATEWAY_CHAIN_BROKEN (secret_channel_failed)",
            bad,
            like=lc_ok,
            error="GATEWAY_CHAIN_BROKEN",
            out={"reason": "secret_channel_failed"},
        )

    # mcp_gate qualified copy_api_token under sandboxed_bypass vs prompt
    mcp_ok = "d13-mcp-modec-waived-prompt-tier2-admit"
    c.add(
        "mcp-copy-token-qualified-prompt-admit",
        "D13-03: mcp_gate admits qualified copy_api_token under permissions_level='prompt' when Mode C is inactive",
        {**c.inputs(mcp_ok), "mode_c_active": False, "slot_auth_mode": "copy_api_token", "slot_auth_mode_supported": True, "permissions_level": "prompt"},
        like=mcp_ok,
        out={"endpoint_admitted": True},
    )
    c.add(
        "mcp-copy-token-qualified-sandboxed-bypass-refused",
        "D13-03: mcp_gate refuses qualified copy_api_token under sandboxed_bypass with SANDBOX_REQUIRED_FOR_BYPASS (real_secret_in_sandbox)",
        {**c.inputs(mcp_ok), "mode_c_active": False, "slot_auth_mode": "copy_api_token", "slot_auth_mode_supported": True, "permissions_level": "sandboxed_bypass"},
        like=mcp_ok,
        error="SANDBOX_REQUIRED_FOR_BYPASS",
        out={"reason": "real_secret_in_sandbox"},
    )

    # custody_signer sign: non-canonical JCS & caller auth flags
    sign_ok = "d13-custody-sign-seallink-bip340-admit"
    c.add(
        "custody-sign-noncanonical-jcs-refused",
        "D13-03: custody_signer sign refuses non-canonical JCS whitespace with WIRE_NOT_CANONICAL",
        dict(c.inputs(sign_ok), jcs_payload_b64=_b64_std(b'{ "type" : "seallink-invocation/1" }')),
        like=sign_ok,
        error="WIRE_NOT_CANONICAL",
    )
    for slug, mut, reason in (
        ("caller-sig-bad", {"caller_signature_valid": False}, "caller_signature_invalid"),
        ("caller-debugged", {"caller_debugged_or_unhardened": True}, "caller_debugged_or_unhardened"),
        ("caller-peer-cred", {"caller_peer_cred_matches": False}, "caller_peer_cred_mismatch"),
    ):
        c.add(
            f"custody-sign-{slug}-refused",
            f"D13-03: custody_signer sign refuses {slug} with CUSTODY_CALLER_UNAUTHORIZED ({reason})",
            dict(c.inputs(sign_ok), **mut),
            like=sign_ok,
            error="CUSTODY_CALLER_UNAUTHORIZED",
            out={"reason": reason},
        )

    # service_broker authorize_broker auth_delta & interactive_login branches
    sb_auth_ok = "d13-sbrk-authorize-allowlisted-admit"
    c.add(
        "sbrk-authorize-auth-delta-unconfirmed-refused",
        "D13-03: service_broker authorize_broker refuses unconfirmed auth_delta with INTERACTION_REQUIRED",
        dict(c.inputs(sb_auth_ok), auth_delta_confirmed=False),
        like=sb_auth_ok,
        error="INTERACTION_REQUIRED",
        out={"reason": "auth_delta_confirmation_required"},
    )
    c.add(
        "sbrk-authorize-interactive-login-headless-refused",
        "D13-03: service_broker authorize_broker refuses headless interactive login with INTERACTION_REQUIRED",
        dict(c.inputs(sb_auth_ok), interactive_login_required=True, headless=True),
        like=sb_auth_ok,
        error="INTERACTION_REQUIRED",
        out={"reason": "auth_interactive_login_required"},
    )
    c.add(
        "sbrk-authorize-interactive-login-tty-admit",
        "D13-03: service_broker authorize_broker admits interactive login when headless=false",
        dict(c.inputs(sb_auth_ok), interactive_login_required=True, headless=False),
        like=sb_auth_ok,
        out={"broker_admitted": True, "action": "authorize_broker"},
    )

    # seallink_interop session_open: missing/revoked/expired grant, zero-limit quota, duplicate extend tuple
    so_ok = "d13-seallink-session-open-admit"
    for slug, mut, reason in (
        ("grant-missing", {"grant_present": False}, "delegation_missing"),
        ("grant-revoked", {"grant_revoked": True}, "delegation_revoked"),
        ("grant-expired", {"decision_now": 1765010000, "exp": 1765010100}, "delegation_expired"),
    ):
        c.add(
            f"seallink-session-open-{slug}-refused",
            f"D13-04: Pattern 2b session_open rejects {slug} with DELEGATION_VERIFICATION_FAILED ({reason})",
            dict(c.inputs(so_ok), **mut),
            like=so_ok,
            error="DELEGATION_VERIFICATION_FAILED",
            out={"reason": reason},
        )
    so_zero_lim = c.inputs(so_ok)
    so_zero_lim["quotas"][0]["limit"] = 0
    c.add(
        "seallink-session-open-zero-limit-quota-admit",
        "D13-04: Pattern 2b session_open admits non-negative limit=0 quota boundary",
        so_zero_lim,
        like=so_ok,
        out={"seallink_admitted": True, "action": "session_open"},
    )
    so_ext_dup = c.inputs("d13-seallink-session-extend-nonrotating-active-token-admit")
    so_ext_dup["quotas"].append(dict(so_ext_dup["quotas"][0]))
    c.add(
        "seallink-session-extend-dup-quota-tuple-refused",
        "D13-04: Pattern 2b op='extend' rejects duplicate quota tuple with seallink_session_invalid",
        so_ext_dup,
        like=so_ok,
        error="DELEGATION_VERIFICATION_FAILED",
        out={"reason": "seallink_session_invalid"},
    )

    # policy_eval system_policy_layer sandboxed_bypass branches
    spl_sb_ok = "d13-pe-spl-sandboxed-bypass-valid-admit"
    for slug, mut, reason in (
        ("egress-allow", {"sandbox_default_egress": "allow"}, "network_egress_not_denied"),
        ("ws-hygiene-false", {"workspace_hygiene_ok": False}, "workspace_hygiene_failed"),
        ("destr-hardened", {"allow_destructive_bypass_in_sandbox": True, "machine_allow_destructive_bypass_in_sandbox": True, "profile_allow_destructive_bypass_in_sandbox": True}, "destructive_bypass_forbidden_in_hardened"),
        ("destr-missing-profile", {"system_posture": "standard", "allow_destructive_bypass_in_sandbox": True, "machine_allow_destructive_bypass_in_sandbox": True, "profile_allow_destructive_bypass_in_sandbox": False}, "destructive_bypass_double_opt_in_missing"),
        ("destr-under-prompt", {"system_posture": "standard", "system_permissions_level": "prompt", "allow_destructive_bypass_in_sandbox": True, "machine_allow_destructive_bypass_in_sandbox": True, "profile_allow_destructive_bypass_in_sandbox": True}, "tier2_sandbox_inactive"),
    ):
        c.add(
            f"pe-spl-sb-{slug}-refused",
            f"D13-02: system_policy_layer refuses {slug} with SANDBOX_REQUIRED_FOR_BYPASS ({reason})",
            dict(c.inputs(spl_sb_ok), **mut),
            like=spl_sb_ok,
            error="SANDBOX_REQUIRED_FOR_BYPASS",
            out={"reason": reason},
        )
    c.add(
        "pe-spl-sb-unqualified-bypass-refused",
        "D13-02: system_policy_layer refuses sandboxed_bypass when bypass_qualified=false with QUALIFICATION_REQUIRED",
        dict(c.inputs(spl_sb_ok), bypass_qualified=False),
        like=spl_sb_ok,
        error="QUALIFICATION_REQUIRED",
    )
    for slug, mut, reason in (
        ("tier1-inactive", {"sandbox_containment_tier": "tier1_cooperative"}, "tier2_sandbox_inactive"),
        ("tier2-disabled", {"sandbox_enabled": False}, "tier2_sandbox_inactive"),
        ("destr-missing-machine", {"system_posture": "standard", "allow_destructive_bypass_in_sandbox": True, "machine_allow_destructive_bypass_in_sandbox": False, "profile_allow_destructive_bypass_in_sandbox": True}, "destructive_bypass_double_opt_in_missing"),
    ):
        c.add(
            f"pe-spl-sb-{slug}-refused",
            f"D13-02: system_policy_layer refuses {slug} with SANDBOX_REQUIRED_FOR_BYPASS ({reason})",
            dict(c.inputs(spl_sb_ok), **mut),
            like=spl_sb_ok,
            error="SANDBOX_REQUIRED_FOR_BYPASS",
            out={"reason": reason},
        )
    c.add(
        "pe-spl-sb-destr-unqualified-refused",
        "D13-02: system_policy_layer refuses unqualified allow_destructive_bypass_in_sandbox in standard posture with QUALIFICATION_REQUIRED",
        dict(
            c.inputs(spl_sb_ok),
            system_posture="standard",
            allow_destructive_bypass_in_sandbox=True,
            machine_allow_destructive_bypass_in_sandbox=True,
            profile_allow_destructive_bypass_in_sandbox=True,
            destructive_bypass_qualified=False,
        ),
        like=spl_sb_ok,
        error="QUALIFICATION_REQUIRED",
    )
    c.add(
        "pe-spl-sb-destr-qualified-standard-admit",
        "D13-02: system_policy_layer admits qualified double opt-in allow_destructive_bypass_in_sandbox in standard posture",
        dict(
            c.inputs(spl_sb_ok),
            system_posture="standard",
            allow_destructive_bypass_in_sandbox=True,
            machine_allow_destructive_bypass_in_sandbox=True,
            profile_allow_destructive_bypass_in_sandbox=True,
            destructive_bypass_qualified=True,
        ),
        like=spl_sb_ok,
        out={"effective_permissions_level": "sandboxed_bypass", "origin": "system", "overridden_layers": []},
    )
    c.add(
        "pe-compose-brokers-invalid-safe-name-refused",
        "D13-03: compose_knobs rejects invalid safe-name element in sandbox.allowed_service_brokers with CONFIG_KNOB_UNKNOWN",
        {"op": "compose_knobs", "address": ["sandbox", "allowed_service_brokers"], "higher": ["bad/broker"], "lower": None, "lower_is_cli": False},
        like="d13-pe-compose-brokers-subset-admit",
        error="CONFIG_KNOB_UNKNOWN",
    )
    vr_min_ok = "d13-custody-vault-crash-recovery-orphan-gc-admit"
    v_aad_v1 = _sha(_vault_aad("gateway-anthropic", "acct-1", 1))
    c.add(
        "custody-vault-min-bounds-v1-1byte-admit",
        "D13-05: Two-phase vault_recover admits exact minimum bounds vault_ciphertext_bytes=1, manifest_version=1, blob_versions_present=[1]",
        dict(
            c.inputs(vr_min_ok),
            vault_ciphertext_bytes=1,
            manifest_version=1,
            blob_versions_present=[1],
            blob_sha256_by_version={"1": "aa" * 32},
        ),
        like=vr_min_ok,
        out={"vault_admitted": True, "active_version": 1, "aad_sha256": v_aad_v1, "orphan_versions_removed": []},
    )
    ps_cross_sess = c.inputs("d13-ngtw-placeholder-swap-kmp-admit")
    ps_cross_sess["session_placeholders"].append(
        {
            "session_id": "ses-" + "2" * 16,
            "provider_prefix": "/anthropic",
            "expected_wire_header": "X-Api-Key",
            "placeholder_token": "c" * 64,
        }
    )
    c.add(
        "ngtw-placeholder-swap-dup-keypair-cross-session-refused",
        "D13-01: placeholder_swap refuses duplicate (provider_prefix, expected_wire_header) across distinct sessions with NETWORK_ROUTE_CONFLICT",
        ps_cross_sess,
        like="d13-ngtw-placeholder-swap-kmp-admit",
        error="NETWORK_ROUTE_CONFLICT",
    )
    c.add(
        "mcp-brokered-placeholder-sandboxed-bypass-admit",
        "D13-03: mcp_gate admits brokered_placeholder under sandboxed_bypass when Mode C is inactive",
        {**c.inputs(mcp_ok), "mode_c_active": False, "slot_auth_mode": "brokered_placeholder", "slot_auth_mode_supported": True, "permissions_level": "sandboxed_bypass"},
        like=mcp_ok,
        out={"endpoint_admitted": True},
    )
    sb_t1_modec = c.inputs(sb_ok)
    sb_t1_modec["containment_spec"]["sandbox_policy"]["containment_tier"] = "tier1_cooperative"
    sb_t1_modec["containment_spec"]["required"] = False
    sb_t1_modec.update({"posture": "hardened", "permissions_level": "prompt", "mcp_mode_c_active": True, "mcp_mode_c_waived": False})
    c.add(
        "sbox-tier1-hardened-modec-prompt-admit",
        "D13-03: sandbox_runtime admits Mode C under tier1_cooperative hardened prompt (refusal applies only to Tier 2+)",
        sb_t1_modec,
        like=sb_ok,
        out={"sandbox_admitted": True, "realized_containment_tier": "tier1_cooperative"},
    )


def _d13_10_adversarial_audit_pocs(c: _Cases) -> None:
    """Blind Clean-Room Adversarial Audit PoC vectors closing HIGH-01, MED-01, and MED-02."""
    # --- 1. HIGH-01: custody-signer/1 unconditional profile x object_type x domain_separator x preimage_mode + payload schema ---
    skill_valid = {"type": "curator-skill/2", "name": "s", "version": "1.0.0"}
    skill_valid_b64 = _b64_std(_canonical(skill_valid))
    rev_valid = {
        "denial_key": "act:" + "55" * 32 + "|*",
        "issued_at_unix": 1765000040,
        "log_id": "11" * 32,
        "reason": "compromised_key",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }
    rev_valid_b64 = _b64_std(_canonical(rev_valid))
    rev_pre = pqc.h_tag512("seallink-log-revocation/1", _canonical(rev_valid)).hex()
    sl_inv_valid = {"type": "seallink-invocation/1", "action": "compute"}
    sl_inv_b64 = _b64_std(_canonical(sl_inv_valid))
    sl_inv_pre = pqc.h_tag("seallink-invocation/1", _canonical(sl_inv_valid)).hex()

    # Wire positives for curator_v2 (direct schema curator-skill/2 + wrapped #/$defs PQ L2 seallink-log-revocation/1)
    cs_wire_base = "d13-wire-cs-sign-seallink-bip340-req-admit"
    cs_cur_skill = c.inputs(cs_wire_base)
    cs_cur_skill["doc"]["payload"].update(
        {
            "key_id": "rel-issuer-1",
            "profile": "curator_v2",
            "key_role": "release_issuer",
            "object_type": "curator-skill/2",
            "algorithm": "ml-dsa-65",
            "jcs_payload_b64": skill_valid_b64,
            "domain_separator": "curator-v2",
            "preimage_mode": "h_tag512_64",
        }
    )
    cs_cur_skill["doc"] = _request(cs_cur_skill["doc"])
    cs_cur_skill_ok = c.add(
        "wire-cs-sign-curator-v2-skill-req-admit",
        "D13-03 HIGH-01: custody-signer/1 sign request admits curator_v2 ml-dsa-65 with schema-valid curator-skill/2 payload",
        cs_cur_skill,
        like=cs_wire_base,
    )
    cs_cur_rev = copy.deepcopy(cs_cur_skill)
    cs_cur_rev["doc"]["payload"].update(
        {
            "key_id": "notary-pq-1",
            "key_role": "notary",
            "object_type": "seallink-log-revocation/1",
            "jcs_payload_b64": rev_valid_b64,
            "domain_separator": "seallink-v1",
            "preimage_mode": "h_tag512_64",
        }
    )
    cs_cur_rev["doc"] = _request(cs_cur_rev["doc"])
    cs_cur_rev_ok = c.add(
        "wire-cs-sign-curator-v2-seallink-revocation-req-admit",
        "D13-03 HIGH-01: custody-signer/1 sign request admits curator_v2 ml-dsa-65 for wrapped PQ L2 seallink-log-revocation/1 payload",
        cs_cur_rev,
        like=cs_cur_skill_ok,
    )
    # Wire schema-invalid payload PoCs (direct & wrapped #/$defs) + non-object JSON
    for slug, base_id, bad_b64, err in (
        ("invalid-skill-payload", cs_cur_skill_ok, _b64_std(_canonical({"type": "curator-skill/2"})), "WIRE_MEMBER"),
        ("invalid-revocation-payload", cs_cur_rev_ok, _b64_std(_canonical({"type": "seallink-log-revocation/1"})), "WIRE_MEMBER"),
        ("non-object-json-payload", cs_wire_base, _b64_std(b"[]"), "WIRE_JSON"),
    ):
        bad = c.inputs(base_id)
        bad["doc"]["payload"]["jcs_payload_b64"] = bad_b64
        bad["doc"] = _request(bad["doc"])
        c.add(
            f"wire-cs-sign-{slug}-refused",
            f"D13-03 HIGH-01: custody-signer/1 sign request rejects {slug} with {err}",
            bad,
            like=base_id,
            error=err,
        )
    # Wire cross-profile smuggling attacks (CustodySignerSignRequest.allOf -> WIRE_MEMBER, semantic alg -> CUSTODY_CALLER_UNAUTHORIZED)
    for slug, base_id, mut, err in (
        ("seallink-v1-forbids-curator-skill", cs_wire_base, {"object_type": "curator-skill/2", "jcs_payload_b64": skill_valid_b64}, "WIRE_MEMBER"),
        ("seallink-v1-forbids-pq-revocation", cs_wire_base, {"object_type": "seallink-log-revocation/1", "jcs_payload_b64": rev_valid_b64}, "WIRE_MEMBER"),
        ("seallink-v1-bad-domain-sep", cs_wire_base, {"domain_separator": "curator-v2"}, "WIRE_MEMBER"),
        ("seallink-v1-bad-preimage-mode", cs_wire_base, {"preimage_mode": "h_tag512_64"}, "WIRE_MEMBER"),
        ("curator-v2-forbids-seallink-invocation", cs_cur_skill_ok, {"object_type": "seallink-invocation/1", "jcs_payload_b64": sl_inv_b64}, "WIRE_MEMBER"),
        ("curator-v2-bad-preimage-mode", cs_cur_skill_ok, {"preimage_mode": "h_tag_32"}, "WIRE_MEMBER"),
        ("curator-v2-bip340", cs_cur_skill_ok, {"algorithm": "bip340"}, "CUSTODY_CALLER_UNAUTHORIZED"),
    ):
        bad = c.inputs(base_id)
        bad["doc"]["payload"].update(mut)
        bad["doc"] = _request(bad["doc"])
        c.add(
            f"wire-cs-sign-{slug}-refused",
            f"D13-03 HIGH-01: custody-signer/1 sign request rejects {slug} with {err}",
            bad,
            like=base_id,
            error=err,
        )

    # Profile gate custody_signer/sign unconditional HIGH-01 enforcement (with allowed_object_types OMITTED!)
    pg_sl_base = "d13-custody-sign-seallink-bip340-admit"
    pg_cur_base = "d13-custody-sign-curator-v2-mldsa65-admit"
    pg_sl_noal = c.inputs(pg_sl_base)
    pg_sl_noal.pop("allowed_object_types", None)
    pg_sl_noal["domain_separator"] = "seallink-v1"
    pg_sl_noal["preimage_mode"] = "h_tag_32"
    pg_sl_noal_ok = c.add(
        "custody-sign-seallink-v1-no-allowlist-admit",
        "D13-03 HIGH-01: custody_signer sign admits valid seallink_v1 payload with domain_separator and preimage_mode even when allowed_object_types is omitted",
        pg_sl_noal,
        like=pg_sl_base,
        out={"sign_admitted": True, "profile": "seallink_v1", "preimage_digest": sl_inv_pre, "preimage_bytes": 32},
    )
    pg_cur_rev = c.inputs(pg_cur_base)
    pg_cur_rev.pop("allowed_object_types", None)
    pg_cur_rev.update(
        {
            "key_role": "notary",
            "request_key_role": "notary",
            "request_object_type": "seallink-log-revocation/1",
            "jcs_payload_b64": rev_valid_b64,
            "domain_separator": "seallink-v1",
            "preimage_mode": "h_tag512_64",
        }
    )
    pg_cur_rev_ok = c.add(
        "custody-sign-curator-v2-seallink-revocation-admit",
        "D13-03 HIGH-01: custody_signer sign admits curator_v2 ml-dsa-65 on wrapped PQ L2 seallink-log-revocation/1 without allowed_object_types",
        pg_cur_rev,
        like=pg_cur_base,
        out={"sign_admitted": True, "profile": "curator_v2", "preimage_digest": rev_pre, "preimage_bytes": 64, "alg": "ml-dsa-65"},
    )
    for slug, base_id, mut in (
        ("seallink-v1-curator-skill-no-allowlist", pg_sl_noal_ok, {"request_object_type": "curator-skill/2", "jcs_payload_b64": skill_valid_b64}),
        ("seallink-v1-pq-revocation-no-allowlist", pg_sl_noal_ok, {"request_object_type": "seallink-log-revocation/1", "jcs_payload_b64": rev_valid_b64}),
        ("seallink-v1-wrong-domain-sep", pg_sl_noal_ok, {"domain_separator": "curator-v2"}),
        ("seallink-v1-wrong-preimage-mode", pg_sl_noal_ok, {"preimage_mode": "h_tag512_64"}),
        ("curator-v2-seallink-invocation-no-allowlist", pg_cur_rev_ok, {"request_object_type": "seallink-invocation/1", "jcs_payload_b64": sl_inv_b64}),
        ("curator-v2-wrong-preimage-mode", pg_cur_rev_ok, {"preimage_mode": "h_tag_32"}),
    ):
        bad = c.inputs(base_id)
        bad.update(mut)
        c.add(
            f"custody-sign-{slug}-refused",
            f"D13-03 HIGH-01: custody_signer sign unconditionally refuses {slug} with CUSTODY_CALLER_UNAUTHORIZED",
            bad,
            like=base_id,
            error="CUSTODY_CALLER_UNAUTHORIZED",
            out={"reason": "signer_profile_role_mismatch"},
        )
    pg_bad_skill = c.inputs(pg_cur_base)
    pg_bad_skill["jcs_payload_b64"] = _b64_std(_canonical({"type": "curator-skill/2"}))
    c.add(
        "custody-sign-curator-v2-invalid-skill-schema-refused",
        "D13-03 HIGH-01: custody_signer sign refuses schema-invalid curator-skill/2 payload with WIRE_MEMBER",
        pg_bad_skill,
        like=pg_cur_base,
        error="WIRE_MEMBER",
    )

    # --- 2. MED-01: _check_sandbox_policy_w3 (all resolved_roots, plan legacy ro/rw mounts, endpoint_ref & unresolved ${}) ---
    sb_ok = "d13-sbox-darwin-tier2-bypass-admit"
    sb_plan_ok = "d13-sbox-plan-phase-symbolic-legacy-paths-admit"
    for slug, base_id, mut, reason in (
        ("resolved-workspace-root-sessions", sb_ok, lambda d: d["resolved_roots"].__setitem__("WORKSPACE_ROOT", "/srv/curator/sessions"), "session_state_exposed_in_sandbox"),
        ("resolved-home-slot-caps-json", sb_ok, lambda d: d["resolved_roots"].__setitem__("HOME_SLOT_ROOT", "/srv/curator/s.caps.json"), "session_state_exposed_in_sandbox"),
        ("plan-legacy-ro-unknown-placeholder", sb_plan_ok, lambda d: d["containment_spec"].__setitem__("ro_paths", ["${UNKNOWN_ROOT}/etc"]), "concrete_path_in_plan"),
        ("plan-legacy-ro-temp-root", sb_plan_ok, lambda d: d["containment_spec"].__setitem__("ro_paths", ["${TEMP_ROOT}/x"]), "concrete_path_in_plan"),
        ("plan-legacy-ro-dotdot", sb_plan_ok, lambda d: d["containment_spec"].__setitem__("ro_paths", ["${WORKSPACE_ROOT}/../secret"]), "concrete_path_in_plan"),
        ("plan-legacy-rw-store-ro", sb_plan_ok, lambda d: d["containment_spec"].__setitem__("rw_paths", ["${STORE_RO}/hack"]), "concrete_path_in_plan"),
        ("endpoint-ref-mismatched-cid", sb_ok, lambda d: d["containment_spec"]["sandbox_policy"]["network_policy"]["allowed_endpoints"][0].__setitem__("endpoint_ref", "${ENDPOINT:other_gw}"), "unresolved_endpoint_placeholder"),
        ("resolved-endpoint-contains-placeholder", sb_ok, lambda d: d["resolved_endpoints"].__setitem__("model_gw", "/run/${ENDPOINT:model_gw}.sock"), "unresolved_endpoint_placeholder"),
    ):
        bad = c.inputs(base_id)
        mut(bad)
        c.add(
            f"sbox-{slug}-refused",
            f"D13-02 MED-01: sandbox_runtime rejects {slug} with SANDBOX_PROFILE_INVALID ({reason})",
            bad,
            like=base_id,
            error="SANDBOX_PROFILE_INVALID",
            out={"reason": reason},
        )
    sb_wrap_ws_sess = c.inputs("d13-wire-sbox-wrap-req-admit")
    sb_wrap_ws_sess["doc"]["payload"]["resolved_roots"]["WORKSPACE_ROOT"] = "/srv/curator/sessions"
    sb_wrap_ws_sess["doc"] = _request(sb_wrap_ws_sess["doc"])
    c.add(
        "wire-sbox-wrap-workspace-root-sessions-refused",
        "D13-02 MED-01: sandbox-runtime/1 wrap-exec rejects sessions/ exposure in WORKSPACE_ROOT with SANDBOX_PROFILE_INVALID",
        sb_wrap_ws_sess,
        like="d13-wire-sbox-wrap-req-admit",
        error="SANDBOX_PROFILE_INVALID",
    )

    # --- 3. MED-02: policy-proxy acquire requires upstream_override, LaunchSpec terminal policy-proxy & cycle, chain_resolve collision & unknown_hop_gateway ---
    acq_pp_noup = c.inputs("d13-wire-ngw-acq-upstream-override-uds-admit")
    acq_pp_noup["doc"]["payload"].pop("upstream_override")
    acq_pp_noup["doc"]["payload"]["idempotency_request_digest"] = _acq_idempotency_digest(acq_pp_noup["doc"]["payload"])
    acq_pp_noup["doc"] = _request(acq_pp_noup["doc"])
    c.add(
        "wire-ngw-acq-policy-proxy-missing-upstream-override-refused",
        "D13-01 MED-02: NetworkGatewayAcquireRequest driver='policy-proxy' omitting upstream_override refuses WIRE_MEMBER",
        acq_pp_noup,
        like="d13-wire-ngw-acq-upstream-override-uds-admit",
        error="WIRE_MEMBER",
    )
    ls_ok = "d13-wire-launch-spec-d13-chain-placeholder-sandbox-admit"
    ls_term_pp = c.inputs(ls_ok)
    hops_term_pp = [
        {"hop_index": 0, "gateway_id": "egress-hop", "gateway_profile_sha256": "22" * 32, "driver": "static-secret-gateway", "auth_mode": "static_secret"},
        {"hop_index": 1, "gateway_id": "policy-hop", "gateway_profile_sha256": "11" * 32, "driver": "policy-proxy", "auth_mode": "none"},
    ]
    ls_term_pp["doc"]["gateway_route_bindings"][0]["gateway_id"] = "egress-hop"
    ls_term_pp["doc"]["gateway_route_bindings"][0]["driver"] = "static-secret-gateway"
    ls_term_pp["doc"]["gateway_chain_binding"] = {
        "chain_id": "corp-chain",
        "chain_digest_sha256": _chain_digest("corp-chain", None, hops_term_pp),
        "connect_hop_index": None,
        "hops": hops_term_pp,
    }
    c.add(
        "wire-ls-terminal-policy-proxy-hop-refused",
        "D13-01 MED-02: LaunchSpec gateway_chain_binding ending in driver='policy-proxy' refuses GATEWAY_CHAIN_INVALID",
        ls_term_pp,
        like=ls_ok,
        error="GATEWAY_CHAIN_INVALID",
    )
    ls_dup_hop = c.inputs(ls_ok)
    hops_dup = [
        {"hop_index": 0, "gateway_id": "egress-hop", "gateway_profile_sha256": "22" * 32, "driver": "static-secret-gateway", "auth_mode": "static_secret"},
        {"hop_index": 1, "gateway_id": "egress-hop", "gateway_profile_sha256": "22" * 32, "driver": "static-secret-gateway", "auth_mode": "static_secret"},
    ]
    ls_dup_hop["doc"]["gateway_route_bindings"][0]["gateway_id"] = "egress-hop"
    ls_dup_hop["doc"]["gateway_route_bindings"][0]["driver"] = "static-secret-gateway"
    ls_dup_hop["doc"]["gateway_chain_binding"] = {
        "chain_id": "corp-chain",
        "chain_digest_sha256": _chain_digest("corp-chain", None, hops_dup),
        "connect_hop_index": None,
        "hops": hops_dup,
    }
    c.add(
        "wire-ls-duplicate-hop-id-cycle-refused",
        "D13-01 MED-02: LaunchSpec gateway_chain_binding with duplicate gateway_id refuses GATEWAY_CHAIN_CYCLE",
        ls_dup_hop,
        like=ls_ok,
        error="GATEWAY_CHAIN_CYCLE",
    )
    cr_1hop_ok = "d13-ngtw-chain-resolve-1hop-admit"
    cr_coll_empty_pol = c.inputs(cr_1hop_ok)
    cr_coll_empty_pol["system_gateway_chains"] = {"egress-hop": {"hops": ["egress-hop"]}}
    c.add(
        "ngtw-chain-id-collides-profile-empty-policies-refused",
        "D13-01 MED-02: Declared chain_id colliding with gateway_profiles refuses GATEWAY_CHAIN_INVALID (chain_id_collision) even when gateway_policies is empty",
        cr_coll_empty_pol,
        like=cr_1hop_ok,
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "chain_id_collision"},
    )
    cr_unknown_hop = c.inputs("d13-ngtw-chain-resolve-2hop-admit")
    cr_unknown_hop["system_gateway_chains"]["corp-chain"]["hops"] = ["policy-hop", "ghost-gw"]
    c.add(
        "ngtw-chain-unknown-hop-gateway-refused",
        "D13-01 MED-02: chain_resolve referencing an undeclared hop gateway_id refuses GATEWAY_CHAIN_INVALID (unknown_hop_gateway)",
        cr_unknown_hop,
        like="d13-ngtw-chain-resolve-2hop-admit",
        error="GATEWAY_CHAIN_INVALID",
        out={"reason": "unknown_hop_gateway"},
    )

    # --- 4. LOW-02: canonical base64 binary wire-blob encodings for pubkey_encoding='ssh' & signature_encoding='sshsig' ---
    def _ssh_wire_str(raw: bytes) -> bytes:
        return len(raw).to_bytes(4, "big") + raw

    ssh_pub_blob = _ssh_wire_str(b"ssh-ed25519") + _ssh_wire_str(bytes.fromhex("ab" * 32))
    ssh_pub_b64 = _b64_std(ssh_pub_blob)
    sshsig_inner = _ssh_wire_str(b"ssh-ed25519") + _ssh_wire_str(bytes.fromhex("cd" * 64))
    sshsig_blob = (
        b"SSHSIG"
        + (1).to_bytes(4, "big")
        + _ssh_wire_str(ssh_pub_blob)
        + _ssh_wire_str(b"seallink-v1")
        + _ssh_wire_str(b"")
        + _ssh_wire_str(b"sha512")
        + _ssh_wire_str(sshsig_inner)
    )
    sshsig_b64 = _b64_std(sshsig_blob)

    cs_getpk_ssh = c.inputs("d13-wire-cs-get-pubkey-resp-admit")
    cs_getpk_ssh["doc"]["payload"].update(
        {
            "key_id": "agent-ssh-1",
            "profile": "seallink_v1",
            "key_role": "agent_device",
            "algorithm": "ssh-ed25519",
            "pubkey": ssh_pub_b64,
            "pubkey_encoding": "ssh",
            "custody_tier": "tier2_app_bound_keychain",
        }
    )
    c.add(
        "wire-cs-get-pubkey-ssh-encoding-resp-admit",
        "D13-03 LOW-02: custody-signer/1 get-public-key response admits pubkey_encoding='ssh' carrying base64-encoded RFC 4253 binary ssh-ed25519 wire blob",
        cs_getpk_ssh,
        like="d13-wire-cs-get-pubkey-resp-admit",
        rules=["PR-CUST-003", "PR-CUST-004"],
    )
    cs_sign_sshsig = c.inputs("d13-wire-cs-sign-bip340-resp-omits-alg-admit")
    cs_sign_sshsig["doc"]["payload"].update(
        {
            "key_id": "agent-ssh-1",
            "profile": "seallink_v1",
            "alg": "ssh-ed25519",
            "signature": sshsig_b64,
            "signature_encoding": "sshsig",
            "custody_tier": "tier2_app_bound_keychain",
        }
    )
    c.add(
        "wire-cs-sign-sshsig-encoding-resp-admit",
        "D13-03 LOW-02: custody-signer/1 sign response admits signature_encoding='sshsig' carrying base64-encoded binary SSHSIG wire blob",
        cs_sign_sshsig,
        like="d13-wire-cs-sign-bip340-resp-omits-alg-admit",
        rules=["PR-CUST-003", "PR-CUST-004"],
    )


def build_draft13_cases(build: Callable, earlier: list[dict[str, Any]]) -> list[dict[str, Any]]:
    c = _Cases(build, earlier)
    _d13_01_wire_auth_adapter_and_provider_ops(c)
    _d13_02_wire_gateway_chains_and_schemas(c)
    _d13_03_digests_and_homeslot(c)
    _d13_04_gateway_chains_and_placeholder(c)
    _d13_05_sandbox_and_policy(c)
    _d13_06_custody_and_service_broker(c)
    _d13_07_seallink_interop(c)
    _d13_08_boundary_and_mutation_killers(c)
    _d13_09_mutation_snipers(c)
    _d13_10_adversarial_audit_pocs(c)
    return c.cases
