#!/usr/bin/env python3
"""Curator Specification v2 Linter, Schema Auditor & Traceability Graph Builder.

Python 3.11+ compatible and independent of the verifier and host Unicode tables.
requires `jsonschema` for Draft 2020-12 meta-schema & vector parity validation
(DEC-24 fail-closed by default and unconditionally under `--check-graph`).
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import itertools
import json
import re
import socket
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent

RULE_DECL_RE = re.compile(
    r"`((?:CR|PR)-[A-Z0-9]{2,6}-[0-9]{3,4}[A-Z]?)`[^\n`]*?`(decided|open|deferred|pending|draft|tbd)`",
    re.I,
)
OPEN_Q_ROW_RE = re.compile(
    r"^\|\s*([^|\n]+?)\s*\|\s*([^|\n]+?)\s*\|\s*([^|\n]+?)\s*\|\s*(?:\*\*|`)?(open|deferred|pending|draft|tbd)(?:\*\*|`)?\s*\|",
    re.MULTILINE | re.I,
)
REASON_TOKEN_RE = re.compile(r"^[a-z0-9_]+\Z")
# These previously published components retain their original edition.
# A revision requires an explicit migration, including a new byte pin.
INHERITED_COMPONENTS = {
  "profiles/PROFILE-tool-provisioning-v1.md": "4f1b77bd5718bf6aab88b47c18ba472504b8a9fdcb231cf3c8c4c0d8cac1fbf9",
  "profiles/PROFILE-sandbox-runtime-v1.md": "286937ba7b6e9f4a15ec4029823ca220b02aeb44402422dd948018cb9a30ffbc",
  "registry/trust-tiers.json": "f081e954b84a7e72bbebe34fae81d25bdb040103fb7cbf8476ba563d476d6b76",
  "registry/knobs.json": "699ef094101349ff1e1dd100f5b5b041da3f38c8b6ea61b06b235e63d44a427e",
  "schemas/curator-lock.schema.json": "fabd8e74baf2803e75eebe2a6c158339b7ad254b834407e56e6e207f9f502903"
}


OBJ_TYPE_RE = re.compile(r"`((?:curator-[a-z0-9-]+/2|seallink-[a-z0-9-]+/1))(?:#[^`]+)?`")
HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
DRAFT_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-draft\.(0|[1-9][0-9]*)\Z")
RC_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.[1-9][0-9]*\Z")
FINAL_VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
SEMVER_STRICT_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
RESERVED_NON_DRAFT_TLDS = (
    "example",
    "test",
    "invalid",
    "localhost",
    "local",
    "internal",
    "localdomain",
    "arpa",
    "onion",
    "alt",
    "home",
    "corp",
    "lan",
)
CANONICAL_NORMATIVE_TREES = (
    "spec",
    "profiles",
    "registry",
    "schemas",
    "data",
    "CONFORMANCE.md",
    "conformance/differential-scenarios.json",
    "GOVERNANCE.md",
    "OPEN-QUESTIONS.md",
    "vectors/RUNNERS.md",
)
CANONICAL_EXCLUDED_NON_NORMATIVE = ("profiles/drafts",)
RESERVED_RFC2606_DOMAINS = (
    "example.com",
    "example.net",
    "example.org",
    "home.arpa",
    "localhost.localdomain",
)
ASCII_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
ASCII_ALPHA_TLD_RE = re.compile(r"^[a-z]{2,63}\Z")
BASE_URL_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._-]+)*\Z")
STALE_TOKENS = (
    "trust/trust.lock",
    ".agents/.curator.lock",
    "project-scope-<project_id>.lock",
    "equivocation_detected",
    "1.0.0-draft.23",
    "p384+ml-dsa-87",
    "bip340+ml-dsa-65",
    "projects/<project_id>/ownership.json",
)
MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
LOCAL_PATH_RE = re.compile(r"(/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+)")
NON_RE2_RE = re.compile(r"\(\?[=!<]|\\[1-9]")
FORBIDDEN_AMENDMENT_GLOBS = ("*-amendments.md", "*-proposal.md", "rc*-carriers.md")

EXPECTED_REGISTRIES = (
    "artifact-schemes.json",
    "capabilities.json",
    "commands.json",
    "credential-channels.json",
    "crypto-algorithms.json",
    "env-allowlist.json",
    "ignorable-os-files.json",
    "knobs.json",
    "limits.json",
    "modules.json",
    "object-types.json",
    "provider-roles.json",
    "refusal-codes.json",
    "resource-kinds.json",
    "scopes.json",
    "toolchain-floors.json",
    "trust-tiers.json",
)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"forbidden non-RFC8259 JSON constant: {token!r}")


def _reject_float(token: str) -> Any:
    raise ValueError(f"floating-point JSON token {token!r}")


def load_json(path: Path) -> Any:
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_json_constant,
        parse_float=float if path.parts[-2:] == ("conformance", "floor.json") else _reject_float,
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _h_tag_lint(tag: str, data: bytes) -> bytes:
    """Zero-dependency tagged SHA-256 helper for Gate 4 (T-1)."""
    th = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(th + th + data).digest()


def _h_tag512_lint(tag: str, data: bytes) -> bytes:
    """Zero-dependency tagged SHA-512 helper (DEC-28 signing_digest_512) for Gate 4 (T-1)."""
    th = hashlib.sha512(tag.encode("utf-8")).digest()
    return hashlib.sha512(th + th + data).digest()


def _jcs_encode_lint(
    obj: Any,
    *,
    allow_lf: bool = False,
    allow_tab: bool = False,
    allow_signed_int: bool = False,
) -> str:
    """Zero-dependency Restricted RFC 8785 JCS serializer for Gate 4 & NDJSON parity (T-1)."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        lo = -9007199254740991 if allow_signed_int else 0
        if obj < lo or obj > 9007199254740991:
            raise ValueError("WIRE_NUMBER")
        return str(obj)
    if isinstance(obj, float):
        raise ValueError("WIRE_NUMBER")
    if isinstance(obj, str):
        for ch in obj:
            cp = ord(ch)
            if (
                (cp < 0x20 and not ((allow_lf and cp == 0x0A) or (allow_tab and cp == 0x09)))
                or cp == 0x7F
                or (0x80 <= cp <= 0x9F)
                or (0xD800 <= cp <= 0xDFFF)
            ):
                raise ValueError("WIRE_STRING")
        return json.dumps(obj, ensure_ascii=False, allow_nan=False)
    if isinstance(obj, list):
        return (
            "["
            + ",".join(
                _jcs_encode_lint(x, allow_lf=allow_lf, allow_tab=allow_tab, allow_signed_int=allow_signed_int)
                for x in obj
            )
            + "]"
        )
    if isinstance(obj, dict):
        items: list[str] = []
        for k in sorted(obj.keys()):
            if not isinstance(k, str) or not k.isascii():
                raise ValueError("WIRE_STRING")
            items.append(
                json.dumps(k, ensure_ascii=False, allow_nan=False)
                + ":"
                + _jcs_encode_lint(obj[k], allow_lf=allow_lf, allow_tab=allow_tab, allow_signed_int=allow_signed_int)
            )
        return "{" + ",".join(items) + "}"
    raise ValueError("WIRE_MEMBER")


# Closed per-runner / per-kind / per-(runner, op) input-key sets for all 21 non-wire_validate runners (R3 D8-T08)
DISPATCHED_RUNNERS: frozenset[str] = frozenset({
    "ownership_and_commands",
    "policy_eval",
    "provider_gate",
    "home_launch_gate",
    "cli_contract_gate",
    "profile_gate",
    "trust_proof_gate",
})

DIRECT_NON_WIRE_INPUT_KEYS: dict[str, frozenset[str]] = {
    "jcs_canonical": frozenset({"doc"}),
    "jcs_pretty": frozenset({"doc"}),
    "artifact_target_id": frozenset({"artifact_identity", "boundary"}),
    "repo_cache_key": frozenset({"endpoint"}),
    "v1_translate": frozenset({"default_name", "enabled_modules", "legacy_kind", "raw_doc", "raw_text"}),
    "dir_tree_digest": frozenset({"alg", "entries", "max_tree_file_bytes", "max_tree_files", "max_tree_total_bytes", "source_mode"}),
    "crypto_policy": frozenset({
        "alg", "allowed_crypto_families", "anchor_alg", "anchor_log_id", "anchor_policy_sha256",
        "anchor_pubkey", "anchor_roles", "caller_pinned_policy_sha256", "classical_digest_hex",
        "client_version", "clock_skew_seconds", "denied_algorithms", "digest_hex", "digest_mismatch",
        "domain_prefix", "enabled_modules", "git_object_b64", "git_object_kind", "git_object_utf8",
        "key_invalid", "min_pq_category", "min_suite", "multi_signatures", "not_after",
        "not_after_unix", "not_before", "not_before_unix", "now_utc", "object_log_id",
        "pinned_policy_sha256", "pubkey", "pubkey_hex", "raw_payload_sha512_hex", "read_only",
        "required_role", "revoked_at_unix", "sig", "sig_hex", "signature_set", "sigs",
        "simulated_log_compromised", "threshold", "threshold_policy", "trust_anchors",
    }),
    "http_redirects": frozenset({
        "allow_http", "allow_private_ip", "allowed_endpoints", "credential_bearing_body", "hops",
        "inherited_env", "initial_has_credentials", "initial_resolved_ip", "initial_resolved_ips",
        "initial_url", "max_redirects", "overall_ms", "stall_ms", "transport_child_env",
    }),
    "no_proxy_match": frozenset({"no_proxy", "target_host", "target_port", "target_url"}),
    "git_resolve_and_delta": frozenset({
        "allow_private_ip", "allowed_hosts", "constraint", "dir", "dir_missing_or_symlink",
        "expected_tag_commit", "inherited_env", "manifest_lstat", "manifest_name",
        "missing_system_commands", "new_version", "observed_tag_commit", "old_lock_member",
        "remote_unreachable", "repo_tags", "requested_name", "resolved_ip", "resolved_ips",
        "skill_md_present", "ssh_host_key_alias", "ssh_path_options", "tag_prefix", "timeout_kind",
        "transport_child_env", "url", "resolution_mode", "commit_trees",
    }),
    "dependency_resolve": frozenset({"roots", "sources"}),
    "crash_recover": frozenset({
        "all_files_and_binaries_match", "branch_at_base_commit", "branch_checked_out_elsewhere",
        "branch_is_symbolic_ref", "branch_matches", "create_new", "created_by_core", "file_id_matches",
        "generation_manifest_matches", "holder_alive", "is_dir", "l3_digest_matches",
        "linearization_step_index", "lock_reason_matches", "nlink", "no_follow_ok", "operation",
        "parent_dir_file_id_matches", "phase", "preimage_matches", "rekeyed_to_file_id",
        "sealed_before_verify", "session_ref_is_symbolic_ref", "staging_file_id_matches",
        "staging_present", "step_op", "steps", "store_publish_phase", "target_equals_staging",
        "target_present", "worktree_admin_present",
    }),
    "verdict_compose": frozenset({"checks", "commit_failed", "read_only", "simulate_close_commit_failure"}),
}

DIGEST_COMPUTE_INPUT_KEYS: dict[str, frozenset[str]] = {
    "source_id": frozenset({"source_kind", "url", "path"}),
    "l2_inventory": frozenset({"entries"}),
    "lock_digest": frozenset({"lock"}),
    "generation_digest": frozenset({"manifest"}),
    "system_digest": frozenset({"effective_context_digest", "files", "full_mode_skills"}),
    "capability_digest": frozenset({"build_receipts", "exported_commands", "files", "mcp_pins", "tool_receipts"}),
    "plan_digest": frozenset({"launch_spec"}),
    "effective_context": frozenset({"effective_context"}),
    "mcp_approval": frozenset({"mcp_entries"}),
    "entry_value": frozenset({"syntax", "value", "json_text", "toml_text", "toml_ast", "raw_text"}),
    "protected_commands": frozenset({"commands", "inventory_version", "reserved_prefixes", "windows_executable_suffixes"}),
    "home_id": frozenset({"credential_domain", "profile", "runtime_id", "project_id", "slot_tag"}),
    "consumer_id": frozenset({"scope", "profile_name", "project_id", "worktree_leaf"}),
    "scope_lock": frozenset({"canonical_project_root"}),
    "go_scan_surface": frozenset({"entries"}),
    "checkpoint_state_id": frozenset({"checkpoint"}),
    "signing_digest_512": frozenset({"record_type", "tag", "body"}),
    "cred_id": frozenset({"policy"}),
    "projection_digest": frozenset({"projection_plan"}),
    "toolchain_digest": frozenset({"compiler", "platform", "version", "binary_sha256"}),
    "dependency_pin": frozenset({"pin_kind", "pin_id", "target"}),
    "consent_target": frozenset({"scope_kind", "subject_target"}),
    "admission_key": frozenset({"session_id", "launch_id", "operation", "operation_id"}),
    "anchor_set_digest": frozenset({"trust_anchors"}),
    "run_op": frozenset({"owner", "operation_id"}),
    "op_id": frozenset({"cli_operation_id", "operation_id"}),
    "run_request_digest": frozenset({"run_request", "owner", "workspace_file_id", "resolved_cwd", "policy_defaults_digest", "operation_id", "now_utc", "pruned_before_unix"}),
    "request_digest": frozenset({"operation", "payload", "idempotency_mode"}),
    "project_context_copy": frozenset({"modules"}),
    "test_id": frozenset({"seed_hex", "k", "prefix"}),
    "test_cap": frozenset({"seed_hex", "label", "seq"}),
    "model_bundle_sha256": frozenset({"entries"}),
    "gateway_template_digest": frozenset({"template"}),
    "route_witness_digest": frozenset({"witness"}),
    "gateway_chain_digest": frozenset({"chain_id", "connect_hop_index", "hops"}),
    "vault_entry_aad": frozenset({"service", "account_id", "version"}),
    "acquire_idempotency_digest": frozenset({
        "session_id", "launch_id", "fencing_token", "operation_id", "gateway_id",
        "driver", "phase", "runtime_id", "provider_key", "local_model_profile_id",
        "data_plane_mode", "upstream_override",
    }),
}

DISPATCHED_INPUT_KEYS: dict[tuple[str, str], frozenset[str]] = {
    ("ownership_and_commands", "marker_check"): frozenset({"owned_paths", "actual_entries"}),
    ("ownership_and_commands", "entry_ownership"): frozenset({"write_key", "owned_keys", "existing_keys", "duplicate_key_in_coowned_file", "syntax_unpreservable"}),
    ("ownership_and_commands", "command_check"): frozenset({"platform", "current_inventory", "locked_inventory", "locked_inventory_pin_present", "exports"}),
    ("ownership_and_commands", "install_activation"): frozenset({"defaults_profile_before"}),
    ("ownership_and_commands", "currentness"): frozenset({"lock_wait_expired", "store_observation", "lock_corrupt", "marker_corrupt", "marker_drifted", "manifest_lock_mismatch"}),
    ("policy_eval", "parse_bool"): frozenset({"raw"}),
    ("policy_eval", "compose_knobs"): frozenset({"address", "higher", "lower", "lower_is_cli", "locked"}),
    ("policy_eval", "system_policy_layer"): frozenset({
        "allowed_endpoints", "bypass_qualified", "cli_permissions_level", "forbid_overlays",
        "launch_class", "machine_base_context", "machine_permissions_level", "min_instruction_version",
        "network_policy", "network_route", "network_sensitive_egress", "observed_instruction_version",
        "permissions_locked", "permissions_mapping", "system_owner_untrusted",
        "system_permissions_level", "system_posture", "test_system_config_with_real_policy_present",
        "windows_programdata_env_mismatch",
        "network_gateway", "gateway_locked", "cli_network_gateway",
        "allow_local_models", "system_allow_local_models",
        "allow_destructive_bypass", "system_allow_destructive_bypass_locked", "destructive_bypass_qualified",
        "owner", "no_defaults", "cli_harness", "project_default_harness", "machine_default_harness",
        "profile_permissions_level", "project_permissions_level", "sandbox_enabled",
        "sandbox_required_for_bypass", "sandbox_containment_tier", "sandbox_default_egress",
        "workspace_hygiene_ok", "workspace_root", "real_secret_in_sandbox",
        "allow_destructive_bypass_in_sandbox", "machine_allow_destructive_bypass_in_sandbox",
        "profile_allow_destructive_bypass_in_sandbox", "slot_auth_mode", "slot_auth_mode_supported",
        "placeholder_oauth_qualified", "slot_uses_vendor_oauth", "mcp_mode_c_active",
        "mcp_mode_c_waived", "enabled_modules",
    }),
    ("policy_eval", "implicit_bind"): frozenset({"repo_edge_case", "implicit_bind_policy"}),
    ("policy_eval", "consent_check"): frozenset({
        "config_preconfirm_attempted", "requires_consent", "headless", "explicit_digest_flag_matches",
        "granted_digest", "target_digest", "granted_subject_kind", "target_subject_kind",
        "granted_subject_id", "target_subject_id",
    }),
    ("policy_eval", "revocation_rollback"): frozenset({
        "persisted_seq", "observed_seq", "persisted_root", "observed_root",
        "persisted_checkpoint_seq", "observed_checkpoint_seq", "persisted_tree_size", "observed_tree_size",
        "persisted_checkpoints_root", "observed_checkpoints_root", "persisted_batch_root", "observed_batch_root",
        "persisted_revocation_seq", "observed_revocation_seq", "persisted_denials_root", "observed_denials_root",
        "witness_signed", "read_only",
    }),
    ("policy_eval", "session_import_policy"): frozenset({
        "posture", "system_cross_vendor", "system_locked", "machine_cross_vendor", "cli_cross_vendor",
        "cross_vendor", "network_sensitive_egress", "target_route", "target_vendor_unapproved",
        "operator_confirmed",
    }),
    ("policy_eval", "worktree_trust"): frozenset({
        "parent_project_trusted", "two_way_git_link_valid", "common_git_dir_file_id_matches",
        "mcp_or_scripts_delta_unapproved",
    }),
    ("provider_gate", "register_provider"): frozenset({
        "provider_id", "provider_unregistered", "system_or_bundled_ids", "kind", "require_sha256",
        "executable_sha256", "observed_sha256", "ancestry_writable",
    }),
    ("provider_gate", "admin_token_bootstrap"): frozenset({
        "role", "admin_token_fd", "admin_token_file", "fd_readonly", "fd_disjoint", "frame_hex", "eof",
    }),
    ("provider_gate", "host_client_frame"): frozenset({"host_op", "recorded_argv", "executed_argv", "payload_bytes"}),
    ("provider_gate", "host_client"): frozenset({"enabled_modules", "operation_id", "reply_operation_id", "reconcile_state"}),
    ("policy_eval", "shared_home_gc"): frozenset({"complete", "dormant_references", "active_leases", "generation_pins", "store"}),
    ("trust_proof_gate", "seallink_envelope_v2"): frozenset({"enabled_modules", "envelope", "diagnostic_bytes"}),
    ("trust_proof_gate", "seallink_artifact_v2"): frozenset({
        "enabled_modules", "result", "context", "envelope", "algorithms", "artifact_identity", "trust_state",
        "facts", "read_only", "policy", "extension_chunks", "extension_tail",
    }),
    ("trust_proof_gate", "provider_verdict"): frozenset({
        "enabled_modules", "response", "operation_id", "request_digest", "provider_id", "log_id", "witness_key_ids",
        "persisted_hwm", "checkpoint_max_age_seconds", "min_pq_category", "required_notaries",
        "require_complete_veto", "consent", "read_only", "witness_threshold", "other_source_unavailable",
    }),
    ("provider_gate", "session_host_op"): frozenset({
        "enabled_modules",
        "host_op", "read_only", "payload_bytes", "enforce_auth", "host_admin_token",
        "expected_host_admin_token", "observed_host_admin_token", "wal_state", "wal_in_flight",
        "read_capability_token", "control_capability_token", "expected_read_capability_token",
        "observed_read_capability_token", "expected_control_capability_token",
        "observed_control_capability_token", "expected_capability_token", "observed_capability_token",
        "session_exists", "expected_fencing_token", "observed_fencing_token", "posture", "owner",
        "required_capability", "frozen_capabilities", "operation_tombstoned_or_expired",
        "previous_digest", "request_digest", "env_secret_channel", "ephemeral_pipe_handshake_hex",
        "expected_pipe_nonce", "env_secret_pipe_nonce",
        "peek_unread_bytes", "client_pid_matches", "client_creation_time_matches",
        "server_pid_matches", "frame_has_trailing_lf", "platform", "scm_num_fds", "msg_ctrunc",
        "peer_cred_verified_accept", "peer_cred_verified_connect", "fd_is_readonly", "fd_is_fifo",
        "fd_cloexec_set", "nonblocking_read", "peer_token_kind", "spawn_fd_lock_held",
        "readiness_poll_before_lock", "msg_dontwait", "posix_spawn_cloexec_default",
        "msg_cmsg_cloexec", "turn_input_channel", "payload_file_byte_size", "turn_payload",
        "payload_file_text", "turn_observation_state", "recorded_argv", "executed_argv",
        "operation_id", "has_gateway_placeholder_bindings", "env_secret_frame",
        "expected_env_secret_vars", "expected_placeholder_env_vars", "expected_placeholder_file_relpaths",
    }),
    ("provider_gate", "env_and_secret_check"): frozenset({
        "raw_secret_in_carrier", "proposed_env_vars", "explicit_integration_vars", "caller_role",
        "integration_env_allowlist", "gui_host_enabled", "provider_reserved_vars",
    }),
    ("provider_gate", "line_secret_encode"): frozenset({"secret_value", "max_encoded_line_bytes"}),
    ("provider_gate", "broker_tombstone"): frozenset({"revocation_tombstone_active", "backing_store_unreadable"}),
    ("provider_gate", "session_converter_gate"): frozenset({
        "enabled_modules", "publication_mode", "posture", "containment_available",
        "converter_accessed_source_home", "converter_wrote_target_home", "official_import_supported",
        "source_session_running", "target_native_session_id_exists", "receipt_digest_mismatch",
        "receipt_missing_core_fields",
    }),
    ("home_launch_gate", "home_origin_check"): frozenset({
        "legacy_v1_marker", "provisioning_origin", "observed_credential_domain", "exported_command_missing",
        "root_profile", "slot_tag", "home_id", "runtime_id", "project_id", "slot_auth_mode",
        "supported_slot_auth_modes", "placeholder_oauth_qualified", "uses_vendor_oauth",
        "ephemeral", "track_parent", "exclusive_home_lease_held", "headless",
        "allow_slot_cloning", "explicit_slot_selected",
    }),
    ("home_launch_gate", "credential_domain_check"): frozenset({
        "present_domains", "unattended", "configured_domain", "binding_state",
    }),
    ("home_launch_gate", "gateway_and_passthrough"): frozenset({
        "network_route", "posture", "network_route_unavailable", "route_qualified", "witness_present",
        "required_env_pairs", "caller_override_env", "forbidden_env_vars", "env_secret_vars",
        "allowlisted_env_secret_vars", "hook_setup_invalid", "exclusive_root_context_requested",
        "root_context_canary_passed", "mcp_suppression_required", "mcp_suppression_qualified",
        "repo_hook_suppression_required", "repo_hook_suppression_qualified",
        "native_trust_projection_target_path", "workspace_path", "denied_permission_selectors",
        "denied_passthrough_selectors", "forbidden_args", "binary_path", "provider_argv",
        "qualified_provider_flags", "allowlisted_native_tail", "passthrough_args",
        "core_synthesized_no_proxy", "internal_no_proxy_suffixes", "blocked_hosts",
        "login_allowed_hosts", "run_allowed_hosts", "gui_connect_allowed_hosts",
        "gateway_proxy_auth_vars", "permission_escalation_env_present",
    }),
    ("home_launch_gate", "lease_and_exec"): frozenset({
        "existing_lease_phase", "existing_start_receipt", "launch_id_already_used",
        "spawn_retry_exact_match", "reconcile_state", "host_admin_authenticated",
        "previous_request_digest", "request_digest", "existing_lease_launch_id", "launch_id",
        "issued_at_unix", "expires_at_unix", "pruned_before_unix", "now_utc",
        "inherited_fds", "plan_fd", "refusal_fd", "request_fd", "env_secret_fd",
        "pinned_generation_revoked", "session_key_held", "workspace_branch_in_use",
        "workspace_key_collision", "workspace_identity_changed", "workspace_claim_held",
        "lease_mode", "concurrent_home_safe", "exclusive_home_lease_held", "exclusive_claim_conflict",
        "liveness", "posture", "resume_policy", "generation_addressed_projection",
        "pinned_generation_missing", "resume_system_lock_changed", "resume_capability_changed",
        "dependency_pin_changed", "plan_digest_mismatch", "workspace_file_id_changed",
        "update_creates_new_generation_under_live_lease", "live_session_generation", "new_generation",
        "resume_reference_only_changed", "explicit_rebind_generation", "fencing_token",
        "consumed_entries", "consumed_capacity", "force_prune", "gateway_chain_binding_mismatch",
        # Explicitly allowed legacy negative regression keys (verifying unconditional clock_skew=0 and removed ghost flag)
        "clock_skew_seconds", "session_private_projection",
    }),
    ("home_launch_gate", "render_root_context"): frozenset({"modules"}),
    ("cli_contract_gate", "plan_preview"): frozenset({"launch_spec_utf8", "preview"}),
    ("cli_contract_gate", "command_effects"): frozenset({"verb", "flags", "events", "before", "after", "scratch_removed"}),
    ("cli_contract_gate", "headless_and_confirm"): frozenset({
        "env", "non_interactive_flag", "tty_all_three", "requires_confirm", "digest_bound_consent",
        "yes_flag", "confirm_digest_matches", "tty_answer",
    }),
    ("cli_contract_gate", "enumeration_gate"): frozenset({"complete", "findings_count"}),
    ("cli_contract_gate", "child_exit_classify"): frozenset({
        "has_refusal_envelope", "has_fd4_refusal_record", "refusal_code", "refusal_exit_code",
        "child_signal", "child_exit_code",
    }),
    ("cli_contract_gate", "multi_target_exit"): frozenset({"target_exit_codes"}),
    ("cli_contract_gate", "claims_check"): frozenset({
        "action", "key_kind", "key", "owner", "workspace_file_id", "parent_dir_file_id", "leaf_hex", "opaque_claim",
        "existing_claims", "incoming", "claims_lock_held", "already_start_requested",
        "parent_dir_no_follow_ok", "parent_dir_file_id_matches", "lease_id", "fencing_token",
        "parent_leaf_key", "claim", "same_user", "frozen_capabilities",
        "two_way_git_link_valid", "common_git_dir_file_id_matches",
    }),
    ("cli_contract_gate", "project_and_resume_parse"): frozenset({
        "action", "alias", "target", "registered_projects", "root_file_id_changed",
        "outcome_unknown", "explicit_session_id", "matching_sessions", "last_flag",
    }),
    ("profile_gate", "tool_provision"): frozenset({
        "enabled_modules", "expected_digest", "observed_digest", "posture", "builtin_catalog",
        "uses_builtin_catalog", "explicit_system_catalog_pin", "archive_kind", "is_sdist",
        "wheel_entries",
    }),
    ("profile_gate", "launcher_render"): frozenset({
        "enabled_modules", "kind", "platform", "posture", "alg", "hex", "rel_posix_path", "tool",
        "module_name", "attr_name", "entry_rel_posix", "manager_home", "observed_text", "observed_hex",
        "tracked_bin_files", "project_id", "root_hash32", "qualified_python3",
        "launcher_format", "trampoline_sha256", "observed_trampoline_sha256", "pythonpycacheprefix",
    }),
    ("profile_gate", "script_worker"): frozenset({
        "enabled_modules", "python_flags", "script_path", "script_in_sealed_store",
        "site_packages_user_writable", "containment_required", "posture", "containment_available",
    }),
    ("profile_gate", "build_go"): frozenset({
        "enabled_modules", "package_target", "go_mod_tools", "go_mod_godebug", "go_mod_replaces",
        "go_embeds", "vendored_packages", "scan_files", "uses_cgo", "posture",
        "allow_audited_vendor_asm", "build_env", "go_compiler", "unsafe_files", "linkname_files",
        "containment_required", "containment_available", "mount_namespace_isolated",
    }),
    ("profile_gate", "build_swiftpm"): frozenset({
        "enabled_modules", "platform", "source_files", "has_package_resolved", "scratch_dir",
        "build_env", "mount_namespace_isolated", "uses_swiftpm_plugin", "allow_network_connections",
        "uses_binary_target", "uses_unsafe_flags", "uses_swift_macro", "posture", "source_signed",
        "containment_available",
    }),
    ("profile_gate", "build_rust"): frozenset({
        "enabled_modules", "source_files", "has_cargo_patch", "has_cargo_replace", "cargo_path_deps",
        "cargo_workspace_members", "cargo_workspace_exclude", "cargo_target_paths",
        "cargo_workspace_deps", "cargo_target_deps", "cargo_build_script", "cargo_package_workspace",
        "has_cargo_lock", "posture", "source_signed", "scratch_dir", "build_env",
        "mount_namespace_isolated", "containment_available",
    }),
    ("profile_gate", "mcp_gate"): frozenset({
        "enabled_modules", "action", "id_seed", "endpoint_url", "mcp_entries",
        "inline_project_server", "observed_entry_digest", "recorded_entry_digest",
        "explicit_force_confirmed", "mode_c_active", "containment_tier", "posture",
        "mode_c_waived", "permissions_level", "slot_auth_mode", "slot_auth_mode_supported",
    }),
    ("profile_gate", "project_context_gate"): frozenset({
        "enabled_modules", "composition_mode", "isolation_claim", "workspace_trusted",
        "approved_copy", "approved_modules", "copy_digest", "candidate_digest", "approved_digest",
        "explicit_approve", "approved_candidate_digest",
    }),
    ("profile_gate", "osc_frame"): frozenset({
        "enabled_modules", "osc_kind", "direction", "frame", "mac_key_hex", "session_id",
        "incarnation_nonce", "last_accepted_seq",
    }),
    ("profile_gate", "gui_host"): frozenset({
        "enabled_modules", "codesign_valid", "asar_valid", "isolated_instance_ok",
        "check_project_ok", "lease_mode",
        "gateway_mode", "posture", "tier2_containment", "peer_uid_lookup_supported",
        "gui_connect_allowed_hosts", "broker_dlp_verified",
        "login_shell_leak_detected", "post_update_relaunch_unverified",
    }),
    ("profile_gate", "network_gateway"): frozenset({
        "enabled_modules", "action", "posture", "sensitive_egress",
        "system_locked_gateway", "system_gateway_aliases", "allowed_gateway_origins",
        "allow_gateway_templates", "prior_slot_binding", "gateway_slot", "gateway_mode",
        "template_digest", "confirm_digest_matches", "headless", "upstream_base_url",
        "connect_broker_url",
        "provider_prefixes", "requested_provider_key", "harness", "dialect",
        "harness_build_qualified", "content_encoding", "transfer_encoding",
        "upstream_content_encoding", "upstream_status", "require_zone_echo",
        "expected_zone", "echoed_zone", "bound_account_id", "observed_account_id",
        "browser_pid_check_supported", "uds_path", "lifecycle_mode", "executable", "weights_path",
        "attached_endpoint", "operator_extra_args", "allow_local_models",
        "system_enabled_local_models", "system_allow_attached_local_model",
        "active_holders", "force", "has_executable_field",
        "system_gateway_chains", "machine_gateway_chains", "gateway_policies", "gateway_profiles",
        "chain_id", "expected_chain_binding", "live_rederive_mismatch", "lifecycle_event",
        "transport", "cap_secret_channel", "scm_num_fds", "secret_frame_bytes",
        "frame_operation_id", "expected_operation_id", "frame_lease_id", "expected_lease_id",
        "previous_idempotency_digest", "idempotency_request_digest", "acquired_hops",
        "rpm_policy", "model", "local_hhmm", "current_rpm", "estimated_queue_wait_ms",
        "telemetry_record", "session_placeholders", "request_prefix", "request_cap_valid",
        "request_header_name", "request_header_value", "stripped_headers",
        "response_body", "proxy_secrets",
    }),
    ("profile_gate", "model_fetcher"): frozenset({
        "enabled_modules", "fetcher", "allowed_model_fetchers", "sensitive_egress",
        "allowed_model_hosts", "local_file_allowed_roots", "target_url", "resolved_ip",
        "tracker_urls", "local_file_path", "max_bytes_quota", "expected_files",
        "staged_files", "external_plugin", "binary_trusted", "posture",
        "containment_available", "gc_roots_readable",
    }),
    ("profile_gate", "harness_qual"): frozenset({
        "enabled_modules", "qualification_record_present", "live_probe_mismatch",
        "requested_bypass", "bypass_verified", "recorded_resume_format", "current_resume_format",
        "backward_compat_certified", "bypass_mode", "bypass_env_var", "bypass_argv",
        "slot_auth_mode", "supported_slot_auth_modes", "placeholder_oauth_qualified", "uses_vendor_oauth",
    }),
    ("profile_gate", "sandbox_runtime"): frozenset({
        "enabled_modules", "phase", "platform", "containment_spec", "resolved_roots",
        "resolved_endpoints", "realpath_checks", "post_start_verified", "home_lease_inherited",
        "permissions_level", "posture", "workspace_root", "home_dir", "curator_root",
        "worktree_shared_git_rw", "real_secret_in_sandbox", "slot_auth_mode",
        "slot_auth_mode_supported", "mcp_mode_c_active", "mcp_mode_c_waived",
        "allow_destructive_bypass_in_sandbox", "machine_allow_destructive_bypass_in_sandbox",
        "profile_allow_destructive_bypass_in_sandbox", "destructive_bypass_qualified",
    }),
    ("profile_gate", "custody_signer"): frozenset({
        "enabled_modules", "action", "platform", "min_custody_tier", "realized_custody_tier",
        "caller_signature_valid", "caller_debugged_or_unhardened", "caller_peer_cred_matches",
        "key_profile", "key_role", "key_algorithm", "allowed_object_types", "request_profile",
        "request_key_role", "request_object_type", "request_algorithm", "domain_separator",
        "preimage_mode", "jcs_payload_b64",
        "raw_hash_sign_attempted", "caller_policy_authorized", "rp_id", "presence", "headless",
        "vault_service", "vault_account_id", "vault_ciphertext_bytes", "manifest_version",
        "manifest_sha256", "blob_versions_present", "blob_sha256_by_version", "aad_matches",
        "previous_nonces_hex", "proposed_nonce_hex", "nonce_derived_from_version",
    }),
    ("profile_gate", "service_broker"): frozenset({
        "enabled_modules", "action", "broker_id", "allowed_service_brokers", "platform",
        "peer_pid_namespace_matches", "endpoint_bound", "cap_hash_matches", "adapter",
        "auth_delta_confirmed", "interactive_login_required", "headless", "http_method",
        "request_path", "auth_scheme", "raw_secret_in_carrier",
    }),
    ("profile_gate", "seallink_interop"): frozenset({
        "enabled_modules", "action", "agent_mode", "recipient_mode", "forbid_ward",
        "has_recipient_auth_proof", "has_recipient_manifest", "auth_proof_in_manifest",
        "comparison_peer_count", "executor_kind", "tls_spki_verified", "transport_binding_verified",
        "dialed_from_local_config", "receipt_verified", "grant_present", "grant_revoked",
        "grant_not_after_unix", "decision_now", "depth2_preprovisioned",
        "depth2_member_entry_proof", "depth2_child_seal_key_separated", "notary_mode",
        "has_stop_coin", "grant_revocation_mode", "delivery_mode",
        "is_bearer_session", "event_class", "pinned_ward_origin_matches",
        "live_revision_matches", "guardian_keys_disjoint", "raw_message_digest_matches",
        "frame_sha256_matches", "fenced_journal_active", "cas_witness_active",
        "settlement_state", "name_value", "caller_actor", "current_ref", "role", "controller_closures",
        "affiliation_ref", "member", "reciprocal", "proof_verified", "state", "phase", "operation_id",
        "executor_ref", "grant_id", "journal_id", "locally_authorized", "now_utc", "invocation", "reservation",
        "receipt", "session_authenticated", "extension_chunks", "extension_tail",
    }),
    ("profile_gate", "attended_ssh"): frozenset({
        "enabled_modules", "policy_enabled", "headless", "tty_available", "builtin_fido_provider",
        "openssh_version", "posture", "variant_qualified",
    }),
    ("profile_gate", "skill_content_audit"): frozenset({"files", "description", "posture", "mode"}),
    ("trust_proof_gate", "merkle_inclusion"): frozenset({
        "enabled_modules",
        "tree_domain", "leaf_payload_hex", "leaf_index", "tree_size", "audit_path", "expected_root",
    }),
    ("trust_proof_gate", "merkle_consistency"): frozenset({
        "enabled_modules",
        "first_size", "second_size", "first_root", "second_root", "proof_hashes", "proof",
        "witness_signed", "read_only",
    }),
    ("trust_proof_gate", "smt256_verify"): frozenset({
        "enabled_modules",
        "denial_key", "state", "state_record_content_addr", "state_record_kind", "state_seq",
        "prev_record_id", "checkpoint_revocation_state_seq", "signer_roles", "local_tombstone_active",
        "local_tombstones", "cred_role", "checkpoint_issued_at", "now_utc", "clock_skew_seconds",
        "checkpoint_max_age_seconds", "bitmap_hex", "siblings", "expected_denials_root",
        "ticket_required_keys", "release_cred_id", "notary_cred_ids", "release_policy",
        "notary_policies", "ticket_provided_keys", "read_only",
    }),
    ("trust_proof_gate", "witness_quorum"): frozenset({
        "enabled_modules",
        "trust_anchors", "witness_signatures", "object_log_id", "now_utc", "clock_skew_seconds",
        "witness_threshold",
    }),
    ("trust_proof_gate", "gatekeeper_eval"): frozenset({
        "verifier_unreachable", "offline_bundle", "bundle_key_pinned", "checkpoint_issued_at",
        "now_utc", "clock_skew_seconds", "checkpoint_max_age_seconds", "min_verification_tier",
        "observed_verification_tier", "trust_anchors", "object_log_id", "publisher_key_id",
        "revoked_act_ids", "revoked_cred_ids", "revoked_key_ids", "notary_verdicts", "quorum",
        "notary_quorum",
    }),
    ("trust_proof_gate", "verify_trust_ticket"): frozenset({
        "enabled_modules", "ticket", "trust_anchors", "now_utc", "persisted_hwm",
        "expected_target_sha256", "local_tombstones", "clock_skew_seconds",
        "checkpoint_max_age_seconds", "witness_threshold", "notary_quorum", "quorum", "min_suite",
        "min_pq_category", "denied_algorithms", "allowed_crypto_families", "read_only",
    }),
}


def _split_md_table_row(line: str) -> list[str] | None:
    """Split a Markdown table row strictly on unescaped '|' separators."""
    s = line.strip()
    if not s.startswith("|") or not s.endswith("|") or s.endswith(r"\|"):
        return None
    inner = s[1:-1]
    return [c.strip() for c in re.split(r"(?<!\\)\|", inner)]


def _is_md_separator_row(cols: list[str]) -> bool:
    return bool(cols) and all(bool(re.fullmatch(r":?-{3,}:?", c)) for c in cols)


def _compute_expected_ndjson_digests(
    suite_cases_list: list[tuple[str, dict[str, Any]]],
) -> dict[str, tuple[int, str]]:
    """Compute canonical NDJSON (count, sha256) for all / core-store / core-launch directly from vectors/*.json (T-1)."""
    out: dict[str, tuple[int, str]] = {}
    for label, target_cls in (("all", None), ("core-store", "core-store"), ("core-launch", "core-launch")):
        rows: list[tuple[str, str, dict[str, Any]]] = []
        for suite, case in suite_cases_list:
            ccls = case.get("conformance_class")
            if target_cls == "core-store" and ccls != "core-store":
                continue
            if target_cls == "core-launch" and ccls not in ("core-store", "core-launch"):
                continue
            exp = case.get("expected", {})
            exp_out = exp.get("outputs")
            if exp_out:
                osha: str | None = hashlib.sha256(
                    _jcs_encode_lint(exp_out, allow_signed_int=True, allow_lf=True, allow_tab=True).encode("utf-8")
                ).hexdigest()
            else:
                osha = None
            row = {
                "case_id": case["case_id"],
                "module": case["module"],
                "outputs_sha256": osha,
                "refusal_code": exp.get("refusal_code"),
                "suite": suite,
                "verdict": exp.get("verdict"),
            }
            rows.append((suite, case["case_id"], row))
        rows.sort(key=lambda r: (r[0], r[1]))
        stream = "\n".join(_jcs_encode_lint(r[2]) for r in rows) + "\n"
        out[label] = (len(rows), hashlib.sha256(stream.encode("utf-8")).hexdigest())
    return out


def compute_normative_tree_sha256(cfg: dict[str, Any]) -> str:
    if cfg.get("normative_trees") != list(CANONICAL_NORMATIVE_TREES):
        raise ValueError(
            f"spec-config.json normative_trees tampered: expected {list(CANONICAL_NORMATIVE_TREES)!r}, got {cfg.get('normative_trees')!r}"
        )
    if cfg.get("excluded_non_normative") != list(CANONICAL_EXCLUDED_NON_NORMATIVE):
        raise ValueError(
            f"spec-config.json excluded_non_normative tampered: expected {list(CANONICAL_EXCLUDED_NON_NORMATIVE)!r}, got {cfg.get('excluded_non_normative')!r}"
        )
    excluded = {p.rstrip("/") for p in CANONICAL_EXCLUDED_NON_NORMATIVE}
    files: list[Path] = []
    for entry in CANONICAL_NORMATIVE_TREES:
        target = ROOT / entry
        if not target.exists():
            continue
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*")):
                if not child.is_file():
                    continue
                rel = child.relative_to(ROOT).as_posix()
                if any(rel == ex or rel.startswith(ex + "/") for ex in excluded):
                    continue
                files.append(child)
    h = hashlib.sha256()
    for f in sorted(set(files), key=lambda p: p.relative_to(ROOT).as_posix()):
        rel = f.relative_to(ROOT).as_posix()
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(sha256_bytes(f.read_bytes()).encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def set_base_url(new_url: str) -> int:
    clean = new_url.rstrip("/") if isinstance(new_url, str) else ""
    url_err = _is_forbidden_non_draft_base_url(clean)
    if url_err is not None:
        print(f"ERROR: invalid spec_base_url ({url_err})", file=sys.stderr)
        return 2
    cfg_path = ROOT / "spec-config.json"
    cfg = load_json(cfg_path)
    old_url = cfg["spec_base_url"].rstrip("/")
    cfg["spec_base_url"] = clean
    cfg["domain_status"] = "finalized"
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    updated = 0
    schemas_dir = ROOT / "schemas"
    if schemas_dir.is_dir():
        for sp in sorted(schemas_dir.glob("*.schema.json")):
            data = load_json(sp)
            expected_id = f"{clean}/schemas/{sp.name}"
            if data.get("$id") != expected_id:
                data["$id"] = expected_id
                sp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
                updated += 1
    print(f"Updated spec_base_url: {old_url} -> {clean} ({updated} schema files updated)")
    return 0


def check_wire_string_hygiene(node: Any, path_str: str, errors: list[str]) -> None:
    """Enforce SPEC-01 WIRE_STRING hygiene (no C0/C1/DEL/noncharacters) across registry & data JSON."""
    if isinstance(node, str):
        for ch in node:
            cp = ord(ch)
            if (cp < 0x20 and cp != 0x0A) or cp == 0x7F or (0x80 <= cp <= 0x9F) or (0xFDD0 <= cp <= 0xFDEF) or (cp & 0xFFFF) in (0xFFFE, 0xFFFF) or cp in (0x2028, 0x2029):
                errors.append(f"{path_str}: forbidden control/noncharacter U+{cp:04X} in registry/data string")
                break
    elif isinstance(node, dict):
        for k, v in node.items():
            if not k.isascii():
                errors.append(f"{path_str}.{k!r}: non-ASCII key")
            check_wire_string_hygiene(v, f"{path_str}.{k}", errors)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            check_wire_string_hygiene(item, f"{path_str}[{i}]", errors)


def _check_evidence_shapes(validator, refusal, errors):
    """Pin the two external modes to actual producer controls, and the registry to its own shape."""
    from _pqc_kats import DRAFT15_EVIDENCE

    base = dict(observation="present", admission="admit", obligations=[], witness_key_ids=[],
                notary_key_ids=[], algorithms_used=["ml-dsa-65"], witness_verified=False)
    direct = DRAFT15_EVIDENCE["A1-ml-dsa-65-package/published"]["evidence"]
    first = DRAFT15_EVIDENCE["B1-batch-2-to-0/two"]["evidence"]
    head = first["publisher_head"]
    common = dict(base, anchor_type="seallink-ledger", verification_tier="tier1_chainview")
    ledger = dict(common, **direct, anchor_height=direct["release_anchor"]["block_height"])
    logs = dict(log_id=head["log_id"], checkpoint_seq=1, tree_size=0,
                checkpoints_root=head["checkpoints_root"], batch_root=head["batch_root"],
                denials_root=head["denials_root"], checkpoint_digest="sha256:" + head["content_addr"])
    tracked = dict(common, **first, **logs, anchor_height=first["release_checkpoint"]["block_height"])
    witnessed = dict(base, witness_key_ids=["witness"], witness_verified=True)
    registry = dict(witnessed, **logs, anchor_type="https-witness", evidence_mode="curator_registry",
                    subject_mapping_version="curator-registry-id-v2", revocation_state_seq=0, checkpoint_age_seconds=0)
    registry["tree_size"] = 1
    offline = dict(witnessed, anchor_type="offline-bundle")
    valid = [ledger, tracked, registry, offline, dict(base, anchor_type="signed-git-registry"),
             dict(offline, evidence_mode="curator_registry", subject_mapping_version="curator-registry-id-v2"),
             dict(tracked, checkpoint_age_seconds=0), dict(registry, per_authority_status=[
                 {"authority_id": "local", "status": "present"}])]
    broken = DRAFT15_EVIDENCE["D1-release-104/current"]["diagnostics"]
    invalid = [dict(ledger, veto_coverage="complete"), dict(ledger, per_authority_status=[]),
               dict(ledger, witness_verified=True, witness_key_ids=["fake"]),
               dict(ledger, subject_mapping_version="curator-registry-id-v2"),
               dict(tracked, witness_verified=True), dict(tracked, revocation_state_seq=0),
               dict(tracked, release_anchor=ledger["release_anchor"]), dict(tracked, per_authority_status=[]),
               dict(tracked, break_details=broken["break_details"]), dict(tracked, break_status="compromised_at_cutoff"),
               dict(registry, tree_size=0), dict(registry, witness_verified=False), dict(offline, witness_verified=False)]
    for obs in ("unavailable", "absent"):
        valid.append(dict(base, admission="refuse", anchor_type="seallink-ledger", observation=obs))
        for row in (ledger, tracked):
            invalid.append(dict(row, admission="refuse", observation=obs))
    for row in (ledger, tracked):
        for anchor in ("signed-git-registry", "offline-bundle", "https-witness"):
            invalid.append(dict(row, anchor_type=anchor, witness_verified=True, witness_key_ids=["witness"]))
        for field in row:
            invalid.append({k: v for k, v in row.items() if k != field})
    for key, value in logs.items():
        invalid.append(dict(ledger, **{key: value}))
    for field in (*logs, "revocation_state_seq", "checkpoint_age_seconds"):
        invalid.append({k: v for k, v in registry.items() if k != field})
    diagnostics = DRAFT15_EVIDENCE["D2-retain-cross-height/live"]["diagnostics"]
    refusals = [{}, {"diagnostics": diagnostics}, {"diagnostics": broken}]
    malformed = [{"diagnostics": None}, {"evidence": direct}, {"evidence_mode": "seallink_transparency"},
                 {"diagnostics": dict(diagnostics, break_details=broken["break_details"])},
                 {"diagnostics": {k: v for k, v in broken.items() if k != "break_details"}}]
    for schema, name, yes, no in ((validator, "TrustVerifierResultBody", valid, invalid),
                                  (refusal, "ProviderRefusalPayload", refusals, malformed)):
        for wanted, examples in ((True, yes), (False, no)):
            for index, example in enumerate(examples):
                if schema.is_valid(example) != wanted:
                    errors.append(f"{name}: expected valid={wanted} for shape probe {index}")


def _check_invocation_state_shapes(validator, cases, errors):
    """Test the reader schema alone, before wire checks can mask a permissive definition."""
    undispatched, reserved, effected = (0, 0, 0), (1, 0, 0), (1, 1, 0)
    terminal = {(1, 0, 1), (1, 1, 1)}
    allowed = {
        "pending_dispatch": {undispatched},
        "reserved_or_unknown": {reserved, effected},
        "uncertain_held": {reserved, effected},
        "settled_admit": terminal,
        "settled_refuse": terminal,
        "closed_blocked": {undispatched, reserved, effected},
    }
    fields = ("dispatch_count", "effect_count", "settlement_count")
    for state, counts in allowed.items():
        cid = "d14b-f7-wire-" + state.replace("_", "-") + "-state"
        doc = cases.get(cid, {}).get("inputs", {}).get("doc")
        if not doc or not validator.is_valid(doc) or doc["operations"][0]["state"] != state:
            errors.append(f"SealLinkInvocationState: missing valid control {cid}")
            continue
        for values in itertools.product(range(3), repeat=3):
            op = dict(doc["operations"][0], **dict(zip(fields, values)))
            if validator.is_valid(dict(doc, operations=[op])) != (values in counts):
                errors.append(f"SealLinkInvocationState: incorrect counters for {state} {values}")
    for label in ("operation-lf", "reason-lf", "receipt-lf", "nested-lf", "uncertain-code"):
        cid = "d14b-f7-journal-bad-" + label
        doc = cases.get(cid, {}).get("inputs", {}).get("doc")
        if not doc or validator.is_valid(doc):
            errors.append(f"SealLinkInvocationState: missing or accepted invalid control {cid}")


def _check_branch_domains(node, path, errors):
    """Find discriminators outside a closed parent or its finite domains."""
    props = node.get("properties", {})
    if not isinstance(props, dict):
        return

    def inspect(pred, where):
        if not isinstance(pred, dict):
            return
        for key in set(pred.get("required", ())) | set(pred.get("properties", {})):
            if key not in props:
                errors.append(f"{where}: unreachable required property {key!r}")
                continue
            domain = props[key]
            guard = pred.get("properties", {}).get(key, {})
            if not isinstance(guard, dict) or not isinstance(domain, dict):
                continue
            allowed = domain.get("enum", [domain["const"]] if "const" in domain else None)
            tested = guard.get("enum", [guard["const"]] if "const" in guard else ())
            if allowed is not None and any(value not in allowed for value in tested):
                errors.append(f"{where}: unreachable discriminator for {key!r}")
        for j, branch in enumerate(pred.get("allOf", [])):
            inspect(branch, f"{where}.allOf[{j}]")
        if "if" in pred:
            inspect(pred["if"], where + ".if")

    if "if" in node:
        inspect(node["if"], path + ".if")
    for j, clause in enumerate(node.get("allOf", [])):
        inspect(clause, f"{path}.allOf[{j}]")


def check_schema_rules(node: Any, path_str: str, errors: list[str]) -> None:
    """Enforce closed objects, ASCII property keys, and RE2-safe regex patterns."""
    if isinstance(node, dict):
        if node.get("type") == "object":
            ap = node.get("additionalProperties", True)
            if ap is not False:
                if not (isinstance(ap, dict) and isinstance(node.get("maxProperties"), int)):
                    errors.append(
                        f"{path_str}: object schema MUST set additionalProperties: false "
                        "(or bounded typed map with maxProperties)"
                    )
            else:
                _check_branch_domains(node, path_str, errors)
                # Guard against Draft 2020-12 additionalProperties:false + oneOf/anyOf properties trap!
                parent_props = set(node.get("properties", {}).keys()) if isinstance(node.get("properties"), dict) else set()
                for comb in ("oneOf", "anyOf"):
                    if isinstance(node.get(comb), list):
                        for idx, branch in enumerate(node[comb]):
                            if isinstance(branch, dict):
                                bprops = set(branch.get("properties", {}).keys()) if isinstance(branch.get("properties"), dict) else set()
                                breqs = set(branch.get("required", [])) if isinstance(branch.get("required"), list) else set()
                                missing = (bprops | breqs) - parent_props
                                if missing:
                                    errors.append(
                                        f"{path_str}.{comb}[{idx}]: properties/required {sorted(missing)!r} missing from parent properties "
                                        "(Draft 2020-12 additionalProperties:false rejects keys declared only inside oneOf/anyOf)"
                                    )
        if "pattern" in node and isinstance(node["pattern"], str):
            pat = node["pattern"]
            if NON_RE2_RE.search(pat):
                errors.append(
                    f"{path_str}.pattern: non-RE2 regex construct (lookaround/backref) forbidden: {pat!r}"
                )
        if "patternProperties" in node and isinstance(node["patternProperties"], dict):
            for pat in node["patternProperties"]:
                if NON_RE2_RE.search(pat):
                    errors.append(
                        f"{path_str}.patternProperties: non-RE2 regex forbidden: {pat!r}"
                    )
        if "properties" in node and isinstance(node["properties"], dict):
            for prop in node["properties"]:
                if not prop.isascii():
                    errors.append(
                        f"{path_str}.properties.{prop!r}: member key MUST be pure ASCII for JCS portability"
                    )
        for k, v in node.items():
            check_schema_rules(v, f"{path_str}.{k}", errors)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            check_schema_rules(item, f"{path_str}[{i}]", errors)


def _parse_semver_strict(ver: Any) -> tuple[tuple[int, int, int], tuple[str, ...]] | None:
    """Parse strict SemVer 2.0.0 version into ((major, minor, patch), prerelease_identifiers) (NEW-C1A-M2 <=256B)."""
    if not isinstance(ver, str) or len(ver) > 256:
        return None
    m = SEMVER_STRICT_RE.match(ver)
    if not m:
        return None
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre_raw = m.group(4)
    if pre_raw is None:
        return core, ()
    parts = tuple(pre_raw.split("."))
    for p in parts:
        if not p:
            return None
        if p.isdigit() and len(p) > 1 and p.startswith("0"):
            return None
    return core, parts


def _compare_semver_strict(a: Any, b: Any) -> int | None:
    """Compare two strict SemVer 2.0.0 §11 strings. Returns -1, 0, +1, or None if invalid."""
    pa = _parse_semver_strict(a)
    pb = _parse_semver_strict(b)
    if pa is None or pb is None:
        return None
    if pa[0] != pb[0]:
        return -1 if pa[0] < pb[0] else 1
    pre_a, pre_b = pa[1], pb[1]
    if not pre_a and not pre_b:
        return 0
    if not pre_a:
        return 1
    if not pre_b:
        return -1
    for ia, ib in zip(pre_a, pre_b):
        if ia == ib:
            continue
        a_num = ia.isdigit()
        b_num = ib.isdigit()
        if a_num and b_num:
            return -1 if int(ia) < int(ib) else 1
        if a_num != b_num:
            return -1 if a_num else 1
        return -1 if ia < ib else 1
    if len(pre_a) != len(pre_b):
        return -1 if len(pre_a) < len(pre_b) else 1
    return 0


def _is_forbidden_non_draft_base_url(base_url: Any) -> str | None:
    """Return error reason if spec_base_url is invalid for a non-draft (rc/final) release or --set-base-url (W1.5)."""
    if not isinstance(base_url, str) or not base_url:
        return "empty or non-string spec_base_url"
    if not base_url.isascii() or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in base_url):
        return f"spec_base_url must be pure printable ASCII ({base_url!r})"
    if "?" in base_url or "#" in base_url:
        return f"spec_base_url forbids query or fragment ({base_url!r})"
    if not base_url.startswith("https://"):
        return f"spec_base_url must begin with literal lowercase 'https://' ({base_url!r})"
    parts = urlsplit(base_url)
    if parts.scheme != "https":
        return f"spec_base_url must use https:// (got scheme={parts.scheme!r})"
    if not parts.netloc or "@" in parts.netloc:
        return f"spec_base_url has missing host or forbidden userinfo ({base_url!r})"
    if ":" in parts.netloc or "[" in parts.netloc or "]" in parts.netloc:
        return f"spec_base_url forbids explicit port or IPv6 literal ({base_url!r})"
    raw_host = parts.netloc
    if raw_host.endswith("."):
        return f"spec_base_url forbids trailing dot in host ({raw_host!r})"
    host = raw_host.lower()
    if len(host) > 253:
        return f"spec_base_url host exceeds 253 chars ({host!r})"
    try:
        ipaddress.ip_address(host)
        return f"spec_base_url forbids IP literal host ({host!r})"
    except ValueError:
        pass
    try:
        socket.inet_aton(host)
        return f"spec_base_url forbids shorthand/octal/hex IPv4 literal host ({host!r})"
    except OSError:
        pass
    labels = host.split(".")
    if len(labels) < 2:
        return f"spec_base_url requires a fully-qualified public domain ({host!r})"
    if any(not ASCII_DNS_LABEL_RE.match(lbl) for lbl in labels):
        return f"spec_base_url contains invalid DNS label ({host!r})"
    if not ASCII_ALPHA_TLD_RE.match(labels[-1]):
        return f"spec_base_url requires a pure-alphabetic ASCII public TLD ({host!r})"
    if labels[-1] in RESERVED_NON_DRAFT_TLDS:
        return f"spec_base_url forbids reserved/private TLD ({host!r})"
    if host in RESERVED_RFC2606_DOMAINS or any(host.endswith("." + d) for d in RESERVED_RFC2606_DOMAINS):
        return f"spec_base_url forbids reserved domain ({host!r})"
    norm_path = parts.path.rstrip("/")
    if norm_path and (not BASE_URL_PATH_RE.match(norm_path) or "/.." in norm_path or "/." in norm_path):
        return f"spec_base_url contains unsafe path ({parts.path!r})"
    return None


def _merge_open_questions_rules(
    root: Path,
    base_rules: dict[str, dict[str, str]],
) -> dict[str, dict[str, str]]:
    """Merge non-profile-only open/deferred/pending/draft/TBD rows from OPEN-QUESTIONS.md into a copy of base_rules."""
    merged: dict[str, dict[str, str]] = {rid: dict(meta) for rid, meta in base_rules.items()}
    oq_path = root / "OPEN-QUESTIONS.md"
    if oq_path.is_file():
        oq_text = oq_path.read_text(encoding="utf-8")
        for m in OPEN_Q_ROW_RE.finditer(oq_text):
            oq_id = m.group(1).strip().strip("`* ")
            raw_rid = m.group(2).strip().strip("`* ")
            scope = m.group(3).strip()
            state = m.group(4).lower()
            is_std_rid = bool(re.fullmatch(r"(?:CR|PR)-[A-Z0-9]{2,6}-[0-9]{3,4}[A-Z]?", raw_rid, re.I))
            rid_norm = raw_rid.upper() if is_std_rid else f"{oq_id}:{raw_rid}"
            scope_low = scope.lower()
            is_profile_only = is_std_rid and rid_norm.startswith("PR-") and "core" not in scope_low and "spec-" not in scope_low
            if not is_profile_only:
                if rid_norm not in merged:
                    merged[rid_norm] = {"doc": "OPEN-QUESTIONS.md", "state": state}
                elif state != "decided":
                    merged[rid_norm]["state"] = state
                    if not merged[rid_norm].get("doc", "").startswith("spec/SPEC-"):
                        merged[rid_norm]["doc"] = "OPEN-QUESTIONS.md"
    return merged


def load_normative_rules(root: Path = ROOT) -> dict[str, dict[str, str]]:
    """Collect all CR-*/PR-* normative rules and their states across ALL spec/SPEC-*.md (incl. SPEC-10+), profiles/PROFILE-*.md, and OPEN-QUESTIONS.md (W1.5)."""
    rules: dict[str, dict[str, str]] = {}
    mds: list[Path] = []
    if (root / "spec").is_dir():
        mds.extend(sorted((root / "spec").glob("SPEC-*.md")))
    if (root / "profiles").is_dir():
        mds.extend(sorted((root / "profiles").glob("PROFILE-*.md")))
    for md in mds:
        rel = md.relative_to(root).as_posix()
        text = md.read_text(encoding="utf-8")
        for m in RULE_DECL_RE.finditer(text):
            rid, raw_state = m.group(1).upper(), m.group(2)
            state = raw_state.lower()
            if rid not in rules:
                rules[rid] = {"doc": rel, "state": state}
            elif state != "decided":
                # Escalate duplicate decided-then-open/deferred/pending/draft/TBD declarations (never hide behind first-wins!)
                rules[rid]["state"] = state
                rules[rid]["duplicate_conflict"] = "true"
                if rel.startswith("spec/SPEC-"):
                    rules[rid]["doc"] = rel
    return _merge_open_questions_rules(root, rules)


def validate_release_config(
    cfg: dict[str, Any],
    rules: dict[str, dict[str, str]] | None = None,
) -> list[str]:
    """Enforce DEC-01/DEC-12/W1.5 version<->status parity and non-draft RC.1/final release gates."""
    errs: list[str] = []
    version = cfg.get("version")
    spec_status = cfg.get("status")
    base_url = cfg.get("spec_base_url", "")
    domain_status = cfg.get("domain_status", "")
    if cfg.get("normative_trees") != list(CANONICAL_NORMATIVE_TREES):
        errs.append(
            f"spec-config.json: normative_trees must match canonical pinned set {list(CANONICAL_NORMATIVE_TREES)!r}"
        )
    if cfg.get("excluded_non_normative") != list(CANONICAL_EXCLUDED_NON_NORMATIVE):
        errs.append(
            f"spec-config.json: excluded_non_normative must equal {list(CANONICAL_EXCLUDED_NON_NORMATIVE)!r}"
        )
    if "seallink_pin" in cfg:
        errs.append(
            "spec-config.json: forbidden obsolete 'seallink_pin' block (removed by DEC-28)"
        )

    is_draft_ver = isinstance(version, str) and bool(DRAFT_VERSION_RE.match(version))
    is_rc_ver = isinstance(version, str) and bool(RC_VERSION_RE.match(version))
    is_final_ver = isinstance(version, str) and bool(FINAL_VERSION_RE.match(version))
    if is_draft_ver and spec_status != "draft":
        errs.append(
            f"spec-config.json: draft version {version!r} MUST have status='draft' (got {spec_status!r}) (DEC-01)"
        )
    if not is_draft_ver and spec_status == "draft":
        errs.append(
            f"spec-config.json: non-draft version {version!r} MUST NOT have status='draft' (DEC-01)"
        )

    if not (is_draft_ver and spec_status == "draft"):
        # Non-draft version or status (rc* / final): hard-fail all draft placeholders, bad URLs & open Core rules!
        if spec_status not in ("rc", "final"):
            errs.append(
                f"spec-config.json: non-draft release MUST have status in ('rc', 'final') (got {spec_status!r}) (DEC-01)"
            )
        elif spec_status == "rc" and not is_rc_ver:
            errs.append(
                f"spec-config.json: status='rc' requires version matching X.Y.Z-rc.N (N >= 1) (got {version!r}) (DEC-01)"
            )
        elif spec_status == "final" and not is_final_ver:
            errs.append(
                f"spec-config.json: status='final' requires bare X.Y.Z version (got {version!r}) (DEC-01)"
            )
        if domain_status != "finalized":
            errs.append(
                f"spec-config.json: non-draft release requires exact domain_status='finalized' (got {domain_status!r}) (DEC-01, W1.5)"
            )
        url_err = _is_forbidden_non_draft_base_url(base_url)
        if url_err is not None:
            errs.append(f"spec-config.json: non-draft release invalid spec_base_url: {url_err} (DEC-01)")
        eff_rules = load_normative_rules(ROOT) if rules is None else rules
        open_core = sorted(
            rid
            for rid, rmeta in eff_rules.items()
            if rmeta.get("state") != "decided"
            and (
                rmeta.get("doc", "").startswith("spec/SPEC-")
                or rmeta.get("doc") == "OPEN-QUESTIONS.md"
            )
        )
        if open_core:
            errs.append(
                f"spec-config.json: non-draft release forbids open/deferred/TBD Core rules (spec/SPEC-*.md, OPEN-QUESTIONS.md): {open_core!r} (DEC-01, W1.5)"
            )
    return errs


def _check_definition_reachability(schemas, objects, providers, errors):
    """Trace definitions, including cross-file and externally registered fragments."""
    by_name = {Path(path).name: doc for path, doc in schemas.items()}
    pending = []
    used = set()

    def walk(name, node):
        if isinstance(node, list):
            for child in node:
                walk(name, child)
        elif isinstance(node, dict):
            ref = node.get("$ref", "")
            if "#/$defs/" in ref:
                filename, key = ref.split("#/$defs/", 1)
                pending.append((Path(filename).name if filename else name, key.split("/")[0]))
            for k, value in node.items():
                if k != "$defs":
                    walk(name, value)

    for name, doc in by_name.items():
        walk(name, doc)
    for row in objects.values():
        walk("", {"$ref": row.get("schema", "")})
    for role in providers.values():
        for pair in role.get("operation_schemas", {}).values():
            for key in pair.values():
                pending.append(("curator-provider-ops.schema.json", key.split("/")[-1]))
    while pending:
        ref = pending.pop()
        if ref in used:
            continue
        used.add(ref)
        name, key = ref
        definition = by_name.get(name, {}).get("$defs", {}).get(key)
        if definition is None:
            errors.append(f"unresolved $defs reference {name}#/$defs/{key}")
        else:
            walk(name, definition)
    for name, doc in by_name.items():
        for key in doc.get("$defs", {}):
            if (name, key) not in used:
                errors.append(f"unused $defs: {name}#/$defs/{key}")


def _check_psl(cfg, errors):
    path = ROOT / "data" / "public-suffix-list.json"
    try:
        raw = path.read_bytes()
        doc = load_json(path)
        if sha256_bytes(raw) != cfg.get("public_suffix_list_sha256"):
            errors.append("data/public-suffix-list.json SHA-256 pin mismatch")
        if _jcs_encode_lint(doc).encode() != raw:
            errors.append("data/public-suffix-list.json must be compact JCS")
        for section in ("icann_suffixes", "private_suffixes"):
            rows = doc[section]
            if not rows or rows != sorted(set(rows)) or not all(
                re.fullmatch(r"(?:!|\*\.)?[a-z0-9.-]+", row) for row in rows
            ):
                errors.append(f"invalid public-suffix-list.json {section}")
    except (OSError, KeyError, TypeError, ValueError) as exc:
        errors.append(f"invalid public-suffix-list.json: {exc}")


def _check_module_owners(rows, modules, cases, errors):
    """Apply RUNNERS §4.4 to every dispatched profile and each module-owned sub-operation."""
    owners = {}
    for line, runner, op, module, defaults in rows:
        runner, module = runner.strip("`"), module.strip("`")
        terms = re.findall(r"`([a-z0-9_]+)`", op)
        selectors = [(runner, terms[0], kind) for kind in terms[2:]] if terms[:1] == ["launcher_render"] else [
            (runner, terms[0] if terms else None, None)]
        if not selectors or module not in modules:
            errors.append(f"RUNNERS.md:{line}: invalid §4.4 owner")
        if module != "core" and f'"{module}"' not in defaults:
            errors.append(f"RUNNERS.md:{line}: owning module absent from defaults")
        for key in selectors:
            if key in owners:
                errors.append(f"duplicate §4.4 owner for {key}")
            owners[key] = module
    # Core primitives declared immediately below the table have no module gate.
    for runner, ops in {
        "profile_gate": ("skill_content_audit",),
        "provider_gate": ("register_provider", "admin_token_bootstrap", "host_client", "host_client_frame",
                          "env_and_secret_check", "line_secret_encode", "broker_tombstone"),
        "trust_proof_gate": ("gatekeeper_eval", "provider_verdict"),
    }.items():
        for op in ops:
            owners[runner, op, None] = "core"
    for runner, op in DISPATCHED_INPUT_KEYS:
        if runner in ("profile_gate", "provider_gate", "trust_proof_gate") and not any(
            key[:2] == (runner, op) for key in owners
        ):
            errors.append(f"RUNNERS.md §4.4 missing owner for {runner}/{op}")
    if owners.get(("v1_translate", None, None)) != "v1-compat-v1":
        errors.append("RUNNERS.md §4.4 missing v1-compat-v1 owner")
    for cid, case in cases.items():
        runner = case["runner"]
        inp = case["inputs"]
        op = inp.get("op") if runner in DISPATCHED_RUNNERS else None
        kind = inp.get("kind") if op == "launcher_render" else None
        if not isinstance(op, (str, type(None))) or not isinstance(kind, (str, type(None))):
            continue
        required = owners.get((runner, op, kind))
        if required is None:
            if op == "launcher_render" and case["expected"]["verdict"] == "admit":
                errors.append(f"{cid}: unregistered §4.4 launcher kind {kind}")
            continue
        cls = case["conformance_class"]
        if required != case["module"] or (required != "core") != (cls == "optional-module"):
            errors.append(f"{cid}: §4.4 {runner}/{op}/{kind} requires module {required}, got {case['module']}/{cls}")


def _check_prose_launch_descriptors(
    schema_docs: dict[str, dict[str, Any]],
    jsonschema_mod: Any,
    errors: list[str],
) -> None:
    """Validate every inline curator-launch-descriptor/1 JSON template in normative prose against its schema (D12-05)."""
    desc_schema = schema_docs.get("schemas/curator-launch-descriptor.schema.json")
    if not isinstance(desc_schema, dict):
        errors.append("missing schemas/curator-launch-descriptor.schema.json for prose template check")
        return
    validator = jsonschema_mod.Draft202012Validator(desc_schema) if jsonschema_mod is not None else None
    placeholders = (
        ("<abs-store-target-win>", r"C:\\Curator\\store\\sha256\\" + ("a" * 64) + r"\\bin\\tool.exe"),
        ("<qualified-python3-win>", r"C:\\Python311\\python.exe"),
        (
            "<abs-entrypoint-win>",
            r"C:\\Curator\\projects\\proj-" + ("a" * 32) + r"\\roots\\" + ("b" * 32) + r"\\tool-libs\\demo\\entrypoint.py",
        ),
        ("<abs-store-script-win>", r"C:\\Curator\\store\\sha256\\" + ("a" * 64) + r"\\scripts\\run.py"),
        ("<alg>", "sha256"),
        ("<hex>", "a" * 64),
        ("<rel_win_path>", r"bin\\tool.exe"),
        ("<entry_rel_win>", r"scripts\\run.py"),
        ("<tool>", "demo"),
    )
    inline_json_re = re.compile(r"`(\{[^`\n]+\})`")
    norm_md = sorted((ROOT / "spec").glob("*.md")) + sorted(
        p for p in (ROOT / "profiles").glob("*.md") if p.is_file()
    )
    # Reproduced tool examples must agree with the single portability owner,
    # including the POSIX strings that have no schema.
    port_path = ROOT / "spec/PORTABILITY-launchers.md"
    port_text = port_path.read_text(encoding="utf-8") if port_path.is_file() else ""
    tool_text = (ROOT / "profiles/PROFILE-tool-provisioning-v1.md").read_text(encoding="utf-8")
    for snippet in re.findall(r'`(#!/bin/sh[^`]+|import os, sys, importlib[^`]+|\{"descriptor_version":[^`]+)`', tool_text):
        if f"`{snippet}`" not in port_text:
            errors.append("PROFILE-tool-provisioning-v1: example differs from PORTABILITY-launchers")
    found_total = 0
    portability_kinds: set[str] = set()
    for md_path in norm_md:
        rel = md_path.relative_to(ROOT).as_posix()
        for lineno, line in enumerate(md_path.read_text(encoding="utf-8").splitlines(), start=1):
            for m in inline_json_re.finditer(line):
                snippet = m.group(1)
                if not any(tok in snippet for tok in ('"descriptor_version"', '"curator-launch-descriptor/1"', '"create_process_w"')):
                    continue
                found_total += 1
                if "trampoline_sha256" in snippet or "[," in snippet:
                    errors.append(
                        f"{rel}:{lineno}: launch descriptor template contains forbidden trampoline_sha256 or optional bracket syntax"
                    )
                    continue
                substituted = snippet
                for ph, sample in placeholders:
                    substituted = substituted.replace(ph, sample)
                try:
                    parsed = json.loads(
                        substituted,
                        object_pairs_hook=_reject_duplicate_json_keys,
                        parse_constant=_reject_json_constant,
                        parse_float=_reject_float,
                    )
                except Exception as exc:
                    errors.append(f"{rel}:{lineno}: invalid JSON in launch descriptor template: {exc}")
                    continue
                if not isinstance(parsed, dict):
                    errors.append(f"{rel}:{lineno}: launch descriptor template must be a JSON object")
                    continue
                try:
                    canon = _jcs_encode_lint(parsed)
                except ValueError as exc:
                    errors.append(f"{rel}:{lineno}: launch descriptor template not valid Restricted JCS ({exc})")
                    continue
                if substituted != canon:
                    errors.append(f"{rel}:{lineno}: launch descriptor template must be exact compact JCS key order")
                if validator is not None:
                    schema_errs = sorted(validator.iter_errors(parsed), key=lambda e: list(e.path))
                    if schema_errs:
                        errors.append(
                            f"{rel}:{lineno}: launch descriptor template violates curator-launch-descriptor.schema.json: {schema_errs[0].message}"
                        )
                if rel == "spec/PORTABILITY-launchers.md" and isinstance(parsed.get("kind"), str):
                    portability_kinds.add(parsed["kind"])
    expected_kinds = {
        "generation_binary",
        "generation_wheel",
        "generation_script_worker",
        "project_bin",
        "project_bin_wheel",
        "project_bin_script_worker",
    }
    missing_kinds = sorted(expected_kinds - portability_kinds)
    if missing_kinds:
        errors.append(f"spec/PORTABILITY-launchers.md: missing prose launch descriptor template(s) for kinds {missing_kinds!r}")
    if found_total < 9:
        errors.append(f"prose launch descriptor template check expected >= 9 templates across PORTABILITY-launchers & PROFILE-tool-provisioning-v1, found {found_total}")


def lint(
    emit_graph: bool = False,
    check_graph: bool = False,
    allow_no_jsonschema: bool = False,
) -> int:
    errors: list[str] = []
    warnings: list[str] = []

    if allow_no_jsonschema and (check_graph or emit_graph):
        print(
            "ERROR: --allow-no-jsonschema is forbidden alongside --check-graph or --emit-graph (DEC-24)",
            file=sys.stderr,
        )
        return 1

    cfg_path = ROOT / "spec-config.json"
    if not cfg_path.is_file():
        print("ERROR: missing spec-config.json", file=sys.stderr)
        return 1
    try:
        cfg = load_json(cfg_path)
    except Exception as exc:
        print(f"ERROR: spec-config.json: invalid JSON ({exc})", file=sys.stderr)
        return 1
    if not isinstance(cfg, dict):
        print("ERROR: spec-config.json root must be a JSON object", file=sys.stderr)
        return 1
    version = cfg["version"]
    for rel, digest in INHERITED_COMPONENTS.items():
        if hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() != digest:
            errors.append(f"{rel}: inherited component differs from its pinned edition")
    base_url = cfg["spec_base_url"].rstrip("/")
    schema_draft = cfg["schema_draft"]

    # 1. Load & validate all 17 registries
    reg_dir = ROOT / "registry"
    registries: dict[str, Any] = {}
    actual_regs = sorted(p.name for p in reg_dir.glob("*.json")) if reg_dir.is_dir() else []
    for name in EXPECTED_REGISTRIES:
        if name not in actual_regs:
            errors.append(f"registry/{name}: missing required SSOT registry")
    for name in actual_regs:
        try:
            data = load_json(reg_dir / name)
        except Exception as exc:
            errors.append(f"registry/{name}: invalid JSON: {exc}")
            continue
        registries[name] = data
        check_wire_string_hygiene(data, f"registry/{name}", errors)
        raw_reg_text = (reg_dir / name).read_text(encoding="utf-8")
        for stale_tok in STALE_TOKENS:
            if stale_tok in raw_reg_text:
                errors.append(f"registry/{name}: contains stale/removed reference {stale_tok!r}")
        if name == "modules.json" and "bip340" in raw_reg_text:
            errors.append("registry/modules.json: contains stale 'bip340' reference")
        if data.get("protocol") != cfg["protocol"]:
            errors.append(f"registry/{name}: protocol mismatch ({data.get('protocol')!r})")
        if f"registry/{name}" not in INHERITED_COMPONENTS and data.get("version") != version:
            errors.append(
                f"registry/{name}: version {data.get('version')!r} != spec-config {version!r}"
            )

    modules: dict[str, dict[str, Any]] = {}
    if "modules.json" in registries:
        for m in registries["modules.json"].get("modules", []):
            mid = m["id"]
            if mid in modules:
                errors.append(f"registry/modules.json: duplicate module {mid!r}")
            if not isinstance(m.get("requires"), list):
                errors.append(f"registry/modules.json: module {mid!r} MUST declare requires[]")
            modules[mid] = m
        # Verify requires[] targets exist and form an acyclic DAG (D2-E07)
        for mid, m in modules.items():
            for dep in m.get("requires", []):
                if dep not in modules or dep == mid:
                    errors.append(f"registry/modules.json: module {mid!r} invalid requires entry {dep!r}")
        visiting: set[str] = set()
        visited: set[str] = set()

        def _dfs_mod(u: str) -> None:
            if u in visited:
                return
            if u in visiting:
                errors.append(f"registry/modules.json: cyclic requires involving {u!r}")
                return
            visiting.add(u)
            deps = list(modules[u].get("requires", []))
            for rule in modules[u].get("operation_kind_requires", []):
                deps.extend(rule["requires_modules"])
            for v in deps:
                if v in modules:
                    _dfs_mod(v)
            visiting.remove(u)
            visited.add(u)

        for mid in modules:
            _dfs_mod(mid)

    # Operation edges are mirrored on the provider for dispatch. Documentation
    # links are never edges and no conditional requirement is lifted to a role.
    roles = registries.get("provider-roles.json", {}).get("roles", [])
    by_module = {mid: [] for mid in modules}
    for role in roles:
        for rule in role.get("operation_kind_requires", []):
            if (rule.get("op") not in role["operations"] or set(rule) - {"op", "broker_kind", "member_present", "evidence_mode", "requires_modules"}
                    or not rule.get("requires_modules") or set(rule["requires_modules"]) - modules.keys()):
                errors.append(f"{role['protocol']}: invalid operation predicate")
                continue
            by_module[role["module"]].append({"role": role["protocol"], **rule})
    for mid, ruleset in by_module.items():
        if modules[mid].get("operation_kind_requires") != ruleset:
            errors.append(f"{mid}: module and provider operation predicates differ")
    for independent in ("service-broker-v1", "seallink-authority-v1", "seallink-artifact-v1"):
        if modules.get(independent, {}).get("requires") != []:
            errors.append(f"{independent}: unconditional dependency forbidden")
    broker_rules = by_module.get("service-broker-v1", [])
    expected_kinds = {
        "seallink_invocation_broker": ["custody-signer-v1", "seallink-authority-v1"],
        "signing_broker": ["custody-signer-v1"],
        "mcp_bridge": ["mcp-v1"],
    }
    if len(broker_rules) != len(expected_kinds) or any(
            {"role": "service-broker/1", "op": "acquire-endpoint", "broker_kind": kind,
             "requires_modules": deps} not in broker_rules for kind, deps in expected_kinds.items()):
        errors.append("service-broker/1: incorrect operation or kind dependency")

    refusal_codes: dict[str, dict[str, Any]] = {}
    if "refusal-codes.json" in registries:
        for c in registries["refusal-codes.json"].get("codes", []):
            code = c["code"]
            if code in refusal_codes:
                errors.append(f"registry/refusal-codes.json: duplicate code {code!r}")
            if c.get("module") not in modules:
                errors.append(
                    f"registry/refusal-codes.json: code {code!r} references unknown module {c.get('module')!r}"
                )
            if c.get("verdict") not in ("refuse", "close"):
                errors.append(
                    f"registry/refusal-codes.json: code {code!r} invalid verdict {c.get('verdict')!r}"
                )
            if c.get("recovery_class") not in ("none", "retry_safe", "reconcile_first"):
                errors.append(
                    f"registry/refusal-codes.json: code {code!r} missing/invalid recovery_class {c.get('recovery_class')!r}"
                )
            reasons = c.get("reasons")
            if not isinstance(reasons, list) or not reasons:
                errors.append(
                    f"registry/refusal-codes.json: code {code!r} MUST declare non-empty closed reasons[]"
                )
            else:
                seen_r: set[str] = set()
                for r in reasons:
                    if not isinstance(r, str) or not REASON_TOKEN_RE.match(r):
                        errors.append(
                            f"registry/refusal-codes.json: code {code!r} invalid reason token {r!r}"
                        )
                    elif r in seen_r:
                        errors.append(
                            f"registry/refusal-codes.json: code {code!r} duplicate reason {r!r}"
                        )
                    seen_r.add(r)
            refusal_codes[code] = c

    if "modules.json" in registries:
        drc = registries["modules.json"].get("disabled_refusal_code")
        if drc not in refusal_codes:
            errors.append(
                f"registry/modules.json: disabled_refusal_code {drc!r} not in refusal-codes.json"
            )

    crypto_algs: dict[str, dict[str, Any]] = {}
    pqc_sig_count = 0
    if "crypto-algorithms.json" in registries:
        valid_tiers = set(registries["crypto-algorithms.json"].get("suite_tier_order", []))
        for a in registries["crypto-algorithms.json"].get("algorithms", []):
            aid = a["id"]
            if aid in crypto_algs:
                errors.append(f"registry/crypto-algorithms.json: duplicate algorithm {aid!r}")
            if a.get("module") not in modules:
                errors.append(
                    f"registry/crypto-algorithms.json: alg {aid!r} unknown module {a.get('module')!r}"
                )
            if a.get("suite_tier") not in valid_tiers:
                errors.append(
                    f"registry/crypto-algorithms.json: alg {aid!r} invalid suite_tier {a.get('suite_tier')!r}"
                )
            if "seallink_status" in a or not isinstance(a.get("curator_pqc_status"), str):
                errors.append(
                    f"registry/crypto-algorithms.json: alg {aid!r} must use curator_pqc_status (not seallink_status; DEC-28)"
                )
            if (
                a.get("family") == "signature"
                and a.get("status") == "mti_v2"
                and a.get("quantum_safe")
            ):
                pqc_sig_count += 1
            crypto_algs[aid] = a

    if "artifact-schemes.json" in registries:
        seen_schemes: set[str] = set()
        for s in registries["artifact-schemes.json"].get("schemes", []):
            sc = s["scheme"]
            if sc in seen_schemes:
                errors.append(f"registry/artifact-schemes.json: duplicate scheme {sc!r}")
            seen_schemes.add(sc)
            if s.get("hash_alg") not in crypto_algs:
                errors.append(
                    f"registry/artifact-schemes.json: scheme {sc!r} unknown hash_alg {s.get('hash_alg')!r}"
                )

    object_types: dict[str, dict[str, Any]] = {}
    internal_domains: set[str] = set()
    external_interop_types: dict[str, dict[str, Any]] = {}
    if "object-types.json" in registries:
        internal_domains = set(registries["object-types.json"].get("reserved_internal_domains", []))
        if "seallink-smt-key/1" in internal_domains:
            errors.append("registry/object-types.json: forbidden non-SealLink domain 'seallink-smt-key/1' (N-B4)")
        for t in registries["object-types.json"].get("types", []):
            tid = t["type"]
            if tid in object_types:
                errors.append(f"registry/object-types.json: duplicate type {tid!r}")
            if t.get("encoding") not in ("compact_jcs", "pretty_jcs", "authored"):
                errors.append(f"registry/object-types.json: type {tid!r} missing/invalid encoding {t.get('encoding')!r} (D2-B05)")
            t_mods = t.get("modules") if isinstance(t.get("modules"), list) else ([t.get("module")] if t.get("module") else [])
            if not t_mods:
                errors.append(f"registry/object-types.json: type {tid!r} missing module/modules")
            for tm in t_mods:
                if tm not in modules:
                    errors.append(
                        f"registry/object-types.json: type {tid!r} unknown module {tm!r}"
                    )
            object_types[tid] = t
        for ext in registries["object-types.json"].get("external_interop_types", []):
            if not isinstance(ext, dict) or not isinstance(ext.get("type"), str):
                errors.append(f"registry/object-types.json: malformed external_interop_types entry {ext!r}")
                continue
            etid = ext["type"]
            if etid in external_interop_types:
                errors.append(f"registry/object-types.json: duplicate external_interop_type {etid!r}")
            if ext.get("encoding") not in ("compact_jcs", "pretty_jcs", "authored"):
                errors.append(f"registry/object-types.json: external_interop_type {etid!r} missing/invalid encoding {ext.get('encoding')!r}")
            e_mods = ext.get("modules") if isinstance(ext.get("modules"), list) else ([ext.get("module")] if ext.get("module") else [])
            if not e_mods:
                errors.append(f"registry/object-types.json: external_interop_type {etid!r} missing module/modules")
            for em in e_mods:
                if em not in modules:
                    errors.append(
                        f"registry/object-types.json: external_interop_type {etid!r} unknown module {em!r}"
                    )
            external_interop_types[etid] = ext
        # W4.2 Gate 1 (S-11): types[], reserved_internal_domains[], and external_interop_types[] MUST be pairwise disjoint
        overlap_domains = sorted(set(object_types.keys()) & internal_domains)
        if overlap_domains:
            errors.append(
                f"registry/object-types.json: S-11 overlap between types[] and reserved_internal_domains[]: {overlap_domains!r}"
            )
        overlap_ext_types = sorted(set(object_types.keys()) & set(external_interop_types.keys()))
        if overlap_ext_types:
            errors.append(
                f"registry/object-types.json: overlap between types[] and external_interop_types[]: {overlap_ext_types!r}"
            )
        overlap_ext_domains = sorted(internal_domains & set(external_interop_types.keys()))
        if overlap_ext_domains:
            errors.append(
                f"registry/object-types.json: overlap between reserved_internal_domains[] and external_interop_types[]: {overlap_ext_domains!r}"
            )

    provider_roles: dict[str, dict[str, Any]] = {}
    if "provider-roles.json" in registries:
        env_type = registries["provider-roles.json"].get("envelope_type")
        if env_type not in object_types:
            errors.append(
                f"registry/provider-roles.json: envelope_type {env_type!r} not in object-types.json"
            )
        ops_schema = registries["provider-roles.json"].get("ops_schema")
        if not ops_schema or not (ROOT / ops_schema).is_file():
            errors.append(f"registry/provider-roles.json: missing ops_schema file {ops_schema!r}")
        for r in registries["provider-roles.json"].get("roles", []):
            rid = r["id"]
            if rid in provider_roles:
                errors.append(f"registry/provider-roles.json: duplicate role {rid!r}")
            if r.get("module") not in modules:
                errors.append(
                    f"registry/provider-roles.json: role {rid!r} unknown module {r.get('module')!r}"
                )
            for tr in r.get("transports", []):
                if tr == "cli-json" or tr not in ("stdio-json", "uds-ndjson", "named-pipe-ndjson"):
                    errors.append(f"registry/provider-roles.json: role {rid!r} invalid transport {tr!r} (D2-S07)")
            provider_roles[rid] = r

    for reg_name, list_key, id_fn in (
        ("knobs.json", "knobs", lambda x: ".".join(x["address"])),
        ("capabilities.json", "capabilities", lambda x: x["id"]),
        ("trust-tiers.json", "tiers", lambda x: x["id"]),
        ("credential-channels.json", "channels", lambda x: x["id"]),
        ("ignorable-os-files.json", "files", lambda x: x["name"]),
        ("resource-kinds.json", "kinds", lambda x: x["id"]),
        ("toolchain-floors.json", "floors", lambda x: x["tool"]),
    ):
        if reg_name in registries:
            seen: set[str] = set()
            for item in registries[reg_name].get(list_key, []):
                key = id_fn(item)
                if key in seen:
                    errors.append(f"registry/{reg_name}: duplicate entry {key!r}")
                seen.add(key)
                if item.get("module") not in modules:
                    errors.append(
                        f"registry/{reg_name}: entry {key!r} unknown module {item.get('module')!r}"
                    )

    # The external namespace never creates a local type or changes a signing context.
    local_registry = {f"curator-registry-{part}/2" for part in (
        "release", "notary", "log-revocation", "log-reinstatement")}
    for name in local_registry:
        record = object_types.get(name, {})
        if (record.get("signed") is not True or record.get("module") != "registry-service-v1" or
                record.get("subject_mapping_version") != "curator-registry-id-v2" or "modules" in record):
            errors.append(f"{name}: wrong signing, mapping or ownership")
    local_ref = object_types.get("curator-trust-ticket-ref/2", {})
    if local_ref.get("signed") is not False or local_ref.get("module") != "seallink-artifact-v1":
        errors.append("invalid unsigned artifact reference")
    if any(t.startswith("seallink-") for t in object_types):
        errors.append("external type in Curator wire namespace")
    active_types = {e for e, item in external_interop_types.items() if e.endswith("/2") and item.get("signed") is True}
    if active_types != {f"seallink-{kind}/2" for kind in (
            "controller-record", "credential-break", "invocation", "receipt", "grant", "release",
            "notary", "log-revocation", "log-reinstatement", "session-open", "guardian-approval")}:
        errors.append("registry/object-types.json: invalid SealLink v2 signing inventory")
    for tag in active_types:
        owner = ("seallink-artifact-v1" if tag in {"seallink-release/2", "seallink-notary/2",
                 "seallink-log-revocation/2", "seallink-log-reinstatement/2"} else "seallink-authority-v1")
        meta = external_interop_types[tag]
        if (meta.get("module"), meta.get("owning_spec"), meta.get("encoding")) != (owner, "PROFILE-" + owner, "compact_jcs"):
            errors.append(f"{tag}: invalid external owner or encoding")
    operation_state = object_types.get("curator-seallink-invocation-state/2", {})
    if (operation_state.get("module") != "seallink-authority-v1" or operation_state.get("signed") is not False
            or operation_state.get("encoding") != "compact_jcs" or operation_state.get("max_bytes") != 524288
            or operation_state.get("owning_spec") != "PROFILE-seallink-authority-v1"
            or operation_state.get("schema") != "schemas/curator-state-internal.schema.json#/$defs/SealLinkInvocationState"):
        errors.append("registry/object-types.json: invalid F7 persistence contract")
    if not {"seallink-*/1", "seallink-*/2"} <= external_interop_types.keys():
        errors.append("missing external interop namespace")
    if not {"curator-differential-pair/2", "seallink-artifact-id/1"} <= internal_domains:
        errors.append("missing interop or pair domain")
    tiers = registries.get("trust-tiers.json", {}).get("tiers", [])
    if [(t["rank"], t["id"]) for t in tiers] != [
            (1, "builtin-catalog"), (2, "signed-git-registry"),
            (3, "registry-service-v1"), (4, "seallink-artifact-v1")] or tiers[-1].get("module") != "seallink-artifact-v1":
        errors.append("trust tier identity or ranking drift")

    if "resource-kinds.json" in registries:
        valid_rc = set(registries["resource-kinds.json"].get("resume_classes", []))
        if valid_rc != {"reference", "capability", "system"}:
            errors.append(
                f"registry/resource-kinds.json: resume_classes must equal reference/capability/system (got {sorted(valid_rc)!r})"
            )
        for item in registries["resource-kinds.json"].get("kinds", []):
            rc = item.get("resume_class")
            if rc not in valid_rc:
                errors.append(
                    f"registry/resource-kinds.json: kind {item.get('id')!r} missing/invalid resume_class {rc!r}"
                )

    if "knobs.json" in registries:
        for k in registries["knobs.json"].get("knobs", []):
            if k["address"][0] == "timeouts":
                if not isinstance(k.get("min"), int) or k["min"] <= 0:
                    errors.append(
                        f"registry/knobs.json: duration knob {k['address']} MUST have min > 0 (zero never infinite)"
                    )
            if k.get("type") in ("string_set", "nullable_string_set"):
                if k.get("empty_list_meaning") not in ("admits_nothing", "denies_nothing", "no_restriction"):
                    errors.append(
                        f"registry/knobs.json: list knob {k['address']} MUST declare empty_list_meaning (M20)"
                    )
            if k["address"] == ["crypto", "min_suite"] and "crypto-algorithms.json" in registries:
                ca_order = registries["crypto-algorithms.json"].get("suite_tier_order")
                if k.get("values") != ca_order:
                    errors.append(
                        f"registry/knobs.json crypto.min_suite values {k.get('values')!r} != crypto-algorithms.json suite_tier_order {ca_order!r}"
                    )

    if "limits.json" in registries:
        lim_vals = registries["limits.json"].get("limits", {})
        lim_meta = registries["limits.json"].get("metadata", {})
        for lk, lv in lim_vals.items():
            if not isinstance(lv, int) or lv <= 0:
                errors.append(f"registry/limits.json: limit {lk!r} must be positive integer")
            meta_entry = lim_meta.get(lk)
            if not isinstance(meta_entry, dict) or not meta_entry.get("unit") or not meta_entry.get("scope"):
                errors.append(f"registry/limits.json: limit {lk!r} missing metadata unit/scope (X12)")
            elif meta_entry.get("refusal_code") not in refusal_codes:
                errors.append(
                    f"registry/limits.json: limit {lk!r} unregistered refusal_code {meta_entry.get('refusal_code')!r}"
                )
        for mk in lim_meta:
            if mk not in lim_vals:
                errors.append(f"registry/limits.json: orphan metadata key {mk!r}")

    _check_psl(cfg, errors)
    # 1b. Validate normative data/ baselines
    pc_path = ROOT / "data" / "protected-commands.json"
    if not pc_path.is_file():
        errors.append("data/protected-commands.json: missing normative protected-command baseline")
    else:
        try:
            pc_doc = load_json(pc_path)
            if pc_doc.get("protocol") != cfg["protocol"] or pc_doc.get("version") != version:
                errors.append("data/protected-commands.json: protocol/version mismatch with spec-config.json")
            cmds = pc_doc.get("commands", [])
            if not isinstance(cmds, list) or len(cmds) < 50:
                errors.append("data/protected-commands.json: commands[] must contain baseline protected commands")
            elif cmds != sorted(set(cmds)) or any(not isinstance(c, str) or not c.isascii() or not c for c in cmds):
                errors.append("data/protected-commands.json: commands[] must be sorted, unique, non-empty ASCII")
            win_sufs = pc_doc.get("windows_executable_suffixes", [])
            if not isinstance(win_sufs, list) or len(win_sufs) < 15 or not {".cpl", ".msi", ".scr"}.issubset(set(win_sufs)):
                errors.append("data/protected-commands.json: windows_executable_suffixes[] must declare all 15 canonical suffixes including .cpl/.msi/.scr")
        except Exception as exc:
            errors.append(f"data/protected-commands.json: invalid JSON: {exc}")

    u151_path = ROOT / "data" / "unicode-15.1-fold.json"
    if not u151_path.is_file():
        errors.append("data/unicode-15.1-fold.json: missing pinned Unicode 15.1.0 fold/assigned dataset")
    else:
        try:
            u151 = load_json(u151_path)
            if u151.get("unicode_version") != "15.1.0":
                errors.append("data/unicode-15.1-fold.json: unicode_version must be '15.1.0'")
            for req_k in (
                "assigned_ranges",
                "default_ignorable_ranges",
                "format_cf_ranges",
                "line_separator_ranges",
                "full_case_folding",
                "simple_uppercase",
                "ccc",
                "canonical_decomp",
                "canonical_comp",
                "idna_nfkc_changed_ranges",
                "combining_mark_ranges",
                "general_category_disallowed_ranges",
                "bidi_rtl_ranges",
                "bidi_ltr_ranges",
                "idna_valid_ranges",
                "idna_nv8_xv8_ranges",
                "idna_disallowed_ranges",
                "idna_mapped_ranges",
                "idna_ignored_ranges",
                "idna_deviation_ranges",
                "bidi_classes",
            ):
                if not u151.get(req_k):
                    errors.append(f"data/unicode-15.1-fold.json: missing/empty {req_k!r}")
            bc = u151.get("bidi_classes")
            if isinstance(bc, dict):
                req_bidi = ("R", "AL", "L", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM")
                missing_bidi = [cls for cls in req_bidi if not bc.get(cls)]
                if missing_bidi:
                    errors.append(
                        f"data/unicode-15.1-fold.json: bidi_classes missing/empty classes {missing_bidi!r}"
                    )
        except Exception as exc:
            errors.append(f"data/unicode-15.1-fold.json: invalid JSON: {exc}")

    asm_path = ROOT / "data" / "go-audited-vendor-asm.json"
    if not asm_path.is_file():
        errors.append("data/go-audited-vendor-asm.json: missing normative Go vendored assembly pin inventory")
    else:
        try:
            asm_doc = load_json(asm_path)
            check_wire_string_hygiene(asm_doc, "data/go-audited-vendor-asm.json", errors)
            if asm_doc.get("protocol") != cfg["protocol"] or asm_doc.get("version") != version:
                errors.append("data/go-audited-vendor-asm.json: protocol/version mismatch with spec-config.json")
            entries = asm_doc.get("entries", [])
            if not isinstance(entries, list) or not entries:
                errors.append("data/go-audited-vendor-asm.json: entries[] must be non-empty")
            dummy_hashes = {
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # sha256("")
                "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",  # sha256("foo")
                "fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9",  # sha256("bar")
                "0" * 64,
            }
            for idx, ent in enumerate(entries):
                h = ent.get("file_sha256", "")
                if not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h):
                    errors.append(f"data/go-audited-vendor-asm.json: entries[{idx}] invalid file_sha256 {h!r}")
                elif h in dummy_hashes:
                    errors.append(f"data/go-audited-vendor-asm.json: entries[{idx}] uses forbidden placeholder/dummy hash {h}")
                if not ent.get("module_path") or not ent.get("module_version") or not ent.get("rel_path"):
                    errors.append(f"data/go-audited-vendor-asm.json: entries[{idx}] missing module_path, module_version, or rel_path")
            packages = asm_doc.get("packages", [])
            if not isinstance(packages, list) or not packages:
                errors.append("data/go-audited-vendor-asm.json: packages[] whole-package tree pins must be non-empty")
            for idx, pkg in enumerate(packages):
                th = pkg.get("package_tree_sha256", "")
                if not isinstance(th, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", th):
                    errors.append(f"data/go-audited-vendor-asm.json: packages[{idx}] invalid package_tree_sha256 {th!r}")
                elif th.split(":", 1)[1] in dummy_hashes:
                    errors.append(f"data/go-audited-vendor-asm.json: packages[{idx}] uses forbidden dummy tree hash")
                if not pkg.get("module_path") or not pkg.get("module_version") or not pkg.get("package_rel_dir"):
                    errors.append(f"data/go-audited-vendor-asm.json: packages[{idx}] missing module_path/module_version/package_rel_dir")
        except Exception as exc:
            errors.append(f"data/go-audited-vendor-asm.json: invalid JSON: {exc}")

    # 2. Enforce conformance/floor.json
    floor_path = ROOT / "conformance" / "floor.json"
    floor_doc: dict[str, Any] | None = None
    if not floor_path.is_file():
        errors.append("conformance/floor.json: missing")
    else:
        try:
            floor_doc = load_json(floor_path)
        except Exception as exc:
            errors.append(f"conformance/floor.json: invalid JSON: {exc}")
            floor_doc = None
        if isinstance(floor_doc, dict):
            if floor_doc.get("version") != version:
                errors.append(
                    f"conformance/floor.json: version {floor_doc.get('version')!r} != {version!r}"
                )
            fl = floor_doc.get("floors", {})
            core_codes = sum(1 for c in refusal_codes.values() if c.get("module") == "core")
            checks = [
                ("min_registries", len(registries)),
                ("min_crypto_pqc_algorithms", pqc_sig_count),
                ("min_provider_roles", len(provider_roles)),
                ("min_core_refusal_codes", core_codes),
            ]
            for fk, actual in checks:
                req = fl.get(fk, 0)
                if actual < req:
                    errors.append(f"conformance/floor.json: {fk}={actual} below floor {req}")
        elif floor_doc is not None:
            errors.append("conformance/floor.json: root must be a JSON object")

    # 3. Forbid stacked amendment files in spec/ and profiles/
    for folder in (ROOT / "spec", ROOT / "profiles"):
        if folder.is_dir():
            for pat in FORBIDDEN_AMENDMENT_GLOBS:
                for bad in folder.glob(pat):
                    errors.append(
                        f"{bad.relative_to(ROOT).as_posix()}: forbidden amendment file (violates One Fact, One Home)"
                    )

    # 4. Validate closed Draft 2020-12 JSON Schemas (RE2-safe + ASCII keys)
    schemas_dir = ROOT / "schemas"
    schema_files = sorted(schemas_dir.glob("*.schema.json")) if schemas_dir.is_dir() else []
    try:
        import jsonschema  # type: ignore

        has_jsonschema = True
    except ImportError:
        has_jsonschema = False
        if allow_no_jsonschema and not check_graph and not emit_graph:
            warnings.append(
                "jsonschema not installed; --allow-no-jsonschema enabled: skipping Draft 2020-12 meta-schema and Gate 3 vector schema parity checks"
            )
        else:
            # There is no meaningful graph to compare without schema coverage.
            print("ERROR: jsonschema is required for Draft 2020-12 schema and Gate 3 vector validation "
                  "(DEC-24 fail-closed; install jsonschema or pass --allow-no-jsonschema for non-release local lint)",
                  file=sys.stderr)
            return 1

    schema_docs: dict[str, dict[str, Any]] = {}
    for sp in schema_files:
        rel = sp.relative_to(ROOT).as_posix()
        try:
            sdoc = load_json(sp)
        except Exception as exc:
            errors.append(f"{rel}: invalid JSON: {exc}")
            continue
        schema_docs[rel] = sdoc
        if sdoc.get("$schema") != schema_draft:
            errors.append(f"{rel}: $schema must equal {schema_draft!r}")
        expected_id = f"{base_url}/schemas/{sp.name}"
        if sdoc.get("$id") != expected_id:
            errors.append(f"{rel}: $id {sdoc.get('$id')!r} != {expected_id!r}")
        check_schema_rules(sdoc, rel, errors)
        if has_jsonschema:
            try:
                jsonschema.Draft202012Validator.check_schema(sdoc)
            except Exception as exc:
                errors.append(f"{rel}: Draft 2020-12 meta-schema error: {exc}")

    _check_definition_reachability(schema_docs, object_types, provider_roles, errors)
    _check_prose_launch_descriptors(schema_docs, jsonschema if has_jsonschema else None, errors)
    if isinstance(floor_doc, dict):
        minimum = floor_doc.get("floors", {}).get("min_schemas")
        if type(minimum) is not int or minimum < 1 or len(schema_files) < minimum:
            errors.append(f"invalid or unmet schema count floor {minimum!r}")
    # Verify 100% of object-types.json schema files & fragment targets exist
    for tid, tmeta in object_types.items():
        sref = tmeta.get("schema", "")
        spath, frag = sref.split("#", 1) if "#" in sref else (sref, "")
        if spath not in schema_docs:
            errors.append(
                f"registry/object-types.json: type {tid!r} references missing schema file {spath!r}"
            )
        elif frag.startswith("/$defs/"):
            def_name = frag[len("/$defs/"):]
            if def_name not in schema_docs[spath].get("$defs", {}):
                errors.append(
                    f"registry/object-types.json: type {tid!r} references missing $defs/{def_name} in {spath}"
                )

    # 4b. Cross-layer SSOT parity checks (knobs <-> SystemKnobs, credential-channels <-> schemas, scopes <-> Scope)
    if "knobs.json" in registries and "schemas/curator-config-system.schema.json" in schema_docs:
        sys_knobs = schema_docs["schemas/curator-config-system.schema.json"].get("$defs", {}).get("SystemKnobs", {}).get("properties", {})
        reg_addrs: dict[tuple[str, str], dict[str, Any]] = {}
        for k in registries["knobs.json"].get("knobs", []):
            ns, key = k["address"][0], k["address"][1]
            reg_addrs[(ns, key)] = k
            ns_schema = sys_knobs.get(ns, {}).get("properties", {})
            if key not in ns_schema:
                errors.append(f"SSOT drift: knob {ns}.{key} in registry/knobs.json missing from SystemKnobs schema")
            elif k.get("type") == "enum":
                s_enum = ns_schema[key].get("enum")
                if s_enum != k.get("values"):
                    errors.append(f"SSOT drift: knob {ns}.{key} enum {s_enum!r} != knobs.json {k.get('values')!r}")
            elif k.get("type") == "integer":
                # W4.2 Gate 1 (S-10): exact integer min/max parity between knobs.json and SystemKnobs schema
                s_min = ns_schema[key].get("minimum")
                s_max = ns_schema[key].get("maximum")
                if "min" in k and s_min != k["min"]:
                    errors.append(f"SSOT drift (S-10): knob {ns}.{key} SystemKnobs minimum={s_min!r} != knobs.json min={k['min']!r}")
                if "max" in k and s_max != k["max"]:
                    errors.append(f"SSOT drift (S-10): knob {ns}.{key} SystemKnobs maximum={s_max!r} != knobs.json max={k['max']!r}")
        for ns, ns_obj in sys_knobs.items():
            for key in ns_obj.get("properties", {}):
                if (ns, key) not in reg_addrs:
                    errors.append(f"SSOT drift: SystemKnobs.{ns}.{key} missing from registry/knobs.json")
        # S-10: verify CryptoPolicyParam.clock_skew_seconds matches trust.clock_skew_seconds bounds
        if "schemas/curator-provider-ops.schema.json" in schema_docs and ("trust", "clock_skew_seconds") in reg_addrs:
            cs_knob = reg_addrs[("trust", "clock_skew_seconds")]
            cp_cs = (
                schema_docs["schemas/curator-provider-ops.schema.json"]
                .get("$defs", {})
                .get("CryptoPolicyParam", {})
                .get("properties", {})
                .get("clock_skew_seconds", {})
            )
            if cp_cs.get("minimum") != cs_knob.get("min") or cp_cs.get("maximum") != cs_knob.get("max"):
                errors.append(
                    f"SSOT drift (S-10): CryptoPolicyParam.clock_skew_seconds [{cp_cs.get('minimum')}, {cp_cs.get('maximum')}] != knobs.json [{cs_knob.get('min')}, {cs_knob.get('max')}]"
                )

    # W4.2 Gate 1: Shared $defs parity (GitBranchName, operation_id, passthrough_args) & SPEC-01 signed/authored type lists
    if "schemas/curator-common.schema.json" in schema_docs:
        common_defs = schema_docs["schemas/curator-common.schema.json"].get("$defs", {})
        if "GitBranchName" not in common_defs:
            errors.append("SSOT drift: schemas/curator-common.schema.json missing shared $defs/GitBranchName")
        expected_gbn_ref = "curator-common.schema.json#/$defs/GitBranchName"
        gbn_sites = (
            ("schemas/curator-journal.schema.json", ("$defs", "WorktreeJournalMeta", "properties", "branch_name")),
            ("schemas/curator-launch-spec.schema.json", ("properties", "worktree", "properties", "branch")),
            ("schemas/curator-session.schema.json", ("$defs", "SessionRecord", "properties", "worktree_branch")),
            ("schemas/curator-session.schema.json", ("$defs", "RunRequest", "properties", "worktree_branch")),
        )
        for sfile, path_keys in gbn_sites:
            node = schema_docs.get(sfile, {})
            for pk in path_keys:
                node = node.get(pk, {}) if isinstance(node, dict) else {}
            if node.get("$ref") != expected_gbn_ref:
                errors.append(f"SSOT drift: {sfile} {'.'.join(path_keys)} must $ref {expected_gbn_ref!r} (got {node.get('$ref')!r})")

        # Gate 1 (D8-S01): Shared GitTagName $ref parity across all 8 schema tag sites
        if "GitTagName" not in common_defs:
            errors.append("SSOT drift (D8-S01): schemas/curator-common.schema.json missing shared $defs/GitTagName")
        expected_gtn_ref = "curator-common.schema.json#/$defs/GitTagName"
        gtn_sites = (
            ("schemas/curator-context-manifest.schema.json", ("$defs", "ContextDep", "properties", "tag")),
            ("schemas/curator-lock.schema.json", ("$defs", "RequestedConstraint", "properties", "tag")),
            ("schemas/curator-lock.schema.json", ("$defs", "LockEntry", "properties", "requested", "properties", "tag")),
            ("schemas/curator-lock.schema.json", ("$defs", "LockEntry", "properties", "source_pin", "properties", "tag")),
            ("schemas/curator-skill.schema.json", ("$defs", "SkillDep", "properties", "tag")),
            ("schemas/curator-skill.schema.json", ("$defs", "BuildDep", "properties", "tag")),
            ("schemas/curator-skillfile.schema.json", ("$defs", "SkillSelection", "properties", "tag")),
            ("schemas/curator-skillfile.schema.json", ("$defs", "ContextSelection", "properties", "tag")),
        )
        for sfile, path_keys in gtn_sites:
            node = schema_docs.get(sfile, {})
            for pk in path_keys:
                node = node.get(pk, {}) if isinstance(node, dict) else {}
            if node.get("$ref") != expected_gtn_ref:
                errors.append(
                    f"SSOT drift (D8-S01): {sfile} {'.'.join(path_keys)} must $ref {expected_gtn_ref!r} (got {node.get('$ref')!r})"
                )

    # Gate 1 (D8-B07, B-T07e): Strict DEC-20 curator-rc1-evidence language-neutrality check (no hardcoded implementation keys)
    if "schemas/curator-rc1-evidence.schema.json" in schema_docs:
        rc1_sc = schema_docs["schemas/curator-rc1-evidence.schema.json"]
        rc1_impls = rc1_sc.get("properties", {}).get("implementations", {})
        impl_props = set(rc1_impls.get("properties", {}).keys()) if isinstance(rc1_impls.get("properties"), dict) else set()
        impl_reqs = set(rc1_impls.get("required", [])) if isinstance(rc1_impls.get("required"), list) else set()
        if impl_props or impl_reqs:
            errors.append(
                f"SSOT drift (D8-B07, B-T07e, DEC-20): schemas/curator-rc1-evidence.schema.json#properties.implementations "
                f"MUST NOT hardcode properties or required keys (found properties={sorted(impl_props)!r}, required={sorted(impl_reqs)!r})"
            )
        if rc1_impls.get("minProperties", 0) < 2:
            errors.append(
                f"SSOT drift (D8-B07, DEC-20): curator-rc1-evidence implementations.minProperties must be >= 2 (got {rc1_impls.get('minProperties')!r})"
            )
        if (rc1_impls.get("propertyNames") or {}).get("$ref") != "curator-common.schema.json#/$defs/SafeName":
            errors.append(
                "SSOT drift (D8-B07, DEC-20): curator-rc1-evidence implementations.propertyNames must $ref curator-common.schema.json#/$defs/SafeName"
            )
        if (rc1_impls.get("additionalProperties") or {}).get("$ref") != "#/$defs/ImplementationEvidence":
            errors.append(
                "SSOT drift (D8-B07, DEC-20): curator-rc1-evidence implementations.additionalProperties must $ref #/$defs/ImplementationEvidence"
            )
        ps_schema = (
            rc1_sc.get("$defs", {})
            .get("ImplementationEvidence", {})
            .get("properties", {})
            .get("platform_skips", {})
        )
        if ps_schema.get("uniqueItems") is not True:
            errors.append(
                "SSOT drift (D8-B07, DEC-20): curator-rc1-evidence ImplementationEvidence.platform_skips must set uniqueItems: true"
            )

    # Verify CLI operation_id (minLength 16..128) and wire hex operation_id (32..64 hex) parity across schemas
    cli_op_sites = (
        ("schemas/curator-session.schema.json", ("$defs", "RunRequest", "properties", "operation_id")),
        ("schemas/curator-session.schema.json", ("$defs", "RunOperationRecord", "properties", "operation_id")),
        ("schemas/curator-cli-envelope.schema.json", ("$defs", "CliDataExecOrRun", "properties", "operation_id")),
    )
    for sfile, path_keys in cli_op_sites:
        node = schema_docs.get(sfile, {})
        for pk in path_keys:
            node = node.get(pk, {}) if isinstance(node, dict) else {}
        if node.get("pattern") != "^[A-Za-z0-9._-]{16,128}$" or node.get("minLength") != 16:
            errors.append(f"SSOT drift: {sfile} {'.'.join(path_keys)} must enforce CLI operation_id minLength=16 pattern='^[A-Za-z0-9._-]{{16,128}}$'")

    hex_op_sites = (
        ("schemas/curator-provider-envelope.schema.json", ("properties", "operation_id")),
        ("schemas/curator-session-import.schema.json", ("$defs", "ImportReceipt", "properties", "operation_id")),
        ("schemas/curator-session.schema.json", ("$defs", "SessionOperation", "properties", "operation_id")),
        ("schemas/curator-cli-envelope.schema.json", ("$defs", "CliDataSessionStatus", "properties", "operation_id")),
        ("schemas/curator-cli-envelope.schema.json", ("$defs", "CliDataSessionDeliver", "properties", "operation_id")),
        ("schemas/curator-cli-envelope.schema.json", ("$defs", "CliDataSessionConvert", "properties", "operation_id")),
    )
    for sfile, path_keys in hex_op_sites:
        node = schema_docs.get(sfile, {})
        for pk in path_keys:
            node = node.get(pk, {}) if isinstance(node, dict) else {}
        if node.get("pattern") != "^[0-9a-f]{32,64}$":
            errors.append(f"SSOT drift: {sfile} {'.'.join(path_keys)} must enforce hex operation_id pattern='^[0-9a-f]{{32,64}}$'")

    # Verify passthrough_args / passthrough_argv maxItems=512 & items.maxLength=4096 parity (W-08)
    pa_sites = (
        ("schemas/curator-provider-ops.schema.json", ("$defs", "RuntimeProviderPlanLaunchRequest", "properties", "passthrough_args")),
        ("schemas/curator-session.schema.json", ("$defs", "RunRequest", "properties", "passthrough_argv")),
    )
    for sfile, path_keys in pa_sites:
        node = schema_docs.get(sfile, {})
        for pk in path_keys:
            node = node.get(pk, {}) if isinstance(node, dict) else {}
        if node.get("maxItems") != 512 or (node.get("items") or {}).get("maxLength") != 4096:
            errors.append(f"SSOT drift (W-08): {sfile} {'.'.join(path_keys)} must have maxItems=512 and items.maxLength=4096")

    # Verify SPEC-01 §3.2 signed & authored object-type lists AND §3.4.3 internal domain table parity (D8-S03)
    spec01_path = ROOT / "spec" / "SPEC-01-wire-and-crypto.md"
    if spec01_path.is_file() and object_types:
        s01_text = spec01_path.read_text(encoding="utf-8")
        s01_lines = s01_text.splitlines()
        signed_line = next((ln for ln in s01_lines if "Signed Zero-`null` Rule" in ln), "")
        authored_line = next((ln for ln in s01_lines if "**`authored`**" in ln), "")
        for tid, tmeta in sorted(object_types.items()):
            if tmeta.get("signed") is True and tid.startswith("curator-") and f"`{tid}`" not in signed_line:
                errors.append(f"SSOT drift: SPEC-01 §3.2 signed object list missing `{tid}`")
            if tmeta.get("encoding") == "authored" and f"`{tid}`" not in authored_line:
                errors.append(f"SSOT drift: SPEC-01 §3.2 authored object list missing `{tid}`")
        # Gate 1 (D8-S03): Every curator-* reserved_internal_domain MUST appear in SPEC-01 §3.4.3 table
        s343_start = s01_text.find("3. **Canonical Digest & Signing Preimage Table:**")
        s343_end = s01_text.find("#### Shared-State Field Digest", s343_start if s343_start >= 0 else 0)
        if s343_start < 0 or s343_end < 0:
            errors.append("SSOT drift (D8-S03): SPEC-01 §3.4.3 Canonical Digest & Signing Preimage Table markers missing")
        else:
            s343_block = s01_text[s343_start:s343_end]
            reg_svc_path = ROOT / "profiles" / "PROFILE-registry-service-v1.md"
            reg_svc_text = reg_svc_path.read_text(encoding="utf-8") if reg_svc_path.is_file() else ""
            for dom in sorted(internal_domains):
                if dom.startswith("curator-"):
                    if f"`{dom}`" not in s343_block:
                        errors.append(
                            f"SSOT drift (D8-S03): registry/object-types.json reserved_internal_domain `{dom}` missing from SPEC-01 §3.4.3 table"
                        )
                elif dom.startswith("seallink-"):
                    if f"`{dom}`" not in s01_text and f"`{dom}`" not in reg_svc_text:
                        errors.append(
                            f"SSOT drift (D8-S03): registry/object-types.json reserved_internal_domain `{dom}` missing from SPEC-01 / PROFILE-registry-service-v1"
                        )

    if "credential-channels.json" in registries:
        ch_rows = registries["credential-channels.json"].get("channels", [])
        home_channels = [c["id"] for c in ch_rows if c.get("scope", "home_domain") == "home_domain"]
        exec_env_channels = [c["id"] for c in ch_rows if c.get("scope") == "exec_env_binding"]
        if "schemas/curator-launch-spec.schema.json" in schema_docs:
            ls_props = schema_docs["schemas/curator-launch-spec.schema.json"].get("properties", {})
            ls_ch = ls_props.get("credential_ref", {}).get("properties", {}).get("channel", {}).get("enum")
            if set(ls_ch or []) != set(home_channels):
                errors.append(f"SSOT drift: LaunchSpec.credential_ref.channel {ls_ch!r} != credential-channels.json home_domain {home_channels!r}")
            ls_esb = ls_props.get("env_secret_bindings", {}).get("items", {}).get("properties", {}).get("channel", {}).get("enum")
            if set(ls_esb or []) != set(exec_env_channels):
                errors.append(f"SSOT drift: LaunchSpec.env_secret_bindings[].channel {ls_esb!r} != credential-channels.json exec_env_binding {exec_env_channels!r}")
            cap_channels = {c["id"] for c in ch_rows if c.get("scope") == "gateway_proxy_auth"}
            proxy_channels = set(exec_env_channels) | cap_channels
            actual = ls_props.get("gateway_proxy_auth_binding", {}).get("properties", {}).get("channel", {}).get("enum", [])
            if set(actual) != proxy_channels or "gateway_runtime_cap2" not in cap_channels:
                errors.append("SSOT drift: gateway_proxy_auth_binding.channel vs credential-channels.json")
            ph_channels = {c["id"] for c in ch_rows if c.get("scope") == "gateway_placeholder"}
            ph_const = ls_props.get("gateway_placeholder_bindings", {}).get("items", {}).get("properties", {}).get("channel", {}).get("const")
            if ph_channels != {"gateway_placeholder"} or ph_const != "gateway_placeholder":
                errors.append("SSOT drift: gateway_placeholder_bindings[].channel vs credential-channels.json")
            ops = schema_docs.get("schemas/curator-provider-ops.schema.json", {}).get("$defs", {})
            desc = ops.get("NetworkGatewayAcquireResponse", {}).get("properties", {}).get("secret_channel_descriptors", {})
            desc_items = desc.get("items", {})
            if isinstance(desc_items, dict) and isinstance(desc_items.get("$ref"), str) and desc_items["$ref"].startswith("#/$defs/"):
                desc_items = ops.get(desc_items["$ref"][len("#/$defs/"):], {})
            channels = desc_items.get("properties", {}).get("channel", {}).get("enum", [])
            if set(channels) != proxy_channels | (set(home_channels) & {"inherited_fd", "file_0600"}):
                errors.append("SSOT drift: NetworkGatewayAcquireResponse.channel vs credential-channels.json")
        if "schemas/curator-home-marker.schema.json" in schema_docs:
            hm_props = schema_docs["schemas/curator-home-marker.schema.json"].get("properties", {})
            hm_dom = hm_props.get("credential_binding", {}).get("properties", {}).get("domain", {}).get("enum")
            if set(hm_dom or []) != set(home_channels):
                errors.append(f"SSOT drift: HomeMarker.credential_binding.domain {hm_dom!r} != credential-channels.json home_domain {home_channels!r}")
            hm_po = hm_props.get("provisioning_origin", {}).get("properties", {}).get("credential_domain", {}).get("enum")
            if set(hm_po or []) != set(home_channels):
                errors.append(f"SSOT drift: HomeMarker.provisioning_origin.credential_domain {hm_po!r} != credential-channels.json home_domain {home_channels!r}")

    if "scopes.json" in registries and "schemas/curator-common.schema.json" in schema_docs:
        reg_scopes = [s["id"] for s in registries["scopes.json"].get("scopes", [])]
        sc_enum = schema_docs["schemas/curator-common.schema.json"].get("$defs", {}).get("Scope", {}).get("enum")
        if sc_enum != reg_scopes:
            errors.append(f"SSOT drift: Scope schema enum {sc_enum!r} != scopes.json {reg_scopes!r}")
        # Verify per-root project ownership path consistency across scopes.json <-> differential_gate.py (W3.2)
        expected_proj_own = "<manager-home>/projects/<project_id>/roots/<root_hash32>/ownership.json"
        layout = registries["scopes.json"].get("canonical_layout", {})
        if layout.get("project_ownership") != expected_proj_own:
            errors.append(
                f"SSOT drift: scopes.json canonical_layout.project_ownership={layout.get('project_ownership')!r} != {expected_proj_own!r}"
            )
        proj_scope = next((s for s in registries["scopes.json"].get("scopes", []) if s.get("id") == "project"), None)
        if not proj_scope or proj_scope.get("ownership_file") != expected_proj_own:
            errors.append(
                f"SSOT drift: scopes.json project scope ownership_file={proj_scope.get('ownership_file') if proj_scope else None!r} != {expected_proj_own!r}"
            )
        # Verify conformance/differential-scenarios.json normative_state_surface & verb_data_schema_refs parity (W3.3 / W4.2)
        ds_path = ROOT / "conformance" / "differential-scenarios.json"
        if not ds_path.is_file():
            errors.append("conformance/differential-scenarios.json: missing normative differential scenarios & field mask")
        else:
            ds_doc = load_json(ds_path)
            if ds_doc.get("version") != version:
                errors.append(f"conformance/differential-scenarios.json: version {ds_doc.get('version')!r} != {version!r}")
            surface = set(ds_doc.get("normative_state_surface", []))
            for k in ("home_marker", "trust_state", "generation_manifest", "consumed_launches", "profile_lock", "project_lock", "project_ownership", "claims_index"):
                v = layout.get(k)
                if isinstance(v, str) and v.removeprefix("<manager-home>/").removeprefix("<project-root>/") not in surface:
                    errors.append(f"SSOT drift: scopes.json canonical_layout.{k}={v!r} missing from conformance/differential-scenarios.json#normative_state_surface")
            cli_defs = schema_docs.get("schemas/curator-cli-envelope.schema.json", {}).get("$defs", {})
            vrefs = ds_doc.get("verb_data_schema_refs", {})
            if not isinstance(vrefs, dict) or {p.split("/")[-1] for p in vrefs.values() if isinstance(p, str)} != {
                key for key in cli_defs if key.startswith("CliData")
            }:
                errors.append("conformance/differential-scenarios.json: verb_data_schema_refs must cover all closed CliData schemas")
            else:
                for vname, sref in vrefs.items():
                    if not isinstance(sref, str) or not sref.startswith("schemas/curator-cli-envelope.schema.json#/$defs/"):
                        errors.append(f"conformance/differential-scenarios.json: verb_data_schema_refs[{vname!r}] must point to schemas/curator-cli-envelope.schema.json#/$defs/*")
                    else:
                        dname = sref.split("#/$defs/", 1)[1]
                        if dname not in cli_defs:
                            errors.append(f"conformance/differential-scenarios.json: verb_data_schema_refs[{vname!r}] missing $defs/{dname} in curator-cli-envelope.schema.json")
            from differential_matrix import catalog_variants
            try:
                module_ids = {m["id"] for m in load_json(ROOT / "registry/modules.json")["modules"] if m["kind"] == "optional"}
                catalog_variants(ds_doc, module_ids)
            except (KeyError, TypeError, ValueError, IndexError) as exc:
                errors.append(f"differential-scenarios.json: invalid variant catalog ({exc})")
                ds_doc["scenarios"] = []
            forbidden_core_store_ops = ("generation_publish", "home_lease")
            for scen in ds_doc["scenarios"]:
                sid = scen["id"]
                cls_a = scen["variants"][0]["side_a"]["class"]
                cls_b = scen["variants"][0]["side_b"]["class"]
                fix = scen.get("fixture") if isinstance(scen.get("fixture"), dict) else {}
                kind_s = scen.get("kind")

                def _text_chunks(val: Any) -> str:
                    if isinstance(val, str):
                        return val
                    if isinstance(val, list):
                        return " ".join(_text_chunks(x) for x in val)
                    if isinstance(val, dict):
                        return " ".join(_text_chunks(v) for v in val.values())
                    return ""

                if cls_a == "core-store":
                    a_chunks = [fix.get("step_a"), fix.get("impl_a_actions")]
                    if kind_s == "differential":
                        a_chunks.extend([fix.get("commands"), fix.get("actions")])
                    a_txt = _text_chunks(a_chunks)
                    for forb in forbidden_core_store_ops:
                        if forb in a_txt:
                            errors.append(f"conformance/differential-scenarios.json: {sid} impl_a_class='core-store' forbids {forb!r} (DEC-06)")
                if cls_b == "core-store":
                    b_chunks = [fix.get("step_b"), fix.get("impl_b_actions")]
                    if kind_s == "differential":
                        b_chunks.extend([fix.get("commands"), fix.get("actions")])
                    b_txt = _text_chunks(b_chunks)
                    for forb in forbidden_core_store_ops:
                        if forb in b_txt:
                            errors.append(f"conformance/differential-scenarios.json: {sid} impl_b_class='core-store' forbids {forb!r} (DEC-06)")
                for variant in scen["variants"]:
                    for ek, ev in variant["expect"].items():
                        if "refusal_code" in ek and ev is not None and ev not in refusal_codes:
                            errors.append(f"differential-scenarios.json: {sid} expect.{ek} references unregistered refusal_code {ev!r}")
                # W4.2 Gate 5 (T-8): validate CLI verbs, --operation-id grammar, and --test-crash-at tokens in scenario fixtures
                cli_verbs_set = set(
                    schema_docs.get("schemas/curator-cli-envelope.schema.json", {})
                    .get("properties", {})
                    .get("verb", {})
                    .get("enum", [])
                )
                cmd_strings: list[str] = []
                for fk in ("commands", "step_a", "step_b"):
                    fv = fix.get(fk)
                    if isinstance(fv, str):
                        cmd_strings.append(fv)
                    elif isinstance(fv, list):
                        cmd_strings.extend(x for x in fv if isinstance(x, str))
                for raw_cmd in cmd_strings:
                    for sub_cmd in raw_cmd.split("&&"):
                        toks = sub_cmd.strip().split()
                        if not toks:
                            continue
                        if cli_verbs_set:
                            two_tok = " ".join(toks[:2]) if len(toks) >= 2 else ""
                            if two_tok not in cli_verbs_set and toks[0] not in cli_verbs_set:
                                errors.append(
                                    f"conformance/differential-scenarios.json: {sid} CLI command {sub_cmd.strip()!r} does not start with a registered SPEC-07 verb"
                                )
                        for ti, tok in enumerate(toks):
                            if tok == "--operation-id" and ti + 1 < len(toks):
                                op_tok = toks[ti + 1]
                                if not re.fullmatch(r"[A-Za-z0-9._-]{16,128}", op_tok):
                                    errors.append(
                                        f"conformance/differential-scenarios.json: {sid} --operation-id {op_tok!r} violates [A-Za-z0-9._-]{{16,128}}"
                                    )
                            if tok == "--test-crash-at" and ti + 1 < len(toks):
                                cp_tok = toks[ti + 1]
                                if not re.fullmatch(r"(CP-(?:[1-9]|10)(?::[0-9]+)?|worktree_create:(?:pre_rekey|post_rekey))", cp_tok):
                                    errors.append(
                                        f"conformance/differential-scenarios.json: {sid} --test-crash-at {cp_tok!r} is not a valid SPEC-07 crash point"
                                    )
                for cp_item in fix.get("crash_points", []) if isinstance(fix.get("crash_points"), list) else []:
                    if not isinstance(cp_item, str) or not re.fullmatch(r"(CP-(?:[1-9]|10)(?::[0-9]+)?|worktree_create:(?:pre_rekey|post_rekey))", cp_item):
                        errors.append(
                            f"conformance/differential-scenarios.json: {sid} crash_points entry {cp_item!r} is not a valid SPEC-07 crash point"
                        )

    # W4.2 Gate 1: schemas/README.md exact count & complete object-type coverage
    schemas_readme_path = ROOT / "schemas" / "README.md"
    if not schemas_readme_path.is_file():
        errors.append("schemas/README.md: missing")
    else:
        srm_text = schemas_readme_path.read_text(encoding="utf-8")
        m_types = re.search(r"\((\d+)/(\d+)\s+types\)", srm_text)
        if not m_types:
            errors.append("schemas/README.md: missing '(N/N types)' object-type count declaration")
        else:
            n_cov, n_tot = int(m_types.group(1)), int(m_types.group(2))
            if n_cov != len(object_types) or n_tot != len(object_types):
                errors.append(
                    f"schemas/README.md: declared ({n_cov}/{n_tot} types) != registry/object-types.json count ({len(object_types)}/{len(object_types)})"
                )
        m_schemas = re.search(r"All\s+(\d+)\s+schemas\b", srm_text)
        if not m_schemas:
            errors.append("schemas/README.md: missing 'All N schemas' schema count declaration")
        elif int(m_schemas.group(1)) != len(schema_files):
            errors.append(
                f"schemas/README.md: declared All {m_schemas.group(1)} schemas != actual {len(schema_files)} schema files"
            )
        for tid in sorted(object_types.keys()):
            if f"`{tid}`" not in srm_text:
                errors.append(f"schemas/README.md: missing registered object type `{tid}`")

    # Verify 55/55 provider-roles.json operations <-> schemas/curator-provider-ops.schema.json & module IDs <-> modules.json parity
    if "provider-roles.json" in registries and "schemas/curator-provider-ops.schema.json" in schema_docs:
        ops_defs = schema_docs["schemas/curator-provider-ops.schema.json"].get("$defs", {})
        for r in registries["provider-roles.json"].get("roles", []):
            rid = r["id"]
            rmod = r.get("module")
            if rmod not in modules:
                errors.append(f"SSOT drift: provider-roles.json role {rid!r} references unregistered module {rmod!r}")
            op_map = r.get("operation_schemas")
            if not isinstance(op_map, dict):
                errors.append(f"SSOT drift: provider-roles.json role {rid!r} missing operation_schemas map")
                continue
            declared_ops = set(r.get("operations", []))
            mapped_ops = set(op_map.keys())
            if declared_ops != mapped_ops:
                errors.append(f"SSOT drift: provider-roles.json role {rid!r} operations {sorted(declared_ops)!r} != operation_schemas {sorted(mapped_ops)!r}")
            for op_name, binding in op_map.items():
                for side in ("request", "response"):
                    ref = binding.get(side, "") if isinstance(binding, dict) else ""
                    def_name = ref[len("#/$defs/"):] if isinstance(ref, str) and ref.startswith("#/$defs/") else ref
                    if not isinstance(def_name, str) or not def_name or def_name not in ops_defs:
                        errors.append(f"SSOT drift: provider-roles.json {rid}.{op_name}.{side} invalid $defs ref {ref!r}")

    if "schemas/curator-common.schema.json" in schema_docs:
        ta_roles = (
            schema_docs["schemas/curator-common.schema.json"]
            .get("$defs", {})
            .get("TrustAnchor", {})
            .get("properties", {})
            .get("roles", {})
            .get("items", {})
            .get("enum")
        )
        expected_roles = [
            "release_issuer",
            "notary",
            "registry_witness",
            "revocation_authority",
            "qualification_signer",
            "bundle_signer",
            "git_maintainer",
            "git_commit_signer",
        ]
        if ta_roles != expected_roles:
            errors.append(f"SSOT drift: TrustAnchor.roles enum {ta_roles!r} != canonical {expected_roles!r}")

    # Verify SECURITY.md lists all Core mti_pq signature algorithms
    sec_md = ROOT / "SECURITY.md"
    if sec_md.is_file() and crypto_algs:
        sec_text = sec_md.read_text(encoding="utf-8")
        for aid, ameta in crypto_algs.items():
            if ameta.get("family") == "signature" and ameta.get("status") == "mti_v2":
                if f"`{aid}`" not in sec_text:
                    errors.append(f"SECURITY.md: missing Core MTI signature algorithm `{aid}`")

    # 5. Scan normative Markdown docs for Rule IDs & unregistered object types
    open_q_text = (
        (ROOT / "OPEN-QUESTIONS.md").read_text(encoding="utf-8")
        if (ROOT / "OPEN-QUESTIONS.md").is_file()
        else ""
    )
    rules: dict[str, dict[str, str]] = {}

    normative_mds: list[Path] = []
    if (ROOT / "spec").is_dir():
        normative_mds.extend(sorted((ROOT / "spec").glob("SPEC-*.md")))
        normative_mds.extend(sorted((ROOT / "spec").glob("PORTABILITY-*.md")))
    if (ROOT / "profiles").is_dir():
        normative_mds.extend(sorted((ROOT / "profiles").glob("PROFILE-*.md")))

    refusal_reason_map: dict[str, set[str]] = {
        code: set(meta.get("reasons", [])) for code, meta in refusal_codes.items()
    }
    all_registered_reasons: set[str] = set().union(*refusal_reason_map.values()) if refusal_reason_map else set()
    code_alt = "|".join(sorted(refusal_reason_map.keys(), key=len, reverse=True))
    reason_eq_re = re.compile(r'reason\s*[:=]\s*"([a-z0-9_]+)"')
    code_direct_reason_re = (
        re.compile(rf'`?({code_alt})`?\*?\*?\s*\(\s*`?reason\s*[:=]\s*"([a-z0-9_]+)"`?')
        if code_alt
        else None
    )
    code_comma_reason_re = (
        re.compile(rf'`?({code_alt})`?\*?\*?\s*,\s*`?reason\s*[:=]\s*"([a-z0-9_]+)"`?')
        if code_alt
        else None
    )
    code_parens_toks_re = (
        re.compile(rf'`?({code_alt})`?\*?\*?\s*\((`[a-z][a-z0-9_]+`(?:\s*[/,]\s*`[a-z][a-z0-9_]+`)*)\)')
        if code_alt
        else None
    )

    release_rules: dict[str, dict[str, str]] = {}
    for md in normative_mds:
        rel = md.relative_to(ROOT).as_posix()
        text = md.read_text(encoding="utf-8")
        for m in RULE_DECL_RE.finditer(text):
            rid, state = m.group(1).upper(), m.group(2).lower()
            if rid in rules:
                errors.append(
                    f"{rel}: duplicate Rule ID {rid} (already defined in {rules[rid]['doc']})"
                )
                if state != "decided":
                    release_rules[rid]["state"] = state
                    release_rules[rid]["duplicate_conflict"] = "true"
                    if rel.startswith("spec/SPEC-"):
                        release_rules[rid]["doc"] = rel
            else:
                rules[rid] = {"doc": rel, "state": state}
                release_rules[rid] = {"doc": rel, "state": state}
            if state != "decided" and rid not in open_q_text:
                errors.append(f"{rel}: non-decided rule {rid} ({state}) is missing from OPEN-QUESTIONS.md")
        for m in OBJ_TYPE_RE.finditer(text):
            ot = m.group(1)
            if ot not in object_types and ot not in internal_domains and ot not in external_interop_types:
                errors.append(f"{rel}: references unregistered object type/domain {ot!r}")
        if "`core-manager`" in text:
            errors.append(f"{rel}: obsolete `core-manager` profile name (use `core-store` / `core-launch`)")
        for stale_tok in STALE_TOKENS:
            if stale_tok in text:
                errors.append(f"{rel}: contains stale/removed reference {stale_tok!r}")
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in reason_eq_re.finditer(line):
                rtok = m.group(1)
                if rtok not in all_registered_reasons:
                    errors.append(f"{rel}:{lineno}: cites unregistered refusal reason {rtok!r}")
            if code_direct_reason_re is not None:
                for m in code_direct_reason_re.finditer(line):
                    c, rtok = m.group(1), m.group(2)
                    if rtok not in refusal_reason_map[c]:
                        errors.append(f"{rel}:{lineno}: refusal code {c} does not register reason {rtok!r}")
            if code_comma_reason_re is not None:
                for m in code_comma_reason_re.finditer(line):
                    c, rtok = m.group(1), m.group(2)
                    if rtok not in refusal_reason_map[c]:
                        errors.append(f"{rel}:{lineno}: refusal code {c} does not register reason {rtok!r}")
            if code_parens_toks_re is not None:
                for m in code_parens_toks_re.finditer(line):
                    c, grp = m.group(1), m.group(2)
                    for rtok in re.findall(r"`([a-z][a-z0-9_]+)`", grp):
                        if rtok not in refusal_reason_map[c]:
                            errors.append(f"{rel}:{lineno}: refusal code {c} does not register reason {rtok!r}")

    # 5b. DEC-01/DEC-12/W1.5 release-config gate: enforce pinned trees, version<->status parity,
    # finalized URL and zero non-decided Core rules across SPEC-* and OPEN-QUESTIONS.md
    release_rules = _merge_open_questions_rules(ROOT, release_rules)
    errors.extend(validate_release_config(cfg, rules=release_rules))

    registered_warnings: set[str] = set()
    if "refusal-codes.json" in registries:
        for wobj in registries["refusal-codes.json"].get("warning_codes", []):
            if isinstance(wobj, dict) and isinstance(wobj.get("code"), str):
                registered_warnings.add(wobj["code"])
    valid_conformance_classes = {
        "core-store",
        "core-launch",
        "optional-module",
    }

    # 6. Scan vectors/*.json suites (pairing positive controls, closed per-runner input keys, modules, refusal codes, conformance_class, warnings, floor)
    vec_dir = ROOT / "vectors"
    vector_files = sorted(vec_dir.glob("*.json")) if vec_dir.is_dir() else []
    all_vector_ids: dict[str, dict[str, Any]] = {}
    all_suite_cases: list[tuple[str, dict[str, Any]]] = []
    for vp in vector_files:
        vrel = vp.relative_to(ROOT).as_posix()
        try:
            vdoc = load_json(vp)
        except Exception as exc:
            errors.append(f"{vrel}: invalid JSON: {exc}")
            continue
        if vdoc.get("version") != version:
            errors.append(f"{vrel}: stale vector version")
        suite_name = vdoc.get("suite", vp.stem)
        suite_cases = vdoc.get("cases", [])
        suite_cases_by_id: dict[str, dict[str, Any]] = {}
        for case in suite_cases:
            cid = case.get("case_id", "<unknown>")
            if cid in all_vector_ids:
                errors.append(f"{vrel}: duplicate case_id {cid!r}")
            all_vector_ids[cid] = case
            all_suite_cases.append((suite_name, case))
            suite_cases_by_id[cid] = case
            if case.get("module") not in modules:
                errors.append(f"{vrel}: {cid} unknown module {case.get('module')!r}")
            ccls = case.get("conformance_class")
            if ccls not in valid_conformance_classes:
                errors.append(f"{vrel}: {cid} missing or invalid conformance_class {ccls!r}")
            elif case.get("module") == "core" and ccls == "optional-module":
                errors.append(f"{vrel}: {cid} has module='core' but conformance_class='optional-module'")
            elif case.get("module") != "core" and ccls != "optional-module":
                errors.append(f"{vrel}: {cid} has optional module={case.get('module')!r} but conformance_class={ccls!r}")
            exp_obj = case.get("expected", {})
            verdict = exp_obj.get("verdict")
            rc = exp_obj.get("refusal_code")
            if rc is not None and rc not in refusal_codes:
                errors.append(f"{vrel}: {cid} unregistered refusal_code {rc!r}")
            if verdict == "admit" and (cid.endswith("-refused") or cid.endswith("-refuse")):
                errors.append(f"{vrel}: {cid} has verdict='admit' but misleading '-refused'/'-refuse' case_id suffix (D8-S06)")
            for wcode in (
                list(exp_obj.get("warnings", []))
                + list(exp_obj.get("outputs", {}).get("warnings", []))
            ):
                if wcode not in registered_warnings:
                    errors.append(f"{vrel}: {cid} unregistered warning code {wcode!r}")
            rids = case.get("rule_ids")
            if not isinstance(rids, list) or not rids:
                errors.append(f"{vrel}: {cid} missing non-empty rule_ids[]")
            else:
                for rid in rids:
                    if rid not in rules:
                        errors.append(f"{vrel}: {cid} references unknown rule {rid!r}")

            # R3 D8-T08: Closed per-runner input-key validation across ALL 21 non-wire_validate runners
            runner = case.get("runner")
            cinp = case.get("inputs")
            if runner != "wire_validate":
                if not isinstance(cinp, dict):
                    errors.append(f"{vrel}: {cid} inputs must be a JSON object")
                elif runner == "digest_compute":
                    dkind = cinp.get("kind")
                    allowed_dk = DIGEST_COMPUTE_INPUT_KEYS.get(dkind) if isinstance(dkind, str) else None
                    if allowed_dk is None:
                        if not (verdict != "admit" and rc in ("WIRE_MEMBER", "SCOPE_SOURCE_INVALID")):
                            errors.append(f"{vrel}: {cid} digest_compute unknown kind {dkind!r}")
                    else:
                        unknown_ks = sorted(set(cinp.keys()) - ({"kind"} | allowed_dk))
                        if unknown_ks:
                            errors.append(
                                f"{vrel}: {cid} digest_compute({dkind!r}) unknown/misspelled input key(s) {unknown_ks!r} (D8-T08)"
                            )
                elif runner in DISPATCHED_RUNNERS:
                    dop = cinp.get("op")
                    allowed_op = DISPATCHED_INPUT_KEYS.get((runner, dop)) if isinstance(dop, str) else None
                    if allowed_op is None:
                        if not (verdict != "admit" and rc in ("WIRE_MEMBER", "PROVIDER_PROTOCOL_ERROR")):
                            errors.append(f"{vrel}: {cid} {runner} unknown op {dop!r}")
                    else:
                        unknown_ks = sorted(set(cinp.keys()) - ({"op"} | allowed_op))
                        if unknown_ks:
                            errors.append(
                                f"{vrel}: {cid} {runner}({dop!r}) unknown/misspelled input key(s) {unknown_ks!r} (D8-T08)"
                            )
                else:
                    allowed_dir = DIRECT_NON_WIRE_INPUT_KEYS.get(runner) if isinstance(runner, str) else None
                    if allowed_dir is None:
                        errors.append(f"{vrel}: {cid} unregistered runner {runner!r}")
                    else:
                        unknown_ks = sorted(set(cinp.keys()) - allowed_dir)
                        if unknown_ks:
                            errors.append(
                                f"{vrel}: {cid} {runner} unknown/misspelled input key(s) {unknown_ks!r} (D8-T08)"
                            )

                # B-T07(b): Closed nested dict & list-of-dict key allowlist validation across non-wire_validate vectors
                _sub = cinp.get("op") if runner in DISPATCHED_RUNNERS else (cinp.get("kind") if runner == "digest_compute" else "")
                if isinstance(_sub, str):
                    _nested_specs: dict[tuple[str, str, str], tuple[frozenset[str], frozenset[str]]] = {
                        ("artifact_target_id", "", "artifact_identity"): (frozenset({"scheme", "digest", "params"}), frozenset()),
                        ("cli_contract_gate", "claims_check", "existing_claims[]"): (frozenset({"key_kind", "key", "mode", "owner", "lease_id", "fencing_token", "workspace_file_id", "parent_dir_file_id", "leaf_hex", "opaque_claim", "created_root_file_id", "created_root_key"}), frozenset()),
                        ("cli_contract_gate", "claims_check", "incoming"): (frozenset({"key_kind", "key", "mode", "owner", "lease_id", "fencing_token", "workspace_file_id", "parent_dir_file_id", "leaf_hex", "opaque_claim", "created_root_file_id", "created_root_key"}), frozenset()),
                        ("cli_contract_gate", "claims_check", "parent_dir_file_id"): (frozenset({"platform", "volume_id", "file_id", "boot_id", "volume_uuid"}), frozenset()),
                        ("cli_contract_gate", "claims_check", "workspace_file_id"): (frozenset({"platform", "volume_id", "file_id", "boot_id", "volume_uuid"}), frozenset()),
                        ("crash_recover", "", "steps[]"): (frozenset({"op", "committed", "target_present", "file_id_matches", "preimage_matches", "staging_intact", "staging_file_id_matches", "target_equals_staging", "parent_dir_file_id_matches", "no_follow_ok", "nlink", "sealed_before_verify", "generation_manifest_matches", "all_files_and_binaries_match"}), frozenset()),
                        ("crypto_policy", "", "multi_signatures[]"): (frozenset({"key_id", "alg", "pubkey", "pubkey_hex", "sig", "sig_hex", "signature_set", "threshold_policy", "sigs", "client_version"}), frozenset({"anchor_roles", "required_role", "digest_hex"})),
                        ("crypto_policy", "", "signature_set"): (frozenset({"policy", "sigs"}), frozenset()),
                        ("crypto_policy", "", "threshold_policy"): (frozenset({"alg", "m", "pks", "policy", "sigs"}), frozenset({"extra"})),
                        ("crypto_policy", "", "trust_anchors[]"): (frozenset({"key_id", "alg", "pubkey", "policy_sha256", "roles", "log_id", "not_before_unix", "not_after_unix", "revoked_at_unix", "supersedes_key_id"}), frozenset()),
                        ("dependency_resolve", "", "roots[]"): (frozenset({"name", "source_id", "dir", "mode", "range", "tag", "revision", "tag_prefix"}), frozenset()),
                        ("digest_compute", "anchor_set_digest", "trust_anchors[]"): (frozenset({"key_id", "alg", "pubkey", "policy_sha256", "roles", "log_id", "not_before_unix", "not_after_unix", "revoked_at_unix", "supersedes_key_id"}), frozenset()),
                        ("digest_compute", "capability_digest", "files[]"): (frozenset({"path", "mode", "digest", "resume_class"}), frozenset()),
                        ("digest_compute", "checkpoint_state_id", "checkpoint"): (frozenset({"type", "log_id", "checkpoint_seq", "tree_size", "checkpoints_root", "batch_size", "batch_root", "revocation_state_seq", "denials_root", "issued_at_unix", "witness_signatures"}), frozenset()),
                        ("digest_compute", "go_scan_surface", "entries[]"): (frozenset({"path", "kind", "mode", "sha256"}), frozenset()),
                        ("digest_compute", "l2_inventory", "entries[]"): (frozenset({"path", "kind", "mode", "size"}), frozenset()),
                        ("digest_compute", "mcp_approval", "mcp_entries[]"): (frozenset({"name", "endpoint", "url", "server", "auth", "exposure_class"}), frozenset()),
                        ("digest_compute", "model_bundle_sha256", "entries[]"): (frozenset({"rel_path", "bytes", "sha256"}), frozenset({"size"})),
                        ("digest_compute", "run_request_digest", "workspace_file_id"): (frozenset({"platform", "volume_id", "file_id", "boot_id", "volume_uuid"}), frozenset()),
                        ("digest_compute", "system_digest", "files[]"): (frozenset({"path", "mode", "digest", "resume_class"}), frozenset()),
                        ("dir_tree_digest", "", "entries[]"): (frozenset({"path", "kind", "content", "content_hex", "executable", "nlink"}), frozenset({"content_utf8", "mode"})),
                        ("git_resolve_and_delta", "", "constraint"): (frozenset({"range", "tag", "revision", "tag_prefix"}), frozenset()),
                        ("git_resolve_and_delta", "", "old_lock_member"): (frozenset({"commit", "dir", "version", "tag", "tree_digest"}), frozenset()),
                        ("home_launch_gate", "gateway_and_passthrough", "allowlisted_native_tail[]"): (frozenset({"flag", "arity", "value_pattern"}), frozenset()),
                        ("home_launch_gate", "gateway_and_passthrough", "qualified_provider_flags[]"): (frozenset({"flag", "arity", "value_pattern"}), frozenset()),
                        ("home_launch_gate", "home_origin_check", "provisioning_origin"): (frozenset({"credential_domain", "initial_lock_digest", "profile_name"}), frozenset()),
                        ("home_launch_gate", "lease_and_exec", "consumed_entries[]"): (frozenset({"launch_id", "issued_at_unix", "consumed_at_unix"}), frozenset()),
                        ("http_redirects", "", "hops[]"): (frozenset({"status", "location", "resolved_ip", "resolved_ips"}), frozenset()),
                        ("ownership_and_commands", "command_check", "exports[]"): (frozenset({"command", "owner"}), frozenset()),
                        ("ownership_and_commands", "marker_check", "actual_entries[]"): (frozenset({"path", "kind", "nlink"}), frozenset()),
                        ("provider_gate", "admin_token_bootstrap", "admin_token_file"): (frozenset({"private_parent", "owner_only", "no_follow", "regular", "nlink"}), frozenset()),
                        ("profile_gate", "build_go", "scan_files[]"): (frozenset({"path", "sha256", "size", "mode", "content", "content_hex", "module_path", "module_version"}), frozenset()),
                        ("profile_gate", "build_go", "vendored_packages[]"): (frozenset({"module_path", "module_version", "package_rel_dir", "package_tree_sha256", "allows_unsafe", "allows_asm"}), frozenset()),
                        ("profile_gate", "mcp_gate", "mcp_entries[]"): (frozenset({"name", "endpoint_url", "server", "command"}), frozenset()),
                        ("profile_gate", "model_fetcher", "expected_files[]"): (frozenset({"rel_path", "bytes", "sha256"}), frozenset()),
                        ("profile_gate", "model_fetcher", "staged_files[]"): (frozenset({"rel_path", "bytes", "sha256", "kind", "nlink"}), frozenset({"extra"})),
                        ("profile_gate", "project_context_gate", "approved_copy"): (frozenset({"copy_digest", "modules"}), frozenset()),
                        ("profile_gate", "skill_content_audit", "files[]"): (frozenset({"path", "content"}), frozenset()),
                        ("profile_gate", "tool_provision", "wheel_entries[]"): (frozenset({"path", "kind"}), frozenset()),
                        ("trust_proof_gate", "gatekeeper_eval", "notary_verdicts[]"): (frozenset({"key_id", "verdict", "act_id", "cred_id", "signature_set", "threshold_policy", "sigs", "supersedes_key_id", "revoked", "alg", "pubkey", "policy_sha256"}), frozenset({"lineage_root_id"})),
                        ("trust_proof_gate", "gatekeeper_eval", "trust_anchors[]"): (frozenset({"key_id", "alg", "pubkey", "policy_sha256", "roles", "log_id", "not_before_unix", "not_after_unix", "revoked_at_unix", "supersedes_key_id"}), frozenset()),
                        ("trust_proof_gate", "smt256_verify", "release_policy"): (frozenset({"alg", "m", "pks"}), frozenset()),
                        ("trust_proof_gate", "verify_trust_ticket", "persisted_hwm"): (frozenset({"log_id", "checkpoint_seq", "tree_size", "checkpoints_root", "batch_root", "revocation_state_seq", "denials_root"}), frozenset()),
                        ("trust_proof_gate", "verify_trust_ticket", "trust_anchors[]"): (frozenset({"key_id", "alg", "pubkey", "policy_sha256", "roles", "log_id", "not_before_unix", "not_after_unix", "revoked_at_unix", "supersedes_key_id"}), frozenset()),
                        ("trust_proof_gate", "witness_quorum", "trust_anchors[]"): (frozenset({"key_id", "alg", "pubkey", "policy_sha256", "roles", "log_id", "not_before_unix", "not_after_unix", "revoked_at_unix", "supersedes_key_id"}), frozenset()),
                        ("trust_proof_gate", "witness_quorum", "witness_signatures[]"): (frozenset({"key_id", "alg", "signature_set", "threshold_policy", "sigs", "valid", "policy_sha256"}), frozenset()),
                        ("verdict_compose", "", "checks[]"): (frozenset({"observation", "verdict", "refusal_code", "commit_failed", "scope"}), frozenset()),
                    }
                    for nk, nv in cinp.items():
                        if isinstance(nv, dict) and (runner, _sub, nk) in _nested_specs:
                            _allow_n, _neg_n = _nested_specs[(runner, _sub, nk)]
                            _eff_allow = _allow_n if verdict == "admit" else (_allow_n | _neg_n)
                            _bad_n = sorted(set(nv.keys()) - _eff_allow)
                            if _bad_n:
                                errors.append(
                                    f"{vrel}: {cid} {runner}({_sub or '-'}).{nk} unknown/dead nested key(s) {_bad_n!r} (B-T07b)"
                                )
                        elif isinstance(nv, list) and (runner, _sub, nk + "[]") in _nested_specs:
                            _allow_n, _neg_n = _nested_specs[(runner, _sub, nk + "[]")]
                            _eff_allow = _allow_n if verdict == "admit" else (_allow_n | _neg_n)
                            for _ni, _nitem in enumerate(nv):
                                if isinstance(_nitem, dict):
                                    _bad_n = sorted(set(_nitem.keys()) - _eff_allow)
                                    if _bad_n:
                                        errors.append(
                                            f"{vrel}: {cid} {runner}({_sub or '-'}).{nk}[{_ni}] unknown/dead nested key(s) {_bad_n!r} (B-T07b)"
                                        )

        for case in suite_cases:
            cid = case.get("case_id", "<unknown>")
            verdict = case.get("expected", {}).get("verdict")
            if verdict in ("refuse", "close", "pending_close"):
                pcid = case.get("positive_control_id")
                if not pcid:
                    errors.append(f"{vrel}: refusal case {cid!r} missing paired positive_control_id (H23)")
                elif pcid not in suite_cases_by_id or suite_cases_by_id[pcid].get("expected", {}).get("verdict") != "admit":
                    errors.append(
                        f"{vrel}: refusal case {cid!r} positive_control_id {pcid!r} must reference an admit case in same suite"
                    )
                else:
                    # R3 D8-T08: Same-runner, same-op (for valid dispatched ops), and compatible-module positive_control_id parity
                    pc_case = suite_cases_by_id[pcid]
                    c_runner = case.get("runner")
                    pc_runner = pc_case.get("runner")
                    if pc_runner != c_runner:
                        errors.append(
                            f"{vrel}: refusal case {cid!r} (runner={c_runner!r}) positive_control_id {pcid!r} has mismatched runner={pc_runner!r} (D8-T08)"
                        )
                    elif c_runner in DISPATCHED_RUNNERS:
                        c_op = (case.get("inputs") or {}).get("op")
                        pc_op = (pc_case.get("inputs") or {}).get("op")
                        if isinstance(c_op, str) and (c_runner, c_op) in DISPATCHED_INPUT_KEYS and pc_op != c_op:
                            errors.append(
                                f"{vrel}: refusal case {cid!r} ({c_runner}/{c_op!r}) positive_control_id {pcid!r} has mismatched op={pc_op!r} (D8-T08)"
                            )
                    # B-T07(c): Same sub-op kind/action/osc_kind parity on positive_control_id
                    if pc_runner == c_runner:
                        _cinp_pc = case.get("inputs") or {}
                        _pinp_pc = pc_case.get("inputs") or {}
                        _cop_pc = _cinp_pc.get("op") if c_runner in DISPATCHED_RUNNERS else None
                        _subop_rules: dict[tuple[str, str | None], tuple[str, frozenset[str], str | None]] = {
                            # The legacy agents-runtime surface is refusal-only.
                            ("v1_translate", None): ("legacy_kind", frozenset({"agent-skill", "skillfile", "agent-context"}), None),
                            ("provider_gate", "session_host_op"): ("host_op", frozenset({
                                "describe", "spawn", "status", "attach", "events", "read-tail",
                                "deliver", "send", "keys", "stop", "reconcile",
                            }), "deliver"),
                            ("profile_gate", "model_fetcher"): ("fetcher", frozenset({"https", "huggingface", "local_file", "bittorrent"}), None),
                            ("digest_compute", None): ("kind", frozenset(DIGEST_COMPUTE_INPUT_KEYS.keys()), None),
                            ("profile_gate", "launcher_render"): (
                                "kind",
                                frozenset({
                                    "generation_binary", "generation_script_worker", "generation_wheel",
                                    "project_bin", "project_bin_script_worker", "project_bin_wheel",
                                    "project_gitattributes", "project_gitignore", "wheel_entrypoint",
                                }),
                                None,
                            ),
                            ("profile_gate", "mcp_gate"): (
                                "action",
                                frozenset({
                                    "validate_endpoint", "validate_entries", "compute_project_id",
                                    "verify_owned_entry", "remove_owned_entry", "restore_owned_entry",
                                }),
                                None,
                            ),
                            ("cli_contract_gate", "claims_check"): (
                                "action",
                                frozenset({"derive_key", "check_conflict", "rekey_parent_leaf"}),
                                None,
                            ),
                            ("cli_contract_gate", "project_and_resume_parse"): (
                                "action",
                                frozenset({"resolve_resume", "resolve_run_target", "register_alias"}),
                                None,
                            ),
                            ("profile_gate", "osc_frame"): ("osc_kind", frozenset({"7501", "7577"}), "7501"),
                            ("profile_gate", "network_gateway"): ("action", frozenset({
                                "slot_resolve", "data_plane", "local_model", "harness_route",
                                "chain_resolve", "chain_lifecycle", "rpm_and_telemetry", "placeholder_swap",
                            }), None),
                            ("profile_gate", "custody_signer"): ("action", frozenset({"check_custody", "sign", "vault_recover"}), None),
                            ("profile_gate", "service_broker"): ("action", frozenset({"authorize_broker", "peer_bind", "adapter_check", "request_scope"}), None),
                            ("profile_gate", "seallink_interop"): ("action", frozenset({"autonomous_invoke", "guardian_intake", "v2_name_resolve", "v2_continuity_eval", "v2_invoke_reconcile"}), None),
                        }
                        _sub_rule = _subop_rules.get((c_runner, _cop_pc))
                        if _sub_rule is not None:
                            _skey, _svalid, _sdef = _sub_rule
                            _cval = _cinp_pc.get(_skey, _sdef)
                            _pval = _pinp_pc.get(_skey, _sdef)
                            if c_runner == "cli_contract_gate" and _cop_pc == "claims_check" and _cval is None:
                                if _pval is not None:
                                    errors.append(
                                        f"{vrel}: refusal case {cid!r} (claims_check claim-mode, action=None) "
                                        f"positive_control_id {pcid!r} has mismatched action={_pval!r} (B-T07c)"
                                    )
                            elif (isinstance(_cval, str) and _cval != _pval and
                                  (_cval in _svalid or (_cop_pc == "model_fetcher" and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", _cval)))):
                                errors.append(
                                    f"{vrel}: refusal case {cid!r} ({c_runner}/{_cop_pc or '-'} {_skey}={_cval!r}) "
                                    f"positive_control_id {pcid!r} has mismatched {_skey}={_pval!r} (B-T07c)"
                                )
                    c_mod = case.get("module")
                    pc_mod = pc_case.get("module")
                    if c_mod == "core" and pc_mod != "core":
                        errors.append(
                            f"{vrel}: core refusal case {cid!r} positive_control_id {pcid!r} has non-core module={pc_mod!r} (D8-T08)"
                        )
                    elif c_mod != "core" and pc_mod not in (c_mod, "core"):
                        errors.append(
                            f"{vrel}: refusal case {cid!r} (module={c_mod!r}) positive_control_id {pcid!r} has incompatible module={pc_mod!r} (D8-T08)"
                        )

    rcm_covered_codes: set[str] = set()
    rcm_path = vec_dir / "refusal-coverage-matrix.json"
    if rcm_path.is_file():
        try:
            for c in load_json(rcm_path).get("cases", []):
                rc = c.get("expected", {}).get("refusal_code")
                if rc in refusal_codes:
                    rcm_covered_codes.add(rc)
        except Exception:
            pass
    refusal_coverage_pct = round(
        (100.0 * len(rcm_covered_codes) / len(refusal_codes)) if refusal_codes else 0.0,
        2,
    )

    if isinstance(floor_doc, dict):
        fl_vec = floor_doc.get("floors", {})
        min_vecs = fl_vec.get("min_vector_cases", 0)
        if len(all_vector_ids) < min_vecs:
            errors.append(f"conformance/floor.json: vector_cases={len(all_vector_ids)} below floor {min_vecs}")
        min_rcm = fl_vec.get("min_refusal_coverage_pct", 0.0)
        if refusal_coverage_pct < min_rcm:
            errors.append(
                f"conformance/floor.json: refusal_coverage_pct={refusal_coverage_pct} below floor {min_rcm}"
            )

    # 6b. W4.2 / W4.3 Anti-Drift Guards: Column-by-column RUNNERS.md parser, per-runner output keys, 3 canonical_ndjson_sha256 digests, domain tags, & transitive enabled_modules closure
    migration = {}
    computed_ndjson: dict[str, tuple[int, str]] = {}
    runners_md_path = ROOT / "vectors" / "RUNNERS.md"
    if not runners_md_path.is_file():
        errors.append("vectors/RUNNERS.md: missing")
    else:
        runners_md_text = runners_md_path.read_text(encoding="utf-8")
        import fixture_migration
        try:
            migration = fixture_migration.check(
                runners_md_text, all_suite_cases, load_json(ROOT / "profiles/drafts/seallink-examples.json"))
            fixture_migration.check_reservations(runners_md_text, all_suite_cases)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            errors.append(f"vectors/RUNNERS.md migration: {exc}")
        delegation_code = "DELEGATION_VERIFICATION_FAILED"
        reasons = {"epoch_changed_reauth_required", "affiliation_revoked_or_invalid", "scoped_role_broken",
                   "controller_proof_unavailable", "receipt_executor_mismatch", "f7_recovery_incomplete"}
        seen_reasons = {case["expected"].get("outputs", {}).get("reason")
                        for cid, case in all_vector_ids.items()
                        if cid.startswith("d14b-") and case.get("expected", {}).get("refusal_code") == delegation_code}
        for reason in sorted(reasons - (seen_reasons & refusal_reason_map.get(delegation_code, set()))):
            errors.append(f"{delegation_code}: unregistered or untested SealLink v2 reason {reason}")
        # Guard A: Every curator-*/2 & seallink-*/1 domain tag cited in RUNNERS.md MUST exist in registry/object-types.json
        for m in OBJ_TYPE_RE.finditer(runners_md_text):
            ot = m.group(1)
            if ot not in object_types and ot not in internal_domains and ot not in external_interop_types:
                errors.append(f"vectors/RUNNERS.md: cites unregistered object type/domain {ot!r}")

        # Guard B (R3 D8-T08): Strict column-by-column Markdown table parser for RUNNERS.md (§2, §4.1..§4.5)
        section_id = ""
        in_code_fence = False
        table_seen_header: dict[str, bool] = {}
        direct_runner_outputs: dict[str, str] = {}
        direct_runner_inputs: dict[str, str] = {}
        digest_kind_outputs: dict[str, str] = {}
        digest_kind_inputs: dict[str, str] = {}
        dispatched_runner_outputs: dict[tuple[str, str], str] = {}
        dispatched_runner_inputs: dict[tuple[str, str], str] = {}
        ownership_rows = []
        s45_override_rows: list[tuple[int, str, str, str]] = []
        ndjson_table_rows: dict[str, tuple[int, str]] = {}
        expected_table_cols = {
            "s2_ndjson": 3,
            "s4_1_direct": 4,
            "s4_2_digest": 3,
            "s4_3_dispatched": 4,
            "s4_4_modules": 4,
            "s4_5_overrides": 3,
        }
        for lineno, raw_line in enumerate(runners_md_text.splitlines(), 1):
            stripped_ln = raw_line.strip()
            if stripped_ln.startswith("```"):
                in_code_fence = not in_code_fence
                continue
            if in_code_fence:
                continue
            if stripped_ln.startswith("## 2."):
                section_id = "s2_ndjson"
                continue
            if stripped_ln.startswith("## 3."):
                section_id = "s3"
                continue
            if stripped_ln.startswith("### 4.1"):
                section_id = "s4_1_direct"
                continue
            if stripped_ln.startswith("### 4.2"):
                section_id = "s4_2_digest"
                continue
            if stripped_ln.startswith("### 4.3.1 "):
                section_id = "tuning"
                continue
            if stripped_ln.startswith("### 4.3"):
                section_id = "s4_3_dispatched"
                continue
            if stripped_ln.startswith("### 4.4"):
                section_id = "s4_4_modules"
                continue
            if stripped_ln.startswith("### 4.5"):
                section_id = "s4_5_overrides"
                continue
            if stripped_ln.startswith("## 5."):
                section_id = "s5"
                continue
            if section_id not in expected_table_cols:
                continue
            if not stripped_ln.startswith("|"):
                continue
            cols = _split_md_table_row(raw_line)
            if cols is None:
                errors.append(f"vectors/RUNNERS.md:{lineno}: malformed Markdown table row in {section_id}")
                continue
            exp_ncols = expected_table_cols[section_id]
            if len(cols) != exp_ncols:
                errors.append(
                    f"vectors/RUNNERS.md:{lineno}: expected exactly {exp_ncols} columns in {section_id} table, got {len(cols)} (unescaped '|'?) (D8-T08)"
                )
                continue
            if _is_md_separator_row(cols):
                continue
            if not table_seen_header.get(section_id):
                table_seen_header[section_id] = True
                continue
            if section_id == "s2_ndjson":
                f_col, cnt_col, sha_col = cols[0], cols[1].strip("` "), cols[2].strip("` ")
                f_key: str | None = None
                if "All suites" in f_col:
                    f_key = "all"
                elif "core-store" in f_col:
                    f_key = "core-store"
                elif "core-launch" in f_col:
                    f_key = "core-launch"
                if f_key is None or not cnt_col.isdigit() or not re.fullmatch(r"[0-9a-f]{64}", sha_col):
                    errors.append(
                        f"vectors/RUNNERS.md:{lineno}: malformed canonical_ndjson_sha256 row ({f_col!r}, {cnt_col!r}, {sha_col!r})"
                    )
                else:
                    ndjson_table_rows[f_key] = (int(cnt_col), sha_col)
            elif section_id == "s4_1_direct":
                m_r = re.fullmatch(r"`([a-z0-9_]+)`", cols[0])
                if not m_r:
                    errors.append(f"vectors/RUNNERS.md:{lineno}: invalid runner name cell {cols[0]!r} in §4.1")
                else:
                    direct_runner_inputs[m_r.group(1)] = cols[2]
                    direct_runner_outputs[m_r.group(1)] = cols[3]
            elif section_id == "s4_2_digest":
                m_k = re.fullmatch(r"`([a-z0-9_]+)`", cols[0])
                if not m_k:
                    errors.append(f"vectors/RUNNERS.md:{lineno}: invalid digest kind cell {cols[0]!r} in §4.2")
                else:
                    digest_kind_inputs[m_k.group(1)] = cols[1]
                    digest_kind_outputs[m_k.group(1)] = cols[2]
            elif section_id == "s4_3_dispatched":
                m_r = re.fullmatch(r"`([a-z0-9_]+)`", cols[0])
                m_o = re.fullmatch(r"`([a-z0-9_]+)`", cols[1])
                if not m_r or not m_o:
                    errors.append(f"vectors/RUNNERS.md:{lineno}: invalid runner/op cells ({cols[0]!r}, {cols[1]!r}) in §4.3")
                else:
                    dispatched_runner_inputs[(m_r.group(1), m_o.group(1))] = cols[2]
                    dispatched_runner_outputs[(m_r.group(1), m_o.group(1))] = cols[3]
            elif section_id == "s4_4_modules":
                ownership_rows.append((lineno, *cols))
            elif section_id == "s4_5_overrides":
                s45_override_rows.append((lineno, cols[0], cols[1], cols[2]))

        import command_contract
        try:
            command_contract.check(registries["commands.json"]["commands"], modules,
                                   schema_docs["schemas/curator-cli-envelope.schema.json"], ROOT, all_vector_ids,
                                   load_json(ROOT / "conformance/differential-scenarios.json"))
        except (TypeError, KeyError, ValueError, AttributeError) as exc:
            errors.append(f"registry/commands.json: {exc}")
        _check_module_owners(ownership_rows, modules, all_vector_ids, errors)
        # Enforce per-runner (and per-(runner, op) / per-kind) Exact Output Keys documentation (D8-B01/D8-B03/D8-T08)
        missing_out_key_reports: set[str] = set()
        for case in all_vector_ids.values():
            exp_out = case.get("expected", {}).get("outputs")
            if not isinstance(exp_out, dict) or not exp_out:
                continue
            rname = case.get("runner", "")
            cinp = case.get("inputs", {})
            if rname == "digest_compute":
                dkind = cinp.get("kind", "")
                out_cell = digest_kind_outputs.get(dkind)
                if out_cell is None:
                    msg = f"vectors/RUNNERS.md §4.2: missing digest_compute row for kind `{dkind}`"
                    if msg not in missing_out_key_reports:
                        missing_out_key_reports.add(msg)
                        errors.append(msg)
                    continue
                for ok in sorted(exp_out.keys()):
                    if f"`{ok}`" not in out_cell:
                        msg = f"vectors/RUNNERS.md §4.2: digest_compute(`{dkind}`) Exact Output column missing `{ok}` (D8-T08)"
                        if msg not in missing_out_key_reports:
                            missing_out_key_reports.add(msg)
                            errors.append(msg)
            elif rname in DISPATCHED_RUNNERS:
                dop = cinp.get("op", "")
                out_cell = dispatched_runner_outputs.get((rname, dop))
                if out_cell is None:
                    msg = f"vectors/RUNNERS.md §4.3: missing dispatched runner row for `{rname}` / `{dop}`"
                    if msg not in missing_out_key_reports:
                        missing_out_key_reports.add(msg)
                        errors.append(msg)
                    continue
                for ok in sorted(exp_out.keys()):
                    if f"`{ok}`" not in out_cell:
                        msg = f"vectors/RUNNERS.md §4.3: `{rname}`/`{dop}` Exact Output Keys column missing `{ok}` (D8-B01/D8-T08)"
                        if msg not in missing_out_key_reports:
                            missing_out_key_reports.add(msg)
                            errors.append(msg)
            else:
                out_cell = direct_runner_outputs.get(rname)
                if out_cell is None:
                    msg = f"vectors/RUNNERS.md §4.1: missing direct runner row for `{rname}`"
                    if msg not in missing_out_key_reports:
                        missing_out_key_reports.add(msg)
                        errors.append(msg)
                    continue
                for ok in sorted(exp_out.keys()):
                    if f"`{ok}`" not in out_cell:
                        msg = f"vectors/RUNNERS.md §4.1: `{rname}` Exact Output Keys column missing `{ok}` (D8-B03/D8-T08)"
                        if msg not in missing_out_key_reports:
                            missing_out_key_reports.add(msg)
                            errors.append(msg)

        # B-T07(a): Validate RUNNERS.md §4.1/§4.2/§4.3 Input Keys & §4.5 refusal-order override table
        def _cell_mentions_key(cell_text: str, key_name: str) -> bool:
            return re.search(rf"(?<![A-Za-z0-9_]){re.escape(key_name)}(?![A-Za-z0-9_])", cell_text) is not None

        for rname_in, allowed_in in sorted(DIRECT_NON_WIRE_INPUT_KEYS.items()):
            in_cell = direct_runner_inputs.get(rname_in)
            if in_cell is None:
                errors.append(f"vectors/RUNNERS.md §4.1: missing direct runner row for `{rname_in}` (B-T07a)")
            else:
                for ik in sorted(allowed_in):
                    if not _cell_mentions_key(in_cell, ik):
                        errors.append(f"vectors/RUNNERS.md §4.1: `{rname_in}` Input Keys column missing `{ik}` (B-T07a)")
        for dkind_in, allowed_dk_in in sorted(DIGEST_COMPUTE_INPUT_KEYS.items()):
            in_cell = digest_kind_inputs.get(dkind_in)
            if in_cell is None:
                errors.append(f"vectors/RUNNERS.md §4.2: missing digest_compute row for kind `{dkind_in}` (B-T07a)")
            else:
                for ik in sorted(allowed_dk_in):
                    if not _cell_mentions_key(in_cell, ik):
                        errors.append(f"vectors/RUNNERS.md §4.2: digest_compute(`{dkind_in}`) Input Keys column missing `{ik}` (B-T07a)")
        for (rname_in, dop_in), allowed_disp_in in sorted(DISPATCHED_INPUT_KEYS.items()):
            in_cell = dispatched_runner_inputs.get((rname_in, dop_in))
            if in_cell is None:
                errors.append(f"vectors/RUNNERS.md §4.3: missing dispatched runner row for `{rname_in}` / `{dop_in}` (B-T07a)")
            else:
                for ik in sorted(allowed_disp_in):
                    if not _cell_mentions_key(in_cell, ik):
                        errors.append(f"vectors/RUNNERS.md §4.3: `{rname_in}`/`{dop_in}` Input Keys column missing `{ik}` (B-T07a)")

        _known_runners = set(DIRECT_NON_WIRE_INPUT_KEYS.keys()) | set(DISPATCHED_RUNNERS) | {"digest_compute", "wire_validate"}
        _s45_seen_targets: set[str] = set()
        for ln_45, c0_45, c1_45, c2_45 in s45_override_rows:
            if not c1_45.strip() or not c2_45.strip():
                errors.append(f"vectors/RUNNERS.md:{ln_45}: §4.5 override row has empty condition or refusal-code cell (B-T07a)")
            m_first_r = re.match(r"`([a-z0-9_]+)`", c0_45.strip())
            if not m_first_r or m_first_r.group(1) not in _known_runners:
                errors.append(f"vectors/RUNNERS.md:{ln_45}: §4.5 override row references unknown runner {c0_45!r} (B-T07a)")
            else:
                r45 = m_first_r.group(1)
                m_op45 = re.search(r'op\s*==\s*"([a-z0-9_]+)"', c0_45)
                m_kind45 = re.search(r'kind\s*==\s*"([a-z0-9_]+)"', c0_45)
                if m_op45:
                    if (r45, m_op45.group(1)) not in DISPATCHED_INPUT_KEYS:
                        errors.append(f"vectors/RUNNERS.md:{ln_45}: §4.5 override row references unknown op `{r45}`/`{m_op45.group(1)}` (B-T07a)")
                    else:
                        _s45_seen_targets.add(f"{r45}/{m_op45.group(1)}")
                elif m_kind45:
                    if m_kind45.group(1) not in DIGEST_COMPUTE_INPUT_KEYS:
                        errors.append(f"vectors/RUNNERS.md:{ln_45}: §4.5 override row references unknown digest kind `{m_kind45.group(1)}` (B-T07a)")
                    else:
                        _s45_seen_targets.add(f"digest_compute/{m_kind45.group(1)}")
                else:
                    _s45_seen_targets.add(r45)
            for rc_m in re.finditer(r"`([A-Z][A-Z0-9_]{3,})`", c2_45):
                if rc_m.group(1) not in refusal_codes:
                    errors.append(f"vectors/RUNNERS.md:{ln_45}: §4.5 override row cites unregistered refusal code `{rc_m.group(1)}` (B-T07a)")
        _required_s45 = {
            "repo_cache_key", "http_redirects", "no_proxy_match", "git_resolve_and_delta",
            "dependency_resolve", "v1_translate", "dir_tree_digest", "crypto_policy",
            "verdict_compose", "crash_recover",
            "profile_gate/script_worker", "profile_gate/tool_provision", "profile_gate/launcher_render",
            "profile_gate/mcp_gate", "profile_gate/build_go", "profile_gate/build_rust", "profile_gate/build_swiftpm",
            "profile_gate/osc_frame", "profile_gate/skill_content_audit",
            "profile_gate/network_gateway", "profile_gate/model_fetcher",
            "profile_gate/sandbox_runtime", "profile_gate/custody_signer",
            "profile_gate/service_broker", "profile_gate/seallink_interop",
            "provider_gate/session_host_op", "home_launch_gate/lease_and_exec", "cli_contract_gate/claims_check",
            "policy_eval/session_import_policy", "trust_proof_gate/verify_trust_ticket",
        }
        for req_45 in sorted(_required_s45 - _s45_seen_targets):
            errors.append(f"vectors/RUNNERS.md §4.5: missing refusal-order override row for `{req_45}` (B-T07a)")

        # B-T07(d): Always validate all 3 RUNNERS.md §2 rows and compute all 3 canonical_ndjson_sha256 digests;
        # compare every count and digest even on graph emission and local lint
        if set(ndjson_table_rows.keys()) != {"all", "core-store", "core-launch"}:
            errors.append(
                f"vectors/RUNNERS.md §2: missing required canonical_ndjson_sha256 rows (found {sorted(ndjson_table_rows.keys())!r})"
            )
        else:
            try:
                computed_ndjson = _compute_expected_ndjson_digests(all_suite_cases)
                for fkey in ("all", "core-store", "core-launch"):
                    doc_cnt, doc_sha = ndjson_table_rows[fkey]
                    exp_cnt, exp_sha = computed_ndjson[fkey]
                    if doc_cnt != exp_cnt or doc_sha != exp_sha:
                        errors.append(
                            f"vectors/RUNNERS.md §2: canonical_ndjson_sha256 drift for {fkey!r}: "
                            f"RUNNERS.md=({doc_cnt}, {doc_sha}) != vectors/*.json=({exp_cnt}, {exp_sha}) (D8-T08, B-T07d)"
                        )
            except Exception as exc:
                errors.append(f"vectors/RUNNERS.md §2: failed computing expected canonical_ndjson_sha256: {exc}")

        # Guard C: Every enabled_modules default array in RUNNERS.md MUST satisfy transitive registry/modules.json#requires[] closure
        def _transitive_requires(mod_id: str) -> set[str]:
            req: set[str] = set()
            stack = [mod_id]
            while stack:
                cur = stack.pop()
                if cur in req:
                    continue
                req.add(cur)
                for dep in modules.get(cur, {}).get("requires", []):
                    if dep not in req:
                        stack.append(dep)
            return req

        for m in re.finditer(r'(?:enabled_modules\?=|\|\s*`)(\["core"(?:,\s*"[a-z0-9-]+")*\])', runners_md_text):
            arr_raw = m.group(1)
            try:
                mod_list = json.loads(arr_raw, object_pairs_hook=_reject_duplicate_json_keys, parse_constant=_reject_json_constant)
            except Exception:
                errors.append(f"vectors/RUNNERS.md: malformed enabled_modules list {arr_raw!r}")
                continue
            mod_set = set(mod_list)
            for mid in mod_list:
                if mid not in modules:
                    errors.append(f"vectors/RUNNERS.md: enabled_modules default references unknown module {mid!r}")
                else:
                    missing_deps = _transitive_requires(mid) - mod_set
                    if missing_deps:
                        errors.append(
                            f"vectors/RUNNERS.md: enabled_modules default {mod_list!r} missing transitive requires {sorted(missing_deps)!r} for {mid!r}"
                        )

    # Guard D (ResourceID.kind): registry/resource-kinds.json MUST cover every ResourceID.kind used in vectors/*.json
    if "resource-kinds.json" in registries:
        reg_kinds = {k["id"] for k in registries["resource-kinds.json"].get("kinds", []) if isinstance(k, dict) and "id" in k}
        used_rkinds: set[str] = set()

        def _collect_resource_kinds(node: Any) -> None:
            if isinstance(node, dict):
                rid = node.get("resource_id")
                if isinstance(rid, dict) and isinstance(rid.get("kind"), str):
                    used_rkinds.add(rid["kind"])
                for v in node.values():
                    _collect_resource_kinds(v)
            elif isinstance(node, list):
                for item in node:
                    _collect_resource_kinds(item)

        for case in all_vector_ids.values():
            _collect_resource_kinds(case.get("inputs"))
            _collect_resource_kinds(case.get("expected"))
        for uk in sorted(used_rkinds - reg_kinds):
            errors.append(f"registry/resource-kinds.json: missing ResourceID.kind {uk!r} used in vectors/*.json")

    # W4.2 Gate 2 (B-T07f / DEC-29): Permanent stale literal, prose/vector hygiene & brand-leak ban across normative files, guides AND vectors/*.json
    stale_normative_files: list[Path] = []
    excluded_norm = {p.rstrip("/") for p in CANONICAL_EXCLUDED_NON_NORMATIVE}
    for norm_root in (
        "spec",
        "profiles",
        "guides",
        "registry",
        "schemas",
        "data",
        "conformance",
        "vectors",
        "spec-config.json",
        "README.md",
        "CIP-TEMPLATE.md",
        "CONFORMANCE.md",
        "GOVERNANCE.md",
        "OPEN-QUESTIONS.md",
        "SECURITY.md",
    ):
        tpath = ROOT / norm_root
        if tpath.is_file():
            stale_normative_files.append(tpath)
        elif tpath.is_dir():
            for child in sorted(tpath.rglob("*")):
                if not child.is_file():
                    continue
                rel_c = child.relative_to(ROOT).as_posix()
                if norm_root != "guides" and any(rel_c == ex or rel_c.startswith(ex + "/") for ex in excluded_norm):
                    continue
                if rel_c.startswith("profiles/drafts/"):
                    continue
                if rel_c == "conformance/spec-graph.json":
                    if emit_graph:
                        continue
                    if not check_graph:
                        try:
                            _sg_disk = load_json(child)
                            if (_sg_disk.get("counts") or {}).get("vector_cases") != len(all_vector_ids):
                                continue
                        except Exception:
                            pass
                stale_normative_files.append(child)
    stale_literal_checks = (
        (re.compile(r"draft\.?25", re.I), "stale 'draft.25'/'draft25' reference"),
        (re.compile(r"draft\.?26", re.I), "stale 'draft.26'/'draft26' reference (removed by DEC-28)"),
        (re.compile(r"\bseallink_pin\b"), "stale 'seallink_pin' reference (removed by DEC-28)"),
        (re.compile(r"CURATOR_PYCACHE_PREFIX"), "stale 'CURATOR_PYCACHE_PREFIX' reference"),
        (re.compile(r"\b2\.0\.0-rc1\b"), "stale '2.0.0-rc1' (use dotted '2.0.0-rc.1', DEC-19)"),
        (re.compile(r"\bexact\s+25\b", re.I), "stale 'exact 25' .gitattributes byte count (canonical is 24 bytes)"),
        (re.compile(r"SPEC-02\s+§3\.6"), "dead citation 'SPEC-02 §3.6' (use SPEC-02 §4.1)"),
        (re.compile(r"\b4-mode\s+AST", re.I), "stale '4-mode AST' mutation audit wording (use 5-mode)"),
    )
    dec29_brand_re = re.compile(
        r"\b(?:csk-skill|csk|cocoaskills|python-cocoaskills|go-curator)\b|\bCSK-[A-Z0-9-]+\b",
        re.I,
    )
    b64_blob_re = re.compile(r"[A-Za-z0-9+/=_-]{64,}")
    shared_language_hygiene_checks = (
        (re.compile(r"\.(?:endswith|startswith)\s*\("), "language-specific prefix/suffix call (B-T07f)"),
        (re.compile(r"\b(?:True|False|None)\b"), "non-JSON boolean or null literal (B-T07f)"),
        (re.compile(r"\bb'[^'\n]*'|\bset\(\)"), "byte or set literal (B-T07f)"),
        (re.compile(r"\[[^\]\n]*\bfor\s+\w+\s+in\s+[^\]\n]+\]"), "list comprehension (B-T07f)"),
        (re.compile(r"\b\w+\s+in\s+\([\"']"), "tuple membership (B-T07f)"),
        (re.compile(r"tools/[A-Za-z0-9_]+\.py#[A-Za-z0-9_]+"), "reference-tool function citation 'tools/*.py#<func>' (A-S06, B-T07f)"),
        (re.compile(r"(?<![A-Za-z0-9_*\)])_[a-z][a-z0-9_]*_[a-z0-9_]+\b"), "private Python helper identifier leak (A-S06, B-T07f)"),
        (re.compile(r"type\([^)]+\)\s+is\s+(?:int|bool|str)\b"), "private Python type-check idiom 'type(...) is ...' (S-07)"),
        (re.compile(r"NEVER\s+setdefault|\bsetdefault\("), "private Python dict helper leak 'setdefault' (S-07)"),
        (re.compile(r"\benv_clear\(\)"), "language-specific 'env_clear()' leak (S-07)"),
        (re.compile(r"Presence<T>"), "language-specific 'Presence<T>' leak (S-07)"),
        (re.compile(r"\bCPython\b"), "implementation-specific 'CPython' leak (S-07)"),
        (re.compile(r"\bPYTHONHASHSEED\b"), "Python runtime 'PYTHONHASHSEED' leak (S-07)"),
        (re.compile(r"\blist\[str\]|\bstr\[\]"), "language-specific 'list[str]'/'str[]' shorthand leak (S-07)"),
        (re.compile(r"\bisinstance\("), "Python 'isinstance(' leak (S-07)"),
        (re.compile(r'(?<!["\w])b"[^"\n]*"'), "Python byte-literal syntax 'b\"...\"' (S-07)"),
        (re.compile(r"\blist\([^)]*\)"), "Python 'list(...)' call (S-07)"),
        (re.compile(r"\.hex\(\)"), "Python '.hex()' call (S-07)"),
        (re.compile(r"\berrors\s*="), "Python codec 'errors=' idiom leak (A-S06, B-T07f)"),
        (re.compile(r"\bdict\b"), "Python 'dict' type name leak (A-S06, B-T07f)"),
    )
    prose_only_stale_checks = (
        (re.compile(r"\bgpg\.ssh\.program\b"), "stale pre-DEC-16 'gpg.ssh.program' reference"),
        (re.compile(r"\bLOCAL_PEERCRED\b"), "stale macOS 'LOCAL_PEERCRED' reference (use LOCAL_PEERTOKEN)"),
        (re.compile(r"exec -- "), "broken POSIX/dash 'exec -- ' shell template (use 'exec ')"),
    )
    normative_md_set = {
        ROOT / "README.md", ROOT / "CIP-TEMPLATE.md", *schema_files,
        *(p for p in normative_mds),
        ROOT / "profiles" / "README.md",
        *(p for p in sorted((ROOT / "guides").glob("*.md")) if p.is_file()),
        ROOT / "vectors" / "RUNNERS.md",
        ROOT / "CONFORMANCE.md",
        ROOT / "GOVERNANCE.md",
        ROOT / "SECURITY.md",
        ROOT / "OPEN-QUESTIONS.md",
    }
    for nfp in sorted(set(stale_normative_files)):
        nrel = nfp.relative_to(ROOT).as_posix()
        try:
            ntext = nfp.read_text(encoding="utf-8")
        except Exception:
            continue
        for s_re, s_desc in stale_literal_checks:
            if s_re.search(ntext):
                errors.append(f"{nrel}: forbidden stale literal ({s_desc})")
        # DEC-29 brand-leak check (strip >=64-char base64/hex crypto blobs to avoid false positives)
        _cleaned_dec29 = b64_blob_re.sub("", ntext)
        m_brand = dec29_brand_re.search(_cleaned_dec29)
        if m_brand:
            errors.append(f"{nrel}: forbidden pre-DEC-29 brand/legacy identifier {m_brand.group(0)!r} (DEC-29, B-T07f)")
        if nfp in normative_md_set:
            prose = ntext
            if nfp == runners_md_path and migration:
                # Two immutable predecessor IDs contain a language type name.
                # Opaque IDs in the verified appendix are not explanatory prose.
                lead, appendix = ntext.split(fixture_migration.HEADING)
                appendix = re.sub(r"`([a-z0-9-]+-dict-[a-z0-9-]+)`",
                                  lambda m: "`case-id`" if m[1] in all_vector_ids else m[0], appendix)
                prose = lead + fixture_migration.HEADING + appendix
            for p_re, p_desc in shared_language_hygiene_checks + prose_only_stale_checks:
                if p_re.search(prose):
                    errors.append(f"{nrel}: forbidden prose hygiene / stale leak ({p_desc})")
    # B-T07(f): Also scan all vectors/*.json case descriptions for language/private-helper leaks
    for cid_g2, case_g2 in sorted(all_vector_ids.items()):
        desc_g2 = case_g2.get("description", "")
        if isinstance(desc_g2, str):
            for p_re, p_desc in shared_language_hygiene_checks:
                if p_re.search(desc_g2):
                    errors.append(f"vectors/*.json ({cid_g2}): forbidden description hygiene leak ({p_desc})")

    wire_types_seen: set[str] = set()
    # W4.2 Gate 3: Wire & CLI schema parity on wire_validate vectors (admits, ProviderRefusalPayload on refuse, & non-structural refusal non-vacuity W-02)
    if has_jsonschema:
        try:
            from referencing import Registry as _RefRegistry, Resource as _RefResource  # type: ignore

            _schema_reg = _RefRegistry()
            for _sdoc in schema_docs.values():
                if isinstance(_sdoc, dict) and isinstance(_sdoc.get("$id"), str):
                    _schema_reg = _schema_reg.with_resource(_sdoc["$id"], _RefResource.from_contents(_sdoc))
            _check_evidence_shapes(jsonschema.Draft202012Validator({
                "$schema": schema_draft,
                "$ref": f"{base_url}/schemas/curator-provider-ops.schema.json#/$defs/TrustVerifierResultBody",
            }, registry=_schema_reg), jsonschema.Draft202012Validator({
                "$schema": schema_draft,
                "$ref": f"{base_url}/schemas/curator-provider-ops.schema.json#/$defs/ProviderRefusalPayload",
            }, registry=_schema_reg), errors)
            _check_invocation_state_shapes(jsonschema.Draft202012Validator({
                "$schema": schema_draft,
                "$ref": f"{base_url}/schemas/curator-state-internal.schema.json#/$defs/SealLinkInvocationState",
            }, registry=_schema_reg), all_vector_ids, errors)
            _prov_role_by_proto = {
                r.get("protocol"): r for r in registries.get("provider-roles.json", {}).get("roles", []) if isinstance(r, dict)
            }
            _refusal_payload_sc = {
                "$schema": schema_draft,
                "$ref": f"{base_url}/schemas/curator-provider-ops.schema.json#/$defs/ProviderRefusalPayload",
            }
            _structural_wire_codes = {
                "WIRE_SIZE",
                "WIRE_JSON",
                "WIRE_DUPLICATE",
                "WIRE_STRING",
                "WIRE_NUMBER",
                "WIRE_TYPE",
                "WIRE_NOT_CANONICAL",
                "WIRE_MEMBER",
                "LEGACY_STATE_MIGRATION_REQUIRED",
                "PROVIDER_UNREGISTERED",
            }
            for cid, case in sorted(all_vector_ids.items()):
                if case.get("runner") != "wire_validate":
                    continue
                exp_v = case.get("expected", {}).get("verdict")
                exp_rc = case.get("expected", {}).get("refusal_code")
                cinp = case.get("inputs", {})
                if exp_v != "admit":
                    # W-02 guard: reject malformed dict env_secret_channel on SessionHostSpawnRequest refusal vectors
                    raw_d = cinp.get("doc")
                    if isinstance(raw_d, dict) and raw_d.get("type") == "curator-provider-envelope/2":
                        pay = raw_d.get("payload")
                        if (
                            raw_d.get("role") == "session-host/1"
                            and raw_d.get("operation") == "spawn"
                            and isinstance(pay, dict)
                            and "env_secret_channel" in pay
                            and isinstance(pay["env_secret_channel"], dict)
                        ):
                            errors.append(
                                f"wire_validate refusal {cid}: vacuous dict env_secret_channel (W-02; SessionHostSpawnRequest requires flat string channel)"
                            )
                    # Non-structural refusal vectors (e.g. CRYPTO_DIGEST_MISMATCH, TRANSPORT_ENDPOINT_DENIED, ENV_RESERVED_NAME) must pass Draft 2020-12 schema!
                    if exp_rc not in _structural_wire_codes and isinstance(raw_d, dict):
                        obj_t_r = raw_d.get("type")
                        if not isinstance(obj_t_r, str) and isinstance(raw_d.get("payload"), dict):
                            obj_t_r = raw_d["payload"].get("type")
                        if isinstance(obj_t_r, str) and obj_t_r in object_types:
                            sref_r = object_types[obj_t_r]["schema"]
                            spath_r, sfrag_r = sref_r.split("#", 1) if "#" in sref_r else (sref_r, "")
                            tsc_r = (
                                {"$schema": schema_draft, "$ref": f"{base_url}/schemas/{Path(spath_r).name}#{sfrag_r}"}
                                if sfrag_r
                                else schema_docs[spath_r]
                            )
                            r_errs = list(jsonschema.Draft202012Validator(tsc_r, registry=_schema_reg).iter_errors(raw_d))
                            if r_errs:
                                errors.append(
                                    f"wire_validate non-structural refusal {cid} ({exp_rc}): fails Draft 2020-12 schema ({r_errs[0].message})"
                                )
                    continue
                obj_val: Any = None
                if "doc" in cinp:
                    obj_val = cinp["doc"]
                elif "raw_text" in cinp and isinstance(cinp["raw_text"], str):
                    try:
                        obj_val = json.loads(cinp["raw_text"], object_pairs_hook=_reject_duplicate_json_keys, parse_constant=_reject_json_constant)
                    except Exception as exc:
                        errors.append(f"wire_validate admit {cid}: failed to parse raw_text JSON: {exc}")
                        continue
                elif "raw_hex" in cinp and isinstance(cinp["raw_hex"], str):
                    try:
                        obj_val = json.loads(
                            bytes.fromhex(cinp["raw_hex"]).decode("utf-8"),
                            object_pairs_hook=_reject_duplicate_json_keys,
                            parse_constant=_reject_json_constant,
                        )
                    except Exception as exc:
                        errors.append(f"wire_validate admit {cid}: failed to parse raw_hex JSON: {exc}")
                        continue
                if not isinstance(obj_val, dict):
                    errors.append(f"wire_validate admit {cid}: parsed payload is not a JSON object")
                    continue
                obj_t = obj_val.get("type")
                if not isinstance(obj_t, str) and isinstance(obj_val.get("payload"), dict):
                    obj_t = obj_val["payload"].get("type")
                if not isinstance(obj_t, str) or obj_t not in object_types:
                    errors.append(f"wire_validate admit {cid}: unregistered type {obj_t!r}")
                    continue
                wire_types_seen.add(obj_t)
                sref = object_types[obj_t]["schema"]
                spath_p, sfrag = sref.split("#", 1) if "#" in sref else (sref, "")
                if sfrag:
                    target_sc: dict[str, Any] = {
                        "$schema": schema_draft,
                        "$ref": f"{base_url}/schemas/{Path(spath_p).name}#{sfrag}",
                    }
                else:
                    target_sc = schema_docs[spath_p]
                val_errs = list(jsonschema.Draft202012Validator(target_sc, registry=_schema_reg).iter_errors(obj_val))
                if val_errs:
                    errors.append(
                        f"wire_validate admit {cid} ({obj_t}): Draft 2020-12 schema mismatch: {val_errs[0].message}"
                    )
                if obj_t == "curator-provider-envelope/2":
                    if obj_val.get("verdict") == "refuse":
                        ref_errs = list(
                            jsonschema.Draft202012Validator(_refusal_payload_sc, registry=_schema_reg).iter_errors(
                                obj_val.get("payload")
                            )
                        )
                        if ref_errs:
                            errors.append(
                                f"wire_validate admit {cid} (provider refusal payload): ProviderRefusalPayload mismatch: {ref_errs[0].message}"
                            )
                    else:
                        rmeta = _prov_role_by_proto.get(obj_val.get("role"))
                        op_bind = (rmeta or {}).get("operation_schemas", {}).get(obj_val.get("operation"))
                        direction = obj_val.get("direction")
                        if isinstance(op_bind, dict) and direction in ("request", "response"):
                            op_ref = op_bind.get(direction, "")
                            op_def = op_ref[len("#/$defs/"):] if op_ref.startswith("#/$defs/") else op_ref
                            op_sc = {
                                "$schema": schema_draft,
                                "$ref": f"{base_url}/schemas/curator-provider-ops.schema.json#/$defs/{op_def}",
                            }
                            op_errs = list(jsonschema.Draft202012Validator(op_sc, registry=_schema_reg).iter_errors(obj_val.get("payload")))
                            if op_errs:
                                errors.append(
                                    f"wire_validate admit {cid} (provider-op {obj_val.get('role')}:{obj_val.get('operation')}:{direction}): schema mismatch: {op_errs[0].message}"
                                )
        except Exception as exc:
            errors.append(f"W4.2 Gate 3 schema parity check failed unexpectedly: {exc}")

        missing_types = set(object_types) - wire_types_seen
        if missing_types:
            errors.append(f"missing wire_validate admits for registered object types: {sorted(missing_types)}")

    # W4.2 Gate 4 (T-1 zero-dep & B-03): Un-resigned verify_trust_ticket refusal guard + smt256_verify expected_denials_root guard
    vtt_crypto_exempt = {
        "CRYPTO_SIGNATURE_INVALID",
        "CRYPTO_KEY_INVALID",
        "CRYPTO_SUITE_POLICY_DENIED",
        "CRYPTO_ALG_DENIED",
        "CRYPTO_ALG_UNSUPPORTED",
        "WIRE_MEMBER",
        "WIRE_STRING",
    }
    try:
        tools_dir_str = str(ROOT / "tools")
        if tools_dir_str not in sys.path:
            sys.path.insert(0, tools_dir_str)
        import curator_pqc as _pqc  # type: ignore

        def _verify_registry_sig_lint(rec: dict[str, Any], allow_lf: bool = False) -> str | None:
            if not isinstance(rec, dict) or not isinstance(rec.get("payload"), dict) or not isinstance(rec.get("signatures"), dict):
                return "missing payload/signatures"
            pol = rec["signatures"].get("policy")
            sigs = rec["signatures"].get("sigs")
            if not isinstance(pol, dict) or not isinstance(sigs, list) or not sigs:
                return "missing signatures.policy/sigs"
            alg = pol.get("alg")
            pks = pol.get("pks", [])
            rtype = rec["payload"].get("type")
            if not isinstance(alg, str) or not isinstance(rtype, str) or not isinstance(pks, list):
                return "invalid alg/type/pks"
            try:
                canon = _jcs_encode_lint(rec["payload"], allow_lf=allow_lf).encode("utf-8")
            except Exception as exc:
                return f"jcs_encode failed: {exc}"
            dig = _h_tag512_lint(rtype, canon)
            for se in sigs:
                if not isinstance(se, dict) or type(se.get("i")) is not int or not (0 <= se["i"] < len(pks)):
                    return "invalid sig index"
                ok, reason = _pqc.verify_encoded_signature(
                    alg, pks[se["i"]], se.get("sig", ""), dig, encoding="base64url", domain_prefix="curator-v2"
                )
                if not ok:
                    return f"{rtype} sig[{se['i']}] failed ({reason})"
            return None

        def _verify_ckpt_sigs_lint(ckpt: dict[str, Any], anchors_by_id: dict[str, dict[str, Any]], label: str) -> str | None:
            if not isinstance(ckpt, dict) or not isinstance(ckpt.get("witness_signatures"), list) or not ckpt["witness_signatures"]:
                return f"{label}: missing witness_signatures"
            body = {k: v for k, v in ckpt.items() if k != "witness_signatures"}
            try:
                canon = _jcs_encode_lint(body).encode("utf-8")
            except Exception as exc:
                return f"{label}: jcs_encode failed: {exc}"
            dig_512 = _h_tag512_lint("curator-registry-checkpoint/2", canon)
            dig_256 = _h_tag_lint("curator-registry-checkpoint/2", canon)
            for ws in ckpt["witness_signatures"]:
                if not isinstance(ws, dict):
                    return f"{label}: non-object witness signature"
                kid = ws.get("key_id")
                alg = ws.get("alg")
                anc = anchors_by_id.get(kid) if isinstance(kid, str) else None
                if not isinstance(anc, dict) or not isinstance(alg, str):
                    return f"{label}: witness key_id={kid!r} not in trust_anchors"
                ameta = crypto_algs.get(alg, {})
                is_pq = ("signature_set" in ws) or int(ameta.get("pq_category", 0)) >= 1
                dig = dig_512 if is_pq else dig_256
                enc = ameta.get("encoding", "base64url")
                if "signature_set" in ws and isinstance(ws["signature_set"], dict):
                    pol = ws["signature_set"].get("policy", {})
                    pks = pol.get("pks", [])
                    for se in ws["signature_set"].get("sigs", []):
                        ok, reason = _pqc.verify_encoded_signature(alg, pks[se["i"]], se.get("sig", ""), dig, encoding="base64url", domain_prefix="curator-v2")
                        if not ok:
                            return f"{label}: witness threshold sig failed ({reason})"
                else:
                    pk_str = anc.get("pubkey", "")
                    ok, reason = _pqc.verify_encoded_signature(alg, pk_str, ws.get("sig", ""), dig, encoding=enc, domain_prefix="curator-v2")
                    if not ok:
                        return f"{label}: witness sig for {kid!r} failed ({reason})"
            return None

        for cid, case in sorted(all_vector_ids.items()):
            if case.get("runner") != "trust_proof_gate":
                continue
            cinp = case.get("inputs", {})
            exp = case.get("expected", {})
            # W4.2 Gate 4 (B-03): smt256_verify refusal vectors must carry expected_denials_root (preventing vacuous denials_root typos)
            if cinp.get("op") == "smt256_verify" and exp.get("verdict") in ("refuse", "close", "pending_close"):
                if exp.get("refusal_code") != "WIRE_MEMBER" and "missing-root" not in cid and "bad-expected-denials-root" not in cid:
                    edr = cinp.get("expected_denials_root")
                    if not isinstance(edr, str) or not re.fullmatch(r"[0-9a-f]{64}", edr):
                        errors.append(
                            f"smt256_verify refusal {cid} ({exp.get('refusal_code')}): missing/invalid 64-hex expected_denials_root (B-03)"
                        )
                continue
            if cinp.get("op") != "verify_trust_ticket":
                continue
            if exp.get("verdict") not in ("refuse", "close", "pending_close"):
                continue
            if exp.get("refusal_code") in vtt_crypto_exempt:
                continue
            ticket = cinp.get("ticket")
            if not isinstance(ticket, dict):
                errors.append(f"verify_trust_ticket refusal {cid}: ticket must be a dict")
                continue
            anchors_list = cinp.get("trust_anchors", [])
            anchors_by_id = {
                a["key_id"]: a for a in anchors_list if isinstance(a, dict) and isinstance(a.get("key_id"), str)
            }
            rel_err = _verify_registry_sig_lint(ticket.get("release"), allow_lf=False)
            if rel_err:
                errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned release ({rel_err})")
            for ni, nrec in enumerate(ticket.get("notarizations", [])):
                nerr = _verify_registry_sig_lint(nrec, allow_lf=True)
                if nerr:
                    errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned notarizations[{ni}] ({nerr})")
            for si, srec in enumerate(ticket.get("state_records", [])):
                serr = _verify_registry_sig_lint(srec, allow_lf=False)
                if serr:
                    errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned state_records[{si}] ({serr})")
            ck_err = _verify_ckpt_sigs_lint(ticket.get("checkpoint"), anchors_by_id, "checkpoint")
            if ck_err:
                errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned {ck_err}")
            rip = ticket.get("release_inclusion_proof")
            if isinstance(rip, dict) and "entry_checkpoint" in rip:
                ec_err = _verify_ckpt_sigs_lint(rip["entry_checkpoint"], anchors_by_id, "release.entry_checkpoint")
                if ec_err:
                    errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned {ec_err}")
            for ni, np in enumerate(ticket.get("notarization_inclusion_proofs", [])):
                if isinstance(np, dict) and "entry_checkpoint" in np:
                    ec_err = _verify_ckpt_sigs_lint(np["entry_checkpoint"], anchors_by_id, f"notarization_inclusion_proofs[{ni}].entry_checkpoint")
                    if ec_err:
                        errors.append(f"verify_trust_ticket refusal {cid} ({exp.get('refusal_code')}): un-resigned {ec_err}")
    except Exception as exc:
        errors.append(f"W4.2 Gate 4 verify_trust_ticket signature guard failed: {exc}")

    # W4.2 Gate 6: RUNNERS.md <-> reference verifier default-parity guard
    verifier_path = ROOT / "tools" / "curator_verifier.py"
    if runners_md_path.is_file() and verifier_path.is_file():
        rmd_txt = runners_md_path.read_text(encoding="utf-8")
        ver_txt = verifier_path.read_text(encoding="utf-8")
        default_parity_checks = (
            (
                'mode?="full"' in rmd_txt,
                'r.get("mode", "full")' in ver_txt and 'r.get("mode", "runtime")' not in ver_txt,
                'dependency_resolve mode?="full"',
            ),
            (
                "has_package_resolved?=false" in rmd_txt,
                'inp.get("has_package_resolved", False)' in ver_txt and 'inp.get("has_package_resolved", True)' not in ver_txt,
                "build_swiftpm has_package_resolved?=false",
            ),
            (
                "has_cargo_lock?=false" in rmd_txt,
                'inp.get("has_cargo_lock", False)' in ver_txt and 'inp.get("has_cargo_lock", True)' not in ver_txt,
                "build_rust has_cargo_lock?=false",
            ),
            (
                "sealed_before_verify?=false" in rmd_txt and "sealed_before_verify=true" not in rmd_txt,
                'inp.get("sealed_before_verify", False)' in ver_txt and 'inp.get("sealed_before_verify", True)' not in ver_txt,
                "crash_recover sealed_before_verify?=false (CP-8 & CP-10)",
            ),
            (
                'phase?="preimage_verified"' in rmd_txt,
                'inp.get("phase", "preimage_verified")' in ver_txt,
                'crash_recover phase?="preimage_verified"',
            ),
            (
                'lease_mode?="shared"' not in rmd_txt and "NO implicit" in rmd_txt,
                'inp.get("lease_mode", "shared")' not in ver_txt and 'inp.get("lease_mode") == "shared"' in ver_txt,
                'lease_and_exec lease_mode has NO "shared" default',
            ),
        )
        for doc_ok, code_ok, desc in default_parity_checks:
            if not doc_ok:
                errors.append(f"W4.2 Gate 6 default parity: vectors/RUNNERS.md drifted from {desc}")
            if not code_ok:
                errors.append(f"W4.2 Gate 6 default parity: reference verifier drifted from {desc}")

    # 7. Validate legacy-p1-tracker.json (19 P1 obligations & version parity)
    p1_path = ROOT / "conformance" / "legacy-p1-tracker.json"
    p1_summary: dict[str, int] = {"planned": 0, "rule-authored": 0, "vectored": 0}
    if not p1_path.is_file():
        errors.append("conformance/legacy-p1-tracker.json: missing")
    else:
        p1_doc = load_json(p1_path)
        if p1_doc.get("version") != version:
            errors.append(
                f"conformance/legacy-p1-tracker.json: version {p1_doc.get('version')!r} != {version!r}"
            )
        obls = p1_doc.get("obligations", [])
        if len(obls) != 19:
            errors.append(
                f"conformance/legacy-p1-tracker.json: expected 19 P1 obligations, found {len(obls)}"
            )
        seen_clusters: set[str] = set()
        for ob in obls:
            cid = ob["cluster"]
            if cid in seen_clusters:
                errors.append(f"conformance/legacy-p1-tracker.json: duplicate cluster {cid!r}")
            seen_clusters.add(cid)
            st = ob.get("status")
            if st not in p1_summary:
                errors.append(f"conformance/legacy-p1-tracker.json: invalid status {st!r} on {cid}")
            else:
                p1_summary[st] += 1
            if st in ("rule-authored", "vectored"):
                if not ob.get("rule_ids"):
                    errors.append(f"conformance/legacy-p1-tracker.json: {cid} status={st} requires rule_ids")
                for rid in ob.get("rule_ids", []):
                    if rid not in rules:
                        errors.append(
                            f"conformance/legacy-p1-tracker.json: {cid} references unknown rule {rid!r}"
                        )
            if st == "vectored":
                if not ob.get("vector_ids"):
                    errors.append(f"conformance/legacy-p1-tracker.json: {cid} status=vectored requires vector_ids")
                for vid in ob.get("vector_ids", []):
                    if vid not in all_vector_ids:
                        errors.append(
                            f"conformance/legacy-p1-tracker.json: {cid} references unknown vector {vid!r}"
                        )

    # 8. Check relative Markdown links & forbid local absolute paths across tracked files
    all_text_files = [
        p
        for p in sorted(ROOT.rglob("*"))
        if p.is_file()
        and p.suffix in {".md", ".json", ".yml", ".yaml"}
        and not any(part in {".git", ".venv", ".temp", "dist", "site"} for part in p.parts)
    ]
    for fp in all_text_files:
        rel = fp.relative_to(ROOT).as_posix()
        text = fp.read_text(encoding="utf-8")
        if LOCAL_PATH_RE.search(text):
            errors.append(f"{rel}: contains forbidden local absolute path")
        if fp.suffix == ".md":
            stripped = re.sub(r"```.*?```", "", text, flags=re.S)
            for m in MD_LINK_RE.finditer(stripped):
                target = m.group(1).strip()
                if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = target.split("#", 1)[0]
                if not target_path:
                    continue
                resolved = (fp.parent / target_path).resolve()
                if not resolved.exists():
                    errors.append(f"{rel}: broken relative link -> {target!r}")

    # 9. Build deterministic conformance/spec-graph.json
    try:
        normative_tree_sha = compute_normative_tree_sha256(cfg)
    except ValueError as exc:
        errors.append(str(exc))
        normative_tree_sha = ""

    vector_hash = hashlib.sha256()
    for vector_path in vector_files:
        vector_hash.update(vector_path.relative_to(ROOT).as_posix().encode() + b"\x00" +
                           sha256_bytes(vector_path.read_bytes()).encode("ascii") + b"\n")
    if runners_md_path.is_file():
        for name, pin in (("vectors_tree_sha256", vector_hash.hexdigest()),
                          ("public_suffix_list_sha256", cfg.get("public_suffix_list_sha256"))):
            recorded = re.findall(rf"`{name}` pin[^\n`]*`([0-9a-f]{{64}})`", runners_md_text)
            if recorded != [pin]:
                errors.append(f"vectors/RUNNERS.md §2: missing or stale {name} pin")
    graph = {
        "protocol": cfg["protocol"],
        "version": version,
        "maturity": cfg["maturity"],
        "spec_base_url": base_url,
        "vectors_tree_sha256": vector_hash.hexdigest(),
        "canonical_ndjson_sha256": {name: result[1] for name, result in computed_ndjson.items()},
        "normative_tree_sha256": normative_tree_sha,
        "counts": {
            "registries": len(registries),
            "modules": len(modules),
            "crypto_algorithms": len(crypto_algs),
            "mti_pqc_signatures": pqc_sig_count,
            "object_types": len(object_types),
            "core_object_types": sum(t.get("module") == "core" for t in object_types.values()),
            "wire_types_covered": len(wire_types_seen),
            "refusal_codes": len(refusal_codes),
            "provider_roles": len(provider_roles),
            "provider_operations": sum(len(r["operations"]) for r in provider_roles.values()),
            "commands": len(registries.get("commands.json", {}).get("commands", [])),
            "profiles": len(list((ROOT / "profiles").glob("PROFILE-*.md"))),
            "trust_tiers": len(registries.get("trust-tiers.json", {}).get("tiers", [])),
            "core_refusal_codes": sum(c.get("module") == "core" for c in refusal_codes.values()),
            "optional_refusal_codes": sum(c.get("module") != "core" for c in refusal_codes.values()),
            "schemas": len(schema_files),
            "rules": len(rules),
            "vector_suites": len(vector_files),
            "vector_cases": len(all_vector_ids),
            "refusal_coverage_pct": int(refusal_coverage_pct) if refusal_coverage_pct == 100 else refusal_coverage_pct,
        },
        "fixture_dispositions": migration,
        "legacy_p1_obligations": p1_summary,
        "modules": sorted(modules.keys()),
        "rules": {k: rules[k] for k in sorted(rules.keys())},
    }
    graph_bytes = (json.dumps(graph, indent=2, sort_keys=True) + "\n").encode("utf-8")
    graph_path = ROOT / "conformance" / "spec-graph.json"

    if check_graph:
        if not graph_path.is_file() or graph_path.read_bytes() != graph_bytes:
            errors.append(
                "conformance/spec-graph.json is out of date; run `make graph` to regenerate"
            )
    # W4.2 Gate 7 (S-06): Forward rule check, reverse rule coverage check (incl. PR-TOOL-004), & rule-module vs case-module parity
    if graph_path.is_file() or emit_graph:
        try:
            graph_on_disk = graph if emit_graph else load_json(graph_path)
            graph_rules = graph_on_disk.get("rules", {})
            if isinstance(graph_rules, dict):
                rule_hit_counts: dict[str, int] = {r: 0 for r in graph_rules}
                mod_by_profile_doc = {
                    m["owning_doc"]: m["id"]
                    for m in modules.values()
                    if isinstance(m.get("owning_doc"), str) and m["owning_doc"].startswith("profiles/")
                }
                for cid, case in sorted(all_vector_ids.items()):
                    c_rids = case.get("rule_ids", [])
                    c_rmods: set[str] = set()
                    for rid in c_rids:
                        if rid not in graph_rules:
                            errors.append(
                                f"W4.2 Gate 7 rule coverage: vector {cid!r} rule_id {rid!r} missing from conformance/spec-graph.json"
                            )
                        else:
                            rule_hit_counts[rid] += 1
                            rdoc = graph_rules[rid].get("doc", "")
                            c_rmods.add(mod_by_profile_doc.get(rdoc, "core"))
                    # S-06 rule-module vs case-module parity: when ALL rule_ids belong to one optional module M, case.module must be M
                    if len(c_rmods) == 1:
                        only_mod = next(iter(c_rmods))
                        if only_mod != "core" and case.get("module") != only_mod:
                            errors.append(
                                f"W4.2 Gate 7 (S-06): vector {cid!r} cites only {only_mod!r} rule(s) {c_rids!r} but declares module={case.get('module')!r}"
                            )
                # S-06 reverse rule coverage: every vectored rule (all non-prose-only normative rules, explicitly including PR-TOOL-004 & CR-MNFT-004A) must have >= 1 vector
                prose_only_rules = {
                    "CR-ARCH-003", "CR-ARCH-004", "CR-ARCH-005", "CR-ARCH-008",
                    "CR-ARCH-009", "CR-ARCH-012", "CR-ARCH-013",
                    "CR-CLI-004", "CR-CLI-007",
                    "CR-HOME-010", "CR-HOME-011",
                    "CR-LOCK-009", "CR-LOCK-014",
                    "CR-MNFT-001", "CR-MNFT-004", "CR-MNFT-011",
                    "PR-ASSH-005", "PR-SESS-006",
                }
                for rid, cnt in sorted(rule_hit_counts.items()):
                    if cnt == 0 and rid not in prose_only_rules:
                        errors.append(
                            f"W4.2 Gate 7 (S-06): normative rule {rid!r} ({graph_rules[rid].get('doc')}) has 0 vectors (reverse coverage gap)"
                        )
        except Exception as exc:
            errors.append(f"conformance/spec-graph.json: invalid JSON during Gate 7 check: {exc}")

    for w in warnings:
        print(f"WARN: {w}", file=sys.stderr)
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        print(f"speclint FAILED ({len(errors)} error(s))", file=sys.stderr)
        return 1

    if emit_graph:
        graph_path.parent.mkdir(parents=True, exist_ok=True)
        graph_path.write_bytes(graph_bytes)

    print(
        f"speclint OK: version={version}, registries={len(registries)}, "
        f"modules={len(modules)}, provider_roles={len(provider_roles)}, mti_pqc_sigs={pqc_sig_count}, "
        f"refusal_codes={len(refusal_codes)}, object_types={len(object_types)}, "
        f"schemas={len(schema_files)}, wire_coverage={len(wire_types_seen)}/{len(object_types)}, rules={len(rules)}, "
        f"operations={graph['counts']['provider_operations']}, profiles={graph['counts']['profiles']}, "
        f"commands={graph['counts']['commands']}, trust_tiers={graph['counts']['trust_tiers']}, "
        f"core_codes={graph['counts']['core_refusal_codes']}, optional_codes={graph['counts']['optional_refusal_codes']}, "
        f"legacy_p1={p1_summary}, normative_tree_sha256={graph['normative_tree_sha256'][:16]}..."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator Specification v2 Linter")
    parser.add_argument("--emit-graph", action="store_true", help="Write conformance/spec-graph.json")
    parser.add_argument(
        "--check-graph", action="store_true", help="Verify conformance/spec-graph.json is up to date"
    )
    parser.add_argument(
        "--set-base-url",
        metavar="URL",
        help="Atomically update spec_base_url and all schema $id URIs",
    )
    parser.add_argument(
        "--allow-no-jsonschema",
        action="store_true",
        help="Allow non-release local lint without jsonschema installed (DEC-24; prints notice to stderr; forbidden with --check-graph or --emit-graph)",
    )
    args = parser.parse_args()

    if args.set_base_url:
        return set_base_url(args.set_base_url)
    return lint(
        emit_graph=args.emit_graph,
        check_graph=args.check_graph,
        allow_no_jsonschema=args.allow_no_jsonschema,
    )


if __name__ == "__main__":
    sys.exit(main())
