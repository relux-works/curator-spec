# Curator v2 Conformance Vector Runner Contract (`2.0.0-draft.2`)

- **Version:** `2.0.0-draft.2`
- **Status:** `decided` (All 17 pure-function runners & all 9 vector suites live, 100% refusal coverage across 75/75 orthogonal codes)
- **Companion Schema:** [`schemas/runner-contract.schema.json`](../schemas/runner-contract.schema.json)
- **Normative Language:** RFC 2119 and RFC 8174

---

## 1. Purpose & Clean-Room Implementability (`B-04`)

This document defines the complete, language-independent execution contract for all pure-function conformance suites under `vectors/*.json` so that independent clean-room implementations (Go `curator`, Python `cocoaskills`, Rust Core, or any third-party verifier) execute 100% of vectors strictly from the normative corpus (`spec/`, decided `profiles/PROFILE-*.md`, `registry/`, `data/`, `schemas/`, `CONFORMANCE.md`, `OPEN-QUESTIONS.md`, and this document) without reading `tools/`.

Runners fall into two explicit categories:

1. **Wire, Crypto & Algorithmic Runners (10 runners):** Execute directly on real protocol wire bytes, JSON documents, SHA-256/512 directory trees, URI/endpoint strings, SemVer tag sets, RFC 9162 Merkle inclusion & consistency proofs, Fixed-Depth-256 SMT proofs, OSC 7501/7577 wire frames + HMAC-SHA256, and `data/go-audited-vendor-asm.json` SHA-256 pins (`wire_validate`, `jcs_canonical`, `artifact_target_id`, `repo_cache_key`, `dir_tree_digest`, `crypto_policy`, `http_redirects`, `git_resolve_and_delta`, `verdict_compose`, and the cryptographic ops of `profile_gate` / `trust_proof_gate`).
2. **Pure-Function State-Machine Decision-Table Runners (7 runners + stateful profile ops):** Evaluate the normative control-plane state transitions (`SPEC-03`..`SPEC-07` and Profile gates) on explicit, self-contained state projections documented in §4.2 below so every edge transition is deterministically verifiable without OS side effects; live OS/filesystem/process parity is additionally enforced by the Black-Box Live Differential & Cross-Over Relay Gate (`CONFORMANCE.md §5`).

---

## 2. Canonical NDJSON Output Contract (`--emit-ndjson`)

Every conforming runner MUST support an `--emit-ndjson` mode writing one Restricted RFC 8785 JCS JSON object per line, sorted lexicographically by `(suite, case_id)`:

```json
{"case_id":"...","module":"core","outputs_sha256":"<64-hex-or-null>","refusal_code":"WIRE_MEMBER","suite":"wire-jcs-and-hashes","verdict":"refuse"}
```

- On `Admit`: `"verdict":"admit"`, `"refusal_code":null`.
- On `Refuse`, `Close`, or `PendingClose`: `"verdict":"refuse"|"close"|"pending_close"`, `"refusal_code":"<CODE>"` matching [`registry/refusal-codes.json`](../registry/refusal-codes.json).
- `outputs_sha256` (`B-09`): lowercase hex `SHA-256(JCS(outputs))` whenever the runner returns non-empty `outputs`, else `null` — guaranteeing that two implementations computing different `tree_digest`, `target_sha256`, `cache_key`, `resolved_commit`, `scan_surface_digest`, `project_id`, or `rendered_sha256` can NEVER match on `canonical_ndjson_sha256`.
- `canonical_ndjson_sha256` is the lowercase hex SHA-256 of the UTF-8 LF-terminated NDJSON byte stream and MUST be byte-identical across Go, Python, and Rust implementations (`CONFORMANCE.md §3`).

---

## 3. Explicit Runner Defaults (Zero Hidden Implicit Behavior)

Unless overridden inside `case.inputs`, every runner instantiates with these exact defaults:

| Parameter | Input Key | Default Value |
| --- | --- | --- |
| Enabled modules | `enabled_modules` | `["core"]` (profile-specific ops default to `["core", "<owning-module>"]` unless `enabled_modules` is explicitly provided) |
| Require canonical JCS | `require_canonical` | `false` (automatically enforced for all `signed: true` types in `registry/object-types.json`) |
| Minimum signature suite | `min_suite` | `"pqc-or-hybrid"` |
| Denied algorithms | `denied_algorithms` | `[]` |
| Read-only mode | `read_only` | `false` |
| Tree hash algorithm | `alg` | `"sha256"` |
| Tree walk source mode | `source_mode` | `"runtime_walk"` (`runtime_walk \| archive \| git`) |
| HTTP max redirects | `max_redirects` | `9` (`registry/limits.json`) |
| HTTP stall / overall timeout | `stall_ms` / `overall_ms` | `30000` / `300000` (`<= 0` refuses `CONFIG_KNOB_UNKNOWN`) |
| Clock skew allowance | `clock_skew_seconds` | `300` (`registry/limits.json`) |
| Platform | `platform` | `"darwin"` (overridden per platform vector) |

---

## 4. Exact Per-Runner Input & Output Contract (`schemas/runner-contract.schema.json`)

### 4.1 Direct Wire, Crypto & Algorithmic Runners (No `op` Discriminator)

| Runner | Normative Source | Input Keys (`case.inputs`) | Output Keys (`expected.outputs`) |
| --- | --- | --- | --- |
| `wire_validate` | `SPEC-01 §5` | One of `raw_hex` (hex bytes), `raw_text` (UTF-8 string), or `doc` (JSON object encoded via JCS); optional `non_regular_input` (bool), `max_ingress_bytes` (int, default `16777216`), `max_object_bytes` (int, default `object-types.json#max_bytes`), `require_canonical` (bool), `is_machine_state` (bool, default `true`), `expected_type` (str), `enabled_modules` (str[]), `known_critical_extensions` (str[]). Enforces 8-step pipeline including pre-parse lexical depth `<= 64`, lexical lone UTF-16 surrogate ban BEFORE duplicate-key check (`B12`), legacy v1 `schema_version` sniff BEFORE canonical JCS check (`B2`), U+2028/U+2029 bans, automatic canonical JCS + zero-`null` ban for all `signed: true` objects, exact `#/$defs/...` Draft 2020-12 closed schema validation, `UnsignedDecimal128` range checks, `modules[]` any-of gating, and `min_spec_version`. | `type` (str) |
| `jcs_canonical` | `SPEC-01 §2` | `doc` (JSON value). | `jcs` (str), `sha256` (64-hex) |
| `artifact_target_id` | `SPEC-01 §3.2` | `artifact_identity` (`ArtifactIdentity` object). Validates schema and `registry/artifact-schemes.json#fixed_params` (e.g., `fsverity-sha256` `block_size=4096`), then computes `H_tag("seallink-artifact-id/1", JCS({"digest","scheme"}))` strictly excluding `params`. | `target_sha256` (64-hex) |
| `repo_cache_key` | `SPEC-01 §3.3`, `SPEC-02 §6` | `endpoint` (str). Validates closed per-transport endpoint grammar (forbidding `ext::`, non-`http`/`https`/`ssh` schemes, `%` in authority, HTTP(S) userinfo, SSH passwords, leading-`-` user/host/path, single-letter SCP hosts, control chars, `>`2048 bytes), then computes `SHA256("curator-repo-cache-key/2\x00" \|\| endpoint)`. | `cache_key` (64-hex) |
| `dir_tree_digest` | `SPEC-01 §3.4`, `SPEC-03` | `entries` (`[{path, kind="file"\|"dir", content? \| content_hex?, executable?, nlink?=1}]`), optional `alg` (`sha256`\|`sha512`), `source_mode` (`runtime_walk`\|`archive`\|`git`), `max_tree_files`, `max_tree_file_bytes`, `max_tree_total_bytes`. Charges limits BEFORE ignoring OS files (`registry/ignorable-os-files.json`, runtime walk only; never in `archive`/`git`); rejects `.git` (case/Cf-insensitive), `Cf` chars, Windows devices, `~[0-9]+` 8.3 names, trailing dot/space, Unicode 15.1.0 full CaseFolding + simple uppercase (NTFS `$UpCase`, `B13`) & NFC collisions, non-regular entries, `nlink != 1`; hashes sorted leaf empty `D` and `F` records. | `tree_digest` (`<alg>:<hex>`), `file_count` (int), `dir_count` (int) |
| `crypto_policy` | `SPEC-01 §4`, `SPEC-04` | `alg` (str); optional `min_suite`, `denied_algorithms`, `enabled_modules`, `read_only`, `required_role` (str), `anchor_roles` (str[]), `now_utc`, `not_before`, `not_after`, `clock_skew_seconds`, `pubkey_hex` (checked against `crypto-algorithms.json#pubkey_bytes`), `sig_hex` (checked against `sig_bytes`), `client_version` (e.g., OpenSSH `>= 10.6`), `simulated_log_compromised`, `key_invalid`, `digest_mismatch`. | `alg`, `suite_tier`, `warnings` (str[]) |
| `http_redirects` | `SPEC-02 §6` | `initial_url` (str), `hops` (`[{status, location, resolved_ip?}]`); optional `initial_has_credentials` (bool, default `true`), `credential_bearing_body` (bool), `initial_resolved_ip`, `allow_private_ip` (bool), `max_redirects`, `stall_ms`, `overall_ms`. Enforces UTS#46 non-transitional IDNA 2008 (`ß != ss`), IPv4 & IPv4-mapped IPv6 (`::ffff:...`) SSRF blocking, `https -> http` downgrade refusal, original-origin credential stripping, and `307`/`308` credential-bearing body refusal. | `final_credentials_sent` (bool), `hop_credentials_sent` (bool[]) |
| `git_resolve_and_delta` | `SPEC-02` | `url` (str), optional `dir`, `ssh_path_options` (str[]), `dir_missing_or_symlink`, `allowed_hosts`, `missing_system_commands`, `timeout_kind` (`stall`\|`overall`), `remote_unreachable`, `expected_tag_commit`, `observed_tag_commit`, `manifest_lstat` (`symlink`\|`unreadable`\|`directory`\|`invalid_json`), `skill_md_present`, `requested_name`, `manifest_name`, `constraint` (`{revision \| tag \| range}`), `repo_tags` (`{tag: oid}`), `tag_prefix`, `old_lock_member` (`{dir?, commit?, version?}`), `new_version`. Uses strict SemVer 2.0.0 §11 numeric prerelease ordering. | `resolved_commit`, `manifest_mode`, `delta_status` (`unchanged`\|`moved`), `confirm_triggered` (bool), `missing_commands` (on refusal) |
| `verdict_compose` | `SPEC-01 §6` | `checks` (`[{observation, verdict, refusal_code?, obligation?}]`), optional `read_only` (bool), `simulate_close_commit_failure` (bool). Composes Observation + Admission + Mandatory Obligation (`Close` / `PendingClose` survives concurrent `Refuse`). | `exit_code`, `obligation_status`, `obligations_count`, `secondary_refusal_code` |
| `crash_recover` | `SPEC-03 §6` | Either store publish mode (`operation="store_publish"`, `store_publish_phase` ∈ `staged_sealed \| thawed_for_rename \| renamed_unsealed \| sealed`, `target_present?`, `l3_digest_matches?`) OR journal mode (`phase` ∈ `prepared \| staging_written \| preimage_verified \| committed`, `target_present`, `create_new?=false`, `parent_dir_file_id_matches?=true`, `file_id_matches?=true`, `staging_file_id_matches?=true`, `preimage_matches?=true`, `target_equals_staging?=false`). Enforces `CP-1..CP-8` including resealing before L3 verification and `staging_file_id` post-rename verification (`CRIT-06`). | `journal_retained` (bool), `action` (str) |

### 4.2 Dispatched Multi-Operation Runners (`case.inputs.op`)

| Runner | `op` | Input Keys (`case.inputs`) | Output Keys (`expected.outputs`) |
| --- | --- | --- | --- |
| `ownership_and_commands` | `marker_check` | `owned_paths` (str[]), `actual_entries` (`[{path, kind?}]`) | `verified_count` |
| `ownership_and_commands` | `entry_ownership` | `write_key` (str or typed `str[]` path), `owned_keys`, `existing_keys`, `duplicate_key_in_coowned_file?`, `syntax_unpreservable?` | `entry_admitted` |
| `ownership_and_commands` | `command_check` | `platform`, `current_inventory` (str[]), `locked_inventory?`, `locked_inventory_pin_present?`, `exports` (`[{command, owner}]`). Normalizes Windows suffixes (`.exe`, `.com`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.jse`, `.wsf`, `.wsh`, `.msc`, `.cpl`), rejects dotted names on Windows and `curator-`/`csk-`/`git-` prefixes (`LOW-01`). | `admitted_commands` |
| `ownership_and_commands` | `install_activation` | `defaults_profile_before` | `defaults_profile_after` |
| `ownership_and_commands` | `currentness` | `lock_wait_expired?`, `store_observation?`, `lock_corrupt?`, `marker_corrupt?`, `marker_drifted?`, `manifest_lock_mismatch?` | `currentness` |
| `policy_eval` | `parse_bool` | `raw` (accepts strictly `"true"`/`"false"` or JSON bool) | `value` (bool) |
| `policy_eval` | `system_policy_layer` | `system_owner_untrusted?`, `windows_programdata_env_mismatch?` (`B9`), `test_system_config_with_real_policy_present?`, `forbid_overlays?`, `machine_base_context?`, `system_posture?`, `allowed_endpoints?`, `system_permissions_level?`, `permissions_locked?`, `machine_permissions_level?`, `cli_permissions_level?`, `permissions_mapping?`, `launch_class?`, `bypass_qualified?`, `network_route?`, `network_sensitive_egress?`, `network_policy?`, `min_instruction_version?`, `observed_instruction_version?`. Monotone narrowing against System Policy applies unconditionally (`CRIT-04`). | `effective_permissions_level`, `origin`, `overridden_layers` |
| `policy_eval` | `implicit_bind` | `repo_edge_case?` (`shallow`\|`unborn`\|`home_rooted`), `implicit_bind_policy?` (`degrade-warn`\|`strict-refuse`) | `repo_identity_kind`, `warnings` |
| `policy_eval` | `consent_check` | `config_preconfirm_attempted?`, `requires_consent?`, `headless?`, `explicit_digest_flag_matches?`, `granted_digest?`, `target_digest?`, `granted_subject_kind?`, `target_subject_kind?`, `granted_subject_id?`, `target_subject_id?` (`HIGH-08` 4-tuple scoping) | `consent_verified` |
| `policy_eval` | `revocation_rollback` | `persisted_seq`/`observed_seq`/`persisted_root`/`observed_root` OR two-axis `persisted_checkpoint_seq`, `observed_checkpoint_seq`, `persisted_checkpoints_root`, `observed_checkpoints_root`, `persisted_revocation_seq`, `observed_revocation_seq`, `persisted_denials_root`, `observed_denials_root`, `read_only?` (`B-11`) | `new_hwm_seq`, `new_checkpoint_seq` |
| `policy_eval` | `session_import_policy` | `posture?`, `system_cross_vendor?`, `system_locked?`, `machine_cross_vendor?`, `cli_cross_vendor?`, `cross_vendor?=true`, `network_sensitive_egress?`, `target_route?`, `operator_confirmed?` | `effective_policy`, `cross_vendor_admitted` |
| `policy_eval` | `worktree_trust` | `parent_project_trusted`, `two_way_git_link_valid`, `common_git_dir_file_id_matches`, `mcp_or_scripts_delta_unapproved?` | `trust_scope`, `worktree_derived` |
| `provider_gate` | `register_provider` | `provider_id`, `provider_unregistered?`, `system_or_bundled_ids?`, `kind?`, `require_sha256?`, `executable_sha256?`, `observed_sha256?`, `ancestry_writable?` | `registered` |
| `provider_gate` | `session_host_op` | `payload_bytes?`, `expected_fencing_token?`, `observed_fencing_token?` (monotonic `>=`, `H-09`), `required_capability?`, `frozen_capabilities?`, `operation_tombstoned_or_expired?`, `previous_digest?`, `request_digest?`, `turn_input_channel?`, `turn_payload?` (`pty_bracketed` bans `0x1B`, `H-20`), `turn_observation_state?` (`pty_bracketed` requires `"awaiting_user_input"`, `B-10`), `recorded_argv?`, `executed_argv?` | `idempotent_replay`, `argv_exact` |
| `provider_gate` | `env_and_secret_check` | `raw_secret_in_carrier?`, `proposed_env_vars?`, `provider_reserved_vars?`. Enforces `registry/env-allowlist.json` reserved names, suffixes, `core_never_exports_to_child`, and `explicit_denylist_patterns` (`CRIT-03`). | `env_admitted` |
| `provider_gate` | `line_secret_encode` | `secret_value` (str), `max_encoded_line_bytes?=4094`. Rejects `\n`/`\r`/`\x00`; encodes `add -X <hex>` (`CRIT-07`). | `encoded_bytes`, `encoding` (`"hex"`) |
| `provider_gate` | `broker_tombstone` | `revocation_tombstone_active?`, `backing_store_unreadable?` | `channel_admitted` |
| `provider_gate` | `session_converter_gate` | `source_session_running?`, `posture?`, `containment_available?=true`, `converter_accessed_source_home?`, `converter_wrote_target_home?`, `target_native_session_id_exists?`, `receipt_digest_mismatch?`, `receipt_missing_core_fields?`, `publication_mode?`, `official_import_supported?` | `publication_mode`, `import_admitted` |
| `home_launch_gate` | `home_origin_check` | `legacy_v1_marker?`, `provisioning_origin?`, `observed_credential_domain?`, `exported_command_missing?` | `origin_verified`, `profile_name` |
| `home_launch_gate` | `credential_domain_check` | `present_domains?`, `unattended?`, `configured_domain?`, `binding_state?` | `domain` |
| `home_launch_gate` | `gateway_and_passthrough` | `network_route?`, `posture?`, `network_route_unavailable?`, `route_qualified?`, `witness_present?`, `required_env_pairs?`, `caller_override_env?`, `forbidden_env_vars?`, `hook_setup_invalid?`, `exclusive_root_context_requested?`, `root_context_canary_passed?`, `mcp_suppression_required?`, `mcp_suppression_qualified?`, `denied_permission_selectors?`, `denied_passthrough_selectors?`, `forbidden_args?`, `allowlisted_native_tail?`, `passthrough_args?`. Enforces case-insensitive proxy env comparison and short-flag bundling / attached values / long-flag prefix abbreviations (`HIGH-03`). | `route_and_args_admitted` |
| `home_launch_gate` | `lease_and_exec` | `existing_lease_phase?`, `existing_start_receipt?`, `session_key_held?`, `workspace_branch_in_use?`, `workspace_key_collision?`, `workspace_identity_changed?`, `workspace_claim_held?`, `lease_mode?`, `concurrent_home_safe?`, `exclusive_home_lease_held?`, `exclusive_claim_conflict?`, `liveness?`, `dependency_pin_changed?`, `workspace_file_id_changed?`, `pinned_generation_missing?`, `pinned_generation_revoked?`, `posture?`, `resume_policy?` (`rebind_always`\|`rebind_reference`\|`confirm_all`\|`pinned`), `generation_addressed_projection?`, `session_private_projection?`, `worktree_mode?`, `resume_system_lock_changed?`, `resume_capability_changed?`, `resume_reference_only_changed?`, `explicit_rebind_generation?`, `update_creates_new_generation_under_live_lease?`, `live_session_generation?`, `new_generation?`, `fencing_token?` | `transition`, `fencing_token`, `lease_retained`, `rebound_reference`, `resume_policy`, `live_session_generation`, `new_generation_published`, `live_session_mutated` |
| `home_launch_gate` | `render_root_context` | `modules` (str[], LF-only) | `rendered_sha256` |
| `cli_contract_gate` | `headless_and_confirm` | `env` (`{str: str}`), `tty_all_three?`, `requires_confirm?`, `tty_answer?` | `headless`, `confirmed` |
| `cli_contract_gate` | `enumeration_gate` | `complete` (bool), `findings_count?` | `complete`, `admitted` |
| `cli_contract_gate` | `child_exit_classify` | `has_refusal_envelope?`, `has_fd4_refusal_record?`, `refusal_code?`, `refusal_exit_code?`, `child_signal?`, `child_exit_code?` | `classified_as`, `exit_code` |
| `cli_contract_gate` | `multi_target_exit` | `target_exit_codes` (int[]) | `aggregate_exit_code`, `targets_evaluated` |
| `cli_contract_gate` | `claims_check` | `claim`, `same_user?`, `frozen_capabilities?` | `claim_admitted` |
| `cli_contract_gate` | `project_and_resume_parse` | `action` (`parse_target`\|`resolve_resume`), `target?`, `alias?`, `registered_projects?`, `root_file_id_changed?`, `outcome_unknown?`, `explicit_session_id?`, `matching_sessions?` | `resolution_kind`, `path`, `project_id`, `selected_session` |
| `profile_gate` | `tool_provision` | `enabled_modules?`, `posture?`, `uses_builtin_catalog?`, `expected_digest?`, `observed_digest?` | `tool_admitted`, `builtin_catalog` |
| `profile_gate` | `script_worker` | `enabled_modules?`, `python_flags` (requires `-E`, `-s`, `-B`, `pycache_prefix=...` per `B10`), `containment_required?`, `containment_available?` | `script_admitted`, `isolated_flags` |
| `profile_gate` | `build_go` | `enabled_modules?`, `go_mod_replaces?`, `go_embeds?`, `scan_files` (`[{path, sha256}]` or `str[]`), `uses_cgo?`, `posture?`, `allow_audited_vendor_asm?`, `build_env?`, `unsafe_files?`, `linkname_files?`, `containment_required?`, `containment_available?`. Pins verified against [`data/go-audited-vendor-asm.json`](../data/go-audited-vendor-asm.json) (`CRIT-08`). | `build_admitted`, `scan_surface_digest` |
| `profile_gate` | `build_swiftpm` | `enabled_modules?`, `platform?`, `uses_swiftpm_plugin?`, `allow_network_connections?`, `posture?`, `source_signed?`, `containment_available?` | `build_admitted` |
| `profile_gate` | `build_rust` | `enabled_modules?`, `source_files?` (bans `.cargo/config*`, `HIGH-06`), `has_cargo_lock?`, `posture?`, `source_signed?`, `containment_available?` | `build_admitted` |
| `profile_gate` | `mcp_gate` | `enabled_modules?`, `action` (`compute_project_id`\|`verify_owned_entry`\|`remove_owned_entry`\|`restore_owned_entry`), `root_path?`, `volume_id?`, `file_id?`, `inline_project_server?`, `observed_entry_digest?`, `recorded_entry_digest?`, `explicit_force_confirmed?` | `project_id`, `entry_state`, `restored` |
| `profile_gate` | `project_context_gate` | `enabled_modules?`, `workspace_trusted?`, `candidate_digest?`, `approved_digest?`, `explicit_approve?`, `composition_mode?` | `composition_mode`, `admitted` |
| `profile_gate` | `osc_frame` | `enabled_modules?`, `osc_kind` (`"7501"`\|`"7577"`), `frame` (raw wire string with `ESC ] ... ST`), plus for `7577`: `mac_key_hex`, `session_id`, `incarnation_nonce`, `last_accepted_seq?`. Verifies exact wire framing, strict base64/UTF-8, monotonic `seq`, and length-prefixed `HMAC-SHA256("curator-osc-7577/2\x00" \|\| u32be(len(sid)) \|\| sid \|\| u32be(len(nonce)) \|\| nonce \|\| u64be(seq) \|\| decoded)` (`CRIT-07`). | `osc_kind`, `decoded_bytes` |
| `profile_gate` | `gui_host` | `enabled_modules?`, `codesign_valid?`, `asar_valid?`, `isolated_instance_ok?`, `check_project_ok?` | `gui_admitted` |
| `profile_gate` | `harness_qual` | `enabled_modules?`, `qualification_record_present?`, `live_probe_mismatch?`, `requested_bypass?`, `bypass_verified?`, `recorded_semver?`, `current_semver?`, `recorded_resume_format?`, `current_resume_format?`, `backward_compat_certified?` | `qualified` |
| `profile_gate` | `attended_ssh` | `enabled_modules?`, `policy_enabled?`, `headless?`, `tty_available?`, `builtin_fido_provider?`, `posture?`, `variant_qualified?` | `attended_ssh_admitted` |
| `trust_proof_gate` | `merkle_inclusion` | `leaf_payload_hex`, `leaf_index`, `tree_size`, `audit_path` (64-hex[]), `expected_root` (64-hex). RFC 9162 §2.1.3.2 over `seallink-log-ckpt-{leaf,node}/1` (`CRIT-02`). | `verified_root` |
| `trust_proof_gate` | `merkle_consistency` | `first_size`, `second_size`, `first_root`, `second_root`, `proof` (64-hex[]), `witness_signed?`, `read_only?`. RFC 9162 §2.1.4.2 consistency proof over `seallink-log-ckpt-node/1` (`CRIT-02`). | `consistent` |
| `trust_proof_gate` | `smt256_verify` | `key_prefix` (`target:`\|`rel:`\|`act:`), `key_id` (64-hex), `state` (`absent`\|`revoked`\|`reinstated`), `state_seq?` (`uint53`, required for `revoked`/`reinstated`, forbidden for `absent`), `bitmap_hex` (64-hex), `non_empty_siblings` (64-hex[]), `expected_denials_root` (64-hex), `ticket_required_keys?`, `ticket_provided_keys?`, `read_only?`. Enforces `seallink-smt-key/1`, 256-depth folding, popcount match, non-canonical empty-sibling ban, and denial-set completeness (`CRIT-01`). | `denials_root_verified`, `state` |
| `trust_proof_gate` | `gatekeeper_eval` | `verifier_unreachable?`, `offline_bundle?`, `bundle_key_pinned?`, `checkpoint_issued_at?`, `now_utc?`, `clock_skew_seconds?`, `min_verification_tier?`, `observed_verification_tier?`, `notary_verdicts` (`pass\|fail\|inconclusive`[]), `quorum?=1` | `passes`, `gatekeeper_admitted` |

---

## 5. Suite Inventory (9 Live Suites — 100% Refusal Coverage, 19/19 Legacy P1s)

| Suite | Scope |
| --- | --- |
| `wire-jcs-and-hashes.json` | 8-step wire pipeline, JCS goldens, SealLink `SL-ARTF-002` parity, `curator-dir-tree-*`, adversary checks, PQC policy, mandatory obligations |
| `manifests-scopes-and-transport.json` | `curator-skillfile/2`, `dependencies.system_commands[]`, extensions, module gates, `G06-C16`, `G02-C01`, `G06-C24`, Git hardening, HTTP redirect stripping |
| `locks-markers-and-leases.json` | `G06-C12` legacy Clean Break, `LockEntry.requested`, unified `curator-ownership/2`, protected commands + Windows suffixes, `G06-C43`, `CP-1..CP-8` |
| `config-policy-and-trust.json` | Typed `KnobAddress`, unconditional System Policy monotone floor, two-axis permissions (`G01-C51`), `implicit_bind` (`G11-C28`), subject-scoped `DigestConsent`, rollback, `session_import.cross_vendor`, `worktree_derived` trust |
| `providers-and-envelopes.json` | Provider envelopes, `ProjectionPlan`, `LaunchSpec`, `session-host/1` 64 KiB / idempotency / `fencing_token`, hex `line_secret_encode` (`CRIT-07`), `session-converter/1` & `ImportReceipt` |
| `homes-leases-and-run.json` | Unified `curator-home-marker/2` (`G03-C67`, `G09-C01/02`), credentials (`G03-C03`), Gateway Contract A, durable leases (`G01-C22`, `G04-C01`), `SessionRecord`, `session.resume_policy` (`rebind_always < rebind_reference < confirm_all < pinned`), CoW worktree & `exclusive_claims[]` |
| `cli-and-exit-contracts.json` | `curator-cli-envelope/2`, headless/TTY confirm, enumeration completeness, child exit `H1`/`H2`, multi-target exit precedence, claims, project-first alias/path & `resume` |
| `security-conformance.json` | All 15 Standard Profiles, `G12-C35`, `G12-C01`, `G12-C17`, `G07-C05`, `G07-C13`, RFC 9162 inclusion & consistency + SMT256 proofs, raw `OSC 7501`/`7577` MACs, GUI host, attended SSH, Wave 3.5 security & clean-room regression suite |
| `refusal-coverage-matrix.json` | **100.0% (75/75 orthogonal codes)** executable coverage of every refusal code in `registry/refusal-codes.json` with paired `positive_control_id` |
