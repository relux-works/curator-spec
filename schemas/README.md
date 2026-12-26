# Curator v2 Closed JSON Schemas (`schemas/`)

- **Specification Version:** `2.0.0-draft.15`

All 33 schemas in this directory follow **JSON Schema Draft 2020-12** with strict `additionalProperties: false`, RE2-safe regex patterns, pure ASCII keys, reverse-DNS recursive `extensions`, and registry-backed open grammar for evolution axes (verified mechanically by [`tools/speclint.py`](../tools/speclint.py)). Every canonical object type in [`registry/object-types.json`](../registry/object-types.json) (55/55 types) maps to an exact closed schema or `#/$defs/<Type>` fragment here, and every registered operation in [`registry/provider-roles.json`](../registry/provider-roles.json) (70/70 operations) maps 1-to-1 into [`curator-provider-ops.schema.json`](curator-provider-ops.schema.json).

| Schema | Owning Spec / Profile | Canonical Object Types |
| --- | --- | --- |
| [`curator-common.schema.json`](curator-common.schema.json) | `SPEC-01` | Common `$defs` (`Uint53`, `PositiveUint53`, `UnsignedDecimal128`, `TaggedDigest`, `SafeName`, `ProjectID`, `RoleID`, `KernelFileID`, `KernelProcessIdentity`, `TrustAnchor`, `SealLinkThresholdPolicy`, `SealLinkSignatureSet`, `ContainmentSpec`, `ArtifactIdentity`, `EntryValue`, `Extensions`, `RecoveryAction`) |
| [`curator-skill.schema.json`](curator-skill.schema.json) | `SPEC-02` | `curator-skill/2` |
| [`curator-skillfile.schema.json`](curator-skillfile.schema.json) | `SPEC-02` | `curator-skillfile/2` |
| [`curator-context-manifest.schema.json`](curator-context-manifest.schema.json) | `SPEC-02` | `curator-context-manifest/2` |
| [`curator-launch-descriptor.schema.json`](curator-launch-descriptor.schema.json) | `SPEC-03` | `curator-launch-descriptor/1` (six sealed Windows launcher variants) |
| [`curator-lock.schema.json`](curator-lock.schema.json) | `SPEC-03` | `curator-lock/2` (incl. multi-OS `platforms`, `tool_receipt`, `build_receipt`, `mcp_pin`, `requirers`) |
| [`curator-ownership.schema.json`](curator-ownership.schema.json) | `SPEC-03` / `SPEC-06` | `curator-ownership/2` (unified `whole_file` / `seed_once` / `entry_owned` / `tree_copy` ledger) |
| [`curator-journal.schema.json`](curator-journal.schema.json) | `SPEC-03` | `curator-journal/2` (multi-step `steps[]` with `linearization_step_index`, `parent_dir_file_id` & `staging_file_id`) |
| [`curator-consumer-registry.schema.json`](curator-consumer-registry.schema.json) | `SPEC-03` | `curator-consumer-registry/2` |
| [`curator-state-internal.schema.json`](curator-state-internal.schema.json) | `SPEC-02` / `SPEC-03` / `SPEC-04` / `SPEC-06` / `PROFILE-seallink-authority-v1` | `curator-effective-context/2`, `curator-store-meta/2`, `curator-trust-state/2`, `curator-seallink-invocation-state/2`, `curator-generation-pointer/2`, `curator-lock-holder/2`, `curator-consumed-launches/2`, `curator-claims-index/2` |
| [`curator-config-system.schema.json`](curator-config-system.schema.json) | `SPEC-04` | `curator-config-system/2` |
| [`curator-config-machine.schema.json`](curator-config-machine.schema.json) | `SPEC-04` | `curator-config-machine/2`, `curator-config-profile/2` |
| [`curator-workspace-trust.schema.json`](curator-workspace-trust.schema.json) | `SPEC-04` | `curator-workspace-trust/2` (subject-scoped `DigestConsent`, two-way `worktree_derived`) |
| [`curator-provider-envelope.schema.json`](curator-provider-envelope.schema.json) | `SPEC-05` | `curator-provider-envelope/2` |
| [`curator-provider-ops.schema.json`](curator-provider-ops.schema.json) | `SPEC-05` | `curator-env-secret-frame/2` + closed per-operation request/response `$defs` for all 70/70 operations across all 12 provider roles (1-to-1 with [`registry/provider-roles.json`](../registry/provider-roles.json)) |
| [`curator-projection-plan.schema.json`](curator-projection-plan.schema.json) | `SPEC-05` | `curator-projection-plan/2` (with explicit content carriers) |
| [`curator-launch-spec.schema.json`](curator-launch-spec.schema.json) | `SPEC-05` / `SPEC-06` | `curator-launch-spec/2` |
| [`curator-generation-manifest.schema.json`](curator-generation-manifest.schema.json) | `SPEC-06` | `curator-generation-manifest/2` |
| [`curator-home-marker.schema.json`](curator-home-marker.schema.json) | `SPEC-06` | `curator-home-marker/2` |
| [`curator-home-lease.schema.json`](curator-home-lease.schema.json) | `SPEC-06` | `curator-home-lease/2` |
| [`curator-session.schema.json`](curator-session.schema.json) | `SPEC-06` / `SPEC-07` / `PROFILE-session-host-v1` | `curator-session-record/2`, `curator-session-liveness/2`, `curator-session-operation/2`, `curator-session-capability/2`, `curator-run-operation/2`, `curator-run-request/2` |
| [`curator-session-import.schema.json`](curator-session-import.schema.json) | `PROFILE-session-import-v1` | `curator-import-bundle/2`, `curator-import-receipt/2` |
| [`curator-qualification.schema.json`](curator-qualification.schema.json) | `SPEC-06` / `PROFILE-harness-qualification-v1` / `PROFILE-network-gateway-v1` | `curator-qualification-record/2` (unified signed `harness` / `gui_bundle` / `ssh_client`), `curator-route-witness/2` |
| [`curator-cli-envelope.schema.json`](curator-cli-envelope.schema.json) | `SPEC-07` | `curator-cli-envelope/2` |
| [`curator-trust-records.schema.json`](curator-trust-records.schema.json) | `PROFILE-registry-service-v1` / `PROFILE-seallink-artifact-v1` | `curator-registry-checkpoint/2`, `curator-registry-consistency/2`, `curator-registry-entries-page/2`, `curator-trust-ticket/2`, `curator-offline-bundle/2`, `curator-registry-release/2`, `curator-registry-notary/2`, `curator-registry-log-revocation/2`, `curator-registry-log-reinstatement/2`, `curator-trust-ticket-ref/2` |
| [`curator-project-context.schema.json`](curator-project-context.schema.json) | `PROFILE-project-context-v1` | `curator-project-context/2` |
| [`curator-rc1-evidence.schema.json`](curator-rc1-evidence.schema.json) | `GOVERNANCE` / `CONFORMANCE` | `curator-rc1-evidence/2` |
| [`curator-gateway-profile.schema.json`](curator-gateway-profile.schema.json) | `PROFILE-network-gateway-v1` | `curator-gateway-profile/2` |
| [`curator-local-model-profile.schema.json`](curator-local-model-profile.schema.json) | `PROFILE-network-gateway-v1` | `curator-local-model-profile/2` |
| [`curator-catalog.schema.json`](curator-catalog.schema.json) | `PROFILE-network-gateway-v1` / `PROFILE-model-fetcher-v1` | `curator-catalog/2` (`catalog.json`) |
| [`curator-launch-defaults.schema.json`](curator-launch-defaults.schema.json) | `SPEC-04` | `curator-launch-defaults/2` |
| [`curator-auth-adapter.schema.json`](curator-auth-adapter.schema.json) | `PROFILE-service-broker-v1` | `curator-auth-adapter/2` |
| [`runner-contract.schema.json`](runner-contract.schema.json) | `CONFORMANCE.md` | Executable conformance vector suite contract |
