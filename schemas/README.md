# Curator v2 Closed JSON Schemas (`schemas/`)

All 26 schemas in this directory follow **JSON Schema Draft 2020-12** with strict `additionalProperties: false` enforcement, RE2-safe regex patterns, pure ASCII keys, and Draft 2020-12 `oneOf`/`anyOf` parent-property safety (verified mechanically by [`tools/speclint.py`](../tools/speclint.py)). Every canonical object type in [`registry/object-types.json`](../registry/object-types.json) (35/35 types) maps to an exact closed schema or `#/$defs/<Type>` fragment here.

| Schema | Owning Spec / Profile | Canonical Object Types |
| --- | --- | --- |
| [`curator-common.schema.json`](curator-common.schema.json) | `SPEC-01` | Common `$defs` (`Uint53`, `TaggedDigest`, `SafeName`, `KernelFileID`, `ArtifactIdentity`, `SignatureAlgorithm`, `Extensions`) |
| [`curator-skill.schema.json`](curator-skill.schema.json) | `SPEC-02` | `curator-skill/2` |
| [`curator-skillfile.schema.json`](curator-skillfile.schema.json) | `SPEC-02` | `curator-skillfile/2` |
| [`curator-context-manifest.schema.json`](curator-context-manifest.schema.json) | `SPEC-02` | `curator-context-manifest/2` |
| [`curator-lock.schema.json`](curator-lock.schema.json) | `SPEC-03` | `curator-lock/2` |
| [`curator-install-marker.schema.json`](curator-install-marker.schema.json) | `SPEC-03` | `curator-install-marker/2` |
| [`curator-entry-ownership.schema.json`](curator-entry-ownership.schema.json) | `SPEC-03` | `curator-entry-ownership/2` |
| [`curator-journal.schema.json`](curator-journal.schema.json) | `SPEC-03` | `curator-journal/2` |
| [`curator-consumer-registry.schema.json`](curator-consumer-registry.schema.json) | `SPEC-03` | `curator-consumer-registry/2` |
| [`curator-config-system.schema.json`](curator-config-system.schema.json) | `SPEC-04` | `curator-config-system/2` |
| [`curator-config-machine.schema.json`](curator-config-machine.schema.json) | `SPEC-04` | `curator-config-machine/2` |
| [`curator-workspace-trust.schema.json`](curator-workspace-trust.schema.json) | `SPEC-04` | `curator-workspace-trust/2` |
| [`curator-provider-envelope.schema.json`](curator-provider-envelope.schema.json) | `SPEC-05` | `curator-provider-envelope/2` |
| [`curator-projection-plan.schema.json`](curator-projection-plan.schema.json) | `SPEC-05` | `curator-projection-plan/2` |
| [`curator-launch-spec.schema.json`](curator-launch-spec.schema.json) | `SPEC-05` | `curator-launch-spec/2` |
| [`curator-generation-manifest.schema.json`](curator-generation-manifest.schema.json) | `SPEC-06` | `curator-generation-manifest/2` |
| [`curator-home-marker.schema.json`](curator-home-marker.schema.json) | `SPEC-06` | `curator-home-marker/2` |
| [`curator-home-lease.schema.json`](curator-home-lease.schema.json) | `SPEC-06` | `curator-home-lease/2` |
| [`curator-session.schema.json`](curator-session.schema.json) | `SPEC-06` / `PROFILE-session-host-v1` | `curator-session-record/2`, `curator-session-liveness/2`, `curator-session-operation/2` |
| [`curator-session-import.schema.json`](curator-session-import.schema.json) | `PROFILE-session-import-v1` | `curator-import-bundle/2`, `curator-import-receipt/2` |
| [`curator-qualification.schema.json`](curator-qualification.schema.json) | `SPEC-06` / `PROFILE-harness-qualification-v1` | `curator-network-qualified/2`, `curator-qualification-record/2` |
| [`curator-cli-envelope.schema.json`](curator-cli-envelope.schema.json) | `SPEC-07` | `curator-cli-envelope/2` |
| [`curator-trust-records.schema.json`](curator-trust-records.schema.json) | `PROFILE-registry-service-v1` / `PROFILE-seallink-trust-v1` | `curator-registry-checkpoint/2`, `curator-trust-ticket/2`, `curator-offline-bundle/2`, `seallink-release/1`, `seallink-notary/1`, `seallink-log-revocation/1`, `seallink-log-reinstatement/1`, `seallink-ticket/1` |
| [`curator-mcp.schema.json`](curator-mcp.schema.json) | `PROFILE-mcp-v1` | `curator-mcp-lock/2` |
| [`curator-project-context.schema.json`](curator-project-context.schema.json) | `PROFILE-project-context-v1` | `curator-project-context/2` |
| [`runner-contract.schema.json`](runner-contract.schema.json) | `CONFORMANCE.md` | Executable conformance vector suite contract |
