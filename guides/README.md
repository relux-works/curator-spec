# Curator Protocol v2 Guides (`guides/`)

> **Status:** Informative (non-normative) for **Curator `2.0.0-draft.14`**. Normative requirements live exclusively in [`spec/`](../spec/), [`profiles/`](../profiles/), [`registry/`](../registry/), [`schemas/`](../schemas/), and [`vectors/`](../vectors/). If a guide ever disagrees with the normative tree, the normative tree prevails ([`GOVERNANCE.md`](../GOVERNANCE.md)).

These guides translate Curator's normative wire contracts, registries, and security profiles into practical workflows for operators, platform teams, security architects, and provider authors.

---

## Recommended Reading Order

| Audience | Recommended Path |
| --- | --- |
| **Platform Engineers & AI-Agent Operators** | [`GUIDE-04`](GUIDE-04-profiles-and-managed-homes.md) -> [`GUIDE-05`](GUIDE-05-catalogs-and-registries.md) -> [`GUIDE-06`](GUIDE-06-network-gateways-and-brokers.md) -> [`GUIDE-07`](GUIDE-07-local-models.md) |
| **Security Architects & Trust Administrators** | [`GUIDE-03`](GUIDE-03-pqc-and-seallink-trust.md) -> [`GUIDE-06`](GUIDE-06-network-gateways-and-brokers.md) -> [`GUIDE-04`](GUIDE-04-profiles-and-managed-homes.md) |
| **Protocol & Provider Implementers** | [`GUIDE-02`](GUIDE-02-authoring-providers.md) -> [`GUIDE-03`](GUIDE-03-pqc-and-seallink-trust.md) -> [`GUIDE-01`](GUIDE-01-migration-v1-to-v2.md) |
| **Teams Migrating from Curator v1** | [`GUIDE-01`](GUIDE-01-migration-v1-to-v2.md) -> [`GUIDE-04`](GUIDE-04-profiles-and-managed-homes.md) -> [`GUIDE-05`](GUIDE-05-catalogs-and-registries.md) |

---

## Operator & Workflow Guides

| Guide | Topics Covered | Normative Grounding |
| --- | --- | --- |
| [`GUIDE-04-profiles-and-managed-homes.md`](GUIDE-04-profiles-and-managed-homes.md) | Role profiles, weighted overlays (`requires.contexts[]`), immutable generations, Depth-1 `HomeSlot` forks, `launch-defaults`, `plan` / `exec --plan-fd` / `run` / `resume`, `Requested / Available / Realized` diagnostics, permission tiers (`prompt`, `sandboxed_bypass`, `bypass`), and rollback/recovery | [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md), [`PROFILE-sandbox-runtime-v1`](../profiles/PROFILE-sandbox-runtime-v1.md) |
| [`GUIDE-05-catalogs-and-registries.md`](GUIDE-05-catalogs-and-registries.md) | Unified Git catalogs (`catalog.json`), onboarding and updating team catalogs, `<catalog>/<item>` qualification, fail-closed name/command/ownership conflict safety, digest-pinned admission without silent escalation, and `curator-lock/2` replay vs. explicit tag resolution | [`SPEC-02`](../spec/SPEC-02-manifests-and-scopes.md), [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md), [`PROFILE-network-gateway-v1`](../profiles/PROFILE-network-gateway-v1.md) |
| [`GUIDE-06-network-gateways-and-brokers.md`](GUIDE-06-network-gateways-and-brokers.md) | Zero-token-in-env egress across all 5 `network-gateway/1` drivers, phase-split `:p1`/`:p2`/`:p2b` CONNECT proxy, `1..4`-hop proxy chains & `shared_pool`, `service-broker/1` & `curator-auth-adapter/2`, `custody-signer/1` & two-phase AES-256-GCM envelope vault, Desktop GUI host gateways, and locked System Policy floors | [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`PROFILE-network-gateway-v1`](../profiles/PROFILE-network-gateway-v1.md), [`PROFILE-custody-signer-v1`](../profiles/PROFILE-custody-signer-v1.md), [`PROFILE-service-broker-v1`](../profiles/PROFILE-service-broker-v1.md), [`PROFILE-gui-host-v1`](../profiles/PROFILE-gui-host-v1.md) |
| [`GUIDE-07-local-models.md`](GUIDE-07-local-models.md) | Offline hardware sizing (`local-model recommend`), zero-trust weight acquisition (`model-fetcher/1`), anti-SSRF & host allowlists, `curator-model-bundle-sha256/2` CAS store & 5-root GC, closed engine presets, `managed_shared` VRAM refcounting, and zero-silent-cloud-fallback containment | [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`PROFILE-model-fetcher-v1`](../profiles/PROFILE-model-fetcher-v1.md), [`PROFILE-network-gateway-v1`](../profiles/PROFILE-network-gateway-v1.md) |

---

## Implementer, Trust & Migration Guides

| Guide | Topics Covered | Normative Grounding |
| --- | --- | --- |
| [`GUIDE-01-migration-v1-to-v2.md`](GUIDE-01-migration-v1-to-v2.md) | Clean-break v1 state detection (`LEGACY_STATE_MIGRATION_REQUIRED`), `curator migrate v1-to-v2`, CLI grammar & exit-code mapping (`0–6`), released shell helper handling, and adopting unmanaged native sessions | [`SPEC-03`](../spec/SPEC-03-state-locks-and-store.md), [`SPEC-06`](../spec/SPEC-06-homes-generations-and-run.md), [`SPEC-07`](../spec/SPEC-07-cli-contract.md) |
| [`GUIDE-02-authoring-providers.md`](GUIDE-02-authoring-providers.md) | Out-of-process provider contracts across all `12` roles (`70` typed operations), transport framing, peer authentication, digest-only token storage, and hard provider invariants | [`SPEC-05`](../spec/SPEC-05-providers-and-drivers.md), [`registry/provider-roles.json`](../registry/provider-roles.json), [`schemas/curator-provider-ops.schema.json`](../schemas/curator-provider-ops.schema.json) |
| [`GUIDE-03-pqc-and-seallink-trust.md`](GUIDE-03-pqc-and-seallink-trust.md) | Operating PQC-first registries (`H_tag512` across `7` Core MTI suites), separating artifact identity from invocation authority, recommended `crypto.min_suite` postures, and air-gapped `curator-offline-bundle/2` workflows | [`SPEC-01`](../spec/SPEC-01-wire-and-crypto.md), [`SPEC-04`](../spec/SPEC-04-config-policy-and-trust.md), [`PROFILE-registry-service-v1`](../profiles/PROFILE-registry-service-v1.md), [`PROFILE-seallink-artifact-v1`](../profiles/PROFILE-seallink-artifact-v1.md), [`PROFILE-seallink-authority-v1`](../profiles/PROFILE-seallink-authority-v1.md) |
