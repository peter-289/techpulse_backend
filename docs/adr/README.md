# Architecture Decision Records

Structural decisions made while refactoring this codebase onto DDD / Clean
Architecture / Hexagonal boundaries. One file per decision, numbered, immutable
once accepted — a change of mind is a new ADR that supersedes the old one.

Read these alongside `app/modules/software_management/ARCHITECTURE.md`, which
describes the target structure. The ADRs record *why* particular choices were
made and what was rejected; the architecture document describes what the code
looks like. Where they disagree, the ADRs win and the architecture document is
a bug.

The boundary rules described here are executable:
`tests/architecture/layer_rules.py`. Two more documents are enforced by the
suite rather than by convention: a port may not silently default
(`tests/architecture/test_ports_have_no_silent_defaults.py`), and the
`software_management` architecture document is checked against the code
(`tests/architecture/test_architecture_doc_matches_code.py`).

## Index

| # | Title | Status |
|---|---|---|
| 0001 | [Module per bounded context, layers within](0001-module-per-bounded-context.md) | Accepted |
| 0002 | [Mappers live in infrastructure, not the shared kernel](0002-mappers-live-in-infrastructure.md) | Accepted |
| 0003 | [Consolidate the storage port and the Unit of Work port](0003-consolidate-the-storage-and-unit-of-work-ports.md) | Accepted |
| 0004 | [Enforce layer boundaries with a ratchet](0004-enforce-layer-boundaries-with-a-ratchet.md) | Accepted |
| 0005 | [Stage uploads behind a port, and make domain events real](0005-stage-uploads-behind-a-port-and-make-domain-events-real.md) | Accepted |
| 0006 | [Give the security context a domain model, and decide alerts in the domain](0006-security-domain-model-and-alert-decisions.md) | Accepted |
| 0007 | [Give the resource context a domain model](0007-resource-domain-model.md) | Accepted |
| 0008 | [Support chat gets a port, and the blocking call goes away with it](0008-support-chat-ai-port.md) | Accepted |
| 0009 | [The User aggregate, and an explicit `save`](0009-user-aggregate-and-explicit-save.md) | Accepted |
| 0010 | [`UserSession` is a user-context aggregate, and its writes are explicit](0010-user-session-aggregate-and-explicit-save.md) | Accepted |
| 0011 | [One composition module per bounded context](0011-one-composition-module-per-bounded-context.md) | Accepted |
| 0012 | [The admin API belongs to the security context, and log reading is a port](0012-admin-api-in-security-and-log-tail-port.md) | Accepted |
| 0013 | [A port member may not silently default](0013-port-members-may-not-silently-default.md) | Accepted |
| 0014 | [The reference architecture document is a checked artefact](0014-the-architecture-document-is-a-checked-artefact.md) | Accepted |
| 0015 | [Proxy-header trust is decided in one place](0015-proxy-header-trust-is-decided-in-one-place.md) | Accepted |
| 0016 | [Schema changes run outside the application lifecycle](0016-schema-changes-run-outside-the-application-lifecycle.md) | Accepted |
| 0017 | [Keep the scanner as a separate service](0017-scanner-separate-service.md) | Accepted for design |
| 0018 | [Use asynchronous HTTPS REST as the scanner contract](0018-scanner-rest-contract.md) | Amendment proposed in 0026 |
| 0019 | [Pass binaries by object reference](0019-scanner-object-reference.md) | Accepted for design |
| 0020 | [Place detonation outside the marketplace environment](0020-scanner-isolated-environment.md) | Accepted for design |
| 0021 | [Use hardware-isolated micro-VMs in production](0021-scanner-micro-vm-boundary.md) | Accepted for design |
| 0022 | [Treat guest telemetry as hostile](0022-scanner-untrusted-telemetry.md) | Accepted for design |
| 0023 | [Make deterministic rules authoritative](0023-scanner-authoritative-rules.md) | Accepted for design |
| 0024 | [Start with Linux artifacts](0024-scanner-linux-scope.md) | Accepted for design |
| 0025 | [Pin the Rust implementation choices](0025-scanner-rust-dependencies.md) | Accepted for design |
| 0026 | [Use pull-based report retrieval in scanner API v1](0026-scanner-pull-based-report-retrieval.md) | Accepted for design |
| 0027 | [Enforce detonation egress at the network layer](0027-scanner-egress-enforcement.md) | Proposed |
| 0028 | [Preserve Safe-only publishing](0028-scanner-safe-only-publish-policy.md) | Accepted |
| 0029 | [Run each submission in a fresh guarded micro-VM](0029-scanner-fresh-guarded-runner.md) | Proposed |
| 0030 | [Use a bounded guest protocol and host-verified telemetry](0030-scanner-guest-protocol-and-telemetry.md) | Proposed |
| 0031 | [Constrain guest networking to an inert sinkhole](0031-scanner-network-sinkhole.md) | Proposed |
| 0032 | [Keep verdicts deterministic, additive, and fail-closed](0032-scanner-verdict-scoring.md) | Proposed |
| 0033 | [Sign reports with versioned KMS-backed keys](0033-scanner-report-signing-and-rotation.md) | Proposed |
| 0034 | [Evaluate Kata without changing the Firecracker boundary](0034-scanner-kata-evaluation.md) | Proposed |
| 0035 | [Separate runnerd from the privileged launcher](0035-runner-privilege-separation.md) | Proposed — Gate 1 review required |
| 0036 | [Give the launcher a closed operation allow-list](0036-runner-launcher-operation-allowlist.md) | Proposed — Gate 1 review required |
| 0037 | [Never mount the guest-written filesystem on the host](0037-runner-guest-filesystem-reader.md) | Proposed — Gate 1 review required |
| 0038 | [Isolate each VM behind a sinkhole-only network namespace](0038-runner-per-vm-network-isolation.md) | Proposed — Gate 1 review required |
| 0039 | [Publish bounded, atomic runner evidence](0039-runner-evidence-file-contract.md) | Proposed — Gate 1 review required |
| 0040 | [Journal jobs and recover by teardown, never VM resume](0040-runner-journal-and-crash-recovery.md) | Proposed — Gate 1 review required |
| 0041 | [The generation-2 split storage ports are the only artifact-storage generation](0041-generation-two-split-storage-ports-are-the-only-generation.md) | Accepted |
| 0042 | [Scan relay enablement semantics, and serial worker pools](0042-scan-relay-enablement-semantics-and-serial-pools.md) | Accepted |
| 0043 | [Layer-boundary debt cleared with consuming-context ports](0043-layer-boundary-debt-cleared-with-consuming-context-ports.md) | Accepted |
| 0044 | [v1 report trust — a static Ed25519 public key, required in every active mode](0044-v1-report-trust-static-ed25519-key-required-in-active-modes.md) | Accepted |

## Template

```markdown
# ADR NNNN: <decision, as a statement>

- **Status:** Proposed | Accepted | Superseded by ADR NNNN
- **Date:** YYYY-MM-DD
- **Deciders:** <who>
- **Related:** <other ADRs>

## Context
<The forces at play. What made a decision necessary.>

## Decision
<What was decided, stated in the active voice.>

## Rationale
<Why this and not the alternatives. Name the rejected options.>

## Consequences
**Good** / **Bad** / **Neutral**
```

## Refactor phase map

The ADR numbers are independent of the refactor phases. For the phase-by-phase
breakdown, including the code for review, see `docs/REVIEW.md`.

| Phase | Scope | ADRs |
|---|---|---|
| 0 | Baseline commit, dependency and artefact hygiene | — |
| 1 | Layer boundary enforcement; mapper/presenter split | 0002, 0004 |
| 2 | `UnitOfWork` port; storage port consolidation | 0001, 0003 |
| 3 | `software_management` brought into line with its own rules | 0001, 0005 |
| 4 | `security` domain model; alerts decided in the domain | 0001, 0002, 0006 |
| 5 | `resource` domain model | 0001, 0002, 0007 |
| 6a | `user`/support chat: ChatMessage entity, AI provider port | 0001, 0002, 0008 |
| 6b | `user`/`User` aggregate; explicit `save` on the user repository | 0001, 0002, 0009 |
| 7a | `user`/`UserSession` aggregate; explicit `save` on the session repository | 0001, 0002, 0010 |
| 7b | `shared.dependencies` split by context; revalidation off the ORM | 0001, 0011 |
| 8 | `admin_router` into `security`; `LogTail` port; ratchet drained | 0001, 0002, 0012 |
| 9a | Port members may not silently default; `ARCHITECTURE.md` corrected and checked | 0001, 0004, 0013, 0014 |
| 10 | Generation-1 storage removed; split quarantine/published/promoter ports over S3-compatible storage are the only generation | 0003, 0041 |
| 11 | Scan relay wired: worker composition, reconcile cron producer, fail-closed enablement, version publication on the last Safe verdict | 0017, 0026, 0028, 0042 |
| 12 | Layer-boundary debt cleared: consuming-context ports, shared projections adapter, worker pools moved into the scanning context; all eight rules pass, ratchet empty | 0004, 0012, 0043 |
| 13 | S3 adapter coverage: 63 moto-backed tests; four adapter bugs found and fixed (upload truncation, unpersisted checksum, unquoted ETags, missing-bucket translation) | 0041 |
| 14 | Signed-report verification wired: contract-shaped report fetch from the reports bucket, Ed25519 verification in the adapter, key required in active modes | 0026, 0033, 0042, 0044 |
