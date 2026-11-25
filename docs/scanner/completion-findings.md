# Scanner completion findings

Date: 2026-11-25
Scope: Step 1 groundwork verification before further implementation.

## Summary

The checkout contains useful contract and Rust safety groundwork, but it is not
an operational scanner. The Rust API, durable control plane, runner, guest
agent, eBPF telemetry, sinkhole, and cloud infrastructure are not implemented.
The only sandbox is a mock that generates a synthetic event and never opens or
executes the submitted object.

The marketplace has recently been made fail-closed: new artifacts remain
`scan_pending`, the local heuristic is not used by the upload service, the
rescan route returns 503, and administrator approval cannot publish. The
environment setting `SCANNER_INTEGRATION_MODE` defaults to `off`; startup
rejects `shadow` and `enforce` because the pull transport and private object
storage are absent. This is safe against false Safe results, but differs from
the requested `off (no change)` behavior and does not implement shadow/enforce.

No uploaded payload was run during this inspection. The state described below
is the current worktree, which includes pre-existing, uncommitted Rust and
marketplace changes.

## Rust workspace and crate state

The workspace is `scanner/`, Rust toolchain `1.100.0`, edition 2024, minimum
Rust 1.85. It has 13 members. Workspace lints forbid unsafe code and deny
unwrap, expect, panic, indexing, and arithmetic-side-effect Clippy lints. There
is no `scanner-runner` or sinkhole crate.

| Crate | Current state |
|---|---|
| `scanner-core` | Defines `SandboxFactory`, `Sandbox`, `Analyzer`-adjacent domain types, `JobState`, transition checks, `JobStateMachine`, verdicts, validated `SandboxSpec`, `SyscallEvent`, telemetry bounds, and per-state deadlines. Events currently contain only monotonic time, PID, kind, and a short name; there is no parent PID, normalized path, evidence payload, or process tree. |
| `scanner-schemas` | Defines strict serde request/status/report types and request/status/report validation. `SCHEMA_VERSION` is `1.0.0`. No shared Rust/Python contract test exists. |
| `scanner-api` | Contains only an Axum-placeholder library comment. Its manifest has no dependencies; there are no HTTP handlers or binary entry point. |
| `scanner-orchestrator` | Runs an in-memory lifecycle against an injected factory with timeouts, panic handling, and cleanup. The mock path ends in `Reporting`; it does not create a report or complete the job with a verdict. There is no Postgres queue, lease, retry/reaper, persistence, or cancellation API. |
| `scanner-sandbox` | Provides `MockSandboxFactory` / `MockSandbox`, which emits a synthetic benign event and does not inspect or execute the artifact. `SandboxGuard` invokes a synchronous cleanup hook on drop; there is no VM lifecycle. |
| `scanner-exec` | Placeholder; no payload injection, run manifest, or host execution implementation. |
| `scanner-guest-agent` | Placeholder with no dependencies or protocol implementation. |
| `scanner-ebpf` | Placeholder with no dependencies or eBPF code. It currently forbids unsafe code. |
| `scanner-telemetry` | Placeholder; no normalization, bounded event transport, host evidence, or consistency checker. |
| `scanner-static` | Bounded in-process byte inspection: SHA-256, ELF/PE/Mach-O/ZIP magic, ZIP metadata/path limits without extraction, and one benign fixture YARA-X rule. Limit is 64 MiB while the API request schema permits up to 5 GiB. It is not a restricted worker or production rule pack. |
| `scanner-analysis` | `Analyzer` trait, minimal `RulesAnalyzer`, and policy that preserves the rule verdict while model output may raise the score. Current rules return Suspicious for incomplete coverage; the features are only counters and there is no model adapter, reason/evidence model, scoring config, or evaluation corpus. |
| `scanner-report` | Canonical JSON validation and Ed25519 signing/verification using an in-process `SigningKey`. There is no KMS integration, key ID/rotation contract, report builder tied to real analysis, or storage. |
| `scanner-testkit` | Placeholder; no signed simulator binary, signing key/public key, or payload-source guard. |

Important hard-stop gaps: no Firecracker/jailer runner, KVM host service,
single-use overlay, tap/nftables setup, host reaper, `simulators_only` guard,
guest protocol, vsock, guest eBPF loader, host-side cross-check, sinkhole,
restricted static-analysis process, real rules, AI/model implementation,
control-plane API, durable queue, operational kill switch, or telemetry and
alerts. The existing mock must not be described as detonation.

## Contract and decision records

- `docs/scanner/openapi.yaml` is OpenAPI 3.1, contract version `1.0.0`. It
  describes `POST /v1/scan-jobs`, `GET /v1/scan-jobs/{job_id}`, and cancellation.
  The base URL is a placeholder; mTLS is declared, and the request carries an
  object key rather than file bytes. Completed status requires a verdict, risk
  score, report reference, and report digest.
- `docs/scanner/report.schema.json` is JSON Schema 2020-12, report version
  `1.0.0`. Rust `scanner-schemas::SCHEMA_VERSION` also says `1.0.0`. The report
  has an Ed25519 signature string but no `key_id`; the design still needs a
  versioned key-rotation/KMS decision.
- ADR 0018 records the REST contract and references the pull amendment. ADR
  0026 records pull-based report retrieval and no callbacks, but remains
  **Proposed**, despite the user now resolving D2 as pull-based. This must be
  accepted and linked before implementation.
- ADR 0028 records that no administrative decision can publish without a
  verified Safe report.
- The marketplace-side `scanner_report_verifier.py` now has strict canonical
  JSON, Ed25519, report digest, schema, job/submission identity, and binary
  hash/size checks. It is not wired to report retrieval or publication, and no
  configured public key or cross-language contract vector exists.

## Marketplace integration state

- `AppSettings` has `SCANNER_INTEGRATION_MODE=off`, maps the environment alias
  `dev` to `development`, and rejects modes above `off` outside development and
  staging. It then rejects all non-off modes until the private transport and
  object-storage adapter are configured. Production cannot currently enable
  scanning.
- `SoftwareService` no longer invokes the local heuristic. Uploads are stored
  through the existing local filesystem adapter as `scan_pending`; the version
  stays draft because publication requires ACTIVE artifacts. Upload scan
  summaries are queued/unknown. The existing scan-report table is not a job
  queue and stores no scanner job ID, signed report bytes, report digest, or
  object reference.
- `POST /api/v1/security/scan` returns 503. There is no scan-job submission,
  polling/reconciliation worker, Safe state transition, quarantine-to-published
  move, or verified trust-badge path.
- Admin `approve` is rejected by `SoftwareService`; however, there is no
  suspicious review queue, reason-enforced approve/reject/rescan workflow,
  second-approver malicious override, or scan-action audit trail.
- Upload forms accept a `target_platform` value defaulting to `linux` and reject
  other declared values. Because this field is optional in practice and
  detected-type analysis is not connected to uploads, this does not establish
  the required detected-platform rejection.
- `webhook_security.py` has reusable signature, timestamp, replay/idempotency,
  bounded-body, two-key rotation, and enqueue-before-acknowledge primitives.
  Redis replay storage and an idempotent queue are interfaces/adapters only;
  no route or concrete durable outbox uses them. No payment logic was added.
- `MALWARE_SCAN_PROVIDER=local` and the `LocalHeuristicScanner` class remain in
  configuration/source, although the marketplace upload service no longer
  wires them.

## Infrastructure and CI

No Terraform/OpenTofu files, AWS account definitions, S3 buckets/KMS keys,
bucket policies/lifecycle rules, VPC endpoints, PrivateLink service, mTLS PKI,
runner hosts, Packer images, or environment deploy pipelines were found. There
is no scanner-specific Docker Compose stack with Postgres/MinIO/sinkhole.
Retention, residency, and access boundaries are therefore design-only.

`.github/workflows/ci.yml` runs Python pytest, architecture checks, and Alembic
upgrade/model checks. It has no Cargo test/fmt/clippy, fuzzing, dependency audit,
SBOM, image/signature, KVM, or isolation gates. In the current file, the
`Apply migrations` step is dedented to column 0 rather than nested under the
`alembic-check` job; CI YAML validity should be checked and corrected before
relying on that gate.

Earlier work in this session reported focused Rust tests, Clippy, formatting,
and workspace `cargo check --locked` passing for the implemented foundation.
A full workspace test run was not completed. The Python focused tests passed
after the recent fail-closed, report-verifier, and webhook-helper changes; those
checks do not validate AWS, KVM, Firecracker, mTLS, or a production job flow.

## Deviations and review items before Gate 1

1. **Flag semantics:** the requested `off` mode is “no change”; current uploads
   are held pending in off mode. Decide whether this temporary fail-closed
   behavior is an accepted safety deviation or whether rollout semantics must
   be redesigned before implementation.
2. **Safe publication:** the Python verifier exists but is not connected to a
   durable job, report-object read, or marketplace state transition. The
   current local store cannot satisfy the AWS quarantine/reports/published
   separation.
3. **D2 and report keys:** accept ADR 0026 and specify report `key_id`/rotation
   without weakening the v1 signature contract. KMS Ed25519 support must be
   verified in the selected region; if unavailable, the prompt requires an ADR
   and versioned schema change, not a silent algorithm substitution.
4. **Payload guard:** there is no signed simulator or trusted host-configuration
   verifier. Therefore no real payload execution is permitted in any current
   environment; CI and developer machines must remain mock-only.
5. **Open [CONFIRM] inputs:** vendor run-manifest format and installer defaults;
   rule provenance/licensing; threat-intelligence source; model/label ownership;
   acceptable false-positive target; and account/platform choices (ECS vs
   Kubernetes and supported KVM instance types). These require named owners or
   human decisions before their respective designs can be finalized.
6. **CI baseline:** repair and verify the workflow indentation, then add Rust
   and supply-chain gates before accepting implementation phases.

No schema contract was loosened and no executable scanner behavior was added in
this verification step. Further implementation should wait for Gate 1 review of
these deviations and design inputs.
