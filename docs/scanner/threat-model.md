# Scanner threat model

Method: STRIDE-style review of the marketplace-to-scanner boundary, hostile
package handling, detonation environment, telemetry, and report publication.

| Threat | Controls | Residual risk | Test or alert |
|---|---|---|---|
| Malformed package, archive bomb, deep nesting, oversized content | Size/type limits, bounded archive parser, file-count/expanded-size/depth limits, safe path normalization, no unsafe links, explicit rejection | Parser bugs or novel formats may remain | Fuzz archive parser; alert repeated rejection spikes |
| Path traversal, symlink, or hard-link escape | Extract only below a fresh directory; reject absolute paths and links; canonicalize before write | Filesystem/parser edge cases | Unit/property tests with traversal/link fixtures |
| Parser vulnerability | Separate Rust process, deny unknown fields, timeouts, memory caps, fuzzing, signed images | Unknown zero-days | cargo-fuzz, cargo-audit, image scanning, crash alerts |
| Sandbox escape | Dedicated account/network, KVM micro-VM, jailer, seccomp, cgroups, dropped capabilities, immutable images, one VM per job | Micro-VM/kernel/hypervisor vulnerability | Designated real-sandbox tests; isolate/rebuild alert |
| Sandbox-aware sample stays quiet | Fixed execution plan, realistic images, bounded timing, static rules, host-side signals, explicit limitation in report | Delayed or environment-specific behavior | Timeout/quiet telemetry tests; measure evasion indicators |
| Resource exhaustion or fork bomb | CPU, memory, disk, process, wall-clock caps; bounded queues; cancellation and reaper | Host pressure during coordinated attacks | Resource-limit simulators; worker saturation alerts |
| Telemetry flood or forged event | Bounded vsock protocol, rate limits, strict parser, host-side cross-checks, `events_dropped` and integrity notes | Lost evidence can reduce confidence | Flood simulator; dropped-event metrics/alerts |
| Network exfiltration or side channel | No internet/internal route; host-enforced sinkhole; tap capture; separate subnet and credentials | Hardware/covert-channel leakage | Denied-egress tests; alert any non-sinkhole egress |
| Forged or replayed callback | mTLS, Ed25519 body signature, timestamp window, unique nonce, idempotent job transition | Key compromise or replay-store outage | Signature/replay/clock-skew tests; signature-failure alert |
| Verdict or report tampering | Canonical signed JSON, report hash, expected binary hash, marketplace verifies before publish, scanner cannot publish | Key or marketplace compromise | Wrong-hash/schema/signature tests; signing failure alert |
| Prompt injection against AI layer | Model receives only bounded structured features; deterministic rules are authoritative; model cannot downgrade | Model false positives/raises concern | Structured-input contract test; model-unavailable test |
| Cross-job contamination | Fresh guest and overlay per job, explicit destroy, lease ownership, orphan reaper, scoped object keys | Cleanup failure or host compromise | Destroy-on-error tests; orphan count alert |
| Credential exposure | Separate identities, read-only quarantine access, no guest credentials, secret manager, no secret logging | Misconfiguration or insider access | Policy/IaC tests; secret scanning and access alerts |
| Supply-chain compromise | Pinned toolchain/lockfile, cargo-deny, audit/vet, signed images and artifacts, reproducible builds where practical | Compromised upstream dependency | CI security gates; dependency/image alerts |
| Insider misuse | Least privilege, private network, break-glass approval, audit logs, separate accounts and keys | Collusion or stolen privileged account | Audit review; unusual access alerts |
| Data retention/residency failure | Per-store retention, encrypted buckets, deletion jobs, separate KMS keys, documented residency | Deletion failure or backups | Deletion verification and retention alerts |
| Unsupported platform/type | Detect format at boundary and reject with reason; no Safe fallback | False rejection | Type matrix tests and rejection metrics |
| Engine outage, timeout, crash, or schema mismatch | Durable job state, bounded retries, reconciliation, terminal failure, fail-closed publish gate | Delayed vendor workflow | Failure injection integration tests and queue-age alerts |

## Trust boundaries

1. Vendor/browser to marketplace upload endpoint: untrusted request and bytes.
2. Marketplace to quarantine store: marketplace-controlled write; object key and
   hash are persisted facts.
3. Marketplace to scanner API: authenticated job metadata only; no binary.
4. Scanner control plane to detonation guest: hostile payload and hostile
   telemetry across a bounded protocol.
5. Scanner to callback endpoint: authenticated, signed, replay-protected result.
6. Marketplace publish gate: the only authority allowed to move a binary into
   published storage after verifying the report and checksum.

## Fail-closed invariants

- Only a schema-valid, signed report with verdict `Safe` and matching binary
  SHA-256 can satisfy the future publish gate.
- Missing, expired, duplicate-invalid, unsigned, malformed, mismatched, timed
  out, cancelled, rejected, or failed jobs never publish.
- A model failure cannot lower a rules verdict.
- Guest silence, telemetry loss, or inconsistent host/guest evidence raises
  integrity concern and cannot produce a Safe result by default.
