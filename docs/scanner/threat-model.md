# Scanner threat model

Method: STRIDE-style review of the marketplace-to-scanner boundary, hostile
package handling, detonation environment, telemetry, and report publication.

| Threat | Controls | Residual risk | Test or alert |
|---|---|---|---|
| Malformed package, archive bomb, deep nesting, oversized content | Size/type limits, bounded archive parser, file-count/expanded-size/depth limits, safe path normalization, no unsafe links, explicit rejection | Parser bugs or novel formats may remain | Fuzz archive parser; alert repeated rejection spikes |
| Malicious or ambiguous run manifest starts an unintended command | Strict versioned schema; detected type overrides declared type; normalized relative paths; fixed adapters and argument vectors; no shell interpolation; unsupported/ambiguous plans fail closed | A supported installer may execute hostile package scripts inside the guest | Schema/adapter tests for traversal, type mismatch, unknown fields, and refusal cases |
| Path traversal, symlink, or hard-link escape | Extract only below a fresh directory; reject absolute paths and links; canonicalize before write | Filesystem/parser edge cases | Unit/property tests with traversal/link fixtures |
| Parser vulnerability | Separate Rust process, deny unknown fields, timeouts, memory caps, fuzzing, signed images | Unknown zero-days | cargo-fuzz, cargo-audit, image scanning, crash alerts |
| Sandbox escape | Dedicated account/network, KVM micro-VM, jailer, seccomp, cgroups, dropped capabilities, immutable images, one VM per job | Micro-VM/kernel/hypervisor vulnerability | Designated real-sandbox tests; isolate/rebuild alert |
| Sandbox-aware sample stays quiet | Fixed execution plan, realistic images, bounded timing, static rules, host-side signals, explicit limitation in report | Delayed or environment-specific behavior | Timeout/quiet telemetry tests; measure evasion indicators |
| Resource exhaustion or fork bomb | CPU, memory, disk, process, wall-clock caps; bounded queues; cancellation and reaper | Host pressure during coordinated attacks | Resource-limit simulators; worker saturation alerts |
| Telemetry flood or forged event | Bounded vsock protocol, rate limits, strict parser, host-side cross-checks, `events_dropped` and integrity notes | Lost evidence can reduce confidence | Flood simulator; dropped-event metrics/alerts |
| Guest agent compromised after payload launch | Agent has no secrets or host filesystem access; host-initiated bounded vsock; host captures tap traffic, overlay diff, cgroup use, and lifecycle independently; host evidence wins | A kernel exploit may blind guest eBPF and discrepancies do not reveal every forged event | Protocol-malformation, heartbeat-loss, event-flood, and host/guest mismatch tests |
| Network exfiltration or side channel | No internet/internal route; host-enforced sinkhole; tap capture; separate subnet and credentials; SCP prevents unauthorized changes to network controls | Hardware/covert-channel leakage or privileged policy change | Denied-egress tests; alert non-sinkhole egress and network-policy changes |
| Sinkhole becomes an unintended proxy or resource target | Separate unprivileged namespace; no route; no forwarding; inert responders; per-job attribution and connection/byte/time caps | Parser and responder bugs; resource exhaustion within configured caps | External-connectivity denial test; cap exhaustion and attribution tests |
| Real payload accidentally executed on developer or CI host | `simulators_only` default; signed testkit verification; production mode requires authenticated host config and approved host tag; CI remains mock-only | Guard/key/configuration compromise | Negative tests for unsigned payloads, wrong mode, wrong host tag, and invalid config signature |
| Forged status or substituted report | mTLS polling, private reports bucket, opaque object keys, report SHA-256, canonical signature verified with a versioned public key, expected binary hash, idempotent state transitions | Scanner signing-key or marketplace-role compromise | Wrong-hash/schema/signature tests; poll/report mismatch alert |
| Forged or replayed webhook (future integrations; not scanner v1) | Verify signature over capped raw body before parsing; constant-time comparison; timestamp window of about 5 minutes; atomic nonce uniqueness; idempotency; two active keys during rotation; fast 2xx after durable enqueue | Key compromise, clock skew, or replay-store outage | Signature, stale/future timestamp, duplicate nonce, key-rotation, and duplicate-delivery tests |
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
4. Sandbox runner to detonation guest: hostile payload and hostile telemetry
   across a bounded, host-initiated vsock protocol. After payload launch, treat
   the guest agent as potentially subverted.
5. Marketplace to scanner status API: mTLS-authenticated polling; the scanner
   initiates no connection into the marketplace.
6. Marketplace to private reports bucket: read-only access to the referenced
   report object, followed by hash, schema, and signature verification.
7. Marketplace publish gate: the only authority allowed to move a binary into
   published storage after verifying the report and checksum.

## Fail-closed invariants

- Only a schema-valid, signed report with verdict `Safe` and matching binary
  SHA-256 can satisfy the future publish gate.
- Missing, expired, duplicate-invalid, unsigned, malformed, mismatched, timed
  out, cancelled, rejected, or failed jobs never publish.
- A model failure cannot lower a rules verdict.
- Guest silence, telemetry loss, or inconsistent host/guest evidence raises
  integrity concern and cannot produce a Safe result by default.
- Run manifests are untrusted metadata, never shell commands; unsupported,
  malformed, or ambiguous execution plans fail closed.
- Developer machines and CI accept only signed testkit simulators for real
  runner tests; no untrusted binary is executed there.
- Scanner version 1 has no callback endpoint. Any future webhook must use the
  shared hardened verification path and must not add payment behavior here.
