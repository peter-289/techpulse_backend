# Scanner infrastructure design

Status: Proposed for Gate 1 review. This is a design document, not deployed
infrastructure. Terraform and cloud resources are deferred until the design is
approved. No provider credentials, account IDs, or secrets belong in the
repository.

## Provider and account boundary

The backend checkout contains local Docker Compose infrastructure and no
configured cloud provider. AWS is the default design provider, using S3 for
quarantine, reports, and published artifacts. Confirm the marketplace's actual
hosting provider and primary region before provisioning. If the marketplace
already runs on another cloud, use that provider's object-store, identity,
account/project, and network equivalents for the entire scanner environment;
do not split the scanner across cloud providers.

Place the scanner in a dedicated AWS Organization member account, separate from
the marketplace account. Prefer separate scanner development, staging, and
production accounts. Development is mock-only and has no detonation workers.
Staging and production worker pools are isolated from one another. A separate
logging account receives scanner audit and access logs. Apply organization
guardrails and separate least-privilege roles per environment and component.

Keep Terraform state separate from marketplace state, encrypted, access
restricted, and protected by remote state locking. Do not commit state,
credentials, or environment-specific account identifiers. The exact state
account/bucket and lock mechanism are deployment choices for review.

## Network and data paths

```text
Marketplace VPC (if AWS)
  ├─ PrivateLink interface endpoint + mTLS
  │      └─ Scanner internal NLB / endpoint service
  │             └─ API, durable queue, orchestrator, report builder
  └─ private S3 VPC endpoint + scoped marketplace role
         ├─ write quarantine
         ├─ read reports
         └─ move verified Safe objects to published

Scanner account
  ├─ private S3 endpoint -> quarantine (scanner GetObject only)
  ├─ private S3 endpoint -> reports (scanner PutObject only)
  ├─ isolated detonation subnet -> sinkhole only
  └─ restricted management path -> control plane
```

Expose no public ingress. The marketplace reaches the scanner API over AWS
PrivateLink to a private internal load balancer, with mTLS in addition to the
private network boundary. Use VPC peering only if PrivateLink is not possible.
If the marketplace is not hosted on AWS, use a site-to-site VPN or WireGuard;
do not fall back to a public API protected only by an API key.

Version 1 is pull-based. The marketplace polls the scanner status endpoint,
then reads the completed report from the private reports bucket using its own
scoped identity. The scanner initiates no connections to the marketplace.
Report references are opaque object keys, not URLs. The marketplace verifies
the report hash, schema, Ed25519 signature, and binary hash before applying a
verdict.

The detonation pool consists of dedicated bare-metal KVM hosts in an isolated
subnet. It has no default route, internet/NAT path, or access to marketplace
services. Permit only explicit sinkhole and restricted management/control
paths. Network controls enforce packet denial; an AWS Organizations SCP denies
unauthorized changes to those controls. An SCP alone is not a network firewall
(see proposed ADR 0027). Guests have no credentials or storage route.

## Control plane

- Rust Axum API behind the private load balancer; mTLS and strict request
  authentication are mandatory.
- Durable queue, lease/reaper, and orchestrator enforce state transitions,
  per-state deadlines, retry limits, cancellation, and maximum job age.
- Static analysis, deterministic rules, report construction, and signing run
  outside the marketplace environment.
- The scanner identity can read quarantine objects and write report objects
  only. It cannot write quarantine, read reports, access published artifacts,
  or reach payment/user systems.
- Control-plane containers or small VMs run non-root with read-only root
  filesystems, bounded resources, and a restrictive seccomp profile.
- Report-signing material stays in an approved KMS/HSM-backed signer and never
  enters a guest, image, repository, or log.
- Local development uses only the mock sandbox and fake object storage.

## S3 buckets and IAM

Use three distinct content buckets in each environment:

| Bucket | Marketplace permissions | Scanner permissions | Controls |
|---|---|---|---|
| Quarantine | Write uploaded objects; no public access | Read only by exact object key; no list, write, or delete | Block Public Access, private S3 endpoint, own KMS key, access logging, versioning disabled for binaries, short lifecycle |
| Reports | Read only after job completion | Write only; no read, list, or delete | Block Public Access, private S3 endpoint, own KMS key, access logging |
| Published | Move/write after verified Safe report | None | Block Public Access, private S3 endpoint, own KMS key, access logging |

Use bucket policies, IAM policies, KMS key policies, and VPC endpoint policies
to enforce these boundaries. The scanner's quarantine permission is limited to
`GetObject` on job-scoped keys and decrypt on the quarantine key; its reports
permission is limited to writing report objects and using the reports key for
encryption. The marketplace's reports permission is read-only. The detonation
guest receives no AWS credentials. No bucket allows public access or listing.

Each data bucket uses its own KMS key. Deliver S3 server access logs to a
separate, tightly restricted bucket in the logging account; use separate
logging-account permissions and retention. Keep binary contents out of logs.
Cross-account access is explicit, scoped, and audited. Delete expired objects
and verify lifecycle cleanup rather than relying on policy configuration alone.

## Detonation workers

- Production uses dedicated bare-metal KVM hosts with Firecracker or Cloud
  Hypervisor under a jailer; no shared general-purpose worker pool.
- Each job receives a fresh immutable read-only guest base and throwaway
  overlay; destroy the VM and overlay after the job.
- A host-enforced sinkhole is the only guest network destination. Capture
  traffic on the host side of the tap; cross-check guest telemetry with overlay
  filesystem diffs and cgroup resource accounting.
- No standing SSH. Break-glass requires approval, time-bounded access, and full
  audit. Suspected compromise means isolate and rebuild the host.
- Development uses `MockSandbox` only; no container backend is a production
  security boundary. Real-sandbox tests run only on a designated KVM host.

## Feature rollout and publication states

Use the backend's environment-driven settings:

- `SCANNER_INTEGRATION_MODE`: `off` (default), `shadow`, or `enforce`.
- `SCANNER_ALLOWED_ENVIRONMENTS`: defaults to `development,staging`. If mode is
  not `off` and the current `ENVIRONMENT` is absent from the allow-list, startup
  fails. The backend currently calls its local environment `development`, not
  `dev`.

Target `off` behavior is no scanner requests and no scanner-driven change to
publication. The current marketplace implementation holds uploads pending
even in `off`, so it does not yet satisfy that target; this discrepancy is
recorded in `completion-findings.md` and requires an explicit Gate 1 product
decision rather than being treated as resolved.
`shadow` submits jobs and stores results but does not gate existing
publication. `enforce` permits publication only for a verified Safe report
matching the stored SHA-256. Production remains blocked by the default
environment allow-list and also requires a real micro-VM backend and
explicit human approval before enforcement is enabled.

Add these scan lifecycle values additively to artifact review state:
`scan_pending`, `scanning`, `scan_failed`, `blocked_suspicious`, and
`rejected_malicious`. A Safe, verified result can make the artifact eligible
for activation/publication; Suspicious stays unpublished in the admin review
queue; Malicious is automatically rejected and blocked; failures and
unsupported types stay unpublished. Only Safe receives the trust badge.

Admins may approve, reject, or request a rescan for Suspicious submissions.
Any override of a Malicious verdict requires a written reason, a second
approver, and an immutable audit record. Vendor-facing rejection reasons must
not disclose detection logic. The original task also makes a Safe verdict a
hard requirement for publishing. Until that policy ambiguity is explicitly
resolved, admin approval or override may not bypass the verified-Safe publish
gate (see proposed ADR 0028).

## Retention and residency

The values below are proposed defaults and require counsel/privacy review
before production. Use one region, matching the marketplace's primary region,
with no cross-region replication unless data-protection obligations require
otherwise.

| Data | Proposed retention |
|---|---|
| Safe quarantine binary copy | Delete within 7 days after verified move to published |
| Rejected or confirmed Malicious binary | 90 days, encrypted and access-restricted, then delete |
| Failed scan or rejected-invalid/unsupported submission | 14 days |
| Reports | Listing lifetime plus 24 months |
| Normalized telemetry | 90 days |
| Guest artifacts/overlay/captures | Delete at teardown; retain encrypted for 30 days only for Suspicious or Malicious |
| Scanner logs | 90 days hot, then 12 months archived |

Deletion jobs must be monitored and auditable. Vendor terms must state that
submissions may be executed and analyzed for security review.

## Identity, observability, and operations

Use separate least-privilege roles for API, orchestrator, workers, object-store
access, report signing, and deployment. Use a secret manager for runtime
secrets; rotate mTLS identities and signing keys. Images and guest bases are
signed, immutable, versioned, and scanned; rebuild guest images on a patch
schedule.

Send structured logs and traces to the separate logging account. Escape and
length-limit attacker-controlled text; never log binaries, credentials, or
unescaped guest strings. Alert on queue age/depth, per-state duration, failure
and timeout rates, provisioning time, orphan count, telemetry loss, signing
failures, unexpected route/configuration changes, and any non-sinkhole worker
egress.

Required runbooks: stuck jobs and leases; reconciliation/poll outage; orphan
cleanup; suspected host compromise/isolation/rebuild; signing-key rotation;
denied-egress investigation; retention deletion; and control-plane rollback.
