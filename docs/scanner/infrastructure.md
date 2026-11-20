# Scanner infrastructure design

Status: design skeleton; no provider or account has been selected.

## Placement

The scanner runs in a dedicated cloud account/project or isolated data-center
network. The marketplace reaches only the scanner control-plane API over a
private connection. There is no public ingress. The scanner has a separate
logging project and separate identity boundary.

The concrete provider, private-link/peering mechanism, and IaC tool remain open
questions from Gate 1. The repository must not contain provider credentials or
environment-specific IDs.

## Network zones

```text
Marketplace VPC
  └─ private scanner connection ──> Scanner control plane subnet
                                      ├─ API / mTLS ingress
                                      ├─ durable queue and orchestrator
                                      ├─ report builder and callback client
                                      └─ read-only quarantine object access

                              restricted management path
                                      ↓
                              Detonation worker subnet
                                      └─ dedicated KVM hosts / micro-VMs
                                           └─ tap -> sinkhole only
```

Control-plane ingress is allow-listed to the marketplace private network and
scanner administration network. Detonation hosts deny egress by default. The
only permitted data paths are the sinkhole and a restricted control-plane
management channel. No payment, user, published-store, or general internet
route is available from the detonation subnet.

## Components

### Control plane

- Rust Axum API with mTLS and request authentication.
- Durable job queue and lease/reaper process.
- Orchestrator enforcing the job state machine, deadlines, retries, and
  cancellation.
- Static analysis and report builder workers.
- Read-only quarantine-store client.
- Callback client with timestamp, nonce, and Ed25519 signature.
- Non-root runtime, read-only root filesystem, bounded memory/CPU, and no
  secrets except the minimum scoped credentials required for its role.

### Detonation pool

- Dedicated KVM-capable hosts, separate from control-plane nodes.
- Firecracker or Cloud Hypervisor under a jailer in production.
- Fresh immutable guest image and throwaway overlay per job.
- Host-side tap capture, overlay diff, cgroup accounting, and orphan reaper.
- No standing SSH. Break-glass access requires approval and is audited.

### Storage

- Quarantine bucket: private, encrypted, short retention, write access only to
  the marketplace and read-only scoped access for the scanner.
- Reports bucket: encrypted, scanner write access and marketplace verified-read
  access according to the report flow.
- Published bucket: marketplace-only write/move access; scanner has no access.
- Separate keys and roles. No binary listing or public access.
- Retention and residency values are unresolved and must be approved.

## Identity and secrets

Each component has a distinct least-privilege identity. mTLS certificates are
issued by a private PKI and rotated. The report signing key is held by a KMS or
HSM-backed signing service and is never placed in source, an image, or a guest.
Secrets are supplied by a secret manager at runtime. Images and guest bases are
signed, immutable, versioned, and scanned before deployment.

## Observability and alerts

The separate scanner logging project receives structured logs and traces. Any
attacker-controlled strings are length-limited and escaped. Metrics include:

- queue depth and job age;
- duration per state;
- provisioning, timeout, failure, and cancellation rates;
- callback/signature/schema failures;
- orphaned sandbox count;
- event-drop and telemetry-throttle counts;
- sinkhole and denied-egress attempts;
- report-signing failures;
- host health and image version.

Alert thresholds and retention are deployment decisions. No raw binary contents,
secrets, credentials, or unescaped guest strings are logged.

## Local development

Local Compose will contain only the control plane, a fake private object store,
the marketplace integration, and `MockSandbox`. It must not execute uploaded
files on the developer host. The Firecracker backend is available only on a
designated Linux host with KVM in a future, separately approved environment.

## Operations runbooks required before production

- Stuck job and lease recovery.
- Callback outage and reconciliation.
- Orphaned sandbox cleanup.
- Host compromise suspicion: isolate, preserve evidence, rebuild.
- Signing-key rotation and emergency revocation.
- Denied egress from the detonation subnet.
- Quarantine/report retention deletion.
- Scanner control-plane rollback.
