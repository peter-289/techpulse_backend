# ADR 0021: Use hardware-isolated micro-VMs in production

- Status: Accepted for design
- Date: 2026-11-20

## Decision

Production detonation uses a fresh Firecracker or Cloud Hypervisor micro-VM
under a jailer with KVM, seccomp, cgroups, namespaces, dropped capabilities,
and a read-only immutable base image. A development container backend is not a
production security boundary.

## Rationale

Host-kernel-sharing containers are insufficient as the hostile-code boundary.

## Consequences

Real-sandbox tests require designated Linux hosts with KVM. The first
implementation milestone provides only traits, stubs, and a benign mock.
