# ADR 0038: Isolate each VM behind a sinkhole-only network namespace

- Status: Proposed — Gate 1 review required
- Date: 2026-11-25
- Related: ADR 0027, ADR 0031, ADR 0035, ADR 0036

## Context

Payloads may attempt exfiltration, command-and-control, metadata access,
lateral movement, or host/neighbor access. The guest network stack and guest
firewall are untrusted.

## Decision

Allocate one network namespace, tap, host-side veth, and private address per
VM. Use rtnetlink for link/address/route operations and a fixed nftables
template with validated values. The default policy drops traffic in both
directions. The only allowed destination is the sinkhole IP and ports selected
by the host's named network profile. The API caller supplies a profile name,
never a destination address.

Explicitly block metadata, link-local, loopback, multicast, broadcast, all
private/internal ranges except the exact configured sinkhole destination,
the host, and other job slots. Disable forwarding except the narrowly allowed
sinkhole path, enable reverse-path filtering, rate-limit new connections, and
capture bounded host-side traffic. The sinkhole itself is out of scope for the
runner and must be independently isolated.

At startup, run a fail-closed canary self-test for metadata, external, and
neighbor-slot denial. A failed or inconclusive self-test prevents admission.

## Rationale

The network boundary is enforced on the host, not by guest policy. Per-VM
resources and a fixed sinkhole allow-list limit cross-job and external
connectivity.

## Consequences

- Exact addresses, ports, routing, host kernel, nftables version, and
  multi-host address allocation are unresolved Gate 1 confirmations.
- Tests must prove denied routes and allowed sinkhole capture on the
  designated KVM host; unit tests alone cannot establish isolation.
- A host firewall, kernel, or privileged-launcher compromise can invalidate
  the boundary. The host is treated as replaceable after suspected compromise.
