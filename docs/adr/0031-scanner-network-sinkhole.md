# ADR 0031: Constrain guest networking to an inert sinkhole

- Status: Proposed
- Date: 2026-11-25
- Related: ADR 0020, ADR 0022, ADR 0027, ADR 0029

## Context

Software may attempt network communication during analysis. Allowing guest
egress would create an exfiltration, command-and-control, and lateral-movement
path. Network attempts are also useful behavior evidence.

## Decision

Give each VM a dedicated tap and sinkhole address. Enforce host-side nftables
default-drop rules and explicit per-VM allow rules only to that sinkhole.
Explicitly block metadata, link-local, private, host, and other-guest
destinations. No bridge connects guest taps.

Run the sinkhole as an unprivileged process in its own network namespace with
a read-only filesystem and no internet or internal route. It never proxies or
forwards traffic. Bounded inert responders log DNS names, HTTP(S) method/host/
path and limited headers, and capped generic TCP/UDP/ICMP attempts. Each
record includes job attribution, protocol, destination, port, byte counts,
and a bounded escaped preview. Enforce connection, byte, duration, and
concurrency caps; treat all captured content as untrusted.

## Rationale

The sinkhole provides useful network evidence without allowing payloads to
contact real destinations. Host firewall policy remains the enforcement
boundary; guest firewall rules are not trusted.

## Consequences

- The sinkhole and host firewall need per-job attribution and independent
  health/egress metrics.
- Integration tests must demonstrate that guests and the sinkhole namespace
  cannot reach the internet, metadata, internal ranges, the host, or other
  guests, while allowed attempts are recorded.
- HTTPS interception uses a sinkhole certificate and does not provide
  meaningful application authentication; the report records connection
  attempts, not successful access to real services.
- Exact response behavior and resource budgets require review before
  implementation.
