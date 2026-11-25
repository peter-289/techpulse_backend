# ADR 0027: Enforce detonation egress at the network layer

- Status: Proposed
- Date: 2026-11-25

## Context

The detonation pool must have no internet or internal-network egress other than
the controlled sinkhole and restricted management path. The requested design
names an AWS Organizations service control policy (SCP) as the enforcement
mechanism.

An SCP constrains which AWS API actions principals may perform; it does not
filter or block packets on a network path. It can prevent unauthorized
principals from changing network configuration, but cannot by itself enforce
runtime egress denial.

## Decision

Keep the no-egress requirement and use defense in depth: route tables with no
internet/NAT route, restrictive security groups and network ACLs, and an
explicit egress firewall where required. Use an SCP to deny changes that could
reintroduce public or internal egress outside the approved deployment role.
All permitted sinkhole and management traffic must be explicitly allow-listed
and tested from the host network.

## Rationale

The network data plane must block packets, while the SCP limits who can alter
the controls. Neither layer is a substitute for the other.

## Consequences

- The Terraform design needs both network enforcement and organization-level
  guardrails, with audited break-glass exceptions.
- IaC/policy tests must prove that unapproved route, NAT, firewall, or security
  group changes are denied and that worker egress is limited to the approved
  paths.
- This clarification preserves the requested isolation outcome but does not
  treat an SCP alone as a packet filter. Human review is required before
  implementing the network skeleton.
