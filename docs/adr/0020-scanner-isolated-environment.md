# ADR 0020: Place detonation outside the marketplace environment

- Status: Accepted for design
- Date: 2026-11-20

## Decision

The scanner control plane and detonation workers run in a dedicated cloud
account/project or isolated data-center network with separate credentials,
logging, and network policy.

## Rationale

A scanner compromise must not become a marketplace-cluster compromise.

## Consequences

Private connectivity, separate observability, break-glass access, image signing,
and operational runbooks are required.
