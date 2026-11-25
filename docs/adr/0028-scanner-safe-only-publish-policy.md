# ADR 0028: Preserve Safe-only publishing pending override clarification

- Status: Proposed
- Date: 2026-11-25

## Context

The scanner requirements establish a hard publish invariant: only software
with a verified `Safe` report may be published. The review workflow also says
an admin may approve a `Suspicious` submission with a reason, and that an
override of a `Malicious` result needs two approvers and an audit record. It is
unclear whether those human actions are intended to bypass the Safe-only
publish invariant or only resolve moderation/re-scan workflow.

## Decision

Until the policy owner resolves this conflict, keep the hard fail-closed
interpretation: neither an admin approval of `Suspicious` nor an override of
`Malicious` may publish an artifact without a newly verified `Safe` report
whose binary hash matches the stored artifact. Admin actions may record a
decision, reject, or request a re-scan, but cannot turn an unsafe or
unverified result into Safe.

## Rationale

This preserves the original publishing boundary and prevents authorization
workflow from converting an adverse scanner verdict into a Safe verdict.

## Consequences

- The admin review API must not provide a direct publish bypass while this ADR
  is pending.
- The policy owner must clarify whether a Suspicious approval is allowed to
  publish without a Safe re-scan, and what a Malicious override means.
- If an exception to Safe-only publishing is desired, it requires an explicit
  superseding ADR and a reviewed product/security policy before implementation.
