# ADR 0028: Preserve Safe-only publishing pending override clarification

- Status: Accepted
- Date: 2026-11-25

## Context

The scanner requirements establish a hard publish invariant: only software
with a verified `Safe` report may be published. Admins may review Suspicious
submissions and override a Malicious decision only with a written reason, a
second approver, and an audit record, but the owner has confirmed that no
administrative decision may publish without a verified Safe report.

## Decision

Neither an admin approval of `Suspicious` nor an override of `Malicious` may
publish an artifact without a verified `Safe` report whose binary hash matches
the stored artifact. Admin actions may record a decision, reject, or request a
re-scan, but cannot turn an unsafe or unverified result into Safe.

## Rationale

This preserves the original publishing boundary and prevents authorization
workflow from converting an adverse scanner verdict into a Safe verdict.

## Consequences

- The admin review API must not provide a direct publish bypass.
- A Malicious override is an audited policy/review action only; publication
  still requires a verified Safe re-scan.
- Any future exception to Safe-only publishing requires a superseding ADR and
  reviewed product/security approval.
