# ADR 0043: Layer-boundary debt cleared with consuming-context ports

- **Status:** Accepted
- **Date:** 2026-12-30
- **Deciders:** Repository maintainer
- **Related:** 0004 (enforce layer boundaries with a ratchet), 0012 (admin API belongs to the security context), 0042 (scan relay enablement semantics)

## Context

After the scan relay landed, four of the eight layer rules were in violation —
26 imports in total — and the ratchet could not absorb them: ADR 0004's
contract is that the file can only shrink, and `test_the_ratchet_is_still_empty`
fails on any entry. The violations were real and recent:

- **scanning** reached into `software_management`'s domain (the quarantine
  store port, its exceptions) and borrowed `software_management`'s exception
  vocabulary for its own state machine;
- **software_management's** upload path imported the scanning context's
  concrete repository and job entity to build a scan job;
- **security's** scan views imported another context's repository port and its
  repository directly; its admin overview built SQL against five ORM models
  inside an application service (R4/R5/R8 at once);
- **authentication's** service read `app.core` settings and typed its email
  queue as the concrete infrastructure class;
- the relay's **worker pools lived under `app/workers`**, which the rules
  classify as a module with no standing to import any context's domain — so
  the pools could not name the state enum or the scanner ports they operate on.

The pattern `revalidate_access_token`'s docstring had already anticipated —
"capability-shaped ports owned by the consuming context" — was the obvious
template, and this decision is its application.

## Decision

Clear the debt structurally, without allowlisting:

1. **Each context declares the capabilities it needs, in its own domain.**
   scanning: `QuarantineReadPort` (already declared, now used), its own
   `exceptions` module, `IScanJobRepository` (the application-facing store
   surface only). security: `ArtifactDirectory`, `ScanStateDirectory`,
   `SecurityOverviewRepository`, with its own flat read models.
   authentication: `AuthenticationEmailQueue`; the token-expiry value arrives
   from the composition root instead of `app.core`.
2. **Cross-context contracts are primitive-shaped.** `ScanJobQueue` (owned by
   software_management) takes identifiers, a storage key and hashes — no
   scanning type on either side. The scanning context's `ScanJobIntake`
   satisfies it structurally; only the composition root names both.
3. **Adapters that would violate R2 live where R2 admits them.** The security
   scan-view adapters are in `app/infrastructure/projections` (a permitted
   port reader) and translate the other contexts' projections into security's
   own read models; the admin overview's SQL moved to
   `security/infrastructure`'s repository, where R5/R8/R6 expect it.
4. **The relay worker pools moved into the scanning module**
   (`app/modules/scanning/infrastructure/workers.py` + `scan_context.py`):
   worker code is an adapter concern of the context whose domain it operates
   on, and `app/workers` is not a bounded context. Compose, k8s and the entry
   points follow; `app/workers` keeps the email worker.
5. **The ratchet stays empty.** All eight rules pass with zero violations; no
   entry was added, because an entry would mean a rule that can be broken.

## Rationale

Allowlisting (growing the ratchet) was rejected: ADR 0004 exists precisely to
make boundaries hard, and a debt register that grows is a boundary that is
negotiable. Moving the scan views wholesale into the scanning context (the
ADR 0012 remedy) was considered and rejected: the views are security's
administrative read models — their contract, filtering and rendering are
security's — and what they need from other contexts is two read capabilities,
which is exactly what a port expresses. Duplicating the projection logic was
rejected for the same reason ADR 0003 consolidated the storage ports: one
capability, one definition.

Keeping the worker pools under `app/workers` was rejected because the rules
classify that directory as a module: the pools would have to avoid naming the
state enum and the ports they exist to operate on, which is the wrong kind of
compliance.

## Consequences

**Good**

- All eight rules pass with an empty ratchet; the gate is green again and the
  debt register (ARCHITECTURE.md §3.1) now records a resolution instead of a
  backlog.
- The cross-context contracts are now typed capability asks (primitive-shaped,
  owned by the consumer), so the next cross-context need has a template.
- The scanning context owns its exceptions, its store port and its quarantine
  read port; no other context's vocabulary leaks into its state machine.

**Bad**

- More port files and one adapter package exist; a trivial read now crosses a
  declared boundary instead of an import. That cost is the rule working as
  intended, but it is real.
- `app/workers` is no longer the single home for arq pools; entry points live
  in two places (compose/k8s updated, but the split needs remembering).

**Neutral**

- The response shapes of `/api/v1/security/*` and `/api/v1/admin/overview` are
  unchanged; the refactors are internal, and the HTTP surface pin confirms it.
