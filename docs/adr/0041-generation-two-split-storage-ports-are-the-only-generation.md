# ADR 0041: The generation-2 split storage ports are the only artifact-storage generation

- **Status:** Accepted
- **Date:** 2026-12-30
- **Deciders:** Repository maintainer
- **Related:** 0003 (storage port consolidation), 0019 (binaries by object reference), 0028 (Safe-only publishing)

## Context

The codebase carried two storage generations at once.

Generation 1 was the single-root `Storage` protocol (`save` / `save_stream` /
`open` / `delete` / `exists`) implemented by `LocalStorage`, one directory under
`UPLOAD_ROOT`, selected by `PACKAGE_STORAGE_BACKEND`. It was the *wired*
generation: the composition root built it, and both application services typed
against it. It had no notion of the quarantine/published separation the scanner
design turns on — every artifact, scanned or not, lived in the same tree, and
the only thing stopping a pre-publication artifact from being served was a
database column.

Generation 2 was the split-port design: `QuarantineStore` (uploads land here;
only the marketplace writes, the scanner reads), `PublishedStore` (downloads are
served from here and from nowhere else), and `ArtifactPromoter` (the only
operation that moves an object between them, ETag- and checksum-verified, called
only by the verified Safe-verdict workflow). It was implemented by `S3Storage`
with three port views — and wired into nothing: no composition root constructed
it, `LocalStorage` did not satisfy `QuarantineStore` (no `stat`, different
`save`), and the whole surface had zero test coverage.

Two generations with the same job, one wired and one not, is a split brain: the
wired one cannot express the security boundary, and the one that can express it
does not run. The scanner integration (ADR 0019, 0028) requires the boundary to
be real.

## Decision

Generation 1 is removed, in full, and generation 2 becomes the only generation:

1. Removed: the single-root `Storage` protocol, `LocalStorage`, its settings,
   `PACKAGE_STORAGE_BACKEND`, `UPLOAD_ROOT`, the upload stager port and its
   filesystem implementation, the inline malware-scanner port and its local
   heuristic implementation, and the intermediate area-based `s3_port` protocol
   that no adapter imported.
2. Artifact storage is S3-compatible object storage (RustFS in development via
   `docker-compose.yml`, managed S3 in production). There is no backend switch;
   an environment chooses its store by pointing the `S3_*` settings at it.
3. `SoftwareService` depends on `QuarantineStore`; `DownloadService` on
   `PublishedStore`; the verified-verdict workflow on `ArtifactPromoter`. The
   composition root builds one `S3Storage` adapter and its three views as
   process-wide singletons, because the relay workers need the same adapter
   under a separate identity.
4. Downloads keep their current shape — authorize, sign an HMAC URL, `307`
   redirect, stream through the API — and `PublishedStore` gains `open()` for
   the streaming read. Presigned direct-from-store URLs stay implemented on the
   adapter but wired into no flow; adopting them changes URL semantics and needs
   a public-endpoint decision of its own.
5. Development buckets are created at API start-up under
   `S3_AUTO_CREATE_BUCKETS`; production buckets come from IaC and the flag stays
   off, with `ensure_buckets` refusing when it is off.

## Rationale

Keeping `LocalStorage` as a convenience default was rejected: a local root has
no quarantine, so "local mode" would silently mean "no scan boundary", and the
two generations would keep diverging exactly where the security argument lives.
Emulating the split ports over one directory was rejected for the same reason —
it would be the boundary's costume without its substance. Removing the stager
and the inline scanner goes the same direction: uploads are fail-closed behind
the durable `ScanJob` queue now, and a synchronous heuristic that nothing calls
is a claim the code does not make.

## Consequences

**Good**

- One vocabulary for artifact storage; the port conformance is enforceable
  (`tests/unit/test_storage_port.py` pins adapter-to-port identity and member
  sets, including that the removed generation stays removed).
- The quarantine/published separation is physical in every environment, which
  is what ADR 0028's Safe-only publishing needs to be more than a column.
- The generation-2 adapter's latent defect (a port view that inherited two
  `...` bodies and would have returned `None` silently) is fixed and now
  structurally impossible to reintroduce.

**Bad**

- There is no longer a zero-infrastructure way to exercise artifact flows:
  development needs RustFS (or any S3-compatible endpoint) running. The compose
  stack provides it; bare `uvicorn` does not.
- Object-mode-only means the S3 adapter's behaviour (error translation, ETag
  pinning, multipart) is on the critical path for every artifact, and its test
  coverage — previously zero — is now a real requirement.

**Neutral**

- The relay worker composition (orchestrator, promoter, scanner client, queue
  wake-ups) is still not built; that remains the documented invariant blocking
  end-to-end publication, and it is unaffected by this decision either way.
