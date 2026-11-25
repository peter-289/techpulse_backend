# ADR 0037: Never mount the guest-written filesystem on the host

- Status: Proposed — Gate 1 review required
- Date: 2026-11-25
- Related: ADR 0021, ADR 0029

## Context

The guest's writable disk contains attacker-controlled filesystem structures
and metadata. Mounting it through the host kernel exposes the host kernel's
filesystem parsers to hostile images.

## Decision

The guest root image is read-only. A unique per-job writable disk is attached
only to the guest and is never mounted by the host. After the VM process is
verified dead, a separate restricted helper reads the single disk image using
a memory-safe userspace ext4 reader. The helper has no network, a dedicated
UID, a strict syscall allow-list, memory/time/output caps, and read-only access
to the image. It emits only a bounded overlay diff with normalized/escaped
paths, entry type, size, mode, hashes of bounded small files, and counts.

Corrupt or unsupported filesystems produce `diff_unavailable`; they do not
trigger a host-kernel mount or an unbounded retry. The exact reader dependency
and version are not selected until its maturity and fuzzing record are
reviewed.

## Rationale

Userspace parsing under a separate process reduces exposure to guest-controlled
filesystem metadata and contains parser failure better than a host mount.

## Consequences

- `ext4-view` maturity and maintenance status are unresolved [CONFIRM].
  Evidence that no suitably maintained memory-safe reader exists is a stop
  condition requiring a new ADR and Gate 1 review.
- The helper is an independent hostile-input parser and needs fuzz targets,
  crash/timeout tests, memory limits, and no-follow file access.
- The helper runs only after verified VM death and is unable to write the
  image or the host filesystem outside its bounded output channel.
