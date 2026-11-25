# Scanner run-manifest design

Status: Proposed for Gate 1 review. This document defines a validation
boundary, not an executable format or implementation.

## Purpose and trust boundary

The run manifest describes how one detected Linux software artifact is
installed or started for bounded analysis. Vendor-provided metadata is
untrusted input. The marketplace validates and persists it; the scanner
validates it again against the detected artifact type and immutable object
hash. The guest agent accepts only the versioned schema and executes no shell
command assembled from vendor strings.

Malformed, unsupported, ambiguous, or contradictory metadata is rejected or
recorded as an unsupported scan. It never selects a fallback command and
never produces Safe. A manifest is data, not a script or authorization to
access host resources.

## Proposed manifest fields

- `schema_version` and declared software type, checked against static
  detection rather than trusted as truth.
- A declared run profile and, where required, an installation profile.
- An entrypoint represented by a normalized relative path within the staged
  artifact, plus an argument vector represented as an array of strings.
- Optional working directory, also a normalized relative path.
- An explicitly allow-listed set of non-secret environment variables and
  bounded values; no credentials, tokens, host paths, or implicit inheritance
  from the control plane.
- A bounded non-interactive profile selected from type-specific defaults.

The concrete JSON Schema, field limits, allowed package types, and vendor UX
are unresolved and must be approved before implementation. A candidate schema
must reject unknown fields, absolute paths, traversal, control characters,
symlink escapes, and excessive counts/lengths. Argument strings are literal
argv values; shell syntax is never interpreted or expanded.

## Execution rules

1. Recompute the object SHA-256 before analysis and bind the manifest to that
   exact immutable artifact identity.
2. Detect format from file contents. A mismatch with declared metadata is an
   integrity finding or an unsupported submission; do not trust extension or
   MIME type alone.
3. Use a fixed adapter for each explicitly supported package/run type.
   Construct process argument vectors directly; never invoke a shell or
   interpolate a vendor string into a command.
4. If installation is needed, run the chosen fixed installer inside the
   disposable guest with no egress, no secrets, and the same resource limits.
   Package maintainer scripts remain hostile payload code. Unknown installer
   conventions, interactive installers, and arbitrary `install.sh` commands
   are not automatically run.
5. Apply guest privilege dropping and PID, mount, and network namespaces
   before launching vendor code. The run deadline includes installation and
   startup. Record exit, timeout, resource-limit, and low-activity outcomes.
6. Do not let a guest return paths or commands that cause host-side reads,
   writes, or process launches. The host chooses only fixed protocol actions.

## Required validation and evidence

The schema and adapters need tests for path traversal, absolute paths,
symlink escapes, malformed argument vectors, unknown fields, hash changes,
type mismatch, installer timeout, non-interactive behavior, and refusal to
execute unsupported types. No test may use a real malware sample. Use
non-executable schema fixtures and the signed benign testkit simulators only
on an approved detonation host.

## Gate 1 confirmations

- Which Linux formats and software types may vendors upload?
- How do vendors declare entrypoints and installer behavior, including
  packages with maintainer scripts?
- Which fixed defaults are safe and useful for each supported type?
- Who owns validation of vendor metadata and compatibility with the
  marketplace's existing upload schema?

Until these are answered, there is no production run-manifest contract and no
vendor-submitted entrypoint may be executed.
