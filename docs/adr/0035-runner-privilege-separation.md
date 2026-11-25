# ADR 0035: Separate runnerd from the privileged launcher

- Status: Proposed — Gate 1 review required
- Date: 2026-11-25
- Related: ADR 0029, ADR 0030

## Context

The runner must parse untrusted API requests, streamed payloads, vsock frames,
console output, and guest filesystem evidence while also provisioning
Firecracker and host networking. Running that parser with host capabilities
would make a parser defect a direct host-root compromise.

## Decision

Use two processes. `runnerd` owns the Unix gRPC control API, request
validation, admission, state machine, guest protocol parsing, evidence
manifest, journal, and client-visible results. It runs under a dedicated
unprivileged identity with no Linux capabilities. `runner-launcher` is a small
privileged child that accepts only typed, versioned requests over a private
socketpair and performs an explicit, reviewed list of host operations.

The launcher never parses guest bytes, payload bytes, console output, or
filesystem contents. All host resource names are derived from internal slot
allocations. No arbitrary command, path, environment, IP address, or
Firecracker argument vector is accepted from runnerd.

The API listener is a local Unix socket only. `SO_PEERCRED` and socket owner,
group, and mode are checked before requests are accepted. The admin
`SetAdmission` service is on a different socket with a different group.

## Rationale

The division keeps complex hostile-data parsing outside the privileged
process. A compromised runnerd can request only the launcher operations
explicitly admitted by its typed protocol; it cannot ask the launcher to
execute arbitrary host commands or interpret guest-controlled values.

## Consequences

- The launcher is part of the trusted computing base and requires independent
  code review, a capability audit, syscall policy, and hostile-request tests.
- The exact capability set, seccomp profile, socketpair lifecycle, and
  `SO_PEERCRED` implementation are unresolved Gate 1 inputs.
- If an operation cannot be expressed as a narrow typed request, it does not
  belong in the launcher contract.
- Neither process is implemented by this ADR; no privilege-bearing code is
  authorized before Gate 1 approval.
