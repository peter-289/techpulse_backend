# Runner Guest Protocol v1

Status: Gate 1 design approved for non-privileged Phase 3 implementation.
The host-side codec, stateful validators, and deadline-bound async stream
channel exist in `scanner-guest-proto`. The channel does not create sockets.
This is not a deployable runner protocol: no vsock connector, guest agent,
Firecracker integration, or real payload execution is implemented.

## Transport and framing

- The host initiates a connection to the per-VM Firecracker vsock Unix socket.
- Integers in the outer frame header are little-endian.
- A frame is `length:u32_le | version:u8 | message_type:u8 | body`.
- `length` counts bytes after the four-byte prefix, including version and type.
- Version is exactly `1`. Unknown versions and message types are protocol
  violations.
- Maximum `length` is 1 MiB. The parser rejects zero length, truncated data,
  excess trailing data, integer overflow, and body decoding that leaves
  unconsumed bytes.
- Bodies use strict versioned postcard schemas. Enum discriminants, field
  order, maximum lengths, and all integer widths are frozen by the v1
  implementation and golden test vectors. A malformed body is never retried
  as another message type.
- Each complete frame read and write has a host-configured deadline. A stream
  that times out or fails is discarded; it is never resynchronized. The host
  allocates only from host policy limits;
  guest-declared sizes/counts are checked before use and never size an
  allocation.
- All guest data, including `Hello`, `Exit`, event bytes, and protocol errors,
  is untrusted. Guest messages are lifecycle/evidence claims, not a verdict.

## Message types and body schema

Direction is relative to the host. Bodies are postcard-encoded in the field
order listed. All text is UTF-8, length-bounded, and rejects control characters
unless a field is explicitly opaque bytes.

| Type | Value | Direction | Body (field order) | Limits/meaning |
|---|---:|---|---|---|
| `Hello` | 1 | guest → host | `agent_version:String`, `image_id:String`, `boot_nonce:Vec<u8>` | First guest frame. Version and image must match host policy; nonce is bounded and recorded. A guest-generated nonce is not authentication. Gate 1 must decide whether to add a host challenge/echo. |
| `HelloAck` | 2 | host → guest | `job_id:[u8;16]`, `protocol_version:u8`, `heartbeat_interval_ms:u32` | Sent once after a valid Hello. Values are host-selected. |
| `InjectBegin` | 3 | host → guest | `size:u64`, `sha256:[u8;32]`, `mode:InjectionMode` | One artifact per job; exact size/hash are host-verified. Size must fit the resolved profile. |
| `InjectChunk` | 4 | host → guest | `sequence:u32`, `bytes:Vec<u8>` | Sequential zero-based chunks, at most 64 KiB each. Every non-final chunk is exactly 64 KiB; the final chunk is non-empty and bounded by declared size. |
| `InjectEnd` | 5 | host → guest | empty | Sent once after exact byte count is sent. |
| `InjectOk` | 6 | guest → host | `sha256:[u8;32]` | Guest claim must match the host digest. A mismatch is a payload/hash failure; the host never treats the guest claim as a replacement for its own streamed hash. |
| `Run` | 7 | host → guest | `manifest:RunManifestV1` | Sent once after matching InjectOk. Manifest is host-validated and uses fixed argv; it is never shell text. |
| `EventBatch` | 8 | guest → host | `sequence:u64`, `count:u32`, `bytes:Vec<u8>` | Maximum 256 KiB per frame and host-configured total/rate limits. Bytes are opaque raw guest evidence in this runner scope. `count` is untrusted metadata, bounded but not used to allocate. Gaps are recorded; duplicate or regressing sequence is a violation. |
| `Heartbeat` | 9 | guest → host | `sequence:u64` | Monotonically increasing. Fixed interval and bounded miss count come from host policy. Missed heartbeat yields `GuestSilent`. |
| `Exit` | 10 | guest → host | `kind:ExitKind`, `value:i32`, `wall_ms:u32` | Final guest lifecycle claim. Exactly one code-or-signal value. Host monotonic time is authoritative; `wall_ms` is untrusted metadata. A guest claim alone is not independent proof of completion. |
| `Error` | 11 | guest → host | `code:GuestErrorCode` | Closed enum; fatal. Maps only to a runner failure/rejection category, never to malware classification. |
| `Shutdown` | 12 | host → guest | empty | Best effort during teardown; never relied on for cleanup. |

`InjectionMode`, `ExitKind`, and `GuestErrorCode` are closed enums. Unknown
discriminants are rejected. Their encoded members are defined in
`scanner-guest-proto`; golden vectors and mapping to `RunResult.outcome`
remain to be reviewed before protocol integration.

## Run manifest encoding

`RunManifestV1` has these fields in order:

1. `schema_version:u16`
2. `entrypoint:String` — normalized relative path within the staged artifact
3. `args:Vec<String>` — literal argv; no shell interpretation
4. `environment:Vec<EnvironmentVariable>` — key/value pairs from an
   allow-list, duplicate keys rejected, deterministic key ordering for
   signature verification
5. `working_directory:Option<String>` — normalized relative path

Every string/count has a policy maximum. Absolute paths, parent components,
control characters, disallowed environment keys, duplicate or unsorted
environment variables, excessive arguments, and unsupported schema versions
fail closed. The host chooses the fixed guest operation; no manifest field
names a host executable or host path.

The runner core currently validates this manifest and hashes its compact
`serde_json` serialization after conversion to a JSON value (maximum 64 KiB).
The simulator-only Ed25519 signature message is the exact concatenation:

1. `techpulse-runner-payload-v1\0`
2. `key_id_length:u8`
3. UTF-8 key ID bytes
4. raw 32-byte payload SHA-256
5. raw 32-byte SHA-256 of the validated manifest serialization

The verifier only accepts a digest produced after exact-size streaming hash
verification. This runner-specific format does not reuse or alter the
existing testkit signature format. Production signing keys, rotation, and
host authorization remain unimplemented.

The API manifest and guest representation still require a separately
specified, reviewed mapping to the same validated internal value before any
guest-side implementation is accepted.

## Message order

1. Host connects to the fresh VM's vsock socket and waits for `Hello`.
2. Host validates agent/image IDs and records the bounded nonce, then sends
   `HelloAck`.
3. Host sends `InjectBegin`, all ordered `InjectChunk`s, then `InjectEnd`.
4. Host waits for `InjectOk` and compares its digest with the host-computed
   digest.
5. Host sends one validated `Run`.
6. Guest may send `EventBatch` and `Heartbeat` frames until one `Exit` or
   `Error`. Event sequence gaps are recorded; repeated/regressing sequence
   numbers, impossible order, malformed frames, and budget violations fail the
   job as `GuestProtocolViolation`.
7. Host stops accepting guest data, collects host evidence, and tears down
   regardless of the guest's shutdown behavior.

Any out-of-order, unknown, oversized, truncated, malformed, hash-mismatched,
timed-out, or directionally invalid frame terminates the protocol session.
The host may send `Shutdown` as best effort, but only host-side kill and
verified teardown end the VM lifecycle.

## Existing implementation incompatibility

The current `scanner-guest-agent` crate is JSON/base64-based with a
big-endian length prefix and different version/message fields, a 64 KiB frame
cap, and 32 KiB chunks. It lacks the Appendix A handshake and injection
messages. It is not this protocol and must not be extended by accidental
field reuse. Phase 3 adds the separate `scanner-guest-proto` crate; a guest
agent migration plan and any compatibility bridge remain to be designed.

## Implementation status and remaining tests

The codec has unit tests for host-frame round trips, direction checks, malformed
lengths/versions/types/bodies, chunk bounds and stateful injection ordering,
exact-size chunk boundaries, protocol order, image and payload hash binding,
heartbeat ordering, event sequence gaps, and evidence-budget drop-and-continue
behavior. The async channel is tested with fragmented frames, oversized
lengths, truncation, read/write deadlines, and dropping streams after failure.
Runner-core tests cover manifest validation,
streamed size/hash verification, simulator signature binding, manifest
tampering, and lifecycle teardown requirements. Three cargo-fuzz targets cover
frame decoding, host policy parsing, manifest parsing, and host injection
validation; they compile, but fuzz execution has not been run in this Windows
environment. Fixed golden vectors cover every v1 message type in both
directions, including exact frame headers, postcard bodies, and round-trip
decoding. Frame-length tests accept the 1 MiB maximum and reject one byte over.

Remaining before a protocol implementation can be accepted: fuzz execution in
CI; a per-VM-vsock connector and ownership/integration layer; and protocol
integration tests on a designated Linux host using only harmless signed
simulators. CI remains fake-only. No KVM or real-payload test is authorized
here.
