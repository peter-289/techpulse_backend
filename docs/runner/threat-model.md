# Scanner Runner Threat Model

Status: Proposed for Gate 1 review; controls in this document are design
requirements, not implemented controls.

## Scope and trust boundaries

The runner accepts a job and streamed payload from the local control plane,
boots one disposable Firecracker micro-VM, observes bounded guest and host
evidence, and tears down its resources. It does not analyze malware, assign a
verdict, publish artifacts, operate a queue, implement the sinkhole, or build
eBPF programs.

Trust boundaries:

1. Control-plane user to runnerd over the local Unix socket. The peer is
   authenticated with OS peer credentials; requests, metadata, and payload
   bytes are still validated and bounded.
2. runnerd to runner-launcher over a private typed IPC channel. runnerd is
   unprivileged and parses all hostile input; the launcher accepts only a
   closed allow-list of operations and internally allocated resource IDs.
3. Launcher/Firecracker to guest over vsock and serial console. Everything
   received from the guest after boot, including `Exit`, is untrusted.
4. Guest writable disk to a restricted userspace reader after VM death. The
   host kernel never mounts the guest-written filesystem.
5. Host evidence helpers to runnerd's evidence writer. Capture and diff outputs
   are bounded, treated as hostile, and hashed before publication.
6. Runner process and host to the host operator. The host is assumed
   replaceable after compromise and contains no valuable credentials or
   signing secrets.

## Threat analysis

| Threat | Proposed controls | Residual risk | Covering test |
|---|---|---|---|
| Guest escape through Firecracker, KVM, jailer, or host kernel | One fresh Firecracker micro-VM per job; jailer; Firecracker default seccomp; cgroup v2; minimal immutable guest; no host credentials; dedicated detonation host. | Hypervisor, KVM, kernel, or device-model vulnerabilities may permit host compromise. A compromised host cannot be trusted to preserve evidence. | Fake lifecycle tests in CI; only a controlled, signed-simulator escape exercise on the designated KVM host can test the actual boundary. |
| Hostile, malformed, oversized, replayed, or out-of-order vsock frames | Versioned framed protocol; frame/type/body limits; strict decoding with no trailing bytes; state/order and sequence validation; fixed read deadlines; heartbeat deadline; fuzz targets. Terminate on violation. | Parser defects and valid-looking malicious guest claims remain possible. Guest-provided `Exit` is not independent proof of payload completion. | Property/fuzz tests for frame parser and message decoder; non-KVM tests for length, direction, sequence, order, malformed postcard, and timeout; KVM fault injection. |
| Guest-written filesystem exploits host kernel or escapes path | Never mount the writable image. After VM death, open one image read-only in a restricted, separate userspace reader with no network, seccomp, memory/time limits, and bounded output. | A userspace ext4 parser can still contain memory-safety or logic defects. `ext4-view` suitability is unconfirmed. | Fuzz the reader input and directory-entry parser; feed corrupt and hostile disk images on KVM only; assert helper failure is bounded and reported as `diff_unavailable`. |
| CPU exhaustion, busy loops, or delayed behavior | Per-state deadlines and total wall-clock limit; `cpu.max`; hard kill of the jailer/process group; no unbounded queue. | Host-level scheduling contention or a hypervisor/kernel defect may exceed intended limits. | Fake deadline/failure tests in CI; CPU-limit simulator only on designated KVM host; measure host overhead there. |
| Memory exhaustion | `memory.max` including bounded overhead; `memory.swap.max=0`; OOM monitoring; admission control and bounded per-job buffers. | Kernel memory outside the guest cgroup, Firecracker overhead, and concurrent host pressure require host capacity margins. | Fake cgroup/OOM injection in CI; KVM memory-pressure simulator and host telemetry. |
| Writable disk exhaustion or sparse-file abuse | Per-profile maximum disk size; filesystem quota or fixed sparse image limit; cgroup I/O limits; bounded diff; teardown removes the per-job image. | Host filesystem metadata pressure or quota bugs can affect neighboring services. | Slot/disk quota unit tests; KVM disk-full simulator; assert capacity and cleanup after failure. |
| Fork bomb, process exhaustion, or process-table exhaustion | `pids.max`; vCPU/memory limits; guest namespace; strict wall time; launcher kills VM on limit event. | Host kernel bugs or kernel-global exhaustion remain possible under coordinated pressure. | `pids.max` fake tests and KVM fork-bomb simulator; verify recorded resource-limit outcome and no host-wide runaway. |
| File descriptor exhaustion and descriptor leaks | Per-process `RLIMIT_NOFILE`; bounded concurrent streams/channels; RAII ownership; fd-count observability; process/cgroup teardown. | A leak can accumulate across repeated jobs if not included in soak tests. | Unit tests for rejected capacity/stream opens; fault-injected teardown; sequential and concurrent KVM soak with flat FD counts. |
| Console flood, terminal control sequences, or log injection | Read console as bytes; cap bytes; store as untrusted `console.log`; never parse as commands or terminal output; escape/truncate derived log fields. | Bounded evidence may omit later output; untrusted text may still contain sensitive guest data. | Console-flood fake test; assert cap, truncation count, and no console bytes in structured logs. |
| Network escape, cloud metadata access, or internal scanning | Per-VM namespace/tap; static addressing; nftables default-drop; explicit allow only to host-configured sinkhole IP/ports; block metadata, link-local, loopback, multicast, broadcast, private/internal ranges and other slots; no address from caller; reverse-path filtering. | Root compromise, kernel/network-stack defects, misconfigured host routes, or an incorrect sinkhole allow-list can bypass policy. | Ruleset unit tests and startup canary in isolated namespaces; on KVM prove metadata, external, host and internal routes fail while configured sinkhole traffic is captured. |
| VM-to-VM interference | No shared guest bridge; unique namespace, tap, cgroup, UID/GID and /30; default-drop firewall; no reused VM state. | Host networking mistakes or allocator collision can create unintended reachability. | Exhaustion/collision tests; KVM concurrent isolation and neighbor-VM reachability tests. |
| Capture helper compromise or unbounded capture | Separate helper with only required `CAP_NET_RAW`; per-job namespace; fixed interface reference; byte/time limit; payload truncation; process killed during teardown. | Capture implementation and packet parser may have vulnerabilities; capture is incomplete after byte cap. | Fake capture cap/crash tests; KVM sinkhole and egress tests; verify no helper remains after teardown. |
| Tampered Firecracker, jailer, kernel, rootfs, or image manifest | Pin binary versions and digests; signed image manifest; verify signatures and all hashes at startup and before boot; immutable/read-only registry; refuse boot and trip health on mismatch. | Signer compromise, malicious build provenance, or TOCTOU if files are not opened safely can defeat verification. | Hash/signature tamper tests with non-executable fixtures; read-only/TOCTOU tests; KVM boot only with approved signed test images. |
| Tampered host policy or production-mode enablement | Strict config schema with unknown keys rejected; signed production config; designated-host proof; simulators-only default; testkit key pinned; no environment/API override; record policy mode per result. | Test key compromise, host-identity authority compromise, or a policy signing error can authorize unintended input. | Config parser fuzzing; signature tamper and wrong-host negative tests; CI asserts production mode cannot be enabled. |
| Payload guard bypass, payload/hash swap, or manifest substitution | Stream to a fresh temporary object while counting and hashing; compare exact declared size/hash; verify detached Ed25519 signature over domain-separated payload digest plus canonical run manifest; keep artifact non-executable until verification completes; verify guest InjectOk hash. | Signature canonicalization, key rotation, guest compromise, and parser mismatches remain risks. Existing `scanner-testkit` signature does not yet bind a run manifest. | Unsigned/wrong-key/tampered hash/manifest tests; chunk reorder/size/hash tests; no API, VM, or executable visibility before final verification. |
| Symlink, traversal, or race in host job/evidence directories | Derive physical names from internal slot IDs; validate root ownership/mount; use `openat2` resolution constraints or equivalent no-follow directory-relative opens; create with explicit modes and `O_EXCL`; never follow guest-derived paths. | Portability gaps and TOCTOU bugs may remain on unsupported kernels/filesystems. | Path-builder/property tests; symlink swap and race tests on supported Linux; assert no access outside the runner root. |
| API denial of service or unbounded payload memory | Unix socket only; `SO_PEERCRED`; socket mode 0660; strict request/frame/body caps; stream payload to disk; per-RPC deadlines; bounded concurrent streams; immediate `RESOURCE_EXHAUSTED` at capacity; no unbounded queue. | Authorized control-plane process can still consume all slots and disk; local compromise of that user is in scope for host operations. | UDS integration tests for peer rejection, oversize stream, slow sender, duplicate job ID, conflicting duplicate, and capacity saturation. |
| Launcher confused deputy or root compromise via malformed IPC | Separate unprivileged parser and tiny privileged launcher; typed, closed request enum; internally allocated IDs; launcher independently checks ranges; fixed executable paths/arguments; no shell; no guest parsing; seccomp and minimal capabilities. | IPC parser, launcher bugs, or excessive capability set can turn runnerd compromise into host compromise. | Hostile typed-request tests and invalid numeric/path/enum tests; capability audit; independent review before KVM deployment. |
| Orphaned VM/process/namespace/tap/rules/cgroup after crash | Atomic per-slot journal; startup reconciliation before admission; launcher enumerates only resources carrying runner-owned identity; kill and verify processes; idempotent teardown; periodic reaper; failed slot quarantined and host unhealthy. | A crash during journal update or lost ownership metadata can leave ambiguous resources; cleanup must not delete unrelated host objects. | Inject crash after every allocation stage; restart fake recovery; on KVM SIGKILL each component and verify zero owned orphans before re-admission. |
| Evidence tampering, partial result, or early visibility | Write files to unique temporary names; hash and fsync; rename atomically; write manifest last; read-only control-plane group; no result release before terminal teardown; TTL and explicit release. | Host compromise can modify evidence; manifest cannot authenticate evidence against a compromised host. | Atomic-write fault injection, manifest mismatch, permission, symlink, release-idempotency, and TTL tests. |
| Runner crash/restart misreported as success | Do not resume a VM; journal state; mark interrupted jobs `HostError(RunnerRestarted)`; perform teardown before listening/admission; result `Completed` only after protocol completion and successful teardown criteria are met. | A compromised guest may forge a completion message; exact independent completion proof remains a Gate 1 question. | Restart at every state; assert terminal failure, cleanup, no duplicate job, and no `Completed` result. |
| Guest-derived string leaks or forges logs/metrics | Structured tracing; include job ID/slot; escape and truncate guest-derived text; never log payload bytes, keys, console contents, raw evidence, or filesystem names without bounds. | Even escaped metadata can contain sensitive vendor/package details. | Capture logs during hostile-string tests; assert no raw bytes and bounded field lengths. |
| Host compromise or secret theft | Host stores no valuable keys, marketplace credentials, or published-store credentials; quarantine host after suspected compromise and rebuild from trusted image. | A compromised host can falsify evidence and attack nearby infrastructure. | Configuration/credential inventory and host-rebuild exercise; this is an operational control, not a local unit test. |

## Test boundaries

- Every CI run is fake-only. No KVM boot, unknown binary, or real payload is
  allowed on developer workstations or CI.
- All KVM tests require a separately designated Linux/KVM host, explicit
  `simulators_only` mode, signed harmless simulators, isolated networking, and
  human-approved test scheduling.
- Tests listed above are planned coverage, not evidence that the runner exists
  or that the controls have passed.
- Gate 2 remains mandatory: independent security review and a controlled
  escape/network-bypass exercise before production use.
