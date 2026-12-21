# FEAT-20: Mauve.Sandbox reusable process sandbox

## Status

The `Mauve.Sandbox` library and the `mauve-sandbox-launcher` native launcher are
**PARTIAL**. Launcher verification, build-embedded per-RID (glibc and musl) default
launcher pins (host RID built by default), the versioned control protocol, builder
validation, descriptor/stdio exposure, generic new-mount-API filesystem mounts,
launcher-executed file-operation batches, libseccomp policy compilation and export,
suspended start, lifecycle hooks, join mode, the diagnostic catalogue, Landlock
policy validation and encoding, library-managed cgroup validation and usage
parsing, and eBPF device/egress program generation (checked by a test
interpreter) are **IMPLEMENTED** and covered by portable tests. A rootless
create-and-run lane, including Landlock filesystem enforcement, is covered by
opt-in tests (`MAUVE_SANDBOX_ROOTLESS_TESTS=1`) that need unprivileged user
namespaces. Managed cgroup creation, limits, usage, kill and drain, and kernel
enforcement of the eBPF device and egress programs are covered by opt-in
privileged tests (`MAUVE_SANDBOX_PRIVILEGED_TESTS=1` as root). These are
**PROTECTED/ENVIRONMENT-GATED** and are evidence only where that lane ran.
Root-mode workload creation on an appliance and QEMU seccomp validation are
**PROTECTED/ENVIRONMENT-GATED** and are owned by consuming repositories such as
Mauve.Fleet, not by this repository. Landlock TCP-port and scope rules need Landlock
ABI 4 and 6 and fail closed on older kernels. The relink-kit release asset,
seccomp user-notification supervision helpers, cross-compiled launchers for
RIDs other than the build host's, and NuGet packaging that keeps the
`runtimes/<rid>/native` layout for RID-specific publishes are **PLANNED**.

## Capability

A standalone .NET library builds an immutable, validated sandbox
specification and runs a process in a set of Linux namespaces through a pinned,
SHA-256-verified native launcher. Callers choose privilege (root, rootless, or
automatic), namespaces, network mode, identity mappings, capabilities, resource
limits, environment, mounts, a caller-owned or library-managed cgroup with
resource accounting, Landlock filesystem and TCP-port rules, cgroup eBPF device
and egress policies, a per-descriptor
exposure policy for any child file descriptor (including stdin, stdout, and
stderr), generic filesystem mounts including overlay roots, launcher-executed
file-operation batches that do not exec workload code, a declarative seccomp
policy, the lifetime model, and lifecycle hooks.
Consumers supply their own policy values; Mauve.Fleet is one such consumer.

## Context

The workload launcher was originally written inside Mauve.Fleet: it hard-coded the network namespace
path, identity, mounts, and a raw-BPF seccomp allowlist without an architecture
check, and shared its control output with workload stdout. `Mauve.Sandbox`
separates mechanism (this feature) from caller policy so the sandbox is reusable
and lives in its own repository. It depends only on the BCL and
`Microsoft.Extensions.Logging.Abstractions`, never on a `Mauve.Fleet*` project
([ADR-0018](../Architecture/ADR-0018-reusable-sandbox-and-libseccomp.md)).
Managed cgroups, Landlock, and the hand-assembled cgroup eBPF programs follow
[ADR-0019](../Architecture/ADR-0019-sandbox-cgroups-landlock-and-ebpf.md).

## Requirements

### FEAT-20-001 - Verified launcher execution

`SandboxLauncher` MUST open the launcher once, verify its SHA-256 digest against
the caller-supplied pin and that it is a native 64-bit ELF executable, and spawn
exactly the verified file through the open descriptor. The launcher process MUST
be reaped through its pidfd.

Mauve.Sandbox MUST be a single RID-neutral library that carries one launcher
per runtime identifier at `runtimes/<rid>/native/mauve-sandbox-launcher`
(`linux-x64`, `linux-arm64`, `linux-musl-x64`, `linux-musl-arm64`) in build
and publish output, including AOT and RID-specific publishes, and MUST embed
each launcher's build-time SHA-256 digest per RID; glibc and musl launchers are
distinct binaries with distinct pins. `new SandboxLauncher()` MUST select the
launcher and digest for the process RID under `AppContext.BaseDirectory`
(`SandboxLauncher.DefaultLauncherPath`, `DefaultLauncherSha256`), mapping
distribution RIDs such as `ubuntu.24.04-x64` to glibc and `alpine.*` to musl,
so every application version carries its own pinned launchers and no
unversioned global install is required. By default the build compiles only the
build host's RID; `MauveSandboxLauncherLinuxX64File`,
`MauveSandboxLauncherLinuxArm64File`, `MauveSandboxLauncherLinuxMuslX64File`
and `MauveSandboxLauncherLinuxMuslArm64File` supply prebuilt launchers, which
are deployed and hashed. Callers MAY pin a different launcher at run time
through the explicit path and digest constructors. Without an embedded digest
for the process RID the default constructor MUST fail with `MS-SANDBOX-0018`;
a supplied launcher file that does not exist MUST fail the build with
`MS-SANDBOX-0018`.

**Acceptance:** a mismatched digest or a non-native ELF fails with
`MS-SANDBOX-0003` before any process is spawned. The build-embedded
default equals the digest of the deployed `runtimes/<rid>/native` launcher, and a missing
default fails closed with `MS-SANDBOX-0018`.

**Security:** a replaced or tampered launcher is never executed (no
time-of-check/time-of-use window between verification and exec).

### FEAT-20-002 - Versioned bounded control protocol

The launcher argv MUST carry only `--control-fd N`. The spec and control
messages MUST travel over a `SOCK_SEQPACKET` socket as length-prefixed,
versioned, bounded records. Only `Ready` and seccomp-notify messages may carry
a descriptor. Launcher failures MUST report stage, errno, category, and bounded
detail without writing to workload stdio.

**Acceptance:** protocol tests pin record layout and framing, reject oversized
specs before spawn, and decode failures; protocol violations surface as
`MS-SANDBOX-0006`, launcher failures as `MS-SANDBOX-0001`.

**Security:** no secret appears in `/proc/<pid>/cmdline`, and malformed or
oversized input is rejected before any namespace or privilege change.

### FEAT-20-003 - Fail-closed specification validation

`SandboxBuilder.Build()` and the launcher MUST validate the whole spec before
any privileged action: a seccomp policy is mandatory, paths are absolute and
normalised, and counts and sizes are bounded.

**Acceptance:** builder tests reject a missing seccomp policy and non-normalised
paths with `MS-SANDBOX-0002`.

**Security:** an incomplete or ambiguous spec never reaches the launcher's
privileged stages.

### FEAT-20-004 - Privilege, namespaces, and identity mapping

The builder MUST support root, rootless, and automatic privilege. User, mount,
and PID namespaces are mandatory for ordinary workloads; network, IPC, UTS, cgroup, and time namespaces
are configurable. Rootless mode MUST accept a map that contains the caller's
own id exactly once as a single-id entry, optionally with further subordinate
ranges. It MUST reject mapping host id 0, overlapping inside or outside ranges,
and a caller id inside a larger range, and MUST reject joining a network
namespace. A multi-entry map MUST be installed through the root-owned setuid
`/usr/bin/newuidmap` and `/usr/bin/newgidmap` (not group/world-writable, empty
environment) after `setgroups deny` by default, and the launcher MUST re-read
`/proc/<pid>/{uid,gid}_map` and fail if it differs from the request. Ranges
outside the caller's `/etc/subuid`/`/etc/subgid` allocation fail closed through
the helpers. The same validation applies to file-operation mode. Unsupported
kernel features MUST fail with `MS-SANDBOX-0004`.

For a trusted nested-sandbox host, the caller MAY explicitly select
`WithTrustedNamespaceHost()`. This mode MUST require a non-root caller, namespace
UID and GID 0, and multiple UID and GID mapping entries. The launcher MUST use
both distribution mapping helpers and clear inherited supplementary groups
before running the host. This mode allows the host to change supplementary
groups within the mapped namespace and omit the PID namespace; it MUST NOT be
the default. User and mount namespaces remain mandatory.

The development-only `eng/run-in-mapped-userns.sh` helper and rootless test
fixtures MUST match numeric owners in both subordinate-ID files against the
caller's account UID, while using the caller's primary GID for its own group
mapping. Missing allocations MUST fail with error `MS-SANDBOX-0105`; provision
at least 65535 subordinate IDs for the caller in both files before retrying.
Invoking the helper without a command MUST fail with `MS-SANDBOX-0101`.

**Acceptance:** builder tests cover privilege matching, mandatory namespaces,
network-mode derivation, and rootless restrictions including accepted and
rejected multi-range maps; the opt-in rootless lane runs a workload with piped
output, installs subordinate ranges and observes them, rejects a range outside
the allocation, checks default group denial and the explicit trusted-host
mode including PID-namespace sharing, and observes mapped host owners from file operations. A
process test covers matching numeric account UIDs and login names, and rejects
an entry owned only by the primary GID.

**Security:** a requested isolation control that cannot be applied fails closed
instead of being skipped; installed maps are verified, never assumed. Allowing
group changes and sharing the PID namespace are deliberate trust grants for a
host, not isolation policies for an untrusted workload.

### FEAT-20-005 - Root filesystem, mounts, and exec reachability

Create mode MUST require exactly one root filesystem: an absolute
caller-visible directory, a caller-owned directory descriptor, or a generic
filesystem mount that becomes the sandbox root. A directory root filesystem MAY request read-only, nosuid, nodev, and
noexec bind-mount restrictions; the launcher MUST apply them to the bound root
before `pivot_root`. Non-root mounts MUST NOT target `/`. A policy whose default
action does not allow `execve` MUST contain an unconditional `execve` allow rule.
Root callers MAY provide a directory descriptor for the root or a directory
or regular-file descriptor for an ordered non-root mount. These descriptor
mounts clone the pinned source before namespace creation without including
submounts. Source descriptor types are validated before namespace creation and
are never exposed to the workload.
Rootless descriptor mounts MUST fail with `MS-SANDBOX-0004`; callers retain
ownership and keep handles open until specification transfer.

**Acceptance:** builder and protocol tests reject a missing or duplicated rootfs,
root mount targets for non-root mounts, unsupported rootfs option bits, and a
policy that would block the final exec. A rootless launcher test observes
read-only, nosuid, and nodev on the bind-mounted root. Descriptor tests reject
incorrect source types and rootless launches; privileged tests replace the
source pathname and observe the pinned directory or file and read-only enforcement. An
isolated nested-mount fixture verifies that neither descriptor mount type
inherits submounts.

**Security:** mount layout is explicit, only the dedicated root filesystem mount
API can replace the sandbox root, and root bind-mount restrictions fail closed
instead of being silently skipped. A descriptor prevents source pathname
replacement from redirecting the mount, but does not prevent concurrent writes
to the underlying source; the caller must protect its contents.

### FEAT-20-006 - Descriptor and stdio exposure policy

Every child descriptor, including 0, 1, and 2, MUST be explicitly set to Close,
Null/Zero/Full, Pipe, Inherit (a caller handle), File, or Forward. Unset standard
descriptors default to `/dev/null`. The launcher MUST reject directories,
`O_PATH`, access-mode mismatches, TTYs, procfs/nsfs, and device nodes other than
null/zero/full/random/urandom (`MS-SANDBOX-0005`), unless the descriptor is
explicitly marked unsafe, which is logged as `MS-SANDBOX-0009`. Every other
descriptor is closed with `close_range` before exec. Root identity inside the
sandbox requires explicit consent and a mapping.

**Acceptance:** builder and protocol tests cover defaults, access/direction
validation, and descriptor indexing.

**Security:** the sandbox never inherits the console, control socket, or an
unintended host descriptor.

### FEAT-20-007 - Declarative seccomp via libseccomp

Seccomp policies MUST be declarative (default action, per-syscall action, at
most six argument predicates, optional rules) and compiled by libseccomp 2.6.0
inside the launcher for the native architecture only, with
`SCMP_FLTATR_ACT_BADARCH=KILL_PROCESS` and NO_NEW_PRIVS. An unknown mandatory
syscall MUST fail closed. `ExportSeccompAsync` MUST render PFC or BPF without
privileges or spawning a sandbox.

**Acceptance:** launcher tests export PFC/BPF for the native architecture, fail
closed on unknown names, and apply ERRNO rules to a workload in the rootless
lane.

**Security:** compat (ia32/x32/arm32) syscalls are killed, so an allowed native
number cannot be reused through another ABI.

### FEAT-20-008 - Lifetime, suspended start, and hooks

The library MUST support Detached and Supervised lifetimes, suspended creation
with `ResumeAsync`, and the AfterNamespaces, BeforeExec, AfterExec, AfterExit,
and OnFailure hooks. Disposing a suspended sandbox MUST abort without exec. A
failing hook aborts the launch with `MS-SANDBOX-0010`.

**Acceptance:** tests abort a suspended sandbox without exec and decode wait
status, exit codes, signals, and resource usage.

**Security:** a sandbox that has not been released never runs workload code.

### FEAT-20-009 - Join mode for exec into a running sandbox

`SandboxBuilder.JoinExisting` MUST accept only process-level settings and a
cgroup, pin the target by pidfd, prove cgroup membership, and then join every
target namespace and root before applying identity, descriptors, and seccomp.

**Acceptance:** builder tests reject create-only settings in join mode;
`SecurityGateRegressionTests` pin the launcher order.

**Security:** join mode cannot attach to a process outside the authorised cgroup
or PID 1, and cannot bring its own rootfs or network namespace.

### FEAT-20-010 - Structured telemetry

The library MUST log workload exec and supervised exit through source-generated
`LoggerMessage` methods (`MS-SANDBOX-0007`, `MS-SANDBOX-0008`) and record the
`Mauve.Sandbox` meter instruments described under Metrics Impact. A workload
terminated by `SIGSYS` MUST be reported as `MS-SANDBOX-0012` and counted with the
`seccomp` exit outcome.

**Acceptance:** logging methods are source-generated with catalogued codes, a
meter-listener test observes the launch counter outcome for a rejected spec, and
an opt-in rootless test observes the `seccomp` exit outcome for a seccomp kill
rule.

**Security:** telemetry carries no environment values, arguments, or paths
beyond the executable path.

### FEAT-20-011 - Product-scoped diagnostic catalogue

Every visible sandbox warning or error MUST use a stable `MS-SANDBOX-NNNN` code
catalogued in `SandboxErrorCodes` and documented in `docs/ERROR_CODES.md`.

**Acceptance:** a catalogue test pins the codes; `docs/ERROR_CODES.md` documents every code and the governance validator checks the
repository.

**Security:** operators can identify sandbox failures without reading source.

### FEAT-20-012 - Bounded environment and argv

Environment names MUST be valid POSIX identifiers, and argv and environment
sizes are bounded. The launcher MUST replace the whole environment with the spec
environment before seccomp and exec.

**Acceptance:** builder tests reject empty, digit-leading, and `=`-containing
names.

**Security:** the workload never inherits the caller's environment.

### FEAT-20-013 - Library-managed cgroups and resource accounting

`WithManagedCgroup` MUST create a uniquely named child of a caller-supplied
cgroup v2 parent. It MUST write and read back each requested limit
(`memory.max`, `memory.swap.max`, `cpu.weight`, `cpu.max`, `pids.max`), comparing
the page-rounded value the kernel reports for memory limits. It MUST require
`cgroup.kill`, and move the workload into the cgroup before exec. When the
workload exits, the library MUST read `memory.peak`, `cpu.stat`, `pids.peak`, and
`memory.events` and report them in the exit status, as `MS-SANDBOX-0016`, and in
the meter. Disposal MUST kill every process in the cgroup, wait within a bound
for it to drain, and remove it. A failure to create or configure the cgroup is
`MS-SANDBOX-0013`; a failure to clean it up is `MS-SANDBOX-0014`. Managed and
caller-owned cgroups are mutually exclusive.

**Acceptance:** portable tests cover name and limit validation, page-rounded
readback, exclusivity, and accounting parsing. Opt-in privileged tests observe
the limits, non-zero usage and meter records, the namespaced `/proc/self/cgroup`,
the directory being removed after exit, and a running workload being killed
and drained on disposal.

**Security:** a limit the kernel did not apply fails the launch, and disposal
leaves no process or cgroup behind.

### FEAT-20-014 - Landlock filesystem, port, and scope rules

A `LandlockPolicy` MUST name the filesystem, TCP-port, and scope rights it handles,
plus at most 64 path rules and 64 port rules, each granting a subset of the
handled rights. Paths must be absolute and normalized. Before reporting the
spec stage, the launcher MUST query the Landlock ABI and fail as unsupported
when the kernel cannot enforce every handled right. It MUST apply the ruleset after
descriptors are arranged, immediately before seccomp and exec, with
NO_NEW_PRIVS set. A missing optional path is skipped; a missing required path
fails the launch. Landlock is allowed in rootless and join modes.

**Acceptance:** portable tests cover subset and bit validation, the required ABI,
and the wire encoding. Opt-in rootless tests observe a write denied outside the
granted paths, a missing required path failing the launch, and port rules
failing closed (or denying unlisted ports) depending on the host's ABI.

**Security:** a handled right is never silently dropped on an older kernel; the
launch fails instead.

### FEAT-20-015 - cgroup eBPF device allowlist

A `SandboxDevicePolicy` (at most 64 rules) MUST compile into a
`BPF_PROG_TYPE_CGROUP_DEVICE` program that allows a device open or mknod only
when a rule matches its type, major, and minor and covers every requested
access. Everything else is denied. The program MUST be attached with
`BPF_F_ALLOW_MULTI` to a managed cgroup before the workload enters it, or to a
caller-owned cgroup through `SandboxBpf.AttachDevicePolicy`. Load or attach
failures are `MS-SANDBOX-0015`, and rootless specs MUST reject eBPF policies (inherited-policy verification is not provided: unprivileged `BPF_PROG_QUERY` returns EPERM; callers that need mandatory eBPF, such as hosted runners, MUST use root, and a rootless caller that omits eBPF accepts the weaker isolation explicitly).

**Acceptance:** an interpreter test that checks the verifier's constraints
evaluates the standard and wildcard policies and the instruction limit. An
opt-in privileged test observes an unlisted device open failing with EPERM
while `/dev/null` still opens.

**Security:** device access does not depend on the mount layout; the kernel
checks every open and mknod.

### FEAT-20-016 - cgroup eBPF egress policy

A `SandboxEgressPolicy` (default action plus at most 64 ordered rules, each with
destination network, protocols, and an inclusive port range) MUST compile into
`BPF_PROG_TYPE_CGROUP_SOCK_ADDR` programs for IPv4 and IPv6 connect and for
unconnected UDP sendmsg. The first matching rule decides; a denial fails with
EPERM. IPv4-mapped IPv6 destinations MUST be evaluated by the IPv4 rules, and
rules cannot name mapped networks. Attachment and failure handling are the same
as FEAT-20-015 (`SandboxBpf.AttachEgressPolicy` for caller-owned cgroups).

**Acceptance:** interpreter tests cover the platform denylist, rule order,
default deny, port and protocol matching, and network splitting. An opt-in
privileged test observes EPERM for a denied IPv4 destination, connection
refused for an allowed one, and EPERM for the same destination reached through
an IPv4-mapped IPv6 address.

**Security:** the policy follows the process into any network namespace. Raw,
packet, and unconnected ICMP ping sockets are not governed and need seccomp
socket-family rules and capability reduction.

### FEAT-20-017 - Generic filesystem mounts

`SandboxMount.FileSystem` and `SandboxBuilder.WithRootFileSystemMount` MUST
encode a bounded Linux new-mount-API mount: filesystem type `[a-z0-9._-]{1,64}`,
parameter keys `[a-z0-9._+-]{1,64}`, values up to 4096 bytes without NUL, and at
most 512 ordered parameters. The launcher MUST run `fsopen`, set a non-empty
source plus each flag, string or directory-descriptor parameter with `fsconfig`, create and mount the
superblock, apply read-only/nosuid/nodev/noexec attributes, and `move_mount` the
result to the target or make it the sandbox root. The serialized spec remains
bounded at 256 KiB. Kernel `fsopen` ENODEV/ENOSYS MUST fail closed as
unsupported.
Directory parameters use caller-owned descriptors and `FSCONFIG_SET_FD`. They
are validated as directories before namespace creation; at most 64 total
descriptors can be passed. When any filesystem parameter is a directory
descriptor, the launcher MUST create the detached mount before namespace
creation as root, then attach it in the private mount namespace. Rootless
callers MUST fail with `MS-SANDBOX-0004`; an unsupported filesystem or kernel
MUST fail without falling back to path resolution. The caller retains the
handles through specification transfer.

**Acceptance:** protocol tests pin the filesystem mount wire layout and builder
tests cover validation and root-path exclusivity. The opt-in rootless lane mounts
an overlay root when the kernel and caller-supplied `userxattr` flag allow it.
Descriptor parameter tests reject regular files and rootless launches; privileged
tests create root and non-root overlays and exercise replacement of a pinned
lower pathname.

**Security:** path-valued parameters are resolved by the kernel before
`pivot_root`; callers must pass only reviewed caller-visible host paths.
Descriptor parameters prevent pathname replacement for those parameters but
do not make other string parameters safe or prevent concurrent writes to the
directories. Filesystems using descriptor parameters are created before
namespace isolation, so callers must trust the filesystem type and options.

### FEAT-20-018 - File-operation mode

`SandboxLauncher.RunFileOperationsAsync` MUST run an immutable
`SandboxFileOperationBatch` in a new user and mount namespace without an
executable, PID namespace, rootfs, stdio workload descriptors, Landlock or
seccomp. A batch MUST validate all directory descriptors, id maps, relative paths
and operation bounds before namespace changes, then perform at most 65,536
ordered operations as identity-mapped root: `fchownat` without following
symlinks, chmod on non-symlinks, `mknodat` for FIFO/char/block nodes, xattrs,
tree clone, and missing-tolerant tree removal. Path resolution MUST use
`openat2(RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS)` for parents
and `*at` syscalls with `AT_SYMLINK_NOFOLLOW` for final components. CloneTree
MUST preserve file type, mode, uid/gid, times, readable xattrs, hardlinks within
the cloned tree, symlinks, FIFOs and device nodes, skip sockets, and apply
directory metadata after children. It MAY skip only SELinux xattrs that fail with
EPERM/ENOTSUP, and MUST NOT silently drop `security.capability`,
`trusted.overlay.*`, or `user.overlay.*`.

**Acceptance:** portable tests cover builder and protocol validation. The
rootless lane changes owner to the mapped self uid, creates a FIFO, sets a
`user.*` xattr, clones a tree with hardlink/symlink content, and removes a tree.
The privileged lane covers root identity mapping and privileged device nodes.

**Security:** no untrusted code executes in file-operation mode; the launcher is
the only code running after namespace creation and performs only enumerated,
prevalidated operations with unrelated descriptors closed.

### FEAT-20-019 - Bounded concurrent output capture

`SandboxOutputCapture.CaptureAsync` MUST concurrently drain two distinct
caller-owned readable streams, retain at most the specified positive number of
bytes across them, and preserve the retained prefix of each stream. After the
limit is reached it MUST continue draining and discard excess bytes, setting a
truncation flag. Read failure MUST cancel the other reader and propagate the
failure; caller cancellation MUST not return a successful partial result.
Callers retain stream ownership and MUST supply streams whose asynchronous
reads return promptly and honor cancellation of pending reads.

`CapturePipesAsync` MUST accept two distinct Linux pipe read handles, take
ownership after validating its arguments, and drain both without depending on
the cancellation behavior of blocking .NET pipe streams. It MUST close both
handles on completion, failure or cancellation, and reject non-pipe or
non-readable descriptors.

**Acceptance:** portable capture tests cover concurrent reads, separate stream
contents, the shared limit, continued draining, invalid input, read failure and
cancellation. Rootless launcher tests exercise real stdout/stderr pipes,
including draining beyond the limit, cancellation while reads are pending, and
rejection of a write-only pipe.

**Security:** retained output is bounded and is never logged by the helper. No
failed or cancelled capture is returned as a successful complete result.

### FEAT-20-020 - Start-latency and allocation regression evidence

`PerformanceTests` MUST record spec serialization and eBPF generation
allocations plus rootless start-to-exit latency and compare each measurement
with the committed `tests/Mauve.Sandbox.Tests/performance-baseline.json`. A
regression beyond the recorded tolerance MUST fail the test, and each run MUST
write `artifacts/perf/mauve-sandbox-<arch>.json`.

**Acceptance:** the allocation tests run in the portable lane and fail when a
measurement exceeds its baseline tolerance; the rootless latency test is
lane-gated and skipped, never passed, when the rootless lane is unavailable.

**Security:** the performance artifacts contain only numeric measurements and
the architecture name; no workload path, argument or environment value is
written.

### FEAT-20-021 - Streaming pipe output

`SandboxOutputCapture.StreamPipesAsync` MUST accept an explicit, nonempty
selection of Linux pipe read handles keyed by child descriptor number and a
sink. The caller MUST select only pipes configured as `FromSandbox`. The
selection MUST contain at most 64 distinct handles and distinct child
descriptor numbers in the range 0 through 1023. The method MUST snapshot and
validate the selection before taking ownership. After argument validation it
MUST own and close all selected handles on completion, failure or cancellation.
It MUST deliver nonempty chunks in per-descriptor order with bounded internal
buffering and signal each descriptor's completion once. Sink callbacks MUST
identify the child descriptor number, not the host handle. Sink calls are
serialized, supply backpressure and receive the caller's cancellation token.
The sink MUST honor cancellation and MUST NOT wait for progress from another
descriptor.

**Acceptance:** portable pipe tests verify one and multiple arbitrary
descriptors, selection snapshotting, completion signals, invalid selections,
sink failure propagation and handle closure on failure and cancellation. A
rootless launcher test verifies actual nonstandard `FromSandbox` descriptors.

**Security:** invalid selections leave ownership with the caller. A selected
handle that is not a pipe read handle fails and all transferred handles close.
The helper does not retain or log workload output. A sink failure or
cancellation cannot return a successful partial result.

## Metrics Impact

**Instruments:** `mauve.sandbox.launches`, `mauve.sandbox.start.duration`, `mauve.sandbox.exits`, `mauve.sandbox.cgroup.memory.peak`, `mauve.sandbox.cgroup.cpu.time`

**Tags:** All instruments belong to the
`Mauve.Sandbox` meter, which is independent of any consuming application's
meters. Launches and exits are counters (`{launch}`, `{exit}`), start duration
is a histogram in `ms`, and the cgroup peak memory and CPU time are histograms
in `By` and `s`. `mauve.sandbox.launches` has one tag,
`outcome`, whose values are `started`, `error`, or an `MS-SANDBOX-NNNN` code
(bounded by the catalogue). `mauve.sandbox.exits` has one tag, `outcome`, whose
values are `exited`, `signaled`, `seccomp`, or `unknown`. The histograms are untagged.

**Emission points:** `SandboxProcess` records a launch on successful exec and on
every launch failure, records start duration on exec, and records one exit when
`WaitForExitAsync` first observes termination. When the sandbox has a library-managed
cgroup, the same first observation records its peak memory and CPU time once.

**Continuous state:** none; no observable gauges are registered.

**Privacy:** no executable, path, argument, or
environment value is used as a tag; one increment and one record per launch,
plus at most two cgroup records per managed-cgroup exit, read from cgroup files
the library already owns. The output capture helper emits no metrics and does
not log captured bytes.

**Dashboards:** none defined yet; consumers MAY alert on non-`started`
outcomes.

**Tests:** `LauncherIntegrationTests.Rejected_launches_are_counted_with_their_diagnostic_code`
listens to the `Mauve.Sandbox` meter and checks that a rejected launch records its
`MS-SANDBOX` outcome. The opt-in rootless test
`LauncherIntegrationTests.Seccomp_kill_rules_are_reported_as_seccomp_exits`
checks the `seccomp` exit outcome. The opt-in privileged test
`CgroupTests.Privileged_managed_cgroup_applies_limits_reports_usage_and_is_removed`
observes positive `mauve.sandbox.cgroup.memory.peak` and
`mauve.sandbox.cgroup.cpu.time` records.

## Verification

Portable tests in `tests/Mauve.Sandbox.Tests` cover the builder, protocol,
diagnostic catalogue, launcher verification, the build-embedded default launcher pin and
its `runtimes/<rid>/native` deployment, generic filesystem mount encoding,
file-operation batch validation and encoding using the caller's effective
UID/GID rather than fixed host IDs, seccomp export, Landlock policy
encoding, managed-cgroup validation and accounting parsing, and the eBPF
device and egress programs, which a test interpreter evaluates under the
verifier's constraints (`BpfInterpreter`), and bounded stream capture.
The rootless capture tests exercise real launcher pipes but do not establish
descendant cleanup or the complete isolation policy.
The rootless lane runs with
`MAUVE_SANDBOX_ROOTLESS_TESTS=1` on a host that permits unprivileged user
namespaces and includes Landlock enforcement; it also covers rootless
file-operation batches and overlay root mounts where the host filesystem permits
them. The privileged lane runs with
`MAUVE_SANDBOX_PRIVILEGED_TESTS=1` as root on a writable cgroup v2 hierarchy and
covers managed cgroups, privileged file-operation device nodes, and kernel enforcement of the eBPF programs
(`CgroupTests`). Gated tests declare their lane with
`[TestMethod(Requires = SandboxTestLane.X)]`. When the lane's environment
variable, effective UID, Landlock ABI, or `/bin/bash` requirement is not met,
MSTest reports the test as **skipped** with the reason in the test log, so a
skipped lane is never counted as a pass. `PerformanceTests` records spec
serialization and eBPF generation allocations, plus rootless start-to-exit
latency, against `tests/Mauve.Sandbox.Tests/performance-baseline.json` and
writes `artifacts/perf/mauve-sandbox-<arch>.json` (FEAT-20-020).
`SecurityGateRegressionTests` guard the launcher source. Root-mode appliance
creation and QEMU seccomp lanes live in consuming repositories and are not
evidence for this repository.

## Diagrams

### Placement

```mermaid
flowchart LR
    CONSUMER["Consumer application<br/>caller-owned policy"] --> SANDBOX["Mauve.Sandbox<br/>SandboxBuilder / SandboxLauncher"]
    SANDBOX -->|"posix_spawn + --control-fd"| LAUNCHER["mauve-sandbox-launcher<br/>(libseccomp 2.6.0 static)"]
    LAUNCHER -->|"Landlock + seccomp, exec"| WORKLOAD["Sandboxed process"]
    SANDBOX -->|"file-operation batch"| LAUNCHER
    LAUNCHER -->|"new user+mount ns, no exec"| FILES["Caller-passed directories"]
    SANDBOX -->|"mkdir, limits, bpf(2) attach, usage"| CGROUP["cgroup v2<br/>device + egress eBPF"]
    WORKLOAD -.->|"member of"| CGROUP
    SANDBOX -.->|"no reference"| NOFLEET["Mauve.Fleet* packages"]
```

### Launch sequence

```mermaid
sequenceDiagram
    participant C as Caller
    participant S as Mauve.Sandbox
    participant L as mauve-sandbox-launcher
    participant W as Workload
    C->>S: Build() and StartAsync / CreateSuspendedAsync
    S->>S: verify SHA-256 + ELF, open fd
    S->>L: spawn verified fd, send Spec
    L->>L: validate spec, compile seccomp
    L->>L: namespaces, id maps, root, cgroup
    L-->>S: StageReached / barrier
    S->>L: Continue (ResumeAsync)
    L->>W: identity, descriptors, Landlock, seccomp, exec
    L-->>S: Ready(pid) + pidfd
    W-->>L: exit (Supervised)
    L-->>S: Exited(status, rusage)
```
