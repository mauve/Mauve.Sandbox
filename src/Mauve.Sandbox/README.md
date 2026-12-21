# Mauve.Sandbox

`Mauve.Sandbox` is a .NET library for running one Linux program in an isolated,
confined process. It drives a small native helper, `mauve-sandbox-launcher`
(`native/mauve-sandbox-launcher`), and gives it a validated, immutable spec built
with a fluent C# builder.

The requirements are in
[FEAT-20](https://github.com/mauve/Mauve.Sandbox/blob/main/docs/Requirements/FEAT-20-Mauve-Sandbox.md). The design decisions are in
[ADR-0018](https://github.com/mauve/Mauve.Sandbox/blob/main/docs/Architecture/ADR-0018-reusable-sandbox-and-libseccomp.md) and
[ADR-0019](https://github.com/mauve/Mauve.Sandbox/blob/main/docs/Architecture/ADR-0019-sandbox-cgroups-landlock-and-ebpf.md).
Diagnostic codes use the `MS-SANDBOX-NNNN` prefix and are listed in
[ERROR_CODES.md](https://github.com/mauve/Mauve.Sandbox/blob/main/docs/ERROR_CODES.md).

## Why it exists

Mauve.Fleet started with a launcher that hard-coded one workload policy and
shared the workload's stdout with its own control messages. `Mauve.Sandbox`
separates the generic **mechanism** from the caller's **policy**:

- **Reusable and independent.** It depends only on the BCL and
  `Microsoft.Extensions.Logging.Abstractions`, and never on a `Mauve.Fleet`
  package. Fleet is just one policy profile on top of it.
- **Fail closed.** The whole spec is validated in managed code and again in the
  launcher before any privileged change. If a requested control can't be
  provided (an unknown syscall, a missing Landlock ABI, an undelegated cgroup,
  an unsafe descriptor), the launch fails with a coded error. Nothing is skipped
  silently.
- **A verified helper.** The launcher must match a pinned SHA-256 digest and is
  executed through the verified file descriptor, never by path. Its argv
  contains only `--control-fd N`. The spec, events and descriptors go over a
  private `SOCK_SEQPACKET` control socket, so workload stdio is never mixed with
  control data.
- **Native AOT friendly.** It uses `LibraryImport`, no reflection, and
  source-generated logging, with `System.Diagnostics.Metrics` instruments on the
  `Mauve.Sandbox` meter.

## What it can configure

| Area | Options |
|---|---|
| Privilege | `Root`, `Rootless` (unprivileged user namespaces), `Auto` |
| Namespaces | user, mount, pid, net, ipc, uts, cgroup, time |
| Network | isolated (loopback only), join an existing namespace, host |
| Identity | uid/gid maps, in-sandbox uid/gid, capabilities, ambient raise |
| File system | path or new-mount-API root, ordered tmpfs/bind/proc/devices/symlink/filesystem mounts, root adoption |
| Descriptors | any target fd: close, `/dev/null`/`zero`/`full`, caller pipe, inherited handle, parent fd, file opened inside the sandbox |
| Seccomp | declarative rules compiled by libseccomp: default action, per-syscall actions, argument predicates, user notification, denial logging, PFC/BPF export |
| Landlock | file-system rules, TCP bind/connect ports, scopes |
| Cgroups | caller-provided, or library-managed with memory/CPU/pids limits, usage on exit, kill and drain |
| eBPF | cgroup device allowlist and network egress policy |
| Lifetime | detached or supervised, suspended start, lifecycle hooks, joining a running sandbox |
| File operations | launcher-executed chown/chmod/mknod/xattr/clone/remove batches without running workload code |

Unsafe descriptors are rejected unless explicitly overridden: directories,
`O_PATH`, TTYs, block or character devices other than null/zero/full/random,
procfs and nsfs, and access-mode mismatches.

## When to use it

Use it when you need a confined, short-lived or supervised Linux process from
.NET without a container engine: build steps, plugins, health probes,
untrusted converters, or workload supervision in an appliance. It is not a
container runtime. It does not pull images or manage overlay storage; you
prepare the root file system yourself.

Requirements: Linux 6.8 or newer, cgroup v2, and the launcher built for the
host architecture (`linux-x64` or `linux-arm64`). Rootless mode needs
unprivileged user namespaces. Landlock needs `CONFIG_SECURITY_LANDLOCK` and
`landlock` in the `lsm=` list.

### Rootless identity maps

A rootless spec maps either the caller alone or the caller plus subordinate
ranges. A map must contain the caller's id exactly once as a single-id entry,
must not map host id 0, and must not overlap inside or outside ranges. When
there is more than one entry, the launcher installs the maps through the
setuid `/usr/bin/newuidmap` and `/usr/bin/newgidmap` (root-owned, not
group/world-writable, empty environment), after writing `setgroups deny` by default, and
then reads `/proc/<pid>/{uid,gid}_map` back and compares them. The helpers
enforce the `/etc/subuid` and `/etc/subgid` allocation; a range outside it
fails closed. eBPF device and egress policies are still rejected for rootless
managed cgroups (no inherited-policy verification exists yet).

`WithTrustedNamespaceHost()` is an explicit exception for trusted
nested-sandbox hosts. It requires a
rootless caller, mapped root identity and multiple UID and GID map entries.
The launcher clears inherited supplementary groups before exec, but the
workload can change groups within its mapped namespace. It also permits the
PID namespace to be omitted, exposing the caller's PID namespace. Do not
select this mode for an untrusted workload.

## Launcher deployment and pinning

Mauve.Sandbox is one RID-neutral library. Its build places one launcher per
runtime identifier at `runtimes/<rid>/native/mauve-sandbox-launcher` in your
build and publish output, AOT included, and embeds each launcher's SHA-256
digest. Supported RIDs are `linux-x64`, `linux-arm64`, `linux-musl-x64` and
`linux-musl-arm64`; glibc and musl launchers are separate binaries with separate
pins. `new SandboxLauncher()` picks the launcher for the process RID under
`AppContext.BaseDirectory`, treating distribution RIDs such as `ubuntu.24.04-x64`
as glibc and `alpine.*` as musl. Each application version therefore ships its
own pinned launchers, and two versions on one host never share an unversioned
global binary. `SandboxLauncher.DefaultLauncherPath` and
`DefaultLauncherSha256` expose the selected pin.

By default only the build host's RID is built, because the host C toolchain
links against the host C library. Supply prebuilt launchers with the
`MauveSandboxLauncherLinuxX64File`, `MauveSandboxLauncherLinuxArm64File`,
`MauveSandboxLauncherLinuxMuslX64File` and `MauveSandboxLauncherLinuxMuslArm64File`
MSBuild properties; they are copied and hashed the same way.
`MauveSandboxBuildLauncher=false` skips the host build. If no digest was
embedded for the running RID, `new SandboxLauncher()` fails with
`MS-SANDBOX-0018`. To pin a different launcher at run time, pass an explicit
path and digest:

```csharp
var launcher = new SandboxLauncher("/opt/app/2.1.0/mauve-sandbox-launcher", "<sha-256 hex>");
```

## Examples

### Run a command rootless and capture its output

```csharp
using Mauve.Sandbox;

// Uses runtimes/<rid>/native/mauve-sandbox-launcher next to the application and
// the SHA-256 digest embedded when Mauve.Sandbox was built.
var launcher = new SandboxLauncher();

var spec = SandboxBuilder.Create("/bin/sh", "/bin/sh", "-c", "echo hello")
    .WithPrivilege(SandboxPrivilege.Rootless)
    .WithRootFileSystem("/", SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
    .WithNetwork(SandboxNetwork.Isolated())
    .WithStandardInput(SandboxDescriptor.Null(SandboxDescriptorAccess.Read))
    .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
    .WithStandardError(SandboxDescriptor.Null(SandboxDescriptorAccess.Write))
    .WithSeccomp(SeccompPolicy.AllowAll)
    .Build();

await using var sandbox = await launcher.StartAsync(spec);
using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
var text = await output.ReadToEndAsync();
var status = await sandbox.WaitForExitAsync();
Console.WriteLine($"{text.Trim()} (exit {status.ExitCode})");
```

### Deny syscalls with seccomp

The launcher resolves names for its native architecture and kills foreign
architectures. An unknown name fails the launch unless the rule is marked
`optional`.

```csharp
var policy = new SeccompPolicy(
    SeccompAction.Errno(1), // EPERM for everything not listed
    [
        new SeccompRule("execve", SeccompAction.Allow),
        new SeccompRule("read", SeccompAction.Allow),
        new SeccompRule("write", SeccompAction.Allow),
        new SeccompRule("exit_group", SeccompAction.Allow),
        new SeccompRule("ptrace", SeccompAction.KillProcess),
        new SeccompRule("socket", SeccompAction.Allow, false,
            new SeccompArgumentPredicate(0, SeccompComparison.Equal, 1)), // AF_UNIX only
    ]);

// Review the compiled filter without starting anything.
var pfc = await launcher.ExportSeccompAsync(policy, SeccompExportFormat.Pfc);
```

### Use an overlayfs root with the new mount API

```csharp
var overlay = new[]
{
    SandboxFileSystemParameter.String("lowerdir+", "/srv/layers/base"),
    SandboxFileSystemParameter.String("lowerdir+", "/srv/layers/app"),
    SandboxFileSystemParameter.String("upperdir", "/srv/work/upper"),
    SandboxFileSystemParameter.String("workdir", "/srv/work/work"),
    SandboxFileSystemParameter.Flag("userxattr"),
};

var spec = SandboxBuilder.Create("/bin/sh", "/bin/sh", "-c", "cat /proc/self/mountinfo")
    .WithPrivilege(SandboxPrivilege.Rootless)
    .WithRootFileSystemMount("overlay", "overlay", overlay)
    .WithSeccomp(SeccompPolicy.AllowAll)
    .Build();
```

Path-valued filesystem parameters are resolved by the kernel in the launcher's
mount namespace before `pivot_root`, so pass caller-visible host paths.

`SandboxMount.BindDirectoryHandle` and `BindFileHandle` mount pinned directory
and regular-file descriptors without resolving their original pathnames. They
require namespace-root privilege, validate the source type, and default to
read-only, nosuid and nodev. Keep each handle open until specification transfer
and protect the underlying contents from concurrent writes.

### Run file operations without executing workload code

```csharp
using var directory = File.OpenHandle("/srv/tree", FileMode.Open, FileAccess.Read);
uint selfUid = 1000; // use geteuid() in real code
uint selfGid = 1000; // use getegid() in real code
var batchBuilder = SandboxFileOperationBatch.Create()
    .WithPrivilege(SandboxPrivilege.Rootless)
    .WithUserMap(0, selfUid)
    .WithGroupMap(0, selfGid);
var root = batchBuilder.AddDirectory(directory);
var batch = batchBuilder
    .ChangeOwner(root, "file", 0, 0)
    .MakeNode(root, "pipe", SandboxNodeType.Fifo, 0o644, 0, 0)
    .SetExtendedAttribute(root, "file", "user.test", [1, 2, 3])
    .CloneTree(root, "source", root, "copy", SandboxCloneOptions.None)
    .RemoveTree(root, "old")
    .Build();

var result = await launcher.RunFileOperationsAsync(batch);
Console.WriteLine($"completed {result.CompletedOperations} operations");
```

The launcher validates the entire batch before namespace changes, creates only a
user and mount namespace, closes unrelated descriptors, and performs enumerated
operations itself. Seccomp is not required in this mode because no untrusted
workload is executed.

### Restrict file-system writes with Landlock

```csharp
var landlock = LandlockPolicy.Create(
    LandlockFileSystemAccess.WriteFile | LandlockFileSystemAccess.MakeRegularFile,
    paths: [new LandlockPathRule("/tmp", LandlockFileSystemAccess.WriteFile | LandlockFileSystemAccess.MakeRegularFile)]);

var spec = SandboxBuilder.Create("/usr/bin/convert", "/usr/bin/convert", "in.png", "/tmp/out.jpg")
    .WithPrivilege(SandboxPrivilege.Rootless)
    .WithRootFileSystem("/")
    .WithLandlock(landlock)
    .WithSeccomp(SeccompPolicy.AllowAll)
    .Build();
```

### Limit resources with a managed cgroup (root)

```csharp
var spec = SandboxBuilder.Create("/usr/bin/worker", "/usr/bin/worker")
    .WithPrivilege(SandboxPrivilege.Root)
    .WithRootFileSystem("/srv/worker-root")
    .WithManagedCgroup(new SandboxCgroupOptions
    {
        ParentDirectory = "/sys/fs/cgroup/my-service",
        Limits = new SandboxCgroupLimits { MemoryMaxBytes = 256L << 20, CpuWeight = 50, PidsMax = 64 },
        Devices = SandboxDevicePolicy.StandardCharacterDevices,
    })
    .WithSeccomp(SeccompPolicy.AllowAll)
    .Build();

await using var sandbox = await launcher.StartAsync(spec);
var status = await sandbox.WaitForExitAsync();
Console.WriteLine($"peak memory: {status.CgroupUsage?.MemoryPeakBytes} bytes");
```

Disposing the process kills and drains the managed cgroup and removes it.

### Expose an extra descriptor

```csharp
using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
// ... connect ...
var spec = SandboxBuilder.Create("/usr/bin/agent", "/usr/bin/agent", "--control-fd", "3")
    .WithRootFileSystem("/")
    .WithDescriptor(3, SandboxDescriptor.Inherit(socket.SafeHandle, SandboxDescriptorAccess.ReadWrite))
    .WithSeccomp(SeccompPolicy.AllowAll)
    .Build();
```

Every descriptor not listed in the spec is closed before `exec`.

### Inspect or prepare before exec

```csharp
await using var sandbox = await launcher.CreateSuspendedAsync(spec);
// The sandbox is fully confined but has not run exec yet: attach monitoring, write cgroup files, ...
await sandbox.ResumeAsync();
```

Disposing a suspended sandbox aborts it without ever running the program.

## Testing

Portable tests live in `tests/Mauve.Sandbox.Tests`. Environment-gated tests
declare their lane with `[Fact(Requires = SandboxTestLane.X)]` and are
reported as **skipped**, with the reason, when the lane is unavailable:

```bash
dotnet test tests/Mauve.Sandbox.Tests                                  # portable
MAUVE_SANDBOX_ROOTLESS_TESTS=1 dotnet test tests/Mauve.Sandbox.Tests   # rootless lane
sudo env MAUVE_SANDBOX_PRIVILEGED_TESTS=1 dotnet test tests/Mauve.Sandbox.Tests  # privileged lane
```

## Licensing note

The launcher statically links libseccomp (LGPL-2.1). Releases that ship the
launcher must include a relink kit (see ADR-0018); this is **PLANNED**.
