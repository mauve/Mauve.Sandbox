namespace Mauve.Sandbox;

/// <summary>How the launcher obtains namespace privileges.</summary>
public enum SandboxPrivilege
{
    /// <summary>Root when the launcher runs with effective uid 0, otherwise rootless.</summary>
    Auto = 0,

    /// <summary>Require effective uid 0; multi-range id maps and host-owned netns joins are allowed.</summary>
    Root = 1,

    /// <summary>Require a non-root caller; exactly one self-mapped uid and gid.</summary>
    Rootless = 2,
}

/// <summary>Namespaces created for the sandbox. User, mount, and pid are mandatory for ordinary workloads.</summary>
[Flags]
public enum SandboxNamespaces
{
    /// <summary>No namespace bits are set.</summary>
    None = 0,

    /// <summary>Create or join a user namespace.</summary>
    User = 1 << 0,

    /// <summary>Create or join a mount namespace.</summary>
    Mount = 1 << 1,

    /// <summary>Create or join a PID namespace.</summary>
    Pid = 1 << 2,

    /// <summary>Create or join a network namespace.</summary>
    Network = 1 << 3,

    /// <summary>Create or join an IPC namespace.</summary>
    Ipc = 1 << 4,

    /// <summary>Create or join a UTS namespace.</summary>
    Uts = 1 << 5,

    /// <summary>Create or join a cgroup namespace.</summary>
    Cgroup = 1 << 6,

    /// <summary>Create or join a time namespace.</summary>
    Time = 1 << 7,

    /// <summary>The mandatory create-mode set.</summary>
    Required = User | Mount | Pid,

    /// <summary>Every namespace the launcher supports.</summary>
    All = User | Mount | Pid | Network | Ipc | Uts | Cgroup | Time,
}

/// <summary>Who owns the sandboxed process after exec.</summary>
public enum SandboxLifetime
{
    /// <summary>The launcher exits once the workload executed; the caller supervises through the pidfd.</summary>
    Detached = 0,

    /// <summary>
    /// The launcher stays as the workload's parent, reaps it, and reports its exit status and resource
    /// usage. Closing the control channel kills the workload.
    /// </summary>
    Supervised = 1,
}

/// <summary>Whether the launcher first moves the current root onto a bind mount before pivoting.</summary>
public enum SandboxRootAdoption
{
    /// <summary>Never adopt; pivot_root fails on a parentless (initramfs) root.</summary>
    Never = 0,

    /// <summary>Always adopt the current root at the configured path.</summary>
    Always = 1,

    /// <summary>Adopt only when the current root mount has no parent.</summary>
    Auto = 2,
}

/// <summary>Mount flags.</summary>
[Flags]
public enum SandboxMountOptions
{
    /// <summary>No mount flags are requested.</summary>
    None = 0,

    /// <summary>Mount read-only (<c>MS_RDONLY</c>).</summary>
    ReadOnly = 1 << 0,

    /// <summary>Ignore set-user-ID and set-group-ID bits (<c>MS_NOSUID</c>).</summary>
    NoSetUid = 1 << 1,

    /// <summary>Disallow device-node access from the mount (<c>MS_NODEV</c>).</summary>
    NoDevices = 1 << 2,

    /// <summary>Disallow execution from the mount (<c>MS_NOEXEC</c>).</summary>
    NoExecute = 1 << 3,

    /// <summary>Apply the operation recursively where Linux supports it.</summary>
    Recursive = 1 << 4,
}

/// <summary>Access mode a descriptor exposes to the sandbox.</summary>
public enum SandboxDescriptorAccess
{
    /// <summary>Not a valid access mode; rejected.</summary>
    None = 0,

    /// <summary>Expose the descriptor for reading.</summary>
    Read = 1,

    /// <summary>Expose the descriptor for writing.</summary>
    Write = 2,

    /// <summary>Expose the descriptor for both reading and writing.</summary>
    ReadWrite = 3,
}

/// <summary>Open options for a descriptor the launcher opens inside the sandbox root.</summary>
[Flags]
public enum SandboxOpenOptions
{
    /// <summary>Open the sandbox path without extra creation flags.</summary>
    None = 0,

    /// <summary>Create the file when it does not exist (<c>O_CREAT</c>).</summary>
    Create = 1 << 0,

    /// <summary>Truncate an existing file on open (<c>O_TRUNC</c>).</summary>
    Truncate = 1 << 1,

    /// <summary>Append writes to the end of the file (<c>O_APPEND</c>).</summary>
    Append = 1 << 2,

    /// <summary>Fail when the file already exists (<c>O_EXCL</c> with create).</summary>
    Exclusive = 1 << 3,

    /// <summary>Reject a final symbolic link (<c>O_NOFOLLOW</c>).</summary>
    NoFollow = 1 << 4,
}

/// <summary>Direction of a pipe between the caller and the sandbox.</summary>
public enum SandboxPipeDirection
{
    /// <summary>The sandbox writes; the caller receives the read end (stdout/stderr style).</summary>
    FromSandbox = 0,

    /// <summary>The sandbox reads; the caller receives the write end (stdin style).</summary>
    ToSandbox = 1,
}

/// <summary>Linux capabilities (numbering from linux/capability.h).</summary>
public enum SandboxCapability
{
    /// <summary>Linux <c>CAP_CHOWN</c>.</summary>
    Chown = 0,

    /// <summary>Linux <c>CAP_DAC_OVERRIDE</c>.</summary>
    DacOverride = 1,

    /// <summary>Linux <c>CAP_DAC_READ_SEARCH</c>.</summary>
    DacReadSearch = 2,

    /// <summary>Linux <c>CAP_FOWNER</c>.</summary>
    Fowner = 3,

    /// <summary>Linux <c>CAP_FSETID</c>.</summary>
    Fsetid = 4,

    /// <summary>Linux <c>CAP_KILL</c>.</summary>
    Kill = 5,

    /// <summary>Linux <c>CAP_SETGID</c>.</summary>
    Setgid = 6,

    /// <summary>Linux <c>CAP_SETUID</c>.</summary>
    Setuid = 7,

    /// <summary>Linux <c>CAP_SETPCAP</c>.</summary>
    Setpcap = 8,

    /// <summary>Linux <c>CAP_LINUX_IMMUTABLE</c>.</summary>
    LinuxImmutable = 9,

    /// <summary>Linux <c>CAP_NET_BIND_SERVICE</c>.</summary>
    NetBindService = 10,

    /// <summary>Linux <c>CAP_NET_BROADCAST</c>.</summary>
    NetBroadcast = 11,

    /// <summary>Linux <c>CAP_NET_ADMIN</c>.</summary>
    NetAdmin = 12,

    /// <summary>Linux <c>CAP_NET_RAW</c>.</summary>
    NetRaw = 13,

    /// <summary>Linux <c>CAP_IPC_LOCK</c>.</summary>
    IpcLock = 14,

    /// <summary>Linux <c>CAP_IPC_OWNER</c>.</summary>
    IpcOwner = 15,

    /// <summary>Linux <c>CAP_SYS_MODULE</c>.</summary>
    SysModule = 16,

    /// <summary>Linux <c>CAP_SYS_RAWIO</c>.</summary>
    SysRawio = 17,

    /// <summary>Linux <c>CAP_SYS_CHROOT</c>.</summary>
    SysChroot = 18,

    /// <summary>Linux <c>CAP_SYS_PTRACE</c>.</summary>
    SysPtrace = 19,

    /// <summary>Linux <c>CAP_SYS_PACCT</c>.</summary>
    SysPacct = 20,

    /// <summary>Linux <c>CAP_SYS_ADMIN</c>.</summary>
    SysAdmin = 21,

    /// <summary>Linux <c>CAP_SYS_BOOT</c>.</summary>
    SysBoot = 22,

    /// <summary>Linux <c>CAP_SYS_NICE</c>.</summary>
    SysNice = 23,

    /// <summary>Linux <c>CAP_SYS_RESOURCE</c>.</summary>
    SysResource = 24,

    /// <summary>Linux <c>CAP_SYS_TIME</c>.</summary>
    SysTime = 25,

    /// <summary>Linux <c>CAP_SYS_TTY_CONFIG</c>.</summary>
    SysTtyConfig = 26,

    /// <summary>Linux <c>CAP_MKNOD</c>.</summary>
    Mknod = 27,

    /// <summary>Linux <c>CAP_LEASE</c>.</summary>
    Lease = 28,

    /// <summary>Linux <c>CAP_AUDIT_WRITE</c>.</summary>
    AuditWrite = 29,

    /// <summary>Linux <c>CAP_AUDIT_CONTROL</c>.</summary>
    AuditControl = 30,

    /// <summary>Linux <c>CAP_SETFCAP</c>.</summary>
    Setfcap = 31,

    /// <summary>Linux <c>CAP_MAC_OVERRIDE</c>.</summary>
    MacOverride = 32,

    /// <summary>Linux <c>CAP_MAC_ADMIN</c>.</summary>
    MacAdmin = 33,

    /// <summary>Linux <c>CAP_SYSLOG</c>.</summary>
    Syslog = 34,

    /// <summary>Linux <c>CAP_WAKE_ALARM</c>.</summary>
    WakeAlarm = 35,

    /// <summary>Linux <c>CAP_BLOCK_SUSPEND</c>.</summary>
    BlockSuspend = 36,

    /// <summary>Linux <c>CAP_AUDIT_READ</c>.</summary>
    AuditRead = 37,

    /// <summary>Linux <c>CAP_PERFMON</c>.</summary>
    Perfmon = 38,

    /// <summary>Linux <c>CAP_BPF</c>.</summary>
    Bpf = 39,

    /// <summary>Linux <c>CAP_CHECKPOINT_RESTORE</c>.</summary>
    CheckpointRestore = 40,
}

/// <summary>Resource limits (RLIMIT_* numbering shared by x86_64 and arm64).</summary>
public enum SandboxResource
{
    /// <summary>CPU time in seconds (<c>RLIMIT_CPU</c>).</summary>
    CpuTime = 0,

    /// <summary>Maximum file size in bytes (<c>RLIMIT_FSIZE</c>).</summary>
    FileSize = 1,

    /// <summary>Maximum data-segment size in bytes (<c>RLIMIT_DATA</c>).</summary>
    Data = 2,

    /// <summary>Maximum stack size in bytes (<c>RLIMIT_STACK</c>).</summary>
    Stack = 3,

    /// <summary>Maximum core-file size in bytes (<c>RLIMIT_CORE</c>).</summary>
    Core = 4,

    /// <summary>Maximum resident set size in bytes where enforced (<c>RLIMIT_RSS</c>).</summary>
    ResidentSet = 5,

    /// <summary>Maximum number of processes for the real user ID (<c>RLIMIT_NPROC</c>).</summary>
    Processes = 6,

    /// <summary>Maximum number of open file descriptors (<c>RLIMIT_NOFILE</c>).</summary>
    OpenFiles = 7,

    /// <summary>Maximum locked memory in bytes (<c>RLIMIT_MEMLOCK</c>).</summary>
    LockedMemory = 8,

    /// <summary>Maximum virtual address space in bytes (<c>RLIMIT_AS</c>).</summary>
    AddressSpace = 9,

    /// <summary>Maximum number of file locks (<c>RLIMIT_LOCKS</c>).</summary>
    Locks = 10,

    /// <summary>Maximum queued signals for the real user ID (<c>RLIMIT_SIGPENDING</c>).</summary>
    PendingSignals = 11,

    /// <summary>Maximum POSIX message-queue bytes (<c>RLIMIT_MSGQUEUE</c>).</summary>
    MessageQueue = 12,

    /// <summary>Maximum nice priority raise (<c>RLIMIT_NICE</c>).</summary>
    Nice = 13,

    /// <summary>Maximum realtime scheduling priority (<c>RLIMIT_RTPRIO</c>).</summary>
    RealtimePriority = 14,

    /// <summary>Maximum CPU time under realtime scheduling in microseconds (<c>RLIMIT_RTTIME</c>).</summary>
    RealtimeTime = 15,
}

/// <summary>Launcher stages, reported through <see cref="SandboxStageTiming"/> and failures.</summary>
public enum SandboxStage
{
    /// <summary>No launcher stage was reported.</summary>
    Unknown = 0,

    /// <summary>The launcher is reading or writing the control protocol.</summary>
    Protocol = 1,

    /// <summary>The launcher is validating the full sandbox specification.</summary>
    Spec = 2,

    /// <summary>The launcher is validating and preparing descriptors.</summary>
    Descriptors = 3,

    /// <summary>The launcher is preparing network namespace state.</summary>
    Network = 4,

    /// <summary>The launcher is dropping supplementary groups.</summary>
    Groups = 5,

    /// <summary>The launcher is creating or joining namespaces.</summary>
    Namespaces = 6,

    /// <summary>The launcher is writing user and group ID maps.</summary>
    IdMap = 7,

    /// <summary>The launcher is stopped at a caller-controlled barrier.</summary>
    Barrier = 8,

    /// <summary>The launcher is entering the configured cgroup.</summary>
    Cgroup = 9,

    /// <summary>The launcher is preparing the root filesystem.</summary>
    RootFileSystem = 10,

    /// <summary>The launcher is applying the mount table.</summary>
    Mounts = 11,

    /// <summary>The launcher is applying host-facing setup such as hostname.</summary>
    HostSetup = 12,

    /// <summary>The launcher is changing the workload working directory.</summary>
    WorkingDirectory = 13,

    /// <summary>The launcher is applying resource limits.</summary>
    ResourceLimits = 14,

    /// <summary>The launcher is changing user, group, and capabilities.</summary>
    Identity = 15,

    /// <summary>The launcher is arranging the descriptor table for exec.</summary>
    DescriptorArrangement = 16,

    /// <summary>The launcher is compiling, loading, or exporting seccomp.</summary>
    Seccomp = 17,

    /// <summary>The launcher is executing the workload image.</summary>
    Exec = 18,

    /// <summary>The launcher is joining an existing sandbox.</summary>
    Join = 19,

    /// <summary>The launcher is supervising the workload after exec.</summary>
    Supervise = 20,

    /// <summary>The workload is confined and ready to exec.</summary>
    Confined = 21,

    /// <summary>The launcher is applying Landlock restrictions.</summary>
    Landlock = 22,

    /// <summary>The launcher is executing a file-operation batch.</summary>
    FileOperations = 23,
}

/// <summary>Seccomp filter export format.</summary>
public enum SeccompExportFormat
{
    /// <summary>libseccomp pseudo filter code: human readable, for audit and snapshots.</summary>
    Pfc = 0,

    /// <summary>Raw classic BPF program bytes.</summary>
    Bpf = 1,
}

/// <summary>A stage the launcher reached, with its CLOCK_MONOTONIC timestamp.</summary>
/// <param name="Stage">The launcher stage that was reached.</param>
/// <param name="MonotonicNanoseconds">The <c>CLOCK_MONOTONIC</c> timestamp in nanoseconds.</param>
public readonly record struct SandboxStageTiming(SandboxStage Stage, long MonotonicNanoseconds);

/// <summary>An inclusive uid or gid range mapping from inside the sandbox to the outer namespace.</summary>
/// <param name="Inside">The first ID inside the sandbox namespace.</param>
/// <param name="Outside">The first ID in the parent namespace.</param>
/// <param name="Count">The number of IDs in the range.</param>
public readonly record struct SandboxIdMapping(uint Inside, uint Outside, uint Count);

/// <summary>A soft/hard resource limit.</summary>
/// <param name="Resource">The Linux resource controlled by the limit.</param>
/// <param name="Soft">The soft limit value.</param>
/// <param name="Hard">The hard limit value.</param>
public readonly record struct SandboxResourceLimit(SandboxResource Resource, ulong Soft, ulong Hard)
{
    /// <summary>RLIM_INFINITY.</summary>
    public const ulong Infinity = ulong.MaxValue;
}
