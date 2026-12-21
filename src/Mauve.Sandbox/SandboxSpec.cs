using System.Collections.Frozen;
using System.Runtime.InteropServices;

namespace Mauve.Sandbox;

/// <summary>Barriers at which the launcher pauses until the caller continues.</summary>
public enum SandboxBarrier
{
    /// <summary>No barrier; not valid on the wire.</summary>
    None = 0,

    /// <summary>Namespaces exist and id maps are written; the root and mounts are not prepared yet.</summary>
    AfterNamespaces = 1,

    /// <summary>The workload is fully confined except for seccomp and is about to exec.</summary>
    BeforeExec = 2,
}

/// <summary>Context passed to a barrier hook.</summary>
/// <param name="Barrier">The barrier reached.</param>
/// <param name="ProcessId">
/// For <see cref="SandboxBarrier.AfterNamespaces"/>, the host PID of a process inside the new
/// namespaces (usable through <c>/proc/&lt;pid&gt;/ns</c>); for <see cref="SandboxBarrier.BeforeExec"/>,
/// the workload's host PID.
/// </param>
public readonly record struct SandboxBarrierContext(SandboxBarrier Barrier, int ProcessId);

/// <summary>A sandboxed process's termination.</summary>
/// <param name="ExitCode">The exit code, when the process exited normally and its status was observable.</param>
/// <param name="Signal">The terminating signal, when the process was killed and its status was observable.</param>
/// <param name="UserTime">CPU time in user mode (supervised lifetime only).</param>
/// <param name="SystemTime">CPU time in kernel mode (supervised lifetime only).</param>
/// <param name="MaximumResidentSetKibibytes">Peak resident set size (supervised lifetime only).</param>
/// <param name="CgroupUsage">Usage of the library-managed cgroup, when <see cref="SandboxBuilder.WithManagedCgroup"/> was used.</param>
public sealed record SandboxExitStatus(
    int? ExitCode,
    int? Signal,
    TimeSpan? UserTime = null,
    TimeSpan? SystemTime = null,
    long? MaximumResidentSetKibibytes = null,
    SandboxCgroupUsage? CgroupUsage = null);

/// <summary>Lifecycle hooks. Barrier hooks run while the launcher waits; throwing aborts the launch.</summary>
public sealed class SandboxHooks
{
    /// <summary>Runs after namespace creation, before the root is prepared (create mode only).</summary>
    public Func<SandboxBarrierContext, CancellationToken, ValueTask>? AfterNamespaces { get; init; }

    /// <summary>Runs when the workload is confined and about to exec (before seccomp is loaded).</summary>
    public Func<SandboxBarrierContext, CancellationToken, ValueTask>? BeforeExec { get; init; }

    /// <summary>Runs once the workload has executed.</summary>
    public Action<SandboxProcess>? AfterExec { get; init; }

    /// <summary>Runs once the workload's termination has been observed by <see cref="SandboxProcess.WaitForExitAsync"/>.</summary>
    public Action<SandboxExitStatus>? AfterExit { get; init; }

    /// <summary>Runs when the launch fails, before the exception propagates.</summary>
    public Action<SandboxException>? OnFailure { get; init; }
}

/// <summary>
/// An immutable, validated sandbox specification produced by <see cref="SandboxBuilder"/>. A spec can be
/// launched many times; per-launch resources (pipes) are created at launch. Caller-owned handles
/// referenced by the spec must stay open while it is launched.
/// </summary>
public sealed class SandboxSpec
{
    internal SandboxSpec(SandboxBuilder builder, SandboxPrivilege privilege)
    {
        Privilege = privilege;
        Namespaces = builder.NamespacesValue;
        Network = builder.NetworkValue;
        UserIdMaps = [.. builder.UserIdMapsValue];
        GroupIdMaps = [.. builder.GroupIdMapsValue];
        UserId = builder.UserIdValue;
        GroupId = builder.GroupIdValue;
        AllowRootIdentity = builder.AllowRootIdentityValue;
        TrustedNamespaceHost = builder.TrustedNamespaceHostValue;
        Capabilities = [.. builder.CapabilitiesValue.Order()];
        AmbientCapabilities = builder.AmbientCapabilitiesValue;
        ResourceLimits = [.. builder.ResourceLimitsValue.Values];
        Environment = [.. builder.EnvironmentValue.Select(static pair => $"{pair.Key}={pair.Value}")];
        Executable = builder.ExecutableValue;
        SearchPath = builder.SearchPathValue;
        Arguments = [.. builder.ArgumentsValue];
        WorkingDirectory = builder.WorkingDirectoryValue;
        Hostname = builder.HostnameValue;
        RootFileSystem = builder.RootFileSystemValue;
        RootFileSystemHandle = builder.RootFileSystemHandleValue;
        RootFileSystemOptions = builder.RootFileSystemOptionsValue;
        ReadOnlyRoot = (RootFileSystemOptions & SandboxMountOptions.ReadOnly) != 0;
        RootFileSystemMount = builder.RootFileSystemMountValue;
        RootAdoption = builder.RootAdoptionValue;
        RootAdoptionPath = builder.RootAdoptionPathValue;
        Mounts = [.. builder.MountsValue];
        Cgroup = builder.CgroupValue;
        ManagedCgroup = builder.ManagedCgroupValue;
        Descriptors = builder.DescriptorsValue.ToFrozenDictionary();
        Seccomp = builder.SeccompValue!;
        Landlock = builder.LandlockValue;
        Lifetime = builder.LifetimeValue;
        Hooks = builder.HooksValue;
        JoinProcess = builder.JoinProcessValue;
    }

    /// <summary>The resolved privilege mode; never <see cref="SandboxPrivilege.Auto"/>.</summary>
    public SandboxPrivilege Privilege { get; }

    /// <summary>Namespaces created (or, in join mode, the optional namespaces joined).</summary>
    public SandboxNamespaces Namespaces { get; }

    /// <summary>The sandbox network mode.</summary>
    public SandboxNetwork Network { get; }

    /// <summary>The user ID mappings written for the sandbox user namespace.</summary>
    public IReadOnlyList<SandboxIdMapping> UserIdMaps { get; }

    /// <summary>The group ID mappings written for the sandbox user namespace.</summary>
    public IReadOnlyList<SandboxIdMapping> GroupIdMaps { get; }

    /// <summary>The workload user ID inside the sandbox.</summary>
    public uint UserId { get; }

    /// <summary>The workload group ID inside the sandbox.</summary>
    public uint GroupId { get; }

    /// <summary>True when running as UID or GID 0 inside the sandbox was explicitly allowed.</summary>
    public bool AllowRootIdentity { get; }

    /// <summary>Whether the workload is an explicitly trusted namespace host.</summary>
    public bool TrustedNamespaceHost { get; }

    /// <summary>The Linux capabilities retained for the workload.</summary>
    public IReadOnlyList<SandboxCapability> Capabilities { get; }

    /// <summary>True when retained capabilities are raised into the ambient set.</summary>
    public bool AmbientCapabilities { get; }

    /// <summary>The resource limits applied before exec.</summary>
    public IReadOnlyList<SandboxResourceLimit> ResourceLimits { get; }

    /// <summary>The complete workload environment as <c>NAME=value</c> entries; nothing is inherited.</summary>
    public IReadOnlyList<string> Environment { get; }

    /// <summary>The executable path or bare name used for workload exec.</summary>
    public string Executable { get; }

    /// <summary>True when the launcher resolves a bare executable through <c>PATH</c>.</summary>
    public bool SearchPath { get; }

    /// <summary>The complete workload argument vector.</summary>
    public IReadOnlyList<string> Arguments { get; }

    /// <summary>The workload working directory inside the sandbox.</summary>
    public string WorkingDirectory { get; }

    /// <summary>The hostname set inside the UTS namespace, if configured.</summary>
    public string? Hostname { get; }

    /// <summary>The root filesystem directory used for create mode.</summary>
    public string? RootFileSystem { get; }

    internal SafeHandle? RootFileSystemHandle { get; }

    /// <summary>True when the sandbox root is remounted read-only.</summary>
    public bool ReadOnlyRoot { get; }

    /// <summary>The root bind-mount restrictions applied before pivot.</summary>
    public SandboxMountOptions RootFileSystemOptions { get; }

    /// <summary>The filesystem mount used as sandbox root, when configured instead of <see cref="RootFileSystem"/>.</summary>
    public SandboxMount? RootFileSystemMount { get; }

    /// <summary>The root adoption mode for parentless roots, if configured.</summary>
    public SandboxRootAdoption? RootAdoption { get; }

    /// <summary>The root adoption mount target path, if configured.</summary>
    public string? RootAdoptionPath { get; }

    /// <summary>The ordered mounts applied inside the sandbox root.</summary>
    public IReadOnlyList<SandboxMount> Mounts { get; }

    internal SafeHandle? Cgroup { get; }

    /// <summary>The per-launch managed cgroup configuration, if any.</summary>
    public SandboxCgroupOptions? ManagedCgroup { get; }

    /// <summary>The configured descriptor table, keyed by target descriptor number.</summary>
    public IReadOnlyDictionary<int, SandboxDescriptor> Descriptors { get; }

    /// <summary>The seccomp policy compiled by the launcher.</summary>
    public SeccompPolicy Seccomp { get; }

    /// <summary>The Landlock ruleset applied before exec, if any.</summary>
    public LandlockPolicy? Landlock { get; }

    /// <summary>The workload lifetime and supervision mode.</summary>
    public SandboxLifetime Lifetime { get; }

    /// <summary>The lifecycle hooks attached to this spec.</summary>
    public SandboxHooks Hooks { get; }

    internal SafeHandle? JoinProcess { get; }

    /// <summary>True when the spec runs a command inside an existing sandbox.</summary>
    public bool IsJoin => JoinProcess is not null;
}
