using System.Runtime.InteropServices;
using Mauve.Sandbox.Interop;
using Mauve.Sandbox.Protocol;

namespace Mauve.Sandbox;

/// <summary>
/// Fluent builder for <see cref="SandboxSpec"/>. <see cref="Build"/> applies the same validation as the
/// launcher, so a spec that builds is only rejected by the launcher for host conditions (missing
/// kernel features, unsafe descriptors, privilege).
/// </summary>
/// <remarks>
/// Defaults: <see cref="SandboxPrivilege.Auto"/>, every namespace, an isolated network with loopback up,
/// <see cref="SandboxLifetime.Supervised"/>, an empty environment, working directory <c>/</c>, no
/// capabilities, and fds 0/1/2 on the sandbox's <c>/dev/null</c>. When no id maps are configured,
/// root callers map and run as 65534 (nobody) and rootless callers map their own uid/gid to the same
/// numbers inside. A root filesystem and a seccomp policy are always required.
/// </remarks>
public sealed class SandboxBuilder
{
    private const uint Nobody = 65534;
    private readonly List<KeyValuePair<string, string>> _environment = [];
    private bool? _identityConfigured;

    private SandboxBuilder(string executable, IEnumerable<string> arguments, SafeHandle? joinProcess)
    {
        SandboxPaths.RequireString(executable, nameof(executable), allowEmpty: false);
        ArgumentNullException.ThrowIfNull(arguments);
        ExecutableValue = executable;
        foreach (var argument in arguments)
        {
            SandboxPaths.RequireString(argument, nameof(arguments), allowEmpty: true);
            ArgumentsValue.Add(argument);
        }

        if (ArgumentsValue.Count == 0)
        {
            ArgumentsValue.Add(executable);
        }

        JoinProcessValue = joinProcess;
        if (joinProcess is not null)
        {
            NamespacesValue = SandboxNamespaces.None;
        }

        DescriptorsValue[0] = SandboxDescriptor.Null(SandboxDescriptorAccess.Read);
        DescriptorsValue[1] = SandboxDescriptor.Null(SandboxDescriptorAccess.Write);
        DescriptorsValue[2] = SandboxDescriptor.Null(SandboxDescriptorAccess.Write);
    }

    internal SandboxPrivilege PrivilegeValue { get; private set; } = SandboxPrivilege.Auto;

    internal SandboxNamespaces NamespacesValue { get; private set; } = SandboxNamespaces.All;

    internal SandboxNetwork NetworkValue { get; private set; } = SandboxNetwork.Isolated();

    internal List<SandboxIdMapping> UserIdMapsValue { get; } = [];

    internal List<SandboxIdMapping> GroupIdMapsValue { get; } = [];

    internal uint UserIdValue { get; private set; }

    internal uint GroupIdValue { get; private set; }

    internal bool AllowRootIdentityValue { get; private set; }

    internal bool TrustedNamespaceHostValue { get; private set; }

    internal HashSet<SandboxCapability> CapabilitiesValue { get; } = [];

    internal bool AmbientCapabilitiesValue { get; private set; }

    internal SortedDictionary<SandboxResource, SandboxResourceLimit> ResourceLimitsValue { get; } = [];

    internal IReadOnlyList<KeyValuePair<string, string>> EnvironmentValue => _environment;

    internal string ExecutableValue { get; }

    internal bool SearchPathValue { get; private set; }

    internal List<string> ArgumentsValue { get; } = [];

    internal string WorkingDirectoryValue { get; private set; } = "/";

    internal string? HostnameValue { get; private set; }

    internal string? RootFileSystemValue { get; private set; }

    internal SafeHandle? RootFileSystemHandleValue { get; private set; }

    internal SandboxMountOptions RootFileSystemOptionsValue { get; private set; }

    internal SandboxMount? RootFileSystemMountValue { get; private set; }

    internal SandboxRootAdoption? RootAdoptionValue { get; private set; }

    internal string? RootAdoptionPathValue { get; private set; }

    internal List<SandboxMount> MountsValue { get; } = [];

    internal SafeHandle? CgroupValue { get; private set; }

    internal SandboxCgroupOptions? ManagedCgroupValue { get; private set; }

    internal SortedDictionary<int, SandboxDescriptor> DescriptorsValue { get; } = [];

    internal SeccompPolicy? SeccompValue { get; private set; }

    internal LandlockPolicy? LandlockValue { get; private set; }

    internal SandboxLifetime LifetimeValue { get; private set; } = SandboxLifetime.Supervised;

    internal SandboxHooks HooksValue { get; private set; } = new();

    internal SafeHandle? JoinProcessValue { get; }

    /// <summary>
    /// Starts a spec for a new sandbox running <paramref name="executable"/> (an absolute path inside the
    /// sandbox root, or a bare name with <see cref="WithPathSearch"/>). <paramref name="arguments"/> is the
    /// full argv; when empty, argv[0] is the executable.
    /// </summary>
    public static SandboxBuilder Create(string executable, params IEnumerable<string> arguments) =>
        new(executable, arguments, null);

    /// <summary>
    /// Starts a spec that runs a command inside an existing sandbox (exec-into). The launcher joins the
    /// target's user, mount, pid, and (unless <see cref="SandboxNetwork.Host"/>) network namespaces plus any
    /// optional namespaces set with <see cref="WithNamespaces"/>, enters <paramref name="cgroup"/>, and
    /// verifies the target is a member of it. Join mode is always supervised.
    /// </summary>
    /// <param name="processHandle">A pidfd for a process inside the target sandbox.</param>
    /// <param name="cgroup">A cgroup2 directory descriptor for the target sandbox's cgroup.</param>
    /// <param name="executable">The command to execute inside the existing sandbox.</param>
    /// <param name="arguments">The complete argv; when empty, argv[0] is the executable.</param>
    public static SandboxBuilder JoinExisting(
        SafeHandle processHandle,
        SafeHandle cgroup,
        string executable,
        params IEnumerable<string> arguments)
    {
        ArgumentNullException.ThrowIfNull(processHandle);
        ArgumentNullException.ThrowIfNull(cgroup);
        var builder = new SandboxBuilder(executable, arguments, processHandle)
        {
            CgroupValue = cgroup,
            NetworkValue = SandboxNetwork.Isolated(loopbackUp: false),
        };
        return builder;
    }

    /// <summary>Sets the privilege mode required for launch.</summary>
    public SandboxBuilder WithPrivilege(SandboxPrivilege privilege)
    {
        if (privilege is < SandboxPrivilege.Auto or > SandboxPrivilege.Rootless)
        {
            throw new ArgumentOutOfRangeException(nameof(privilege));
        }

        PrivilegeValue = privilege;
        return this;
    }

    /// <summary>
    /// Sets the namespaces. The network bit is derived from <see cref="WithNetwork"/> and ignored here.
    /// </summary>
    public SandboxBuilder WithNamespaces(SandboxNamespaces namespaces)
    {
        if ((namespaces & ~SandboxNamespaces.All) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(namespaces));
        }

        NamespacesValue = namespaces;
        return this;
    }

    /// <summary>Sets whether the sandbox creates, joins, or shares a network namespace.</summary>
    public SandboxBuilder WithNetwork(SandboxNetwork network)
    {
        NetworkValue = network ?? throw new ArgumentNullException(nameof(network));
        return this;
    }

    /// <summary>Adds a user ID range mapping from the sandbox namespace to the parent namespace.</summary>
    public SandboxBuilder MapUserIds(uint inside, uint outside, uint count = 1)
    {
        AddMap(UserIdMapsValue, inside, outside, count, nameof(count));
        return this;
    }

    /// <summary>Adds a group ID range mapping from the sandbox namespace to the parent namespace.</summary>
    public SandboxBuilder MapGroupIds(uint inside, uint outside, uint count = 1)
    {
        AddMap(GroupIdMapsValue, inside, outside, count, nameof(count));
        return this;
    }

    /// <summary>Sets the workload's uid and gid inside the sandbox.</summary>
    public SandboxBuilder WithIdentity(uint userId, uint groupId, bool allowRoot = false)
    {
        UserIdValue = userId;
        GroupIdValue = groupId;
        AllowRootIdentityValue = allowRoot;
        _identityConfigured = true;
        return this;
    }

    /// <summary>
    /// Configures a trusted rootless namespace host, not an untrusted workload. Inherited supplementary
    /// groups are cleared and group changes remain possible; a PID namespace is not required.
    /// </summary>
    public SandboxBuilder WithTrustedNamespaceHost()
    {
        TrustedNamespaceHostValue = true;
        return this;
    }

    /// <summary>Retains <paramref name="capability"/>; every other capability is dropped from every set.</summary>
    public SandboxBuilder AddCapability(SandboxCapability capability)
    {
        if (capability is < SandboxCapability.Chown or > SandboxCapability.CheckpointRestore)
        {
            throw new ArgumentOutOfRangeException(nameof(capability));
        }

        _ = CapabilitiesValue.Add(capability);
        return this;
    }

    /// <summary>Raises the retained capabilities into the ambient set so a non-root workload holds them.</summary>
    public SandboxBuilder WithAmbientCapabilities(bool ambient = true)
    {
        AmbientCapabilitiesValue = ambient;
        return this;
    }

    /// <summary>Sets one Linux resource limit applied before exec.</summary>
    public SandboxBuilder WithResourceLimit(SandboxResource resource, ulong soft, ulong hard)
    {
        if (resource is < SandboxResource.CpuTime or > SandboxResource.RealtimeTime)
        {
            throw new ArgumentOutOfRangeException(nameof(resource));
        }

        ArgumentOutOfRangeException.ThrowIfGreaterThan(soft, hard);
        ResourceLimitsValue[resource] = new SandboxResourceLimit(resource, soft, hard);
        if (ResourceLimitsValue.Count > LauncherProtocol.MaximumResourceLimits)
        {
            _ = ResourceLimitsValue.Remove(resource);
            throw new InvalidOperationException("At most 16 resource limits are supported.");
        }

        return this;
    }

    /// <summary>Sets one environment variable; the workload never inherits the caller's environment.</summary>
    public SandboxBuilder WithEnvironment(string name, string value)
    {
        SandboxPaths.RequireString(name, nameof(name), allowEmpty: false);
        SandboxPaths.RequireString(value, nameof(value), allowEmpty: true);
        if (!SandboxPaths.IsValidEnvironmentName(name))
        {
            throw new ArgumentException("Environment names must match [A-Za-z_][A-Za-z0-9_]*.", nameof(name));
        }

        SandboxPaths.RequireString($"{name}={value}", nameof(value), allowEmpty: false);
        var index = _environment.FindIndex(pair => pair.Key == name);
        if (index >= 0)
        {
            _environment[index] = new(name, value);
        }
        else if (_environment.Count == LauncherProtocol.MaximumEnvironment)
        {
            throw new InvalidOperationException("At most 256 environment entries are supported.");
        }
        else
        {
            _environment.Add(new(name, value));
        }

        return this;
    }

    /// <summary>Resolves a bare executable name through the sandbox's <c>PATH</c> (execvp semantics).</summary>
    public SandboxBuilder WithPathSearch(bool search = true)
    {
        SearchPathValue = search;
        return this;
    }

    /// <summary>Sets the workload working directory inside the sandbox.</summary>
    public SandboxBuilder WithWorkingDirectory(string path)
    {
        SandboxPaths.RequireAbsolute(path, nameof(path));
        WorkingDirectoryValue = path;
        return this;
    }

    /// <summary>Sets the hostname; requires the UTS namespace.</summary>
    public SandboxBuilder WithHostname(string hostname)
    {
        SandboxPaths.RequireString(hostname, nameof(hostname), allowEmpty: false);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(hostname.Length, 64, nameof(hostname));
        HostnameValue = hostname;
        return this;
    }

    /// <summary>Sets the directory that becomes the sandbox root (bind-mounted and pivoted into).</summary>
    public SandboxBuilder WithRootFileSystem(string path, bool readOnly = false)
        => WithRootFileSystem(path, readOnly ? SandboxMountOptions.ReadOnly : SandboxMountOptions.None);

    /// <summary>
    /// Sets the directory that becomes the sandbox root (bind-mounted and pivoted into), with root mount
    /// restrictions applied before pivot.
    /// </summary>
    public SandboxBuilder WithRootFileSystem(string path, SandboxMountOptions options)
    {
        SandboxPaths.RequireAbsolute(path, nameof(path));
        if ((options & ~(SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices | SandboxMountOptions.NoExecute)) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Root filesystem options allow only read-only, nosuid, nodev, and noexec.");
        }

        RootFileSystemValue = path;
        RootFileSystemOptionsValue = options;
        return this;
    }

    /// <summary>
    /// Sets a caller-owned open directory as the sandbox root. This requires
    /// root privilege. The handle must remain open until the launcher receives
    /// the specification. Submounts are not included.
    /// </summary>
    public SandboxBuilder WithRootFileSystemHandle(SafeHandle directory, SandboxMountOptions options)
    {
        ArgumentNullException.ThrowIfNull(directory);
        if (directory.IsInvalid || directory.IsClosed)
        {
            throw Reject("the root filesystem handle is invalid");
        }

        if ((options & ~(SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices | SandboxMountOptions.NoExecute)) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Root filesystem options allow only read-only, nosuid, nodev, and noexec.");
        }

        RootFileSystemHandleValue = directory;
        RootFileSystemOptionsValue = options;
        return this;
    }

    /// <summary>
    /// Sets a new-mount-API filesystem that becomes the sandbox root. Mutually exclusive with
    /// <see cref="WithRootFileSystem(string, bool)"/>.
    /// </summary>
    public SandboxBuilder WithRootFileSystemMount(
        string fileSystemType,
        string source,
        IReadOnlyList<SandboxFileSystemParameter> parameters,
        SandboxMountOptions options = SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
    {
        RootFileSystemMountValue = SandboxMount.RootFileSystem(fileSystemType, source, parameters, options);
        return this;
    }

    /// <summary>
    /// Configures root adoption for callers whose root mount has no parent (for example an initramfs PID 1):
    /// the launcher bind-mounts the current root at <paramref name="path"/> (relative to that root) first.
    /// </summary>
    public SandboxBuilder WithRootAdoption(SandboxRootAdoption adoption, string? path = null)
    {
        if (adoption is < SandboxRootAdoption.Never or > SandboxRootAdoption.Auto)
        {
            throw new ArgumentOutOfRangeException(nameof(adoption));
        }

        if (adoption != SandboxRootAdoption.Never)
        {
            SandboxPaths.RequireMountTarget(path, nameof(path));
        }

        RootAdoptionValue = adoption;
        RootAdoptionPathValue = adoption == SandboxRootAdoption.Never ? null : path;
        return this;
    }

    /// <summary>Appends a mount; mounts are applied in order.</summary>
    public SandboxBuilder AddMount(SandboxMount mount)
    {
        ArgumentNullException.ThrowIfNull(mount);
        if (MountsValue.Count == LauncherProtocol.MaximumMounts)
        {
            throw new InvalidOperationException("At most 64 mounts are supported.");
        }

        MountsValue.Add(mount);
        return this;
    }

    /// <summary>
    /// Places the workload in a caller-prepared cgroup2 directory (a descriptor; the caller keeps
    /// ownership). The launcher writes <c>cgroup.procs</c> before the workload execs.
    /// </summary>
    public SandboxBuilder WithCgroup(SafeHandle cgroupDirectory)
    {
        CgroupValue = cgroupDirectory ?? throw new ArgumentNullException(nameof(cgroupDirectory));
        return this;
    }

    /// <summary>
    /// Creates a dedicated cgroup per launch under <see cref="SandboxCgroupOptions.ParentDirectory"/>, writes and
    /// verifies its limits, attaches optional eBPF device and egress programs, places the workload in it, reports
    /// its usage in <see cref="SandboxExitStatus.CgroupUsage"/>, and kills, drains, and removes it when the
    /// <see cref="SandboxProcess"/> is disposed (whatever the lifetime). Mutually exclusive with <see cref="WithCgroup"/>.
    /// </summary>
    public SandboxBuilder WithManagedCgroup(SandboxCgroupOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        ManagedCgroupValue = options;
        return this;
    }

    /// <summary>Configures what descriptor <paramref name="target"/> refers to inside the sandbox.</summary>
    public SandboxBuilder WithDescriptor(int target, SandboxDescriptor descriptor)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(target);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(target, LauncherProtocol.MaximumDescriptorTarget);
        ArgumentNullException.ThrowIfNull(descriptor);
        if (!DescriptorsValue.ContainsKey(target) && DescriptorsValue.Count == LauncherProtocol.MaximumDescriptors)
        {
            throw new InvalidOperationException("At most 64 descriptors are supported.");
        }

        DescriptorsValue[target] = descriptor;
        return this;
    }

    /// <summary>Configures descriptor 0 inside the sandbox.</summary>
    public SandboxBuilder WithStandardInput(SandboxDescriptor descriptor) => WithDescriptor(0, descriptor);

    /// <summary>Configures descriptor 1 inside the sandbox.</summary>
    public SandboxBuilder WithStandardOutput(SandboxDescriptor descriptor) => WithDescriptor(1, descriptor);

    /// <summary>Configures descriptor 2 inside the sandbox.</summary>
    public SandboxBuilder WithStandardError(SandboxDescriptor descriptor) => WithDescriptor(2, descriptor);

    /// <summary>Sets the mandatory seccomp policy compiled before exec.</summary>
    public SandboxBuilder WithSeccomp(SeccompPolicy policy)
    {
        SeccompValue = policy ?? throw new ArgumentNullException(nameof(policy));
        return this;
    }

    /// <summary>
    /// Applies an unprivileged Landlock ruleset in the workload immediately before seccomp and exec (FEAT-20-014).
    /// The launch fails closed with <see cref="SandboxErrorCodes.Unsupported"/> when the kernel cannot enforce it.
    /// </summary>
    public SandboxBuilder WithLandlock(LandlockPolicy policy)
    {
        LandlockValue = policy ?? throw new ArgumentNullException(nameof(policy));
        return this;
    }

    /// <summary>Sets whether the launcher supervises the workload after exec.</summary>
    public SandboxBuilder WithLifetime(SandboxLifetime lifetime)
    {
        if (lifetime is not (SandboxLifetime.Detached or SandboxLifetime.Supervised))
        {
            throw new ArgumentOutOfRangeException(nameof(lifetime));
        }

        LifetimeValue = lifetime;
        return this;
    }

    /// <summary>Sets lifecycle hooks for barriers, exec, exit, and launch failures.</summary>
    public SandboxBuilder WithHooks(SandboxHooks hooks)
    {
        HooksValue = hooks ?? throw new ArgumentNullException(nameof(hooks));
        return this;
    }

    /// <summary>Validates the configuration and produces an immutable spec.</summary>
    /// <exception cref="SandboxException">With <see cref="SandboxErrorCodes.SpecRejected"/> when invalid.</exception>
    public SandboxSpec Build()
    {
        var privilege = ResolvePrivilege(PrivilegeValue);
        var effectiveUser = LibC.GetEffectiveUserId();
        var effectiveGroup = LibC.GetEffectiveGroupId();
        if (JoinProcessValue is null)
        {
            ApplyDefaultIdentity(privilege, effectiveUser, effectiveGroup);
        }

        if (JoinProcessValue is null)
        {
            NamespacesValue = NetworkValue.Mode == 0
                ? NamespacesValue | SandboxNamespaces.Network
                : NamespacesValue & ~SandboxNamespaces.Network;
        }
        else
        {
            NamespacesValue &= SandboxNamespaces.Ipc | SandboxNamespaces.Uts | SandboxNamespaces.Cgroup | SandboxNamespaces.Time;
        }

        Validate(privilege, effectiveUser, effectiveGroup);
        return new SandboxSpec(this, privilege);
    }

    internal static SandboxPrivilege ResolvePrivilege(SandboxPrivilege privilege) =>
        privilege != SandboxPrivilege.Auto
            ? privilege
            : LibC.GetEffectiveUserId() == 0 ? SandboxPrivilege.Root : SandboxPrivilege.Rootless;

    private static void AddMap(List<SandboxIdMapping> maps, uint inside, uint outside, uint count, string parameter)
    {
        ArgumentOutOfRangeException.ThrowIfZero(count, parameter);
        if ((ulong)inside + count > uint.MaxValue || (ulong)outside + count > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(parameter, "The id range overflows 32 bits.");
        }

        if (maps.Count == LauncherProtocol.MaximumIdMaps)
        {
            throw new InvalidOperationException("At most 8 id map entries are supported.");
        }

        maps.Add(new SandboxIdMapping(inside, outside, count));
    }

    private static bool IsMapped(List<SandboxIdMapping> maps, uint id) =>
        maps.Exists(map => id >= map.Inside && id < (ulong)map.Inside + map.Count);

    private static SandboxException Reject(string detail) =>
        new(SandboxErrorCodes.SpecRejected, SandboxFailureCategory.Spec, SandboxStage.Spec, 0, detail);

    private void ApplyDefaultIdentity(SandboxPrivilege privilege, uint effectiveUser, uint effectiveGroup)
    {
        if (UserIdMapsValue.Count != 0 || GroupIdMapsValue.Count != 0)
        {
            return;
        }

        if (privilege == SandboxPrivilege.Root)
        {
            UserIdMapsValue.Add(new SandboxIdMapping(Nobody, Nobody, 1));
            GroupIdMapsValue.Add(new SandboxIdMapping(Nobody, Nobody, 1));
            if (_identityConfigured is null)
            {
                UserIdValue = Nobody;
                GroupIdValue = Nobody;
            }
        }
        else
        {
            UserIdMapsValue.Add(new SandboxIdMapping(effectiveUser, effectiveUser, 1));
            GroupIdMapsValue.Add(new SandboxIdMapping(effectiveGroup, effectiveGroup, 1));
            if (_identityConfigured is null)
            {
                UserIdValue = effectiveUser;
                GroupIdValue = effectiveGroup;
                AllowRootIdentityValue = effectiveUser == 0 || effectiveGroup == 0;
            }
        }
    }

    private void Validate(SandboxPrivilege privilege, uint effectiveUser, uint effectiveGroup)
    {
        if (TrustedNamespaceHostValue &&
            (privilege != SandboxPrivilege.Rootless || JoinProcessValue is not null ||
             UserIdValue != 0 || GroupIdValue != 0 || UserIdMapsValue.Count < 2 || GroupIdMapsValue.Count < 2))
        {
            throw Reject("a trusted namespace host requires rootless root identity and multiple uid and gid maps");
        }

        if (SeccompValue is null)
        {
            throw Reject("a seccomp policy is required");
        }

        if (!SeccompValue.Rules.Any(static rule =>
                rule.Name == "execve" && rule.Action.Kind == SeccompActionKind.Allow && rule.Arguments.Count == 0) &&
            SeccompValue.DefaultAction.Kind != SeccompActionKind.Allow)
        {
            throw Reject("the seccomp policy must allow execve unconditionally");
        }

        if ((UserIdValue == 0 || GroupIdValue == 0) && !AllowRootIdentityValue)
        {
            throw Reject("sandbox root identity was not allowed");
        }

        if (privilege == SandboxPrivilege.Root && effectiveUser != 0)
        {
            throw new SandboxException(
                SandboxErrorCodes.Unsupported,
                SandboxFailureCategory.Unsupported,
                SandboxStage.Spec,
                1,
                "root privilege requires effective uid 0");
        }

        if (privilege == SandboxPrivilege.Rootless && effectiveUser == 0)
        {
            throw Reject("rootless privilege requires a non-root caller");
        }

        foreach (var (target, descriptor) in DescriptorsValue)
        {
            if (descriptor.Source == SandboxDescriptor.DescriptorSource.Handle && descriptor.Handle!.IsInvalid)
            {
                throw Reject($"descriptor {target} has an invalid handle");
            }
        }

        if (ManagedCgroupValue is not null)
        {
            if (CgroupValue is not null || JoinProcessValue is not null)
            {
                throw Reject("a managed cgroup cannot be combined with a caller cgroup or join mode");
            }

            if (privilege == SandboxPrivilege.Rootless && (ManagedCgroupValue.Devices is not null || ManagedCgroupValue.Egress is not null))
            {
                throw new SandboxException(
                    SandboxErrorCodes.Unsupported,
                    SandboxFailureCategory.Unsupported,
                    SandboxStage.Spec,
                    1,
                    "eBPF device and egress policies require root privilege");
            }
        }

        if (JoinProcessValue is not null)
        {
            ValidateJoin(privilege);
            return;
        }

        var rootCount = (RootFileSystemValue is null ? 0 : 1) +
            (RootFileSystemHandleValue is null ? 0 : 1) + (RootFileSystemMountValue is null ? 0 : 1);
        if (rootCount != 1)
        {
            throw Reject("exactly one rootfs path, directory handle, or filesystem mount is required");
        }

        if (RootFileSystemHandleValue is { } rootHandle && (rootHandle.IsInvalid || rootHandle.IsClosed))
        {
            throw Reject("the root filesystem handle is invalid");
        }

        var requiredNamespaces = TrustedNamespaceHostValue
            ? SandboxNamespaces.User | SandboxNamespaces.Mount
            : SandboxNamespaces.Required;
        if ((NamespacesValue & requiredNamespaces) != requiredNamespaces)
        {
            throw Reject(TrustedNamespaceHostValue
                ? "user and mount namespaces are mandatory"
                : "user, mount, and pid namespaces are mandatory");
        }

        if (HostnameValue is not null && (NamespacesValue & SandboxNamespaces.Uts) == 0)
        {
            throw Reject("a hostname requires a UTS namespace");
        }

        if (!IsMapped(UserIdMapsValue, UserIdValue) || !IsMapped(GroupIdMapsValue, GroupIdValue))
        {
            throw Reject("the sandbox identity is not mapped");
        }

        if (privilege == SandboxPrivilege.Rootless)
        {
            var mapProblem = SandboxRootlessIdMaps.Validate(UserIdMapsValue, effectiveUser, "uid") ??
                SandboxRootlessIdMaps.Validate(GroupIdMapsValue, effectiveGroup, "gid");
            if (mapProblem is not null)
            {
                throw Reject(mapProblem);
            }

            if (NetworkValue.Mode == 1)
            {
                throw Reject("rootless sandboxes cannot join a network namespace");
            }
        }
    }

    private void ValidateJoin(SandboxPrivilege privilege)
    {
        if (privilege == SandboxPrivilege.Rootless)
        {
            throw Reject("join mode requires root privilege");
        }

        if (JoinProcessValue!.IsInvalid || CgroupValue is null || CgroupValue.IsInvalid)
        {
            throw Reject("join mode requires a valid process handle and cgroup");
        }

        if (RootFileSystemValue is not null || RootFileSystemHandleValue is not null || RootFileSystemMountValue is not null ||
            MountsValue.Count != 0 || UserIdMapsValue.Count != 0 ||
            GroupIdMapsValue.Count != 0 || HostnameValue is not null || RootAdoptionValue is not null ||
            HooksValue.AfterNamespaces is not null || NetworkValue.Mode == 1 || NetworkValue.LoopbackUp)
        {
            throw Reject("join mode accepts only process-level settings and a cgroup");
        }

        if (!_identityConfigured.GetValueOrDefault())
        {
            throw Reject("join mode requires an explicit identity");
        }

        LifetimeValue = SandboxLifetime.Supervised;
    }
}
