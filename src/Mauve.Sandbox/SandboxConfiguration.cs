using System.Runtime.InteropServices;
using Mauve.Sandbox.Protocol;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox;

/// <summary>Network configuration for a sandbox.</summary>
public sealed class SandboxNetwork
{
    private SandboxNetwork(int mode, bool loopbackUp, SafeHandle? namespaceHandle)
    {
        Mode = mode;
        LoopbackUp = loopbackUp;
        NamespaceHandle = namespaceHandle;
    }

    internal int Mode { get; }

    internal bool LoopbackUp { get; }

    internal SafeHandle? NamespaceHandle { get; }

    /// <summary>A new, empty network namespace, optionally with the loopback interface brought up.</summary>
    public static SandboxNetwork Isolated(bool loopbackUp = true) => new(0, loopbackUp, null);

    /// <summary>
    /// Joins an existing network namespace. The handle must be an nsfs network-namespace descriptor
    /// (for example opened from <c>/var/run/netns/&lt;name&gt;</c>); the caller keeps ownership.
    /// Rootless sandboxes cannot join a namespace owned by another user namespace.
    /// </summary>
    public static SandboxNetwork Join(SafeHandle namespaceHandle)
    {
        ArgumentNullException.ThrowIfNull(namespaceHandle);
        return new(1, false, namespaceHandle);
    }

    /// <summary>Shares the caller's network namespace. This grants the workload the host network.</summary>
    public static SandboxNetwork Host() => new(2, false, null);
}

/// <summary>One ordered mount applied inside the sandbox root before pivot.</summary>
public sealed class SandboxMount
{
    private SandboxMount(
        int type,
        string target,
        string source,
        SandboxMountOptions options,
        uint mode,
        ulong size,
        string fileSystemType = "",
        IReadOnlyList<SandboxFileSystemParameter>? parameters = null,
        bool allowRootTarget = false,
        SafeHandle? sourceHandle = null)
    {
        if (allowRootTarget)
        {
            SandboxPaths.RequireAbsolute(target, nameof(target));
        }
        else
        {
            SandboxPaths.RequireMountTarget(target, nameof(target));
        }
        Type = type;
        Target = target;
        Source = source;
        Options = options;
        Mode = mode;
        Size = size;
        FileSystemType = fileSystemType;
        Parameters = parameters ?? [];
        SourceHandle = sourceHandle;
    }

    internal int Type { get; }

    /// <summary>Absolute path inside the sandbox.</summary>
    public string Target { get; }

    internal string Source { get; }

    internal SandboxMountOptions Options { get; }

    internal uint Mode { get; }

    internal ulong Size { get; }

    internal string FileSystemType { get; }

    internal IReadOnlyList<SandboxFileSystemParameter> Parameters { get; }

    internal SafeHandle? SourceHandle { get; }

    /// <summary>A tmpfs of <paramref name="sizeBytes"/> bytes.</summary>
    public static SandboxMount Tmpfs(string target, ulong sizeBytes, uint mode = 0x1ED, SandboxMountOptions options = SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices) =>
        new(1, target, string.Empty, options, RequireMode(mode), RequireSize(sizeBytes));

    /// <summary>Bind-mounts an absolute path from the caller's mount namespace.</summary>
    public static SandboxMount Bind(string source, string target, SandboxMountOptions options = SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
    {
        SandboxPaths.RequireAbsolute(source, nameof(source));
        return new(2, target, source, options, 0, 0);
    }

    /// <summary>
    /// Mounts a caller-owned open directory without resolving its original pathname.
    /// Requires root privilege; the handle must remain open until the launcher receives the specification.
    /// Submounts are not included.
    /// </summary>
    public static SandboxMount BindDirectoryHandle(
        SafeHandle directory,
        string target,
        SandboxMountOptions options = SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
        => BindHandle(directory, target, options, 7, nameof(directory));

    /// <summary>
    /// Mounts a caller-owned open regular file without resolving its original pathname.
    /// Requires root privilege; the handle must remain open until the launcher receives the specification.
    /// </summary>
    public static SandboxMount BindFileHandle(
        SafeHandle file,
        string target,
        SandboxMountOptions options = SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
        => BindHandle(file, target, options, 8, nameof(file));

    private static SandboxMount BindHandle(SafeHandle handle, string target, SandboxMountOptions options, int type, string parameter)
    {
        ArgumentNullException.ThrowIfNull(handle, parameter);
        if (handle.IsInvalid || handle.IsClosed)
        {
            throw new ArgumentException("The source handle must be open and valid.", parameter);
        }

        if ((options & ~(SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid |
            SandboxMountOptions.NoDevices | SandboxMountOptions.NoExecute)) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options));
        }

        return new(type, target, string.Empty, options, 0, 0, sourceHandle: handle);
    }

    /// <summary>A procfs instance for the sandbox pid namespace.</summary>
    public static SandboxMount Proc(string target = "/proc") =>
        new(3, target, string.Empty, SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices | SandboxMountOptions.NoExecute, 0, 0);

    /// <summary>
    /// A private tmpfs populated with null, zero, full, random, and urandom bind mounts plus the
    /// standard fd/stdin/stdout/stderr symlinks.
    /// </summary>
    public static SandboxMount Devices(string target = "/dev", ulong sizeBytes = 64UL * 1024 * 1024, uint mode = 0x1ED) =>
        new(4, target, string.Empty, SandboxMountOptions.NoSetUid | SandboxMountOptions.NoExecute, RequireMode(mode), RequireSize(sizeBytes));

    /// <summary>A symbolic link at <paramref name="target"/> pointing to <paramref name="linkTarget"/>.</summary>
    public static SandboxMount Symlink(string linkTarget, string target)
    {
        SandboxPaths.RequireString(linkTarget, nameof(linkTarget), allowEmpty: false);
        return new(5, target, linkTarget, SandboxMountOptions.None, 0, 0);
    }

    /// <summary>
    /// Mounts a filesystem through Linux's new mount API (<c>fsopen</c>, <c>fsconfig</c>,
    /// <c>fsmount</c>, and <c>move_mount</c>). Parameter path values are resolved by the
    /// kernel in the launcher's mount namespace before pivoting into the sandbox root.
    /// </summary>
    public static SandboxMount FileSystem(
        string fileSystemType,
        string source,
        IReadOnlyList<SandboxFileSystemParameter> parameters,
        string target,
        SandboxMountOptions options = SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
    {
        ArgumentNullException.ThrowIfNull(fileSystemType);
        ArgumentNullException.ThrowIfNull(source);
        SandboxPaths.RequireFileSystemType(fileSystemType, nameof(fileSystemType));
        SandboxPaths.RequireString(source, nameof(source), allowEmpty: true);
        ArgumentNullException.ThrowIfNull(parameters);
        if (parameters.Count > LauncherProtocol.MaximumFileSystemParameters)
        {
            throw new ArgumentOutOfRangeException(nameof(parameters), "At most 512 filesystem parameters are supported.");
        }

        return new(6, target, source, RequireFileSystemOptions(options), 0, 0, fileSystemType, [.. parameters]);
    }

    internal static SandboxMount RootFileSystem(
        string fileSystemType,
        string source,
        IReadOnlyList<SandboxFileSystemParameter> parameters,
        SandboxMountOptions options)
    {
        SandboxPaths.RequireFileSystemType(fileSystemType, nameof(fileSystemType));
        SandboxPaths.RequireString(source, nameof(source), allowEmpty: true);
        ArgumentNullException.ThrowIfNull(parameters);
        if (parameters.Count > LauncherProtocol.MaximumFileSystemParameters)
        {
            throw new ArgumentOutOfRangeException(nameof(parameters), "At most 512 filesystem parameters are supported.");
        }

        return new(6, "/", source, RequireFileSystemOptions(options), 0, 0, fileSystemType, [.. parameters], allowRootTarget: true);
    }

    private static uint RequireMode(uint mode)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(mode, 4095U);
        return mode;
    }

    private static ulong RequireSize(ulong size)
    {
        ArgumentOutOfRangeException.ThrowIfZero(size);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(size, 1UL << 40);
        return size;
    }

    private static SandboxMountOptions RequireFileSystemOptions(SandboxMountOptions options)
    {
        if ((options & SandboxMountOptions.Recursive) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Recursive is not valid for new mount API filesystem mounts.");
        }

        return options;
    }
}


/// <summary>
/// What a target descriptor number refers to inside the sandbox. Descriptors that are not
/// configured are closed before exec. The launcher rejects directories, <c>O_PATH</c> handles,
/// access-mode mismatches, block devices, character devices other than null/zero/full/random/urandom
/// (so terminals too), and descriptors on procfs, nsfs, anon-inode, pidfs, sysfs, cgroupfs, bpffs,
/// securityfs, debugfs, or tracefs, unless <c>allowUnsafe</c> is set explicitly.
/// </summary>
public sealed class SandboxDescriptor
{
    private SandboxDescriptor(
        DescriptorSource source,
        SandboxDescriptorAccess access,
        SafeHandle? handle = null,
        bool allowUnsafe = false,
        SandboxPipeDirection direction = default,
        string? path = null,
        SandboxOpenOptions openOptions = SandboxOpenOptions.None,
        uint mode = 0)
    {
        Source = source;
        Access = access;
        Handle = handle;
        AllowUnsafe = allowUnsafe;
        Direction = direction;
        Path = path;
        OpenOptions = openOptions;
        Mode = mode;
    }

    internal enum DescriptorSource
    {
        Close,
        Null,
        Zero,
        Full,
        Handle,
        Pipe,
        SandboxPath,
    }

    internal DescriptorSource Source { get; }

    /// <summary>The access mode exposed to the sandbox.</summary>
    public SandboxDescriptorAccess Access { get; }

    internal SafeHandle? Handle { get; }

    internal bool AllowUnsafe { get; }

    internal SandboxPipeDirection Direction { get; }

    internal string? Path { get; }

    internal SandboxOpenOptions OpenOptions { get; }

    internal uint Mode { get; }

    /// <summary>The descriptor is closed in the sandbox.</summary>
    public static SandboxDescriptor Close() => new(DescriptorSource.Close, SandboxDescriptorAccess.Read);

    /// <summary>The sandbox's own <c>/dev/null</c>.</summary>
    public static SandboxDescriptor Null(SandboxDescriptorAccess access) => new(DescriptorSource.Null, RequireAccess(access));

    /// <summary>The sandbox's own <c>/dev/zero</c>.</summary>
    public static SandboxDescriptor Zero(SandboxDescriptorAccess access) => new(DescriptorSource.Zero, RequireAccess(access));

    /// <summary>The sandbox's own <c>/dev/full</c>.</summary>
    public static SandboxDescriptor Full(SandboxDescriptorAccess access) => new(DescriptorSource.Full, RequireAccess(access));

    /// <summary>
    /// Exposes a caller-owned descriptor (pipe, socket, memfd, regular file). The caller keeps
    /// ownership; the handle must stay open until the sandbox has started.
    /// </summary>
    public static SandboxDescriptor Inherit(SafeHandle handle, SandboxDescriptorAccess access, bool allowUnsafe = false)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return new(DescriptorSource.Handle, RequireAccess(access), handle, allowUnsafe);
    }

    /// <summary>
    /// Forwards one of the caller's own descriptors (for example 1 to share the caller's stdout).
    /// </summary>
    public static SandboxDescriptor FromParent(int descriptor, SandboxDescriptorAccess access, bool allowUnsafe = false)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(descriptor);
        return new(
            DescriptorSource.Handle,
            RequireAccess(access),
            new SafeFileHandle(descriptor, ownsHandle: false),
            allowUnsafe);
    }

    /// <summary>
    /// A new pipe per launch; the caller end is returned by <see cref="SandboxProcess.TakePipe(int)"/>.
    /// </summary>
    public static SandboxDescriptor Pipe(SandboxPipeDirection direction) =>
        new(
            DescriptorSource.Pipe,
            direction == SandboxPipeDirection.FromSandbox ? SandboxDescriptorAccess.Write : SandboxDescriptorAccess.Read,
            direction: direction);

    /// <summary>
    /// A file the launcher opens inside the sandbox root (after pivot, with the sandbox identity).
    /// </summary>
    public static SandboxDescriptor SandboxPath(
        string path,
        SandboxDescriptorAccess access,
        SandboxOpenOptions options = SandboxOpenOptions.None,
        uint mode = 0x1A4)
    {
        SandboxPaths.RequireAbsolute(path, nameof(path));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(mode, 4095U);
        if (((int)options & ~0x1F) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options));
        }

        return new(DescriptorSource.SandboxPath, RequireAccess(access), path: path, openOptions: options, mode: mode);
    }

    private static SandboxDescriptorAccess RequireAccess(SandboxDescriptorAccess access) =>
        access is SandboxDescriptorAccess.Read or SandboxDescriptorAccess.Write or SandboxDescriptorAccess.ReadWrite
            ? access
            : throw new ArgumentOutOfRangeException(nameof(access));
}
