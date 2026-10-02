using Mauve.Sandbox.Interop;
using Mauve.Sandbox.Protocol;

namespace Mauve.Sandbox;

/// <summary>Landlock filesystem rights (FEAT-20-014); values are the kernel uapi bits and wire contract.</summary>
[Flags]
public enum LandlockFileSystemAccess
{
    /// <summary>No Landlock filesystem rights are handled or granted.</summary>
    None = 0,

    /// <summary>Execute files (<c>LANDLOCK_ACCESS_FS_EXECUTE</c>).</summary>
    Execute = 1 << 0,

    /// <summary>Open files for writing (<c>LANDLOCK_ACCESS_FS_WRITE_FILE</c>).</summary>
    WriteFile = 1 << 1,

    /// <summary>Open files for reading (<c>LANDLOCK_ACCESS_FS_READ_FILE</c>).</summary>
    ReadFile = 1 << 2,

    /// <summary>Read directory entries (<c>LANDLOCK_ACCESS_FS_READ_DIR</c>).</summary>
    ReadDirectory = 1 << 3,

    /// <summary>Remove directories (<c>LANDLOCK_ACCESS_FS_REMOVE_DIR</c>).</summary>
    RemoveDirectory = 1 << 4,

    /// <summary>Remove non-directory files (<c>LANDLOCK_ACCESS_FS_REMOVE_FILE</c>).</summary>
    RemoveFile = 1 << 5,

    /// <summary>Create character devices (<c>LANDLOCK_ACCESS_FS_MAKE_CHAR</c>).</summary>
    MakeCharacterDevice = 1 << 6,

    /// <summary>Create directories (<c>LANDLOCK_ACCESS_FS_MAKE_DIR</c>).</summary>
    MakeDirectory = 1 << 7,

    /// <summary>Create regular files (<c>LANDLOCK_ACCESS_FS_MAKE_REG</c>).</summary>
    MakeRegularFile = 1 << 8,

    /// <summary>Create UNIX-domain sockets (<c>LANDLOCK_ACCESS_FS_MAKE_SOCK</c>).</summary>
    MakeSocket = 1 << 9,

    /// <summary>Create FIFOs (<c>LANDLOCK_ACCESS_FS_MAKE_FIFO</c>).</summary>
    MakeFifo = 1 << 10,

    /// <summary>Create block devices (<c>LANDLOCK_ACCESS_FS_MAKE_BLOCK</c>).</summary>
    MakeBlockDevice = 1 << 11,

    /// <summary>Create symbolic links (<c>LANDLOCK_ACCESS_FS_MAKE_SYM</c>).</summary>
    MakeSymbolicLink = 1 << 12,

    /// <summary>Requires Landlock ABI 2.</summary>
    Refer = 1 << 13,

    /// <summary>Requires Landlock ABI 3.</summary>
    Truncate = 1 << 14,

    /// <summary>Requires Landlock ABI 5.</summary>
    IoctlDevice = 1 << 15,

    /// <summary>Read and execute files and list directories.</summary>
    ReadExecute = Execute | ReadFile | ReadDirectory,

    /// <summary>Every ABI 1 right.</summary>
    AbiVersion1 = 0x1fff,
}

/// <summary>Landlock TCP rights (ABI 4); values are the kernel uapi bits and wire contract.</summary>
[Flags]
public enum LandlockNetworkAccess
{
    /// <summary>No Landlock network rights are handled or granted.</summary>
    None = 0,

    /// <summary>Bind TCP sockets to a local port (<c>LANDLOCK_ACCESS_NET_BIND_TCP</c>).</summary>
    BindTcp = 1 << 0,

    /// <summary>Connect TCP sockets to a remote port (<c>LANDLOCK_ACCESS_NET_CONNECT_TCP</c>).</summary>
    ConnectTcp = 1 << 1,
}

/// <summary>Landlock IPC scopes (ABI 6); values are the kernel uapi bits and wire contract.</summary>
[Flags]
public enum LandlockScopes
{
    /// <summary>No Landlock IPC scopes are handled.</summary>
    None = 0,

    /// <summary>Denies connecting to abstract UNIX sockets created outside the sandbox's Landlock domain.</summary>
    AbstractUnixSocket = 1 << 0,

    /// <summary>Denies signalling processes outside the sandbox's Landlock domain.</summary>
    Signal = 1 << 1,
}

/// <summary>
/// Allows <paramref name="Access"/> beneath <paramref name="Path"/>, a path inside the sandbox resolved after the
/// mount table is final. Directory-only rights are dropped for non-directories. An optional rule is skipped when the
/// path does not exist; a required one fails the launch.
/// </summary>
/// <param name="Path">The absolute normalized path inside the sandbox.</param>
/// <param name="Access">The filesystem rights granted beneath the path.</param>
/// <param name="Optional">Whether a missing path is skipped instead of failing the launch.</param>
public sealed record LandlockPathRule(string Path, LandlockFileSystemAccess Access, bool Optional = false);

/// <summary>Allows <paramref name="Access"/> for TCP port <paramref name="Port"/>.</summary>
/// <param name="Port">The TCP port the rule grants.</param>
/// <param name="Access">The TCP rights granted for the port.</param>
public sealed record LandlockPortRule(ushort Port, LandlockNetworkAccess Access);

/// <summary>
/// An unprivileged Landlock ruleset applied by the launcher immediately before seccomp and exec (FEAT-20-014).
/// Handled rights not granted by a rule are denied. The launcher fails closed with
/// <see cref="SandboxErrorCodes.Unsupported"/> when the running kernel's Landlock ABI cannot enforce every
/// handled right, rather than silently enforcing a weaker subset.
/// </summary>
public sealed class LandlockPolicy
{
    private const ulong KnownFileSystem = 0xffff;
    private const ulong KnownNetwork = 0x3;
    private const ulong KnownScopes = 0x3;
    private const int LandlockCreateRulesetVersion = 1;

    private LandlockPolicy(
        LandlockFileSystemAccess handledFileSystem,
        LandlockNetworkAccess handledNetwork,
        LandlockScopes scopes,
        LandlockPathRule[] paths,
        LandlockPortRule[] ports)
    {
        HandledFileSystem = handledFileSystem;
        HandledNetwork = handledNetwork;
        Scopes = scopes;
        PathRules = paths;
        PortRules = ports;
    }

    /// <summary>The filesystem rights this ruleset handles and denies unless a path rule grants them.</summary>
    public LandlockFileSystemAccess HandledFileSystem { get; }

    /// <summary>The TCP rights this ruleset handles and denies unless a port rule grants them.</summary>
    public LandlockNetworkAccess HandledNetwork { get; }

    /// <summary>The IPC scopes this ruleset handles for the whole Landlock domain.</summary>
    public LandlockScopes Scopes { get; }

    /// <summary>The path rules granted by this policy.</summary>
    public IReadOnlyList<LandlockPathRule> PathRules { get; }

    /// <summary>The TCP port rules granted by this policy.</summary>
    public IReadOnlyList<LandlockPortRule> PortRules { get; }

    /// <summary>Creates a validated ruleset; every rule's rights must be a subset of the handled rights.</summary>
    /// <param name="handledFileSystem">Filesystem rights denied unless a path rule grants them.</param>
    /// <param name="handledNetwork">TCP rights denied unless a port rule grants them.</param>
    /// <param name="scopes">IPC scopes denied for peers outside the Landlock domain.</param>
    /// <param name="paths">Path rules that grant filesystem rights.</param>
    /// <param name="ports">Port rules that grant TCP rights.</param>
    /// <returns>A validated Landlock policy.</returns>
    public static LandlockPolicy Create(
        LandlockFileSystemAccess handledFileSystem,
        LandlockNetworkAccess handledNetwork = LandlockNetworkAccess.None,
        LandlockScopes scopes = LandlockScopes.None,
        IEnumerable<LandlockPathRule>? paths = null,
        IEnumerable<LandlockPortRule>? ports = null)
    {
        if (((ulong)handledFileSystem & ~KnownFileSystem) != 0 ||
            ((ulong)handledNetwork & ~KnownNetwork) != 0 ||
            ((ulong)scopes & ~KnownScopes) != 0)
        {
            throw new ArgumentException("Unknown Landlock access bits.");
        }

        if (handledFileSystem == LandlockFileSystemAccess.None && handledNetwork == LandlockNetworkAccess.None &&
            scopes == LandlockScopes.None)
        {
            throw new ArgumentException("A Landlock ruleset must handle at least one right or scope.");
        }

        var pathArray = paths?.ToArray() ?? [];
        var portArray = ports?.ToArray() ?? [];
        if (pathArray.Length > LauncherProtocol.MaximumLandlockRules || portArray.Length > LauncherProtocol.MaximumLandlockRules)
        {
            throw new ArgumentException("At most 64 Landlock path rules and 64 port rules are supported.");
        }

        foreach (var rule in pathArray)
        {
            ArgumentNullException.ThrowIfNull(rule);
            if (rule.Access == LandlockFileSystemAccess.None || (rule.Access & ~handledFileSystem) != 0)
            {
                throw new ArgumentException($"Landlock path rule '{rule.Path}' grants rights that are not handled.");
            }

            if (!SandboxPaths.IsAbsoluteNormalized(rule.Path))
            {
                throw new ArgumentException($"Landlock path rule '{rule.Path}' is not a normalized absolute path.");
            }
        }

        foreach (var rule in portArray)
        {
            ArgumentNullException.ThrowIfNull(rule);
            if (rule.Access == LandlockNetworkAccess.None || (rule.Access & ~handledNetwork) != 0)
            {
                throw new ArgumentException($"Landlock port rule {rule.Port} grants rights that are not handled.");
            }
        }

        return new(handledFileSystem, handledNetwork, scopes, pathArray, portArray);
    }

    /// <summary>
    /// Returns the running kernel's Landlock ABI version, or 0 when Landlock is not built in or not enabled in the
    /// <c>lsm=</c> list. Callers can use it to choose rights before building a policy.
    /// </summary>
    public static unsafe int QueryAbiVersion()
    {
        var result = LibC.SyscallLandlockCreateRuleset(LibC.SysLandlockCreateRuleset, null, 0, LandlockCreateRulesetVersion);
        return result < 0 ? 0 : (int)result;
    }

    /// <summary>The minimum Landlock ABI version that can enforce this policy.</summary>
    public int RequiredAbiVersion
    {
        get
        {
            var required = 1;
            if ((HandledFileSystem & LandlockFileSystemAccess.Refer) != 0)
            {
                required = 2;
            }

            if ((HandledFileSystem & LandlockFileSystemAccess.Truncate) != 0)
            {
                required = 3;
            }

            if (HandledNetwork != LandlockNetworkAccess.None)
            {
                required = 4;
            }

            if ((HandledFileSystem & LandlockFileSystemAccess.IoctlDevice) != 0)
            {
                required = Math.Max(required, 5);
            }

            if (Scopes != LandlockScopes.None)
            {
                required = 6;
            }

            return required;
        }
    }
}
