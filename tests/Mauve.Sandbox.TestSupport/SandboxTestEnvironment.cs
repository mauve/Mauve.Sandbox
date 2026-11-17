namespace Mauve.Sandbox.TestSupport;

/// <summary>
/// Environment lanes a sandbox test can require. A test whose lane is unavailable is reported as
/// skipped with the reason, so a passing default run is visibly not evidence for that lane.
/// </summary>
[Flags]
internal enum SandboxTestLane
{
    /// <summary>Runs everywhere.</summary>
    None = 0,

    /// <summary>Unprivileged user namespaces as a non-root user with <c>MAUVE_SANDBOX_ROOTLESS_TESTS=1</c>.</summary>
    Rootless = 1,

    /// <summary>uid 0 with <c>MAUVE_SANDBOX_PRIVILEGED_TESTS=1</c>.</summary>
    Privileged = 2,

    /// <summary>A kernel with Landlock enabled in the active LSM list.</summary>
    Landlock = 4,

    /// <summary><c>/bin/bash</c> is installed (used for <c>/dev/tcp</c> probes).</summary>
    Bash = 8,

    /// <summary>A non-root caller (scenarios that rootless-mode validation rejects for uid 0).</summary>
    NonRoot = 16,

    /// <summary>Caller-provisioned nested-mount fixture in an isolated mount namespace.</summary>
    DescriptorMountFixture = 32,
}

internal static class SandboxTestEnvironment
{
    public const string RootlessVariable = "MAUVE_SANDBOX_ROOTLESS_TESTS";

    public const string PrivilegedVariable = "MAUVE_SANDBOX_PRIVILEGED_TESTS";

    private static readonly Lazy<bool> RunningAsRoot = new(ReadEffectiveUserIdIsRoot);

    public static bool IsAvailable(SandboxTestLane lanes) => SkipReason(lanes) is null;

    public static string? SkipReason(SandboxTestLane lanes)
    {
        if (lanes.HasFlag(SandboxTestLane.Rootless) && !(LaneRequested(RootlessVariable) && !RunningAsRoot.Value))
        {
            return $"Rootless sandbox lane not enabled: set {RootlessVariable}=1 and run as a non-root user.";
        }

        if (lanes.HasFlag(SandboxTestLane.Privileged) && !(LaneRequested(PrivilegedVariable) && RunningAsRoot.Value))
        {
            return $"Privileged sandbox lane not enabled: set {PrivilegedVariable}=1 and run as uid 0.";
        }

        if (lanes.HasFlag(SandboxTestLane.NonRoot) && RunningAsRoot.Value)
        {
            return "Requires a non-root caller; this scenario only applies to rootless sandboxes.";
        }

        if (lanes.HasFlag(SandboxTestLane.DescriptorMountFixture) &&
            string.IsNullOrEmpty(Environment.GetEnvironmentVariable("MAUVE_SANDBOX_DESCRIPTOR_MOUNT_FIXTURE")))
        {
            return "Requires MAUVE_SANDBOX_DESCRIPTOR_MOUNT_FIXTURE in an isolated mount namespace.";
        }

        if (lanes.HasFlag(SandboxTestLane.Landlock) && LandlockPolicy.QueryAbiVersion() < 1)
        {
            return "Landlock is not enabled on the running kernel.";
        }

        if (lanes.HasFlag(SandboxTestLane.Bash) && !File.Exists("/bin/bash"))
        {
            return "/bin/bash is not installed.";
        }

        return null;
    }

    private static bool LaneRequested(string variable) =>
        string.Equals(Environment.GetEnvironmentVariable(variable), "1", StringComparison.Ordinal);

    private static bool ReadEffectiveUserIdIsRoot()
    {
        foreach (var line in File.ReadLines("/proc/self/status"))
        {
            if (line.StartsWith("Uid:", StringComparison.Ordinal))
            {
                var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                return fields.Length > 2 && fields[2] == "0";
            }
        }

        return false;
    }
}
