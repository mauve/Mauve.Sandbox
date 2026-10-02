using System.Globalization;
using Mauve.Sandbox.Interop;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox;

/// <summary>
/// cgroup v2 limits written to a managed cgroup. Each configured limit is written and read back;
/// a limit whose controller is unavailable fails closed with <see cref="SandboxErrorCodes.CgroupFailed"/>.
/// </summary>
public sealed record SandboxCgroupLimits
{
    /// <summary><c>memory.max</c> in bytes (rounded down to the page size by the kernel).</summary>
    public long? MemoryMaxBytes { get; init; }

    /// <summary><c>memory.swap.max</c> in bytes; zero disables swap for the sandbox.</summary>
    public long? MemorySwapMaxBytes { get; init; }

    /// <summary><c>cpu.weight</c> (1..10000; the kernel default is 100).</summary>
    public int? CpuWeight { get; init; }

    /// <summary><c>cpu.max</c> quota per <see cref="CpuPeriod"/>; for example 50 ms per 100 ms is half a CPU.</summary>
    public TimeSpan? CpuQuota { get; init; }

    /// <summary><c>cpu.max</c> period (1 ms..1 s); defaults to 100 ms when only a quota is set.</summary>
    public TimeSpan? CpuPeriod { get; init; }

    /// <summary><c>pids.max</c>: the maximum number of tasks in the sandbox.</summary>
    public int? PidsMax { get; init; }
}

/// <summary>Resource usage read from a cgroup's accounting files. Fields are null when the kernel lacks the file.</summary>
/// <param name="MemoryPeakBytes"><c>memory.peak</c>.</param>
/// <param name="CpuUsage"><c>cpu.stat usage_usec</c>.</param>
/// <param name="CpuUser"><c>cpu.stat user_usec</c>.</param>
/// <param name="CpuSystem"><c>cpu.stat system_usec</c>.</param>
/// <param name="PidsPeak"><c>pids.peak</c>.</param>
/// <param name="OomKills"><c>memory.events oom_kill</c>.</param>
public sealed record SandboxCgroupUsage(
    long? MemoryPeakBytes,
    TimeSpan? CpuUsage,
    TimeSpan? CpuUser,
    TimeSpan? CpuSystem,
    long? PidsPeak,
    long? OomKills)
{
    /// <summary>Reads usage from a cgroup v2 directory. Missing accounting files yield null fields.</summary>
    public static SandboxCgroupUsage Read(string cgroupDirectory)
    {
        if (!SandboxPaths.IsAbsoluteNormalized(cgroupDirectory))
        {
            throw new ArgumentException("The cgroup directory must be an absolute normalized path.", nameof(cgroupDirectory));
        }

        var memoryPeak = ReadSingle(cgroupDirectory, "memory.peak");
        var pidsPeak = ReadSingle(cgroupDirectory, "pids.peak");
        var cpu = ReadKeyed(cgroupDirectory, "cpu.stat");
        var memoryEvents = ReadKeyed(cgroupDirectory, "memory.events");
        return new SandboxCgroupUsage(
            memoryPeak,
            Microseconds(cpu, "usage_usec"),
            Microseconds(cpu, "user_usec"),
            Microseconds(cpu, "system_usec"),
            pidsPeak,
            memoryEvents is not null && memoryEvents.TryGetValue("oom_kill", out var kills) ? kills : null);
    }

    internal static Dictionary<string, long>? ParseKeyed(string content)
    {
        var values = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var line in content.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = line.IndexOf(' ', StringComparison.Ordinal);
            if (separator > 0 && long.TryParse(line.AsSpan(separator + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var value))
            {
                values[line[..separator]] = value;
            }
        }

        return values;
    }

    private static TimeSpan? Microseconds(Dictionary<string, long>? values, string key) =>
        values is not null && values.TryGetValue(key, out var microseconds) ? TimeSpan.FromMicroseconds(microseconds) : null;

    private static long? ReadSingle(string directory, string name)
    {
        var content = SandboxCgroup.TryReadControl(Path.Combine(directory, name));
        return content is not null && long.TryParse(content.AsSpan().Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var value)
            ? value
            : null;
    }

    private static Dictionary<string, long>? ReadKeyed(string directory, string name)
    {
        var content = SandboxCgroup.TryReadControl(Path.Combine(directory, name));
        return content is null ? null : ParseKeyed(content);
    }
}

/// <summary>Configuration for a cgroup the library creates per launch (see <see cref="SandboxBuilder.WithManagedCgroup"/>).</summary>
public sealed class SandboxCgroupOptions
{
    /// <summary>
    /// The existing cgroup v2 parent directory. It must be delegated to the caller (writable) and must not
    /// contain processes if controllers have to be enabled in its <c>cgroup.subtree_control</c>.
    /// </summary>
    public required string ParentDirectory { get; init; }

    /// <summary>Name prefix; each launch creates <c>&lt;prefix&gt;-&lt;pid&gt;-&lt;sequence&gt;</c> exclusively.</summary>
    public string NamePrefix { get; init; } = "sandbox";

    /// <summary>The limits written and verified in each managed cgroup.</summary>
    public SandboxCgroupLimits Limits { get; init; } = new();

    /// <summary>Enables missing controllers in the parent's <c>cgroup.subtree_control</c>; otherwise they must already be enabled.</summary>
    public bool EnableControllers { get; init; } = true;

    /// <summary>A cgroup device allowlist (eBPF, root only). Null leaves device access to the mount policy.</summary>
    public SandboxDevicePolicy? Devices { get; init; }

    /// <summary>A cgroup network egress policy (eBPF, root only). Null leaves egress to the network namespace.</summary>
    public SandboxEgressPolicy? Egress { get; init; }

    /// <summary>How long disposal waits for <c>cgroup.kill</c> to empty the cgroup before removing it.</summary>
    public TimeSpan DrainTimeout { get; init; } = TimeSpan.FromSeconds(5);

    internal void Validate()
    {
        if (!SandboxPaths.IsAbsoluteNormalized(ParentDirectory))
        {
            throw new ArgumentException("The cgroup parent must be an absolute normalized path.", nameof(ParentDirectory));
        }

        SandboxCgroup.ValidateName(NamePrefix);
        SandboxCgroup.ValidateLimits(Limits);
        if (DrainTimeout <= TimeSpan.Zero || DrainTimeout > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(DrainTimeout));
        }
    }
}

/// <summary>
/// A cgroup v2 directory created and owned by the library: exclusive creation, verified limits, optional
/// eBPF device and egress programs, usage accounting, and teardown through <c>cgroup.kill</c>, drain, and
/// removal. Rootless callers need a delegated parent; anything unattainable fails closed.
/// </summary>
public sealed class SandboxCgroup : IAsyncDisposable
{
    private const string FileSystemMagicPath = "cgroup.controllers";
    private static long LaunchSequence;
    private readonly TimeSpan _drainTimeout;
    private int _disposed;

    private SandboxCgroup(string path, SafeFileHandle handle, TimeSpan drainTimeout)
    {
        Path = path;
        Handle = handle;
        _drainTimeout = drainTimeout;
    }

    /// <summary>The cgroup directory.</summary>
    public string Path { get; }

    /// <summary>An O_DIRECTORY handle to the cgroup, valid until disposal.</summary>
    public SafeFileHandle Handle { get; }

    /// <summary>Creates a uniquely named cgroup under <see cref="SandboxCgroupOptions.ParentDirectory"/>.</summary>
    public static SandboxCgroup Create(SandboxCgroupOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        var name = string.Create(
            CultureInfo.InvariantCulture,
            $"{options.NamePrefix}-{Environment.ProcessId}-{Interlocked.Increment(ref LaunchSequence)}");
        return Create(options, name);
    }

    /// <summary>Removes processes and the directory. Usage remains readable until this completes.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            await KillAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (SandboxException)
        {
        }

        Handle.Dispose();
        var deadline = DateTime.UtcNow + _drainTimeout;
        while (LibC.RemoveDirectory(Path) != 0)
        {
            var error = System.Runtime.InteropServices.Marshal.GetLastPInvokeError();
            if (error == LibC.Enoent)
            {
                return;
            }

            if (error != LibC.Ebusy || DateTime.UtcNow >= deadline)
            {
                throw Failure(SandboxErrorCodes.CgroupCleanupFailed, error, $"remove cgroup {Path}");
            }

            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    /// <summary>Reads the cgroup's resource usage.</summary>
    public SandboxCgroupUsage ReadUsage() => SandboxCgroupUsage.Read(Path);

    /// <summary>True while at least one process is a member (<c>cgroup.events populated</c>).</summary>
    public bool IsPopulated()
    {
        var events = TryReadControl(System.IO.Path.Combine(Path, "cgroup.events"));
        return events is not null && SandboxCgroupUsage.ParseKeyed(events) is { } values &&
            values.TryGetValue("populated", out var populated) && populated != 0;
    }

    /// <summary>Kills every member through <c>cgroup.kill</c> and waits until the cgroup is empty.</summary>
    public async Task KillAsync(CancellationToken cancellationToken)
    {
        if (!IsPopulated())
        {
            return;
        }

        WriteControl(System.IO.Path.Combine(Path, "cgroup.kill"), "1");
        var deadline = DateTime.UtcNow + _drainTimeout;
        var delay = 1;
        while (IsPopulated())
        {
            if (DateTime.UtcNow >= deadline)
            {
                throw Failure(SandboxErrorCodes.CgroupCleanupFailed, 0, $"cgroup {Path} did not drain");
            }

            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            delay = Math.Min(delay * 2, 50);
        }
    }

    internal static SandboxCgroup Create(SandboxCgroupOptions options, string name)
    {
        ValidateName(name);
        var parent = options.ParentDirectory;
        if (!File.Exists(System.IO.Path.Combine(parent, FileSystemMagicPath)))
        {
            throw Unsupported($"{parent} is not a cgroup v2 directory");
        }

        var required = RequiredControllers(options.Limits);
        EnsureControllers(parent, required, options.EnableControllers);
        var path = System.IO.Path.Combine(parent, name);
        if (LibC.MakeDirectory(path, 0x1ed) != 0)
        {
            var error = System.Runtime.InteropServices.Marshal.GetLastPInvokeError();
            throw error is LibC.Eacces or LibC.Eperm
                ? Unsupported($"the cgroup parent {parent} is not delegated to this user", error)
                : Failure(SandboxErrorCodes.CgroupFailed, error, $"create cgroup {path}");
        }

        SafeFileHandle? handle = null;
        try
        {
            ApplyLimits(path, options.Limits);
            if (!File.Exists(System.IO.Path.Combine(path, "cgroup.kill")))
            {
                throw Unsupported("cgroup.kill is unavailable; the cgroup could not be contained");
            }

            handle = SandboxHandles.OpenDirectory(path);
            if (options.Devices is not null)
            {
                Bpf.CgroupPrograms.AttachDevicePolicy(handle, options.Devices);
            }

            if (options.Egress is not null)
            {
                Bpf.CgroupPrograms.AttachEgressPolicy(handle, options.Egress);
            }

            return new SandboxCgroup(path, handle, options.DrainTimeout);
        }
        catch
        {
            handle?.Dispose();
            _ = LibC.RemoveDirectory(path);
            throw;
        }
    }

    internal static void ValidateName(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        if (name.Length > 96 || name[0] == '.' ||
            !name.All(static character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.'))
        {
            throw new ArgumentException("A cgroup name uses 1-96 characters from [A-Za-z0-9._-] and does not start with '.'.", nameof(name));
        }
    }

    internal static void ValidateLimits(SandboxCgroupLimits limits)
    {
        ArgumentNullException.ThrowIfNull(limits);
        if (limits.MemoryMaxBytes is <= 0 || limits.MemorySwapMaxBytes is < 0 || limits.PidsMax is <= 0 ||
            limits.CpuWeight is < 1 or > 10000)
        {
            throw new ArgumentOutOfRangeException(nameof(limits), "cgroup limits must be positive (cpu.weight 1..10000).");
        }

        if (limits.CpuPeriod is not null && limits.CpuQuota is null)
        {
            throw new ArgumentException("cpu.max needs a quota when a period is set.", nameof(limits));
        }

        var period = limits.CpuPeriod ?? TimeSpan.FromMilliseconds(100);
        if (limits.CpuQuota is { } quota &&
            (period < TimeSpan.FromMilliseconds(1) || period > TimeSpan.FromSeconds(1) || quota < TimeSpan.FromMilliseconds(1)))
        {
            throw new ArgumentOutOfRangeException(nameof(limits), "cpu.max period is 1 ms..1 s and the quota at least 1 ms.");
        }
    }

    internal static IReadOnlyList<string> RequiredControllers(SandboxCgroupLimits limits)
    {
        var controllers = new List<string>(3);
        if (limits.MemoryMaxBytes is not null || limits.MemorySwapMaxBytes is not null)
        {
            controllers.Add("memory");
        }

        if (limits.CpuWeight is not null || limits.CpuQuota is not null)
        {
            controllers.Add("cpu");
        }

        if (limits.PidsMax is not null)
        {
            controllers.Add("pids");
        }

        return controllers;
    }

    internal static IEnumerable<(string File, string Value, string Expected)> LimitWrites(SandboxCgroupLimits limits, long pageSize)
    {
        if (limits.MemoryMaxBytes is { } memory)
        {
            yield return ("memory.max", Invariant(memory), Invariant(memory - (memory % pageSize)));
        }

        if (limits.MemorySwapMaxBytes is { } swap)
        {
            yield return ("memory.swap.max", Invariant(swap), Invariant(swap - (swap % pageSize)));
        }

        if (limits.CpuWeight is { } weight)
        {
            var text = Invariant(weight);
            yield return ("cpu.weight", text, text);
        }

        if (limits.CpuQuota is { } quota)
        {
            var period = (long)(limits.CpuPeriod ?? TimeSpan.FromMilliseconds(100)).TotalMicroseconds;
            var text = $"{Invariant((long)quota.TotalMicroseconds)} {Invariant(period)}";
            yield return ("cpu.max", text, text);
        }

        if (limits.PidsMax is { } pids)
        {
            var text = Invariant(pids);
            yield return ("pids.max", text, text);
        }
    }

    internal static string? TryReadControl(string path)
    {
        try
        {
            return File.ReadAllText(path);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static void ApplyLimits(string path, SandboxCgroupLimits limits)
    {
        foreach (var (file, value, expected) in LimitWrites(limits, Environment.SystemPageSize))
        {
            var control = System.IO.Path.Combine(path, file);
            if (!File.Exists(control))
            {
                throw Unsupported($"cgroup control {file} is unavailable");
            }

            WriteControl(control, value);
            var readback = TryReadControl(control)?.Trim();
            if (!string.Equals(readback, expected, StringComparison.Ordinal))
            {
                throw Failure(SandboxErrorCodes.CgroupFailed, 0, $"cgroup control {file} read back '{readback}', expected '{expected}'");
            }
        }
    }

    private static void EnsureControllers(string parent, IReadOnlyList<string> required, bool enable)
    {
        if (required.Count == 0)
        {
            return;
        }

        var available = SplitList(TryReadControl(System.IO.Path.Combine(parent, "cgroup.controllers")));
        var missing = required.Where(controller => !available.Contains(controller)).ToArray();
        if (missing.Length != 0)
        {
            throw Unsupported($"cgroup controllers {string.Join(' ', missing)} are not available in {parent}");
        }

        var subtree = System.IO.Path.Combine(parent, "cgroup.subtree_control");
        var disabled = required.Where(controller => !SplitList(TryReadControl(subtree)).Contains(controller)).ToArray();
        if (disabled.Length == 0)
        {
            return;
        }

        if (!enable)
        {
            throw Unsupported($"cgroup controllers {string.Join(' ', disabled)} are not enabled in {subtree}");
        }

        WriteControl(subtree, string.Join(' ', disabled.Select(static controller => "+" + controller)));
        var enabled = SplitList(TryReadControl(subtree));
        if (disabled.Any(controller => !enabled.Contains(controller)))
        {
            throw Failure(SandboxErrorCodes.CgroupFailed, 0, $"cgroup controllers could not be enabled in {subtree}");
        }
    }

    private static HashSet<string> SplitList(string? content) =>
        (content ?? string.Empty).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);

    private static void WriteControl(string path, string value)
    {
        try
        {
            File.WriteAllText(path, value);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SandboxException(
                SandboxErrorCodes.CgroupFailed,
                SandboxFailureCategory.Cgroup,
                SandboxStage.Cgroup,
                0,
                $"write {path}: {exception.Message}",
                exception);
        }
    }

    private static string Invariant(long value) => value.ToString(CultureInfo.InvariantCulture);

    private static SandboxException Unsupported(string detail, int error = 0) =>
        new(SandboxErrorCodes.Unsupported, SandboxFailureCategory.Unsupported, SandboxStage.Cgroup, error, detail);

    private static SandboxException Failure(string code, int error, string detail) =>
        new(code, SandboxFailureCategory.Cgroup, SandboxStage.Cgroup, error, detail);
}
