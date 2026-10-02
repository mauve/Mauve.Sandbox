using System.Diagnostics.Metrics;
using Microsoft.Extensions.Logging;

namespace Mauve.Sandbox;

internal static partial class SandboxLog
{
    [LoggerMessage(EventId = 2001, Level = LogLevel.Error, Message = "[MS-SANDBOX-0001] Sandbox launch failed at stage {Stage}: {Detail} (errno {ErrorNumber}, code {Code}).")]
    public static partial void LaunchFailed(ILogger logger, SandboxStage stage, string detail, int errorNumber, string code);

    [LoggerMessage(EventId = 2007, Level = LogLevel.Information, Message = "[MS-SANDBOX-0007] Sandboxed workload {Executable} executed as pid {ProcessId} in {ElapsedMilliseconds} ms.")]
    public static partial void Started(ILogger logger, string executable, int processId, double elapsedMilliseconds);

    [LoggerMessage(EventId = 2008, Level = LogLevel.Information, Message = "[MS-SANDBOX-0008] Sandboxed workload pid {ProcessId} exited (code {ExitCode}, signal {Signal}).")]
    public static partial void Exited(ILogger logger, int processId, int? exitCode, int? signal);

    [LoggerMessage(EventId = 2009, Level = LogLevel.Warning, Message = "[MS-SANDBOX-0009] Descriptor {Target} is exposed to the sandbox with the descriptor safety policy disabled.")]
    public static partial void UnsafeDescriptor(ILogger logger, int target);

    [LoggerMessage(EventId = 2011, Level = LogLevel.Warning, Message = "[MS-SANDBOX-0011] The sandbox launcher process could not be reaped: {Reason}.")]
    public static partial void ReapFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 2012, Level = LogLevel.Warning, Message = "[MS-SANDBOX-0012] Sandboxed workload pid {ProcessId} was terminated by SIGSYS, which indicates a seccomp kill action.")]
    public static partial void SeccompViolation(ILogger logger, int processId);

    [LoggerMessage(EventId = 2014, Level = LogLevel.Warning, Message = "[MS-SANDBOX-0014] Managed cgroup {Path} could not be drained or removed: {Detail} (errno {ErrorNumber}).")]
    public static partial void CgroupCleanupFailed(ILogger logger, string path, string detail, int errorNumber);

    [LoggerMessage(EventId = 2016, Level = LogLevel.Information, Message = "[MS-SANDBOX-0016] Sandboxed workload pid {ProcessId} cgroup usage: memory peak {MemoryPeakBytes} bytes, CPU {CpuMilliseconds} ms, pids peak {PidsPeak}, OOM kills {OomKills}.")]
    public static partial void CgroupUsage(ILogger logger, int processId, long? memoryPeakBytes, double? cpuMilliseconds, long? pidsPeak, long? oomKills);
}

/// <summary>Mauve.Sandbox instrumentation (<c>Mauve.Sandbox</c> meter).</summary>
internal static class SandboxMetrics
{
    public const string MeterName = "Mauve.Sandbox";

    private static readonly Meter Meter = new(MeterName);

    public static Counter<long> Launches { get; } = Meter.CreateCounter<long>(
        "mauve.sandbox.launches",
        unit: "{launch}",
        description: "Sandbox launches by outcome.");

    public static Histogram<double> StartDuration { get; } = Meter.CreateHistogram<double>(
        "mauve.sandbox.start.duration",
        unit: "ms",
        description: "Time from launcher spawn to workload exec.");

    public static Counter<long> Exits { get; } = Meter.CreateCounter<long>(
        "mauve.sandbox.exits",
        unit: "{exit}",
        description: "Observed workload terminations by outcome (exited, signaled, seccomp, unknown).");

    public static Histogram<long> MemoryPeak { get; } = Meter.CreateHistogram<long>(
        "mauve.sandbox.cgroup.memory.peak",
        unit: "By",
        description: "Peak memory of a library-managed sandbox cgroup at workload exit.");

    public static Histogram<double> CpuTime { get; } = Meter.CreateHistogram<double>(
        "mauve.sandbox.cgroup.cpu.time",
        unit: "s",
        description: "CPU time consumed in a library-managed sandbox cgroup at workload exit.");
}
