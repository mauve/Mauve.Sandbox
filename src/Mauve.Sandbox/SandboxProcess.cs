using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Mauve.Sandbox.Interop;
using Mauve.Sandbox.Protocol;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox;

/// <summary>
/// A sandboxed workload started by <see cref="SandboxLauncher"/>. Disposing a sandbox that has not been
/// resumed aborts it before exec; disposing a <see cref="SandboxLifetime.Supervised"/> sandbox kills the
/// workload; disposing a <see cref="SandboxLifetime.Detached"/> sandbox only releases handles.
/// </summary>
public sealed class SandboxProcess : IAsyncDisposable
{
    private static readonly TimeSpan LauncherReapTimeout = TimeSpan.FromSeconds(5);
    private readonly ControlChannel _channel;
    private readonly LauncherProcess _launcher;
    // SIGSYS is 31 on both supported architectures (x86_64 and arm64).
    private const int SignalSystemCall = 31;

    private readonly ILogger _logger;
    private readonly Dictionary<int, SafeFileHandle> _pipes;
    private readonly List<SandboxStageTiming> _timings = [];
    private readonly TaskCompletionSource<SandboxExitStatus> _supervisedExit =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private readonly long _startTimestamp = Stopwatch.GetTimestamp();
    private readonly bool _suspend;
    private SafeFileHandle? _processHandle;
    private SandboxExitStatus? _exitStatus;
    private Task? _pump;
    private volatile State _state = State.Launching;
    private int _disposed;
    private int _afterExitRaised;
    private int _reaped;

    private SandboxProcess(
        ControlChannel channel,
        LauncherProcess launcher,
        SandboxSpec spec,
        ILogger logger,
        Dictionary<int, SafeFileHandle> pipes,
        bool suspend,
        SandboxCgroup? cgroup)
    {
        _channel = channel;
        _launcher = launcher;
        Spec = spec;
        _logger = logger;
        _pipes = pipes;
        _suspend = suspend;
        Cgroup = cgroup;
    }

    private enum State
    {
        Launching,
        Suspended,
        Running,
        Finished,
    }

    /// <summary>The workload's PID in the caller's pid namespace.</summary>
    public int ProcessId { get; private set; }

    /// <summary>A pidfd for the workload; stays valid (and never aliases a recycled PID) until disposal.</summary>
    public SafeFileHandle ProcessHandle => _processHandle ?? throw new ObjectDisposedException(nameof(SandboxProcess));

    /// <summary>The seccomp user-notification listener, when the policy uses <see cref="SeccompAction.Notify"/>.</summary>
    public SafeFileHandle? SeccompNotificationHandle { get; private set; }

    /// <summary>Launcher stages reached, with CLOCK_MONOTONIC timestamps.</summary>
    public IReadOnlyList<SandboxStageTiming> StageTimings => _timings;

    /// <summary>The library-managed cgroup, when the spec uses <see cref="SandboxBuilder.WithManagedCgroup"/>.</summary>
    public SandboxCgroup? Cgroup { get; }

    /// <summary>The spec this sandbox was launched from.</summary>
    public SandboxSpec Spec { get; }

    /// <summary>True between <see cref="SandboxLauncher.CreateSuspendedAsync"/> and <see cref="ResumeAsync"/>.</summary>
    public bool IsSuspended => _state == State.Suspended;

    /// <summary>
    /// Transfers ownership of the caller end of a <see cref="SandboxDescriptor.Pipe"/> configured at
    /// <paramref name="target"/>. The caller must dispose the returned handle.
    /// </summary>
    public SafeFileHandle TakePipe(int target)
    {
        lock (_pipes)
        {
            if (!_pipes.Remove(target, out var handle))
            {
                throw new KeyNotFoundException($"No pipe is configured at descriptor {target}, or it was already taken.");
            }

            return handle;
        }
    }

    /// <summary>Lets a suspended sandbox exec its workload.</summary>
    public async Task ResumeAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_state != State.Suspended)
        {
            throw new InvalidOperationException("The sandbox is not suspended.");
        }

        _state = State.Launching;
        _channel.Send(MessageType.Continue, BarrierPayload(SandboxBarrier.BeforeExec));
        try
        {
            await PumpUntilExecutedAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            ReportFailure(exception, Spec, _logger);
            throw;
        }
    }

    /// <summary>Sends <paramref name="signal"/> to the workload through its pidfd.</summary>
    public void Signal(int signal)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var added = false;
        try
        {
            ProcessHandle.DangerousAddRef(ref added);
            ProcessDescriptor.SendSignal((int)ProcessHandle.DangerousGetHandle(), signal);
        }
        finally
        {
            if (added)
            {
                ProcessHandle.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Waits for the workload to terminate. Supervised sandboxes report exit status and resource usage;
    /// detached sandboxes report the status only when the caller can observe it (for example as the
    /// child subreaper), otherwise exit code and signal are null.
    /// </summary>
    public async Task<SandboxExitStatus> WaitForExitAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_state is State.Launching or State.Suspended)
        {
            throw new InvalidOperationException("The workload has not been executed.");
        }

        if (_exitStatus is not null)
        {
            return _exitStatus;
        }

        SandboxExitStatus status;
        if (Spec.Lifetime == SandboxLifetime.Supervised)
        {
            status = await _supervisedExit.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await WaitForProcessHandleAsync(cancellationToken).ConfigureAwait(false);
            _ = ProcessDescriptor.TryGetTerminationStatus((int)ProcessHandle.DangerousGetHandle(), out var code, out var signal);
            status = new SandboxExitStatus(code, signal);
        }

        if (Cgroup is not null)
        {
            var usage = Cgroup.ReadUsage();
            status = status with { CgroupUsage = usage };
            RecordUsage(usage);
        }

        _exitStatus = status;
        RecordExit(status);
        RaiseAfterExit(status);
        return status;
    }

    private void RecordUsage(SandboxCgroupUsage usage)
    {
        SandboxLog.CgroupUsage(_logger, ProcessId, usage.MemoryPeakBytes, usage.CpuUsage?.TotalMilliseconds, usage.PidsPeak, usage.OomKills);
        if (usage.MemoryPeakBytes is { } peak)
        {
            SandboxMetrics.MemoryPeak.Record(peak);
        }

        if (usage.CpuUsage is { } cpu)
        {
            SandboxMetrics.CpuTime.Record(cpu.TotalSeconds);
        }
    }

    private void RecordExit(SandboxExitStatus status)
    {
        string outcome;
        if (status.Signal == SignalSystemCall)
        {
            outcome = "seccomp";
            SandboxLog.SeccompViolation(_logger, ProcessId);
        }
        else
        {
            outcome = status.Signal is not null ? "signaled" : status.ExitCode is not null ? "exited" : "unknown";
        }

        SandboxMetrics.Exits.Add(1, new KeyValuePair<string, object?>("outcome", outcome));
    }

    /// <summary>Releases sandbox handles and, when supervised or suspended, aborts or kills the workload.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_state is State.Suspended or State.Launching)
        {
            try
            {
                _channel.Send(MessageType.Abort, []);
            }
            catch (SandboxException)
            {
            }
        }

        _channel.Dispose();
        if (_pump is not null)
        {
            try
            {
                await _pump.ConfigureAwait(false);
            }
            catch (SandboxException)
            {
            }
        }

        _ = await ReapLauncherAsync().ConfigureAwait(false);
        _launcher.Dispose();
        _processHandle?.Dispose();
        SeccompNotificationHandle?.Dispose();
        lock (_pipes)
        {
            foreach (var pipe in _pipes.Values)
            {
                pipe.Dispose();
            }

            _pipes.Clear();
        }

        await DisposeCgroupAsync(Cgroup, _logger).ConfigureAwait(false);
    }

    internal static async Task<SandboxProcess> LaunchAsync(
        SafeFileHandle executable,
        SandboxSpec spec,
        bool suspend,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        var pipes = new Dictionary<int, SafeFileHandle>();
        var childEnds = new Dictionary<int, SafeHandle>();
        ControlChannel? channel = null;
        LauncherProcess? launcher = null;
        SandboxProcess? sandbox = null;
        SandboxCgroup? cgroup = null;
        try
        {
            if (spec.ManagedCgroup is not null)
            {
                cgroup = SandboxCgroup.Create(spec.ManagedCgroup);
            }

            foreach (var (target, descriptor) in spec.Descriptors)
            {
                if (descriptor.Source == SandboxDescriptor.DescriptorSource.Pipe)
                {
                    var (read, write) = CreatePipe();
                    var toSandbox = descriptor.Direction == SandboxPipeDirection.ToSandbox;
                    pipes[target] = toSandbox ? write : read;
                    childEnds[target] = toSandbox ? read : write;
                }

                if (descriptor.AllowUnsafe)
                {
                    SandboxLog.UnsafeDescriptor(logger, target);
                }
            }

            var barriers = new List<SandboxBarrier>();
            if (spec.Hooks.AfterNamespaces is not null)
            {
                barriers.Add(SandboxBarrier.AfterNamespaces);
            }

            if (suspend || spec.Hooks.BeforeExec is not null)
            {
                barriers.Add(SandboxBarrier.BeforeExec);
            }

            var passed = new List<SafeHandle>();
            var payload = SpecWriter.Write(spec, [.. barriers], childEnds, passed, cgroup?.Handle);
            channel = ControlChannel.Create(out var controlChild);
            using (controlChild)
            {
                launcher = LauncherProcess.Spawn(executable, controlChild, null, []);
            }

            sandbox = new SandboxProcess(channel, launcher, spec, logger, pipes, suspend, cgroup);
            channel.StartReading();
            channel.Send(MessageType.Spec, payload, passed);
            foreach (var end in childEnds.Values)
            {
                end.Dispose();
            }

            childEnds.Clear();
            await sandbox.PumpUntilExecutedAsync(cancellationToken).ConfigureAwait(false);
            return sandbox;
        }
        catch (Exception exception)
        {
            foreach (var end in childEnds.Values)
            {
                end.Dispose();
            }

            ReportFailure(exception, spec, logger);
            await CleanupFailedLaunchAsync(sandbox, channel, launcher, pipes).ConfigureAwait(false);
            if (sandbox is null)
            {
                await DisposeCgroupAsync(cgroup, logger).ConfigureAwait(false);
            }

            throw;
        }
    }

    internal static (SafeFileHandle Read, SafeFileHandle Write) CreatePipe()
    {
        unsafe
        {
            var descriptors = stackalloc int[2];
            if (LibC.Pipe2(descriptors, LibC.OCloexec) != 0)
            {
                throw ProcessDescriptor.LastError("pipe2");
            }

            return (new SafeFileHandle(descriptors[0], ownsHandle: true), new SafeFileHandle(descriptors[1], ownsHandle: true));
        }
    }

    internal static SandboxExitStatus DecodeWaitStatus(int status, ulong userMicroseconds, ulong systemMicroseconds, ulong maximumResidentKibibytes)
    {
        var low = status & 0x7f;
        int? exitCode = low == 0 ? (status >> 8) & 0xff : null;
        int? signal = low is not 0 and not 0x7f ? low : null;
        return new SandboxExitStatus(
            exitCode,
            signal,
            TimeSpan.FromMicroseconds(userMicroseconds),
            TimeSpan.FromMicroseconds(systemMicroseconds),
            checked((long)maximumResidentKibibytes));
    }

    internal static SandboxException DecodeFailure(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 16)
        {
            return Violation("malformed FAILURE message");
        }

        var stage = (SandboxStage)BinaryPrimitives.ReadUInt32LittleEndian(payload);
        var errorNumber = BinaryPrimitives.ReadInt32LittleEndian(payload[4..]);
        var category = (SandboxFailureCategory)BinaryPrimitives.ReadUInt32LittleEndian(payload[8..]);
        var detailLength = BinaryPrimitives.ReadUInt32LittleEndian(payload[12..]);
        if (detailLength > LauncherProtocol.MaximumDetailBytes || detailLength != payload.Length - 16)
        {
            return Violation("malformed FAILURE detail");
        }

        if (!Enum.IsDefined(category))
        {
            category = SandboxFailureCategory.Launcher;
        }

        var detail = Encoding.UTF8.GetString(payload.Slice(16, (int)detailLength));
        return new SandboxException(SandboxException.CodeFor(category), category, stage, errorNumber, detail);
    }

    private static async Task CleanupFailedLaunchAsync(
        SandboxProcess? sandbox,
        ControlChannel? channel,
        LauncherProcess? launcher,
        Dictionary<int, SafeFileHandle> pipes)
    {
        if (sandbox is not null)
        {
            await sandbox.DisposeAsync().ConfigureAwait(false);
            return;
        }

        channel?.Dispose();
        if (launcher is not null)
        {
            _ = await launcher.ReapAsync(LauncherReapTimeout).ConfigureAwait(false);
            launcher.Dispose();
        }

        foreach (var pipe in pipes.Values)
        {
            pipe.Dispose();
        }
    }

    private static async Task DisposeCgroupAsync(SandboxCgroup? cgroup, ILogger logger)
    {
        if (cgroup is null)
        {
            return;
        }

        try
        {
            await cgroup.DisposeAsync().ConfigureAwait(false);
        }
        catch (SandboxException exception)
        {
            SandboxLog.CgroupCleanupFailed(logger, cgroup.Path, exception.Detail, exception.ErrorNumber);
        }
    }

    private static void ReportFailure(Exception exception, SandboxSpec spec, ILogger logger)
    {
        var failure = exception as SandboxException;
        if (failure is not null)
        {
            SandboxLog.LaunchFailed(logger, failure.Stage, failure.Detail, failure.ErrorNumber, failure.Code);
            spec.Hooks.OnFailure?.Invoke(failure);
        }

        SandboxMetrics.Launches.Add(1, new KeyValuePair<string, object?>("outcome", failure?.Code ?? "error"));
    }

    private static SandboxException Violation(string detail) =>
        new(SandboxErrorCodes.ProtocolViolation, SandboxFailureCategory.Protocol, SandboxStage.Protocol, 0, detail);

    private static byte[] BarrierPayload(SandboxBarrier barrier)
    {
        var payload = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(payload, (uint)barrier);
        return payload;
    }

    private static void RequireLength(LauncherEvent item, int length)
    {
        if (item.Payload.Length != length)
        {
            throw Violation($"malformed {item.Type} message");
        }
    }

    private async Task PumpUntilExecutedAsync(CancellationToken cancellationToken)
    {
        while (_state == State.Launching)
        {
            LauncherEvent item;
            try
            {
                if (!await _channel.Events.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    var status = await ReapLauncherAsync().ConfigureAwait(false);
                    throw Violation(
                        $"the launcher closed the control channel before the workload executed (exit code {status?.ExitCode?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unknown"})");
                }

                if (!_channel.Events.TryRead(out item))
                {
                    continue;
                }
            }
            catch (System.Threading.Channels.ChannelClosedException closed) when (closed.InnerException is SandboxException inner)
            {
                throw inner;
            }

            await HandleAsync(item, cancellationToken).ConfigureAwait(false);
        }

        if (_state == State.Running)
        {
            var elapsed = Stopwatch.GetElapsedTime(_startTimestamp).TotalMilliseconds;
            SandboxMetrics.StartDuration.Record(elapsed);
            SandboxMetrics.Launches.Add(1, new KeyValuePair<string, object?>("outcome", "started"));
            SandboxLog.Started(_logger, Spec.Executable, ProcessId, elapsed);
            _pump = Task.Run(PumpAfterExecAsync, CancellationToken.None);
            Spec.Hooks.AfterExec?.Invoke(this);
        }
    }

    private async Task HandleAsync(LauncherEvent item, CancellationToken cancellationToken)
    {
        switch (item.Type)
        {
            case MessageType.Stage:
                RequireLength(item, 16);
                _timings.Add(new SandboxStageTiming(
                    (SandboxStage)BinaryPrimitives.ReadUInt32LittleEndian(item.Payload),
                    checked((long)BinaryPrimitives.ReadUInt64LittleEndian(item.Payload.AsSpan(8)))));
                break;
            case MessageType.Ready:
                RequireLength(item, 8);
                ProcessId = BinaryPrimitives.ReadInt32LittleEndian(item.Payload);
                _processHandle?.Dispose();
                _processHandle = item.Descriptor;
                break;
            case MessageType.SeccompNotifyDescriptor:
                SeccompNotificationHandle?.Dispose();
                SeccompNotificationHandle = item.Descriptor;
                break;
            case MessageType.Barrier:
                RequireLength(item, 8);
                await HandleBarrierAsync(
                    (SandboxBarrier)BinaryPrimitives.ReadUInt32LittleEndian(item.Payload),
                    BinaryPrimitives.ReadInt32LittleEndian(item.Payload.AsSpan(4)),
                    cancellationToken).ConfigureAwait(false);
                break;
            case MessageType.Executed:
                if (_processHandle is null)
                {
                    throw Violation("the launcher reported exec before READY");
                }

                _state = State.Running;
                break;
            case MessageType.Failure:
                throw DecodeFailure(item.Payload);
            case MessageType.Exited:
                RequireLength(item, 32);
                var status = DecodeWaitStatus(
                    BinaryPrimitives.ReadInt32LittleEndian(item.Payload),
                    BinaryPrimitives.ReadUInt64LittleEndian(item.Payload.AsSpan(8)),
                    BinaryPrimitives.ReadUInt64LittleEndian(item.Payload.AsSpan(16)),
                    BinaryPrimitives.ReadUInt64LittleEndian(item.Payload.AsSpan(24)));
                SandboxLog.Exited(_logger, ProcessId, status.ExitCode, status.Signal);
                _state = State.Finished;
                _ = _supervisedExit.TrySetResult(status);
                break;
            case MessageType.OperationsDone:
            case MessageType.Spec:
            case MessageType.Continue:
            case MessageType.Abort:
            default:
                item.Descriptor?.Dispose();
                throw Violation($"unexpected launcher message {(ushort)item.Type}");
        }
    }

    private async Task HandleBarrierAsync(SandboxBarrier barrier, int processId, CancellationToken cancellationToken)
    {
        var hook = barrier switch
        {
            SandboxBarrier.AfterNamespaces => Spec.Hooks.AfterNamespaces,
            SandboxBarrier.BeforeExec => Spec.Hooks.BeforeExec,
            SandboxBarrier.None or _ => throw Violation("unknown barrier"),
        };
        var context = new SandboxBarrierContext(barrier, barrier == SandboxBarrier.BeforeExec ? ProcessId : processId);
        if (hook is not null)
        {
            try
            {
                await hook(context, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                _channel.Send(MessageType.Abort, []);
                throw new SandboxException(
                    SandboxErrorCodes.HookFailed,
                    SandboxFailureCategory.Hook,
                    SandboxStage.Barrier,
                    0,
                    $"the {barrier} hook failed",
                    exception);
            }
        }

        if (barrier == SandboxBarrier.BeforeExec && _suspend && _state == State.Launching)
        {
            _state = State.Suspended;
            return;
        }

        _channel.Send(MessageType.Continue, BarrierPayload(barrier));
    }

    private async Task PumpAfterExecAsync()
    {
        try
        {
            await foreach (var item in _channel.Events.ReadAllAsync().ConfigureAwait(false))
            {
                await HandleAsync(item, CancellationToken.None).ConfigureAwait(false);
            }

            if (Spec.Lifetime == SandboxLifetime.Supervised)
            {
                _ = _supervisedExit.TrySetException(Violation("the launcher closed the control channel without reporting the exit"));
            }
        }
        catch (Exception exception) when (exception is SandboxException or System.Threading.Channels.ChannelClosedException)
        {
            var failure = exception as SandboxException ?? (exception.InnerException as SandboxException) ?? Violation("control channel failed");
            _ = _supervisedExit.TrySetException(failure);
        }
        finally
        {
            _state = State.Finished;
            _ = await ReapLauncherAsync().ConfigureAwait(false);
        }
    }

    private async Task<SandboxExitStatus?> ReapLauncherAsync()
    {
        if (Interlocked.Exchange(ref _reaped, 1) != 0)
        {
            return null;
        }

        var status = await _launcher.ReapAsync(LauncherReapTimeout).ConfigureAwait(false);
        if (status is null && _launcher.ProcessHandle is null)
        {
            SandboxLog.ReapFailed(_logger, "no pidfd for the launcher process");
        }

        return status;
    }

    private async Task WaitForProcessHandleAsync(CancellationToken cancellationToken)
    {
        var delay = 1;
        while (!ProcessDescriptor.HasExited((int)ProcessHandle.DangerousGetHandle()))
        {
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            delay = Math.Min(delay * 2, 100);
        }
    }

    private void RaiseAfterExit(SandboxExitStatus status)
    {
        if (Interlocked.Exchange(ref _afterExitRaised, 1) == 0)
        {
            Spec.Hooks.AfterExit?.Invoke(status);
        }
    }
}
