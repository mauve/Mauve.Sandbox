using System.Runtime.InteropServices;
using Mauve.Sandbox.Interop;
using Mauve.Sandbox.Protocol;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox;

public static partial class SandboxOutputCapture
{
    /// <summary>
    /// Drains two Linux pipe read handles, retaining at most <paramref name="maximumBytes"/>
    /// combined. On successful argument validation this method takes ownership of both handles,
    /// sets them nonblocking, and closes them on completion or failure. Callers must not use or
    /// close the transferred handles, or read their pipes through other handles, until capture
    /// completes. Cancellation is checked at least once per poll interval.
    /// </summary>
    public static Task<SandboxCapturedOutput> CapturePipesAsync(
        SafeFileHandle standardOutput,
        SafeFileHandle standardError,
        int maximumBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(standardOutput);
        ArgumentNullException.ThrowIfNull(standardError);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumBytes);
        if (standardOutput.IsInvalid || standardOutput.IsClosed || standardError.IsInvalid ||
            standardError.IsClosed || standardOutput.DangerousGetHandle() == standardError.DangerousGetHandle())
        {
            throw new ArgumentException("Capture requires two distinct open pipe read handles.");
        }

        return Task.Factory.StartNew(
            () => CapturePipes(standardOutput, standardError, maximumBytes, cancellationToken),
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);
    }

    /// <summary>
    /// Streams selected Linux pipe read handles to a sink with bounded buffering.
    /// The sink supplies backpressure and must honor cancellation.
    /// </summary>
    /// <remarks>
    /// Keys are child descriptor numbers and values are the corresponding
    /// <see cref="SandboxProcess.TakePipe(int)"/> read handles. Select only pipes
    /// configured with <see cref="SandboxPipeDirection.FromSandbox"/>. Select
    /// one to 64 distinct handles with descriptor numbers from 0 to 1023.
    /// Failed argument validation leaves ownership with the caller. After
    /// argument validation this method owns all handles and closes them on
    /// completion, failure or cancellation. Output order is preserved within
    /// each descriptor; no order is promised between descriptors. Callers must
    /// not use or close the transferred handles, or read their pipes through
    /// other handles, until streaming completes.
    /// </remarks>
    public static Task StreamPipesAsync(
        IReadOnlyDictionary<int, SafeFileHandle> pipes,
        ISandboxOutputSink sink,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pipes);
        ArgumentNullException.ThrowIfNull(sink);
        var selected = new List<KeyValuePair<int, SafeFileHandle>>();
        var targets = new HashSet<int>();
        var handles = new HashSet<IntPtr>();
        foreach (var (target, handle) in pipes)
        {
            if (selected.Count == LauncherProtocol.MaximumDescriptors ||
                target < 0 || target > LauncherProtocol.MaximumDescriptorTarget ||
                handle is null || handle.IsInvalid || handle.IsClosed ||
                !targets.Add(target) || !handles.Add(handle.DangerousGetHandle()))
            {
                throw new ArgumentException("Streaming requires distinct open pipe handles and valid child descriptors.", nameof(pipes));
            }
            selected.Add(new KeyValuePair<int, SafeFileHandle>(target, handle));
        }

        if (selected.Count == 0)
        {
            throw new ArgumentException("At least one pipe must be selected.", nameof(pipes));
        }
        var targetsByIndex = selected.Select(item => item.Key).ToArray();
        var handlesByIndex = selected.Select(item => item.Value).ToArray();
        try
        {
            return Task.Factory.StartNew(
                () => DrainPipes(handlesByIndex,
                    (index, buffer, count) => sink.WriteAsync(
                        targetsByIndex[index], buffer.AsMemory(0, count), cancellationToken).AsTask().GetAwaiter().GetResult(),
                    index => sink.CompleteAsync(targetsByIndex[index], cancellationToken).AsTask().GetAwaiter().GetResult(),
                    cancellationToken),
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);
        }
        catch
        {
            foreach (var handle in handlesByIndex)
            {
                handle.Dispose();
            }
            throw;
        }
    }

    private static SandboxCapturedOutput CapturePipes(
        SafeFileHandle standardOutput,
        SafeFileHandle standardError,
        int maximumBytes,
        CancellationToken cancellationToken)
    {
        using (standardOutput)
        using (standardError)
        {
            using var output = new MemoryStream();
            using var error = new MemoryStream();
            var state = new CaptureState(maximumBytes);
            DrainPipes([standardOutput, standardError],
                (index, buffer, count) => state.Write(
                    index == 0 ? output : error, buffer.AsSpan(0, count)),
                static _ => { }, cancellationToken);
            return new SandboxCapturedOutput(output.ToArray(), error.ToArray(), state.Truncated);
        }
    }

    private static unsafe void DrainPipes(
        SafeFileHandle[] handles,
        Action<int, byte[], int> onChunk,
        Action<int> onCompleted,
        CancellationToken cancellationToken)
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            var descriptors = stackalloc LibC.PollDescriptor[handles.Length];
            for (var index = 0; index < handles.Length; index++)
            {
                var descriptor = checked((int)handles[index].DangerousGetHandle());
                SetNonblocking(descriptor);
                descriptors[index] = new LibC.PollDescriptor { Descriptor = descriptor, Events = LibC.PollIn };
            }
            var buffer = new byte[8192];
            var remainingPipes = handles.Length;
            while (remainingPipes > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var ready = LibC.Poll(descriptors, (nuint)handles.Length, 100);
                if (ready < 0)
                {
                    if (Marshal.GetLastPInvokeError() == LibC.Eintr)
                    {
                        continue;
                    }

                    throw ProcessDescriptor.LastError("poll(output pipes)");
                }

                for (var index = 0; index < handles.Length; index++)
                {
                    var events = descriptors[index].ReturnedEvents;
                    if ((events & (LibC.PollError | LibC.PollInvalid)) != 0)
                    {
                        throw new IOException($"poll(output pipes) reported revents 0x{events:x4}.");
                    }

                    if ((events & (LibC.PollIn | LibC.PollHangup)) == 0)
                    {
                        continue;
                    }

                    nint count;
                    fixed (byte* bytes = buffer)
                    {
                        count = LibC.Read(descriptors[index].Descriptor, bytes, (nuint)buffer.Length);
                    }

                    if (count < 0)
                    {
                        var errno = Marshal.GetLastPInvokeError();
                        if (errno is LibC.Eintr or LibC.Eagain)
                        {
                            continue;
                        }

                        throw ProcessDescriptor.LastError("read(output pipe)");
                    }

                    if (count == 0)
                    {
                        descriptors[index].Descriptor = -1;
                        remainingPipes--;
                        onCompleted(index);
                    }
                    else
                    {
                        onChunk(index, buffer, checked((int)count));
                    }
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
        }
        finally
        {
            foreach (var handle in handles)
            {
                handle.Dispose();
            }
        }
    }

    private static void SetNonblocking(int descriptor)
    {
        var flags = LibC.Fcntl(descriptor, LibC.FGetFileStatusFlags, 0);
        if (flags < 0 || LibC.Fcntl(descriptor, LibC.FGetPipeSize, 0) < 0)
        {
            throw ProcessDescriptor.LastError("fcntl(output pipe)");
        }

        if ((flags & LibC.OAccessMode) != LibC.OReadOnly)
        {
            throw new ArgumentException("Capture requires pipe read handles.");
        }

        if (LibC.Fcntl(descriptor, LibC.FSetFileStatusFlags, flags | LibC.ONonblock) < 0)
        {
            throw ProcessDescriptor.LastError("fcntl(output pipe)");
        }
    }
}
