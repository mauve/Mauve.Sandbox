using System.Runtime.InteropServices;
using Mauve.Sandbox.Interop;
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

    private static unsafe SandboxCapturedOutput CapturePipes(
        SafeFileHandle standardOutput,
        SafeFileHandle standardError,
        int maximumBytes,
        CancellationToken cancellationToken)
    {
        using (standardOutput)
        using (standardError)
        using (var output = new MemoryStream())
        using (var error = new MemoryStream())
        {
            cancellationToken.ThrowIfCancellationRequested();
            var outputDescriptor = checked((int)standardOutput.DangerousGetHandle());
            var errorDescriptor = checked((int)standardError.DangerousGetHandle());
            SetNonblocking(outputDescriptor);
            SetNonblocking(errorDescriptor);

            var descriptors = stackalloc LibC.PollDescriptor[2];
            descriptors[0] = new LibC.PollDescriptor { Descriptor = outputDescriptor, Events = LibC.PollIn };
            descriptors[1] = new LibC.PollDescriptor { Descriptor = errorDescriptor, Events = LibC.PollIn };
            var buffer = new byte[8192];
            var state = new CaptureState(maximumBytes);
            var remainingPipes = 2;
            while (remainingPipes > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var ready = LibC.Poll(descriptors, 2, 100);
                if (ready < 0)
                {
                    if (Marshal.GetLastPInvokeError() == LibC.Eintr)
                    {
                        continue;
                    }

                    throw ProcessDescriptor.LastError("poll(output pipes)");
                }

                for (var index = 0; index < 2; index++)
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
                    }
                    else
                    {
                        state.Write(index == 0 ? output : error, buffer.AsSpan(0, checked((int)count)));
                    }
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            return new SandboxCapturedOutput(output.ToArray(), error.ToArray(), state.Truncated);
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
