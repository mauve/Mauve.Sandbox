using System.ComponentModel;
using System.Runtime.InteropServices;
using Mauve.Sandbox.Interop;

namespace Mauve.Sandbox;

/// <summary>
/// Low-level Linux process-descriptor (pidfd) operations. A pidfd names exactly one
/// process for its whole lifetime, so signalling or waiting through it can never reach
/// a process that reused a recycled PID.
/// </summary>
public static class ProcessDescriptor
{
    /// <summary>Opens a close-on-exec pidfd for <paramref name="processId"/>.</summary>
    public static int Open(int processId)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(processId);
        var descriptor = LibC.SyscallPidfdOpen(LibC.SysPidfdOpen, processId, 0);
        if (descriptor < 0)
        {
            throw LastError("pidfd_open");
        }

        return checked((int)descriptor);
    }

    /// <summary>Reports, without blocking, whether the process behind the pidfd has exited.</summary>
    public static unsafe bool HasExited(int processDescriptor)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(processDescriptor);
        var poll = new LibC.PollDescriptor { Descriptor = processDescriptor, Events = LibC.PollIn };
        var result = LibC.Poll(&poll, 1, 0);
        if (result < 0)
        {
            throw LastError("poll(pidfd)");
        }

        return InterpretPoll(result, poll.ReturnedEvents);
    }

    /// <summary>
    /// Decides whether a <c>poll</c> result on a pidfd proves the process exited.
    /// A pidfd signals exit with <c>POLLIN</c>; the kernel adds <c>POLLHUP</c> once the task has
    /// also been reaped, so <c>POLLIN | POLLHUP</c> still proves exit. <c>POLLERR</c>,
    /// <c>POLLNVAL</c>, and <c>POLLHUP</c> without <c>POLLIN</c> mean the handle is unusable and
    /// are never reported as an exit, because callers treat "exited" as proof that the
    /// process is gone.
    /// </summary>
    public static bool InterpretPoll(int readyDescriptors, short returnedEvents)
    {
        if (readyDescriptors == 0)
        {
            return false;
        }

        if ((returnedEvents & (LibC.PollError | LibC.PollInvalid)) != 0 ||
            (returnedEvents & (LibC.PollHangup | LibC.PollIn)) == LibC.PollHangup)
        {
            throw new Win32Exception(
                9,
                $"poll(pidfd) reported revents 0x{returnedEvents:x4}; the process handle is unusable");
        }

        return (returnedEvents & LibC.PollIn) != 0;
    }

    /// <summary>
    /// Reads the termination status of an exited child without reaping it
    /// (<c>waitid(P_PIDFD, WEXITED | WNOHANG | WNOWAIT)</c>). Returns false when the process is
    /// still running or is not a child of the caller (for example after it was reparented).
    /// </summary>
    public static unsafe bool TryGetTerminationStatus(
        int processDescriptor,
        out int? exitCode,
        out int? terminatingSignal)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(processDescriptor);
        var information = default(LibC.SignalInformation);
        if (LibC.WaitId(
                LibC.IdTypePidFd,
                processDescriptor,
                &information,
                LibC.WaitExited | LibC.WaitNoHang | LibC.WaitNoReap) != 0)
        {
            if (Marshal.GetLastPInvokeError() == LibC.Echild)
            {
                exitCode = null;
                terminatingSignal = null;
                return false;
            }

            throw LastError("waitid(pidfd)");
        }

        return Decode(information, out exitCode, out terminatingSignal);
    }

    /// <summary>
    /// Reaps an exited child through its pidfd and returns its status. Returns false when the
    /// process is still running or is not the caller's child.
    /// </summary>
    public static unsafe bool TryReap(int processDescriptor, out int? exitCode, out int? terminatingSignal)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(processDescriptor);
        var information = default(LibC.SignalInformation);
        if (LibC.WaitId(LibC.IdTypePidFd, processDescriptor, &information, LibC.WaitExited | LibC.WaitNoHang) != 0)
        {
            if (Marshal.GetLastPInvokeError() == LibC.Echild)
            {
                exitCode = null;
                terminatingSignal = null;
                return false;
            }

            throw LastError("waitid(pidfd)");
        }

        return Decode(information, out exitCode, out terminatingSignal);
    }

    /// <summary>Sends <paramref name="signal"/> through the pidfd (<c>pidfd_send_signal</c>).</summary>
    public static void SendSignal(int processDescriptor, int signal)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(processDescriptor);
        ArgumentOutOfRangeException.ThrowIfNegative(signal);
        if (LibC.SyscallPidfdSendSignal(LibC.SysPidfdSendSignal, processDescriptor, signal, 0, 0) != 0)
        {
            throw LastError("pidfd_send_signal");
        }
    }

    /// <summary>Closes a descriptor returned by <see cref="Open"/>.</summary>
    public static void Close(int processDescriptor)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(processDescriptor);
        if (LibC.Close(processDescriptor) != 0)
        {
            throw LastError("close(pidfd)");
        }
    }

    internal static bool Decode(in LibC.SignalInformation information, out int? exitCode, out int? terminatingSignal)
    {
        exitCode = information.Code == LibC.ChildExited ? information.Status : null;
        terminatingSignal = information.Code is LibC.ChildKilled or LibC.ChildDumped ? information.Status : null;
        return exitCode is not null || terminatingSignal is not null;
    }

    internal static Win32Exception LastError(string operation)
    {
        var error = Marshal.GetLastPInvokeError();
        return new Win32Exception(error, $"{operation} failed: {Marshal.GetPInvokeErrorMessage(error)}");
    }
}
