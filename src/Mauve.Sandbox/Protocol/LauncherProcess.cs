using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Mauve.Sandbox.Interop;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox.Protocol;

/// <summary>
/// A spawned <c>mauve-sandbox-launcher</c> process. The binary is opened once, verified (ELF machine and
/// SHA-256 pin), and executed through <c>/proc/self/fd/N</c>, so the verified bytes are the executed bytes
/// even if the path is replaced concurrently.
/// </summary>
internal sealed class LauncherProcess : IDisposable
{
    private const int MaximumLauncherBytes = 64 * 1024 * 1024;
    private const int ElfMachineX64 = 62;
    private const int ElfMachineArm64 = 183;
    private const int FileActionsBytes = 512;
    private const int ControlTarget = 3;
    private const int MinimumSpawnDescriptor = 10;

    private LauncherProcess(int processId, SafeFileHandle? processHandle)
    {
        ProcessId = processId;
        ProcessHandle = processHandle;
    }

    public int ProcessId { get; }

    public SafeFileHandle? ProcessHandle { get; }

    /// <summary>Opens the launcher and verifies its ELF header and pinned digest; returns the open handle.</summary>
    public static SafeFileHandle OpenVerified(string path, ReadOnlySpan<byte> sha256)
    {
        var descriptor = LibC.Open(path, LibC.OReadOnly | LibC.OCloexec | LibC.ONoControllingTerminal, 0);
        if (descriptor < 0)
        {
            throw VerificationFailure($"the launcher '{path}' cannot be opened", Marshal.GetLastPInvokeError());
        }

        var handle = new SafeFileHandle(descriptor, ownsHandle: true);
        try
        {
            Verify(handle, path, sha256);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Spawns the verified launcher with fds 0 and 2 on /dev/null, fd 1 on <paramref name="standardOutput"/>
    /// (or /dev/null), and the control socket at fd 3. Every other caller descriptor is close-on-exec.
    /// </summary>
    public static unsafe LauncherProcess Spawn(
        SafeFileHandle executable,
        SafeFileHandle controlChildEnd,
        SafeFileHandle? standardOutput,
        IReadOnlyList<string> extraArguments)
    {
        using var executableCopy = DuplicateHigh(executable);
        using var controlCopy = DuplicateHigh(controlChildEnd);
        using var outputCopy = standardOutput is null ? null : DuplicateHigh(standardOutput);
        string[] arguments = ["mauve-sandbox-launcher", "--control-fd", "3", .. extraArguments];
        var path = Utf8($"/proc/self/fd/{(int)executableCopy.DangerousGetHandle()}");
        var devNull = Utf8("/dev/null");
        var argumentBlocks = arguments.Select(Utf8).ToArray();
        var fileActions = NativeMemory.AllocZeroed(FileActionsBytes);
        var argv = (byte**)NativeMemory.AllocZeroed((nuint)((argumentBlocks.Length + 1) * sizeof(nint)));
        var envp = (byte**)NativeMemory.AllocZeroed((nuint)sizeof(nint));
        var handles = new List<GCHandle>();
        try
        {
            for (var index = 0; index < argumentBlocks.Length; index++)
            {
                var pinned = GCHandle.Alloc(argumentBlocks[index], GCHandleType.Pinned);
                handles.Add(pinned);
                argv[index] = (byte*)pinned.AddrOfPinnedObject();
            }

            Check(LibC.FileActionsInit(fileActions), "posix_spawn_file_actions_init");
            try
            {
                fixed (byte* nullPath = devNull)
                fixed (byte* executablePath = path)
                {
                    Check(LibC.FileActionsAddOpen(fileActions, 0, nullPath, LibC.OReadOnly, 0), "posix_spawn_file_actions_addopen");
                    if (outputCopy is null)
                    {
                        Check(LibC.FileActionsAddOpen(fileActions, 1, nullPath, LibC.OWriteOnly, 0), "posix_spawn_file_actions_addopen");
                    }
                    else
                    {
                        Check(LibC.FileActionsAddDup2(fileActions, (int)outputCopy.DangerousGetHandle(), 1), "posix_spawn_file_actions_adddup2");
                    }

                    Check(LibC.FileActionsAddOpen(fileActions, 2, nullPath, LibC.OWriteOnly, 0), "posix_spawn_file_actions_addopen");
                    Check(LibC.FileActionsAddDup2(fileActions, (int)controlCopy.DangerousGetHandle(), ControlTarget), "posix_spawn_file_actions_adddup2");

                    int processId;
                    var result = LibC.PosixSpawn(&processId, executablePath, fileActions, null, argv, envp);
                    if (result != 0)
                    {
                        throw new SandboxException(
                            SandboxErrorCodes.LauncherFailed,
                            SandboxFailureCategory.Launcher,
                            SandboxStage.Protocol,
                            result,
                            "posix_spawn of the launcher failed");
                    }

                    return new LauncherProcess(processId, TryOpenProcessHandle(processId));
                }
            }
            finally
            {
                _ = LibC.FileActionsDestroy(fileActions);
            }
        }
        finally
        {
            foreach (var handle in handles)
            {
                handle.Free();
            }

            NativeMemory.Free(fileActions);
            NativeMemory.Free(argv);
            NativeMemory.Free(envp);
        }
    }

    /// <summary>
    /// Waits for the launcher to exit and reaps it. Kills it after <paramref name="timeout"/>.
    /// Returns null when the status is unavailable (already reaped elsewhere).
    /// </summary>
    public async Task<SandboxExitStatus?> ReapAsync(TimeSpan timeout)
    {
        if (ProcessHandle is null)
        {
            return null;
        }

        var deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        var killed = false;
        var delay = 1;
        var descriptor = (int)ProcessHandle.DangerousGetHandle();
        while (true)
        {
            if (ProcessDescriptor.TryReap(descriptor, out var exitCode, out var signal))
            {
                return new SandboxExitStatus(exitCode, signal);
            }

            if (ProcessDescriptor.HasExited(descriptor))
            {
                // Exited but not reapable by us: another reaper (for example a PID 1 waitpid(-1) loop) took it.
                return ProcessDescriptor.TryReap(descriptor, out exitCode, out signal)
                    ? new SandboxExitStatus(exitCode, signal)
                    : null;
            }

            if (!killed && Environment.TickCount64 > deadline)
            {
                try
                {
                    ProcessDescriptor.SendSignal(descriptor, 9);
                }
                catch (System.ComponentModel.Win32Exception)
                {
                }

                killed = true;
            }

            await Task.Delay(delay).ConfigureAwait(false);
            delay = Math.Min(delay * 2, 50);
        }
    }

    public void Dispose() => ProcessHandle?.Dispose();

    internal static void ValidateElfHeader(ReadOnlySpan<byte> header, Architecture architecture, string path)
    {
        var machine = architecture switch
        {
            Architecture.X64 => ElfMachineX64,
            Architecture.Arm64 => ElfMachineArm64,
            Architecture.X86 or Architecture.Arm or Architecture.Wasm or Architecture.S390x or Architecture.LoongArch64 or
                Architecture.Armv6 or Architecture.Ppc64le or Architecture.RiscV64 or _ => throw VerificationFailure("the process architecture is not supported", 0),
        };
        if (header.Length < 20 || header[0] != 0x7f || header[1] != (byte)'E' || header[2] != (byte)'L' ||
            header[3] != (byte)'F' || header[4] != 2 || header[5] != 1 ||
            BinaryPrimitives.ReadUInt16LittleEndian(header[16..]) is not (2 or 3) ||
            BinaryPrimitives.ReadUInt16LittleEndian(header[18..]) != machine)
        {
            throw VerificationFailure($"the launcher '{path}' is not a native 64-bit little-endian ELF executable", 0);
        }
    }

    private static void Verify(SafeFileHandle handle, string path, ReadOnlySpan<byte> sha256)
    {
        var length = RandomAccess.GetLength(handle);
        if (length is < 64 or > MaximumLauncherBytes)
        {
            throw VerificationFailure($"the launcher '{path}' has an implausible size", 0);
        }

        Span<byte> header = stackalloc byte[20];
        if (RandomAccess.Read(handle, header, 0) != header.Length)
        {
            throw VerificationFailure($"the launcher '{path}' cannot be read", 0);
        }

        ValidateElfHeader(header, RuntimeInformation.ProcessArchitecture, path);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[65536];
        long offset = 0;
        while (offset < length)
        {
            var read = RandomAccess.Read(handle, buffer, offset);
            if (read <= 0)
            {
                break;
            }

            hash.AppendData(buffer, 0, read);
            offset += read;
        }

        Span<byte> actual = stackalloc byte[32];
        _ = hash.GetHashAndReset(actual);
        if (offset != length || !CryptographicOperations.FixedTimeEquals(actual, sha256))
        {
            throw VerificationFailure($"the launcher '{path}' does not match its pinned SHA-256 digest", 0);
        }
    }

    private static SafeFileHandle DuplicateHigh(SafeFileHandle handle)
    {
        var added = false;
        try
        {
            handle.DangerousAddRef(ref added);
            var duplicate = LibC.Fcntl((int)handle.DangerousGetHandle(), LibC.FDuplicateCloexec, MinimumSpawnDescriptor);
            if (duplicate < 0)
            {
                throw ProcessDescriptor.LastError("fcntl(F_DUPFD_CLOEXEC)");
            }

            return new SafeFileHandle(duplicate, ownsHandle: true);
        }
        finally
        {
            if (added)
            {
                handle.DangerousRelease();
            }
        }
    }

    private static SafeFileHandle? TryOpenProcessHandle(int processId)
    {
        var descriptor = LibC.SyscallPidfdOpen(LibC.SysPidfdOpen, processId, 0);
        return descriptor < 0 ? null : new SafeFileHandle((nint)descriptor, ownsHandle: true);
    }

    private static byte[] Utf8(string value)
    {
        var bytes = new byte[Encoding.UTF8.GetByteCount(value) + 1];
        _ = Encoding.UTF8.GetBytes(value, bytes);
        return bytes;
    }

    private static void Check(int result, string operation)
    {
        if (result != 0)
        {
            throw new SandboxException(
                SandboxErrorCodes.LauncherFailed,
                SandboxFailureCategory.Launcher,
                SandboxStage.Protocol,
                result,
                $"{operation} failed");
        }
    }

    private static SandboxException VerificationFailure(string detail, int errorNumber) =>
        new(SandboxErrorCodes.LauncherVerificationFailed, SandboxFailureCategory.Verification, SandboxStage.Protocol, errorNumber, detail);
}
