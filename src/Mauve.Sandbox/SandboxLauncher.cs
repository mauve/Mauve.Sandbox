using System.Runtime.InteropServices;
using Mauve.Sandbox.Protocol;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox;

/// <summary>
/// Launches sandboxes with a pinned <c>mauve-sandbox-launcher</c>. The binary is re-verified (native ELF
/// and SHA-256) on every launch and executed through the verified descriptor.
/// </summary>
public sealed class SandboxLauncher
{
    private const int MaximumExportBytes = 4 * 1024 * 1024;
    private readonly byte[] _sha256;
    private readonly ILogger _logger;

    /// <param name="launcherPath">Absolute path of the launcher binary.</param>
    /// <param name="sha256">The pinned SHA-256 digest of the binary (32 bytes).</param>
    /// <param name="logger">Receives <c>MS-SANDBOX-*</c> diagnostics.</param>
    public SandboxLauncher(string launcherPath, ReadOnlySpan<byte> sha256, ILogger? logger = null)
    {
        SandboxPaths.RequireAbsolute(launcherPath, nameof(launcherPath));
        if (sha256.Length != 32)
        {
            throw new ArgumentException("A SHA-256 digest is 32 bytes.", nameof(sha256));
        }

        LauncherPath = launcherPath;
        _sha256 = sha256.ToArray();
        _logger = logger ?? NullLogger.Instance;
    }

    /// <summary>
    /// Creates a launcher pinned to the build-embedded default for the process runtime identifier
    /// (<see cref="DefaultLauncherPath"/> and <see cref="DefaultLauncherSha256"/>). Use another constructor
    /// to pin a different launcher at run time.
    /// </summary>
    /// <exception cref="SandboxException">
    /// No default pin was embedded for the process runtime identifier (<c>MS-SANDBOX-0018</c>).
    /// </exception>
    public SandboxLauncher(ILogger? logger = null)
        : this(RequireDefault(DefaultPin), logger)
    {
    }

    private SandboxLauncher(SandboxLauncherPin pin, ILogger? logger)
        : this(pin.Path, pin.Sha256, logger)
    {
    }


    /// <summary>Creates a launcher from a hexadecimal SHA-256 digest.</summary>
    public SandboxLauncher(string launcherPath, string sha256Hex, ILogger? logger = null)
        : this(launcherPath, Convert.FromHexString(sha256Hex ?? throw new ArgumentNullException(nameof(sha256Hex))), logger)
    {
    }

    /// <summary>The absolute path of the pinned launcher binary.</summary>
    public string LauncherPath { get; }

    /// <summary>
    /// The default launcher for the process runtime identifier,
    /// <c>runtimes/&lt;rid&gt;/native/mauve-sandbox-launcher</c> under <see cref="AppContext.BaseDirectory"/>,
    /// or <see langword="null"/> when the Mauve.Sandbox build embedded no digest for that RID. glibc
    /// (<c>linux-x64</c>, <c>linux-arm64</c>) and musl (<c>linux-musl-x64</c>, <c>linux-musl-arm64</c>)
    /// launchers are distinct binaries with distinct pins.
    /// </summary>
    public static string? DefaultLauncherPath => DefaultPin?.Path;

    /// <summary>
    /// The lowercase hexadecimal SHA-256 digest of <see cref="DefaultLauncherPath"/> computed when
    /// Mauve.Sandbox was built, or <see langword="null"/> when no default was embedded.
    /// </summary>
    public static string? DefaultLauncherSha256 => DefaultPin?.Sha256;

    private static SandboxLauncherPin? DefaultPin
    {
        get
        {
            var runtimeIdentifier = NormalizeRuntimeIdentifier(RuntimeInformation.RuntimeIdentifier, RuntimeInformation.ProcessArchitecture);
            return runtimeIdentifier is null
                ? null
                : ResolveDefault(runtimeIdentifier, AppContext.BaseDirectory, EmbeddedDigest(runtimeIdentifier));
        }
    }

    /// <summary>
    /// Maps the process RID to a portable launcher RID. Distribution-built runtimes report RIDs such as
    /// <c>ubuntu.24.04-x64</c> or <c>alpine.3.20-arm64</c>; Alpine is musl-based and every other
    /// distribution RID is treated as glibc. A wrong guess cannot weaken the pin: the selected file is
    /// still digest-verified and a launcher for the other C library fails to execute.
    /// </summary>
    internal static string? NormalizeRuntimeIdentifier(string runtimeIdentifier, Architecture architecture)
    {
        var suffix = architecture == Architecture.X64 ? "x64"
            : architecture == Architecture.Arm64 ? "arm64"
            : null;
        if (suffix is null)
        {
            return null;
        }

        var musl = runtimeIdentifier.StartsWith("linux-musl-", StringComparison.Ordinal)
            || runtimeIdentifier.StartsWith("alpine", StringComparison.Ordinal);
        return musl ? "linux-musl-" + suffix : "linux-" + suffix;
    }

    internal static SandboxLauncherPin? ResolveDefault(string runtimeIdentifier, string baseDirectory, string sha256) =>
        sha256.Length == 0
            ? null
            : new SandboxLauncherPin(Path.Join(baseDirectory, "runtimes", runtimeIdentifier, "native", "mauve-sandbox-launcher"), sha256);

    private static string EmbeddedDigest(string runtimeIdentifier) => runtimeIdentifier switch
    {
        "linux-x64" => SandboxLauncherDefaults.LinuxX64Sha256,
        "linux-arm64" => SandboxLauncherDefaults.LinuxArm64Sha256,
        "linux-musl-x64" => SandboxLauncherDefaults.LinuxMuslX64Sha256,
        "linux-musl-arm64" => SandboxLauncherDefaults.LinuxMuslArm64Sha256,
        _ => string.Empty,
    };

    internal static SandboxLauncherPin RequireDefault(SandboxLauncherPin? pin) =>
        pin ?? throw new SandboxException(
            SandboxErrorCodes.DefaultLauncherUnavailable,
            SandboxFailureCategory.Verification,
            SandboxStage.Protocol,
            0,
            "no default launcher pin was embedded for the process runtime identifier; pass an explicit launcher path and SHA-256 digest");

    /// <summary>Creates the sandbox and execs the workload; returns once exec succeeded.</summary>
    public async Task<SandboxProcess> StartAsync(SandboxSpec spec, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        using var executable = LauncherProcess.OpenVerified(LauncherPath, _sha256);
        return await SandboxProcess.LaunchAsync(executable, spec, suspend: false, _logger, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Creates and fully confines the sandbox (except seccomp), then stops before exec. Call
    /// <see cref="SandboxProcess.ResumeAsync"/> to exec, or dispose to abort without executing anything.
    /// </summary>
    public async Task<SandboxProcess> CreateSuspendedAsync(SandboxSpec spec, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        using var executable = LauncherProcess.OpenVerified(LauncherPath, _sha256);
        return await SandboxProcess.LaunchAsync(executable, spec, suspend: true, _logger, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Compiles a seccomp policy on its own, for audits and snapshots of policies whose full spec needs
    /// privileges the caller does not hold. The policy is wrapped in a minimal spec at the caller's privilege.
    /// </summary>
    public Task<byte[]> ExportSeccompAsync(
        SeccompPolicy policy,
        SeccompExportFormat format,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var spec = SandboxBuilder.Create("/sbin/init", "init")
            .WithRootFileSystem("/")
            .WithPrivilege(SandboxPrivilege.Auto)
            .WithSeccomp(policy)
            .Build();
        return ExportSeccompAsync(spec, format, cancellationToken);
    }

    /// <summary>
    /// Compiles the spec's seccomp policy with the launcher's libseccomp for the native architecture and
    /// returns it without creating a sandbox or requiring privileges. The whole spec is validated first.
    /// </summary>
    public async Task<byte[]> ExportSeccompAsync(
        SandboxSpec spec,
        SeccompExportFormat format,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        var formatArgument = format switch
        {
            SeccompExportFormat.Pfc => "pfc",
            SeccompExportFormat.Bpf => "bpf",
            _ => throw new ArgumentOutOfRangeException(nameof(format)),
        };
        using var executable = LauncherProcess.OpenVerified(LauncherPath, _sha256);
        var pipeEnds = new Dictionary<int, SafeHandle>();
        var pipes = new List<SafeFileHandle>();
        try
        {
            foreach (var (target, descriptor) in spec.Descriptors)
            {
                if (descriptor.Source == SandboxDescriptor.DescriptorSource.Pipe)
                {
                    var (read, write) = SandboxProcess.CreatePipe();
                    pipes.Add(read);
                    pipes.Add(write);
                    pipeEnds[target] = descriptor.Direction == SandboxPipeDirection.ToSandbox ? read : write;
                }
            }

            var passed = new List<SafeHandle>();
            var payload = SpecWriter.Write(spec, [], pipeEnds, passed);
            var (outputRead, outputWrite) = SandboxProcess.CreatePipe();
            using var outputReader = outputRead;
            using var channel = ControlChannel.Create(out var controlChild);
            LauncherProcess launcher;
            using (outputWrite)
            using (controlChild)
            {
                launcher = LauncherProcess.Spawn(executable, controlChild, outputWrite, ["--export", formatArgument]);
            }

            using (launcher)
            {
                channel.StartReading();
                channel.Send(MessageType.Spec, payload, passed);
                foreach (var pipe in pipes)
                {
                    pipe.Dispose();
                }

                pipes.Clear();
                var output = Task.Run(() => ReadBounded(outputReader), CancellationToken.None);
                SandboxException? failure = null;
                await foreach (var item in channel.Events.ReadAllAsync(cancellationToken).ConfigureAwait(false))
                {
                    item.Descriptor?.Dispose();
                    if (item.Type == MessageType.Failure)
                    {
                        failure = SandboxProcess.DecodeFailure(item.Payload);
                    }
                }

                var status = await launcher.ReapAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
                var bytes = await output.ConfigureAwait(false);
                if (failure is not null)
                {
                    throw failure;
                }

                if (status is not null && status.ExitCode != 0)
                {
                    throw new SandboxException(
                        SandboxErrorCodes.ProtocolViolation,
                        SandboxFailureCategory.Protocol,
                        SandboxStage.Seccomp,
                        0,
                        "the launcher exited unsuccessfully without reporting a failure");
                }

                return bytes;
            }
        }
        finally
        {
            foreach (var pipe in pipes)
            {
                pipe.Dispose();
            }
        }
    }

    /// <summary>
    /// Runs a validated batch of file operations inside a new user and mount namespace without executing
    /// workload code.
    /// </summary>
    public async Task<SandboxFileOperationResult> RunFileOperationsAsync(
        SandboxFileOperationBatch batch,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(batch);
        using var executable = LauncherProcess.OpenVerified(LauncherPath, _sha256);
        var passed = new List<SafeHandle>();
        var payload = SpecWriter.Write(batch, passed);
        using var channel = ControlChannel.Create(out var controlChild);
        LauncherProcess launcher;
        using (controlChild)
        {
            launcher = LauncherProcess.Spawn(executable, controlChild, null, []);
        }

        using (launcher)
        {
            channel.StartReading();
            channel.Send(MessageType.Spec, payload, passed);
            SandboxException? failure = null;
            int? completed = null;
            await foreach (var item in channel.Events.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                item.Descriptor?.Dispose();
                switch (item.Type)
                {
                    case MessageType.OperationsDone:
                        if (item.Payload.Length != 4)
                        {
                            throw new SandboxException(
                                SandboxErrorCodes.ProtocolViolation,
                                SandboxFailureCategory.Protocol,
                                SandboxStage.Protocol,
                                0,
                                "malformed file-operation completion message");
                        }

                        completed = checked((int)System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(item.Payload));
                        break;
                    case MessageType.Failure:
                        failure = SandboxProcess.DecodeFailure(item.Payload);
                        break;
                    case MessageType.Stage:
                        break;
                    case MessageType.Spec:
                    case MessageType.Continue:
                    case MessageType.Abort:
                    case MessageType.Ready:
                    case MessageType.Barrier:
                    case MessageType.Executed:
                    case MessageType.Exited:
                    case MessageType.SeccompNotifyDescriptor:
                    default:
                        throw new SandboxException(
                            SandboxErrorCodes.ProtocolViolation,
                            SandboxFailureCategory.Protocol,
                            SandboxStage.Protocol,
                            0,
                            $"unexpected launcher message {(ushort)item.Type}");
                }
            }

            var status = await launcher.ReapAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            if (failure is not null)
            {
                throw failure;
            }

            if (status is not null && status.ExitCode != 0)
            {
                throw new SandboxException(
                    SandboxErrorCodes.FileOperationFailed,
                    SandboxFailureCategory.FileOperation,
                    SandboxStage.FileOperations,
                    0,
                    "the launcher exited unsuccessfully without reporting a file-operation failure");
            }

            if (completed is null)
            {
                throw new SandboxException(
                    SandboxErrorCodes.ProtocolViolation,
                    SandboxFailureCategory.Protocol,
                    SandboxStage.Protocol,
                    0,
                    "the launcher did not report file-operation completion");
            }

            return new SandboxFileOperationResult(completed.Value);
        }
    }

    private static byte[] ReadBounded(SafeFileHandle handle)
    {
        using var stream = new FileStream(handle, FileAccess.Read, 1);
        using var buffer = new MemoryStream();
        var chunk = new byte[16384];
        int read;
        while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
        {
            if (buffer.Length + read > MaximumExportBytes)
            {
                throw new SandboxException(
                    SandboxErrorCodes.ProtocolViolation,
                    SandboxFailureCategory.Protocol,
                    SandboxStage.Seccomp,
                    0,
                    "the exported seccomp filter exceeds 4 MiB");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }
}
