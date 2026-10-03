namespace Mauve.Sandbox;

/// <summary>A catalogued Mauve.Sandbox diagnostic.</summary>
/// <param name="Code">The stable <c>MS-SANDBOX-NNNN</c> code.</param>
/// <param name="Severity">The documented operator severity.</param>
/// <param name="RequirementId">The owning FEAT-20 requirement.</param>
/// <param name="Description">The diagnostic catalogue description.</param>
/// <param name="OperatorAction">The documented operator remediation action.</param>
public readonly record struct SandboxErrorCodeDefinition(
    string Code,
    string Severity,
    string RequirementId,
    string Description,
    string OperatorAction);

/// <summary>Stable <c>MS-SANDBOX-NNNN</c> diagnostic codes (FEAT-20).</summary>
public static class SandboxErrorCodes
{
    /// <summary>The launcher failed while preparing or starting the sandbox.</summary>
    public const string LauncherFailed = "MS-SANDBOX-0001";

    /// <summary>The sandbox specification was rejected before privileged changes.</summary>
    public const string SpecRejected = "MS-SANDBOX-0002";

    /// <summary>The launcher binary failed ELF or SHA-256 verification.</summary>
    public const string LauncherVerificationFailed = "MS-SANDBOX-0003";

    /// <summary>The host kernel or privilege level cannot support a requested feature.</summary>
    public const string Unsupported = "MS-SANDBOX-0004";

    /// <summary>A descriptor exposed to the sandbox violated descriptor policy.</summary>
    public const string DescriptorRejected = "MS-SANDBOX-0005";

    /// <summary>The control protocol was violated or the launcher exited unexpectedly.</summary>
    public const string ProtocolViolation = "MS-SANDBOX-0006";

    /// <summary>A sandboxed workload executed.</summary>
    public const string SandboxStarted = "MS-SANDBOX-0007";

    /// <summary>A supervised sandboxed workload exited.</summary>
    public const string SandboxExited = "MS-SANDBOX-0008";

    /// <summary>A descriptor was exposed with descriptor safety checks disabled.</summary>
    public const string UnsafeDescriptorExposed = "MS-SANDBOX-0009";

    /// <summary>A sandbox lifecycle hook failed and the launch was aborted.</summary>
    public const string HookFailed = "MS-SANDBOX-0010";

    /// <summary>The launcher process could not be reaped through its pidfd.</summary>
    public const string LauncherReapFailed = "MS-SANDBOX-0011";

    /// <summary>A workload was terminated by <c>SIGSYS</c>, indicating a seccomp kill action.</summary>
    public const string SeccompViolation = "MS-SANDBOX-0012";

    /// <summary>A library-managed cgroup could not be created, configured, or verified.</summary>
    public const string CgroupFailed = "MS-SANDBOX-0013";

    /// <summary>A library-managed cgroup could not be drained or removed after the sandbox ended.</summary>
    public const string CgroupCleanupFailed = "MS-SANDBOX-0014";

    /// <summary>A cgroup eBPF device or egress program could not be loaded or attached.</summary>
    public const string BpfFailed = "MS-SANDBOX-0015";

    /// <summary>Resource usage of a library-managed cgroup was recorded.</summary>
    public const string CgroupUsage = "MS-SANDBOX-0016";

    /// <summary>A launcher-executed file operation failed.</summary>
    public const string FileOperationFailed = "MS-SANDBOX-0017";

    /// <summary>No build-embedded default launcher pin is available for the process runtime identifier.</summary>
    public const string DefaultLauncherUnavailable = "MS-SANDBOX-0018";

    private static readonly SandboxErrorCodeDefinition[] DefinitionArray =
    [
        new("MS-SANDBOX-0001", "Error", "FEAT-20-002", "The sandbox launcher failed while preparing or starting the sandbox.", "Inspect the reported stage, errno, and detail; fix the host condition or spec value it names."),
        new("MS-SANDBOX-0002", "Error", "FEAT-20-003", "The sandbox specification was rejected before any privilege or namespace change.", "Correct the reported spec value; the sandbox was not created."),
        new("MS-SANDBOX-0003", "Error", "FEAT-20-001", "The sandbox launcher binary is missing, is not a native ELF executable, or does not match its pinned SHA-256 digest.", "Reinstall the launcher from a verified build and update the pinned digest only through the release process."),
        new("MS-SANDBOX-0004", "Error", "FEAT-20-004", "The host kernel or privilege level does not support a requested sandbox feature.", "Run on a kernel with the required namespace, seccomp, or capability support, or remove the feature from the spec."),
        new("MS-SANDBOX-0005", "Error", "FEAT-20-006", "A descriptor exposed to the sandbox violated the descriptor policy (type, access mode, or filesystem).", "Expose a safe descriptor with the declared access mode, or mark it unsafe explicitly after review."),
        new("MS-SANDBOX-0006", "Error", "FEAT-20-002", "The sandbox control protocol was violated or the launcher exited unexpectedly.", "Ensure the launcher and Mauve.Sandbox versions match; inspect the launcher exit status."),
        new("MS-SANDBOX-0007", "Information", "FEAT-20-010", "A sandboxed workload executed.", "No action required."),
        new("MS-SANDBOX-0008", "Information", "FEAT-20-010", "A supervised sandboxed workload exited.", "Inspect the exit code or signal if the exit was unexpected."),
        new("MS-SANDBOX-0009", "Warning", "FEAT-20-006", "A descriptor was exposed to the sandbox with the descriptor safety policy disabled.", "Review that the descriptor cannot be used to escape the sandbox; prefer a safe descriptor kind."),
        new("MS-SANDBOX-0010", "Error", "FEAT-20-008", "A sandbox lifecycle hook failed, so the launch was aborted.", "Inspect the hook exception; the workload was not executed."),
        new("MS-SANDBOX-0011", "Warning", "FEAT-20-001", "The sandbox launcher process could not be reaped through its pidfd.", "Ensure no other code reaps arbitrary children with waitpid(-1); the launcher status is unavailable."),
        new("MS-SANDBOX-0012", "Warning", "FEAT-20-010", "A sandboxed workload was terminated by SIGSYS, which indicates a seccomp kill action.", "Review which syscall the workload attempted; adjust the workload or the seccomp policy after a security review."),
        new("MS-SANDBOX-0013", "Error", "FEAT-20-013", "A library-managed cgroup could not be created, configured, or verified.", "Check that the parent is a delegated cgroup v2 directory without member processes and that the requested controllers are available."),
        new("MS-SANDBOX-0014", "Warning", "FEAT-20-013", "A library-managed cgroup could not be drained or removed after the sandbox ended.", "Inspect the cgroup for remaining processes and remove it manually; check that nothing else holds it."),
        new("MS-SANDBOX-0015", "Error", "FEAT-20-015", "A cgroup eBPF device or egress program could not be loaded or attached.", "Run as root on a kernel with CONFIG_BPF_SYSCALL and CONFIG_CGROUP_BPF, and inspect the reported errno and verifier detail."),
        new("MS-SANDBOX-0016", "Information", "FEAT-20-013", "Resource usage of a library-managed cgroup was recorded when the sandbox ended.", "No action required; compare the peak memory and CPU time with the configured limits."),
        new("MS-SANDBOX-0017", "Error", "FEAT-20-018", "A launcher-executed file operation failed; detail includes the bounded operation index and failure reason.", "Inspect the operation index and errno, fix the input tree or requested operation, and retry the batch."),
        new("MS-SANDBOX-0018", "Error", "FEAT-20-001", "No default sandbox launcher digest was embedded for the process runtime identifier (glibc or musl, x64 or arm64), or a supplied build-time launcher file is missing.", "Build Mauve.Sandbox on a host with the target runtime identifier or supply the matching MauveSandboxLauncher<Rid>File property, or pass an explicit launcher path and digest at run time."),
    ];

    /// <summary>The FEAT-20 diagnostic catalogue definitions.</summary>
    public static IReadOnlyList<SandboxErrorCodeDefinition> Definitions => DefinitionArray;
}

/// <summary>Failure categories reported by the launcher; values are wire contract.</summary>
public enum SandboxFailureCategory
{
    /// <summary>Not reported by the launcher.</summary>
    None = 0,

    /// <summary>A launcher failure without a more specific category.</summary>
    Launcher = 1,

    /// <summary>The launcher rejected the sandbox specification.</summary>
    Spec = 2,

    /// <summary>The managed launcher verification failed.</summary>
    Verification = 3,

    /// <summary>The requested feature is unsupported by the host or privilege level.</summary>
    Unsupported = 4,

    /// <summary>The launcher rejected a descriptor exposure.</summary>
    DescriptorPolicy = 5,

    /// <summary>The managed side and launcher violated the control protocol.</summary>
    Protocol = 6,

    /// <summary>A lifecycle hook failed.</summary>
    Hook = 7,

    /// <summary>A managed cgroup operation failed.</summary>
    Cgroup = 8,

    /// <summary>A cgroup eBPF load or attach operation failed.</summary>
    Bpf = 9,

    /// <summary>A launcher-executed file operation failed.</summary>
    FileOperation = 10,
}

/// <summary>A sandbox launch or control failure with its stable diagnostic code.</summary>
public sealed class SandboxException(
    string code,
    SandboxFailureCategory category,
    SandboxStage stage,
    int errorNumber,
    string detail,
    Exception? innerException = null)
    : Exception(Format(code, stage, errorNumber, detail), innerException)
{
    /// <summary>Creates a generic launcher failure exception.</summary>
    public SandboxException()
        : this(SandboxErrorCodes.LauncherFailed, SandboxFailureCategory.Launcher, SandboxStage.Unknown, 0, "sandbox failure")
    {
    }

    /// <summary>Creates a generic launcher failure exception with <paramref name="message"/> as detail.</summary>
    public SandboxException(string message)
        : this(SandboxErrorCodes.LauncherFailed, SandboxFailureCategory.Launcher, SandboxStage.Unknown, 0, message)
    {
    }

    /// <summary>Creates a generic launcher failure exception with detail and an inner exception.</summary>
    public SandboxException(string message, Exception innerException)
        : this(SandboxErrorCodes.LauncherFailed, SandboxFailureCategory.Launcher, SandboxStage.Unknown, 0, message, innerException)
    {
    }

    /// <summary>The stable <c>MS-SANDBOX-NNNN</c> code.</summary>
    public string Code { get; } = code;

    /// <summary>The failure category reported by managed code or the launcher.</summary>
    public SandboxFailureCategory Category { get; } = category;

    /// <summary>The launcher stage that failed, or <see cref="SandboxStage.Unknown"/> for managed failures.</summary>
    public SandboxStage Stage { get; } = stage;

    /// <summary>The Linux errno, or zero.</summary>
    public int ErrorNumber { get; } = errorNumber;

    /// <summary>Bounded detail text without secrets.</summary>
    public string Detail { get; } = detail;

    internal static string CodeFor(SandboxFailureCategory category) => category switch
    {
        SandboxFailureCategory.Spec => SandboxErrorCodes.SpecRejected,
        SandboxFailureCategory.Verification => SandboxErrorCodes.LauncherVerificationFailed,
        SandboxFailureCategory.Unsupported => SandboxErrorCodes.Unsupported,
        SandboxFailureCategory.DescriptorPolicy => SandboxErrorCodes.DescriptorRejected,
        SandboxFailureCategory.Protocol => SandboxErrorCodes.ProtocolViolation,
        SandboxFailureCategory.Hook => SandboxErrorCodes.HookFailed,
        SandboxFailureCategory.Cgroup => SandboxErrorCodes.CgroupFailed,
        SandboxFailureCategory.Bpf => SandboxErrorCodes.BpfFailed,
        SandboxFailureCategory.FileOperation => SandboxErrorCodes.FileOperationFailed,
        SandboxFailureCategory.None or SandboxFailureCategory.Launcher => SandboxErrorCodes.LauncherFailed,
        _ => SandboxErrorCodes.LauncherFailed,
    };

    private static string Format(string code, SandboxStage stage, int errorNumber, string detail) =>
        errorNumber == 0
            ? $"[{code}] sandbox {stage}: {detail}"
            : $"[{code}] sandbox {stage}: {detail} (errno {errorNumber})";
}
