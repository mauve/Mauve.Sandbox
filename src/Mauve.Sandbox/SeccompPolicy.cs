using Mauve.Sandbox.Protocol;

namespace Mauve.Sandbox;

/// <summary>A seccomp verdict.</summary>
public readonly record struct SeccompAction
{
    private SeccompAction(SeccompActionKind kind, uint errorNumber)
    {
        Kind = kind;
        ErrorNumber = errorNumber;
    }

    /// <summary>The verdict kind.</summary>
    public SeccompActionKind Kind { get; }

    /// <summary>The errno returned by <see cref="SeccompActionKind.Errno"/>; zero otherwise.</summary>
    public uint ErrorNumber { get; }

    /// <summary>Kills the whole process on a matching syscall (<c>SCMP_ACT_KILL_PROCESS</c>).</summary>
    public static SeccompAction KillProcess => new(SeccompActionKind.KillProcess, 0);

    /// <summary>Kills only the calling thread on a matching syscall (<c>SCMP_ACT_KILL_THREAD</c>).</summary>
    public static SeccompAction KillThread => new(SeccompActionKind.KillThread, 0);

    /// <summary>Delivers <c>SIGSYS</c> to the calling thread (<c>SCMP_ACT_TRAP</c>).</summary>
    public static SeccompAction Trap => new(SeccompActionKind.Trap, 0);

    /// <summary>Logs the syscall and then allows it (<c>SCMP_ACT_LOG</c>).</summary>
    public static SeccompAction Log => new(SeccompActionKind.Log, 0);

    /// <summary>Allows the syscall to continue (<c>SCMP_ACT_ALLOW</c>).</summary>
    public static SeccompAction Allow => new(SeccompActionKind.Allow, 0);

    /// <summary>
    /// Delegates the syscall to the caller through the seccomp user-notification descriptor
    /// (<see cref="SandboxProcess.SeccompNotificationHandle"/>). Never base a security decision on pointer
    /// arguments of a notified syscall: the workload can change the memory after the check.
    /// </summary>
    public static SeccompAction Notify => new(SeccompActionKind.Notify, 0);

    /// <summary>Fails the syscall with <paramref name="errorNumber"/> (1–4095).</summary>
    /// <param name="errorNumber">The Linux errno value to return.</param>
    /// <returns>A seccomp action that returns the requested errno.</returns>
    public static SeccompAction Errno(uint errorNumber)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(errorNumber, (uint)LauncherProtocol.MaximumErrno);
        return new(SeccompActionKind.Errno, errorNumber);
    }
}

/// <summary>Seccomp verdict kinds; values are wire contract.</summary>
public enum SeccompActionKind
{
    /// <summary>Kill the whole process (<c>SCMP_ACT_KILL_PROCESS</c>).</summary>
    KillProcess = 0,

    /// <summary>Kill only the calling thread (<c>SCMP_ACT_KILL_THREAD</c>).</summary>
    KillThread = 1,

    /// <summary>Deliver <c>SIGSYS</c> to the calling thread (<c>SCMP_ACT_TRAP</c>).</summary>
    Trap = 2,

    /// <summary>Return a configured errno to the syscall caller (<c>SCMP_ACT_ERRNO</c>).</summary>
    Errno = 3,

    /// <summary>Log the syscall and allow it (<c>SCMP_ACT_LOG</c>).</summary>
    Log = 5,

    /// <summary>Allow the syscall (<c>SCMP_ACT_ALLOW</c>).</summary>
    Allow = 6,

    /// <summary>Send the syscall to a seccomp user-notification listener (<c>SCMP_ACT_NOTIFY</c>).</summary>
    Notify = 7,
}

/// <summary>Comparison operators for syscall argument predicates; values are wire contract.</summary>
public enum SeccompComparison
{
    /// <summary>Not a valid comparison; rejected.</summary>
    None = 0,

    /// <summary>Argument must equal the value (<c>SCMP_CMP_EQ</c>).</summary>
    Equal = 1,

    /// <summary>Argument must not equal the value (<c>SCMP_CMP_NE</c>).</summary>
    NotEqual = 2,

    /// <summary>Argument must be less than the value (<c>SCMP_CMP_LT</c>).</summary>
    LessThan = 3,

    /// <summary>Argument must be less than or equal to the value (<c>SCMP_CMP_LE</c>).</summary>
    LessThanOrEqual = 4,

    /// <summary>Argument must be greater than the value (<c>SCMP_CMP_GT</c>).</summary>
    GreaterThan = 5,

    /// <summary>Argument must be greater than or equal to the value (<c>SCMP_CMP_GE</c>).</summary>
    GreaterThanOrEqual = 6,

    /// <summary><c>(argument &amp; mask) == value</c>.</summary>
    MaskedEqual = 7,
}

/// <summary>A 64-bit comparison on one syscall argument (index 0–5).</summary>
/// <param name="Index">The syscall argument index, from 0 through 5.</param>
/// <param name="Comparison">The libseccomp comparison operation.</param>
/// <param name="Value">The comparison value.</param>
/// <param name="Mask">The mask used by <see cref="SeccompComparison.MaskedEqual"/>.</param>
public readonly record struct SeccompArgumentPredicate(int Index, SeccompComparison Comparison, ulong Value, ulong Mask = 0)
{
    internal void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfNegative(Index);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(Index, 5);
        if (Comparison is < SeccompComparison.Equal or > SeccompComparison.MaskedEqual)
        {
            throw new ArgumentOutOfRangeException(nameof(Comparison));
        }
    }
}

/// <summary>
/// A rule applying <see cref="Action"/> to the syscall <see cref="Name"/> when every predicate holds.
/// Names are resolved by the launcher for its native architecture; an unknown name fails closed
/// unless <see cref="Optional"/> is set (for syscalls absent on some architectures).
/// </summary>
public sealed record SeccompRule
{
    /// <summary>Creates a seccomp rule for one syscall name.</summary>
    /// <param name="name">The native syscall name resolved by libseccomp.</param>
    /// <param name="action">The action applied when all predicates match.</param>
    /// <param name="optional">Whether an unknown syscall name is skipped instead of rejected.</param>
    /// <param name="arguments">The syscall argument predicates, up to six.</param>
    public SeccompRule(string name, SeccompAction action, bool optional = false, params IReadOnlyList<SeccompArgumentPredicate> arguments)
    {
        SandboxPaths.RequireString(name, nameof(name), allowEmpty: false);
        ArgumentNullException.ThrowIfNull(arguments);
        if (arguments.Count > LauncherProtocol.MaximumSeccompArguments)
        {
            throw new ArgumentException("A seccomp rule accepts at most six argument predicates.", nameof(arguments));
        }

        foreach (var argument in arguments)
        {
            argument.Validate();
        }

        Name = name;
        Action = action;
        Optional = optional;
        Arguments = [.. arguments];
    }

    /// <summary>The native syscall name resolved by libseccomp.</summary>
    public string Name { get; }

    /// <summary>The action applied when all predicates match.</summary>
    public SeccompAction Action { get; }

    /// <summary>True when an unknown syscall name is skipped for architecture portability.</summary>
    public bool Optional { get; }

    /// <summary>The syscall argument predicates that must all match.</summary>
    public IReadOnlyList<SeccompArgumentPredicate> Arguments { get; }
}

/// <summary>
/// A seccomp policy compiled by libseccomp inside the launcher for the native architecture only;
/// every foreign audit architecture (ia32, x32, arm32 compat) kills the process. The policy must allow
/// <c>execve</c> unconditionally so the launcher can exec the workload after loading it.
/// </summary>
public sealed class SeccompPolicy
{
    /// <summary>Creates a seccomp policy with a default action and ordered syscall rules.</summary>
    /// <param name="defaultAction">The action used when no rule matches.</param>
    /// <param name="rules">The syscall rules compiled by libseccomp.</param>
    /// <param name="logDenials">Whether to request kernel logging for non-allow verdicts.</param>
    public SeccompPolicy(SeccompAction defaultAction, IEnumerable<SeccompRule> rules, bool logDenials = false)
    {
        ArgumentNullException.ThrowIfNull(rules);
        if (defaultAction.Kind == SeccompActionKind.Notify)
        {
            throw new ArgumentException("The default action cannot be user notification.", nameof(defaultAction));
        }

        DefaultAction = defaultAction;
        Rules = [.. rules];
        LogDenials = logDenials;
        if (Rules.Count > LauncherProtocol.MaximumSeccompRules)
        {
            throw new ArgumentException("A seccomp policy accepts at most 1024 rules.", nameof(rules));
        }

        foreach (var rule in Rules)
        {
            ArgumentNullException.ThrowIfNull(rule, nameof(rules));
        }
    }

    /// <summary>The action used when no syscall rule matches.</summary>
    public SeccompAction DefaultAction { get; }

    /// <summary>The syscall rules compiled by libseccomp.</summary>
    public IReadOnlyList<SeccompRule> Rules { get; }

    /// <summary>Requests kernel audit logging of every non-allow verdict (<c>SECCOMP_FILTER_FLAG_LOG</c>).</summary>
    public bool LogDenials { get; }

    /// <summary>True when any rule delegates to user notification.</summary>
    public bool UsesNotification => Rules.Any(static rule => rule.Action.Kind == SeccompActionKind.Notify);

    /// <summary>A policy that allows every syscall. Only useful for tests and diagnostics.</summary>
    public static SeccompPolicy AllowAll { get; } = new(SeccompAction.Allow, []);
}
