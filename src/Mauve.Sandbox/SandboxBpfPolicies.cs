using System.Net;
using System.Net.Sockets;

namespace Mauve.Sandbox;

/// <summary>Device class matched by a <see cref="SandboxDeviceRule"/>.</summary>
public enum SandboxDeviceType
{
    /// <summary>Both character and block devices.</summary>
    Any = 0,

    /// <summary>Block devices (BPF_DEVCG_DEV_BLOCK).</summary>
    Block = 1,

    /// <summary>Character devices (BPF_DEVCG_DEV_CHAR).</summary>
    Character = 2,
}

/// <summary>Device operations governed by the cgroup device program.</summary>
[Flags]
public enum SandboxDeviceAccess
{
    /// <summary>No device operations are allowed.</summary>
    None = 0,

    /// <summary>Creating a device node.</summary>
    MakeNode = 1,

    /// <summary>Opening the device for reading.</summary>
    Read = 2,

    /// <summary>Opening the device for writing.</summary>
    Write = 4,

    /// <summary>Opening the device for both reading and writing.</summary>
    ReadWrite = Read | Write,
}

/// <summary>One allowed device; a null major or minor matches any number.</summary>
/// <param name="Type">The device class to match.</param>
/// <param name="Major">The major number to match, or null for any major.</param>
/// <param name="Minor">The minor number to match, or null for any minor.</param>
/// <param name="Access">The device operations granted by this rule.</param>
public sealed record SandboxDeviceRule(SandboxDeviceType Type, uint? Major, uint? Minor, SandboxDeviceAccess Access);

/// <summary>
/// A cgroup device allowlist (BPF_PROG_TYPE_CGROUP_DEVICE): a device open or mknod is permitted only
/// when a rule matches its type and numbers and covers every requested operation; everything else is
/// denied with EPERM. Attached with BPF_F_ALLOW_MULTI, so policies of ancestor cgroups still apply.
/// </summary>
public sealed class SandboxDevicePolicy
{
    /// <summary>The maximum number of device rules supported by the verifier-constrained program.</summary>
    public const int MaximumRules = 64;

    private SandboxDevicePolicy(IReadOnlyList<SandboxDeviceRule> rules)
    {
        Rules = rules;
    }

    /// <summary>The ordered device allow rules compiled into the cgroup program.</summary>
    public IReadOnlyList<SandboxDeviceRule> Rules { get; }

    /// <summary>The memory character devices null (1:3), zero (1:5), full (1:7), random (1:8), and urandom (1:9), read and write only.</summary>
    public static SandboxDevicePolicy StandardCharacterDevices { get; } = Allow(
        [.. new uint[] { 3, 5, 7, 8, 9 }.Select(static minor =>
            new SandboxDeviceRule(SandboxDeviceType.Character, 1, minor, SandboxDeviceAccess.ReadWrite))]);

    /// <summary>Denies every device operation.</summary>
    public static SandboxDevicePolicy DenyAll { get; } = new([]);

    /// <summary>Creates a device allowlist from validated rules.</summary>
    public static SandboxDevicePolicy Allow(IEnumerable<SandboxDeviceRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        SandboxDeviceRule[] list = [.. rules];
        if (list.Length > MaximumRules)
        {
            throw new ArgumentException("At most 64 device rules are supported.", nameof(rules));
        }

        foreach (var rule in list)
        {
            ArgumentNullException.ThrowIfNull(rule, nameof(rules));
            if (!Enum.IsDefined(rule.Type) || rule.Access == SandboxDeviceAccess.None ||
                (rule.Access & ~(SandboxDeviceAccess.MakeNode | SandboxDeviceAccess.ReadWrite)) != 0)
            {
                throw new ArgumentException("Device rules need a defined type and at least one access bit.", nameof(rules));
            }
        }

        return new SandboxDevicePolicy(list);
    }
}

/// <summary>Verdict for <see cref="SandboxEgressPolicy"/>.</summary>
public enum SandboxEgressAction
{
    /// <summary>Deny the matching egress operation with <c>EPERM</c>.</summary>
    Deny = 0,

    /// <summary>Allow the matching egress operation.</summary>
    Allow = 1,
}

/// <summary>Transport protocols an egress rule applies to.</summary>
[Flags]
public enum SandboxEgressProtocols
{
    /// <summary>Match TCP connect operations.</summary>
    Tcp = 1,

    /// <summary>Match UDP connect or unconnected sendmsg operations.</summary>
    Udp = 2,

    /// <summary>Any protocol, including ones other than TCP and UDP.</summary>
    Any = 4,
}

/// <summary>An egress rule: destination network, protocols, and an inclusive destination port range.</summary>
/// <param name="Action">The verdict when the rule matches.</param>
/// <param name="Destination">The destination IP network to match.</param>
/// <param name="Protocols">The transport protocols matched by the rule.</param>
/// <param name="FirstPort">The first destination port in the inclusive range.</param>
/// <param name="LastPort">The last destination port in the inclusive range.</param>
public sealed record SandboxEgressRule(
    SandboxEgressAction Action,
    IPNetwork Destination,
    SandboxEgressProtocols Protocols = SandboxEgressProtocols.Any,
    ushort FirstPort = 0,
    ushort LastPort = ushort.MaxValue);

/// <summary>
/// A per-sandbox egress policy (BPF_PROG_TYPE_CGROUP_SOCK_ADDR on connect and unconnected UDP sendmsg for
/// IPv4 and IPv6). Rules are evaluated in order and the first match decides; otherwise the default
/// applies. IPv4-mapped IPv6 destinations are evaluated against the IPv4 rules only (rules cannot name IPv4-mapped networks). Denied operations fail
/// with EPERM. Raw and packet sockets (which need CAP_NET_RAW) and unconnected ICMP ping sockets are not
/// governed; combine with seccomp socket-family rules and capability reduction.
/// </summary>
public sealed class SandboxEgressPolicy
{
    /// <summary>The maximum number of egress rules supported by each verifier-constrained program.</summary>
    public const int MaximumRules = 64;

    private SandboxEgressPolicy(SandboxEgressAction defaultAction, IReadOnlyList<SandboxEgressRule> rules)
    {
        DefaultAction = defaultAction;
        Rules = rules;
    }

    /// <summary>The action used when no egress rule matches.</summary>
    public SandboxEgressAction DefaultAction { get; }

    /// <summary>The ordered egress rules compiled into the cgroup programs.</summary>
    public IReadOnlyList<SandboxEgressRule> Rules { get; }

    /// <summary>Creates a validated egress policy.</summary>
    public static SandboxEgressPolicy Create(SandboxEgressAction defaultAction, IEnumerable<SandboxEgressRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        if (!Enum.IsDefined(defaultAction))
        {
            throw new ArgumentOutOfRangeException(nameof(defaultAction));
        }

        SandboxEgressRule[] list = [.. rules];
        if (list.Length > MaximumRules)
        {
            throw new ArgumentException("At most 64 egress rules are supported.", nameof(rules));
        }

        foreach (var rule in list)
        {
            ArgumentNullException.ThrowIfNull(rule, nameof(rules));
            if (!Enum.IsDefined(rule.Action) || rule.Protocols == 0 ||
                (rule.Protocols & ~(SandboxEgressProtocols.Tcp | SandboxEgressProtocols.Udp | SandboxEgressProtocols.Any)) != 0 ||
                rule.FirstPort > rule.LastPort ||
                rule.Destination.BaseAddress.IsIPv4MappedToIPv6 ||
                rule.Destination.BaseAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            {
                throw new ArgumentException("Egress rules need a defined action, protocols, an IP network that is not IPv4-mapped, and an ordered port range.", nameof(rules));
            }
        }

        return new SandboxEgressPolicy(defaultAction, list);
    }
}
