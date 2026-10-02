using System.Runtime.InteropServices;

namespace Mauve.Sandbox;

/// <summary>
/// Attaches the cgroup eBPF policies to a caller-owned cgroup v2 directory (FEAT-20-015, FEAT-20-016).
/// A library-managed cgroup attaches them through <see cref="SandboxCgroupOptions"/>; this entry point is
/// for callers that create and own the cgroup themselves and pass it with
/// <see cref="SandboxBuilder.WithCgroup(SafeHandle)"/>. Programs are attached with BPF_F_ALLOW_MULTI and
/// stay attached until the cgroup is removed. Requires CAP_SYS_ADMIN (and CAP_BPF/CAP_NET_ADMIN where
/// split) on a kernel with CONFIG_BPF_SYSCALL and CONFIG_CGROUP_BPF; failures throw a
/// <see cref="SandboxException"/> with code <c>MS-SANDBOX-0015</c>, or <c>MS-SANDBOX-0004</c> (unsupported) when the
/// kernel denies the operation for lack of privileges.
/// </summary>
public static class SandboxBpf
{
    /// <summary>Attaches a device allowlist to the cgroup directory opened as <paramref name="cgroup"/>.</summary>
    public static void AttachDevicePolicy(SafeHandle cgroup, SandboxDevicePolicy policy)
    {
        ArgumentNullException.ThrowIfNull(cgroup);
        ArgumentNullException.ThrowIfNull(policy);
        Bpf.CgroupPrograms.AttachDevicePolicy(cgroup, policy);
    }

    /// <summary>Attaches an egress policy (IPv4/IPv6 connect and UDP sendmsg) to the cgroup directory opened as <paramref name="cgroup"/>.</summary>
    public static void AttachEgressPolicy(SafeHandle cgroup, SandboxEgressPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(cgroup);
        ArgumentNullException.ThrowIfNull(policy);
        Bpf.CgroupPrograms.AttachEgressPolicy(cgroup, policy);
    }
}
