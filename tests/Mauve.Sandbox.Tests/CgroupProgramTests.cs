using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Mauve.Sandbox.Bpf;

namespace Mauve.Sandbox.Tests;

/// <summary>Evaluates the generated cgroup device and egress programs with <see cref="BpfInterpreter"/>.</summary>
[TestClass]
public sealed class CgroupProgramTests
{
    private const uint Tcp = 6;
    private const uint Udp = 17;

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-015 cgroup eBPF device allowlist")]
    [DataRow(SandboxDeviceType.Character, 1U, 3U, SandboxDeviceAccess.Read, true)]
    [DataRow(SandboxDeviceType.Character, 1U, 9U, SandboxDeviceAccess.ReadWrite, true)]
    [DataRow(SandboxDeviceType.Character, 1U, 3U, SandboxDeviceAccess.MakeNode, false)]
    [DataRow(SandboxDeviceType.Character, 1U, 1U, SandboxDeviceAccess.Read, false)]
    [DataRow(SandboxDeviceType.Character, 5U, 1U, SandboxDeviceAccess.Write, false)]
    [DataRow(SandboxDeviceType.Block, 1U, 3U, SandboxDeviceAccess.Read, false)]
    [DataRow(SandboxDeviceType.Block, 8U, 0U, SandboxDeviceAccess.Read, false)]
    public void Standard_character_devices_allow_only_memory_devices(
        SandboxDeviceType type, uint major, uint minor, SandboxDeviceAccess access, bool allowed)
    {
        var program = CgroupPrograms.GenerateDeviceProgram(SandboxDevicePolicy.StandardCharacterDevices);

        Assert.AreEqual(allowed ? 1UL : 0UL, BpfInterpreter.Run(program, Device(type, major, minor, access)));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-015 cgroup eBPF device allowlist")]
    public void Wildcard_device_rules_and_deny_all_behave_as_documented()
    {
        var anyTty = CgroupPrograms.GenerateDeviceProgram(SandboxDevicePolicy.Allow(
            [new SandboxDeviceRule(SandboxDeviceType.Any, 136, null, SandboxDeviceAccess.ReadWrite)]));
        var denyAll = CgroupPrograms.GenerateDeviceProgram(SandboxDevicePolicy.DenyAll);

        Assert.AreEqual(1UL, BpfInterpreter.Run(anyTty, Device(SandboxDeviceType.Character, 136, 4, SandboxDeviceAccess.Write)));
        Assert.AreEqual(1UL, BpfInterpreter.Run(anyTty, Device(SandboxDeviceType.Block, 136, 0, SandboxDeviceAccess.Read)));
        Assert.AreEqual(0UL, BpfInterpreter.Run(anyTty, Device(SandboxDeviceType.Character, 137, 0, SandboxDeviceAccess.Read)));
        Assert.AreEqual(0UL, BpfInterpreter.Run(denyAll, Device(SandboxDeviceType.Character, 1, 3, SandboxDeviceAccess.Read)));
        _ = Assert.Throws<ArgumentException>(() => SandboxDevicePolicy.Allow(
            [new SandboxDeviceRule(SandboxDeviceType.Character, 1, 3, SandboxDeviceAccess.None)]));
        _ = Assert.Throws<ArgumentException>(() => SandboxDevicePolicy.Allow(
            [new SandboxDeviceRule((SandboxDeviceType)7, 1, 3, SandboxDeviceAccess.Read)]));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-016 cgroup eBPF egress policy")]
    [DataRow("169.254.169.254", 80, Tcp, false)]
    [DataRow("169.254.0.1", 53, Udp, false)]
    [DataRow("168.63.129.16", 80, Tcp, false)]
    [DataRow("168.63.129.17", 80, Tcp, true)]
    [DataRow("8.8.8.8", 53, Udp, true)]
    [DataRow("::ffff:169.254.169.254", 80, Tcp, false)]
    [DataRow("::ffff:168.63.129.16", 32526, Tcp, false)]
    [DataRow("::ffff:1.1.1.1", 443, Tcp, true)]
    [DataRow("2001:db8::1", 443, Tcp, true)]
    [DataRow("fe80::1", 443, Tcp, true)]
    public void Platform_denylist_blocks_link_local_and_wireserver(string address, int port, uint protocol, bool allowed)
    {
        var policy = SandboxEgressPolicy.Create(
            SandboxEgressAction.Allow,
            [
                new SandboxEgressRule(SandboxEgressAction.Deny, IPNetwork.Parse("169.254.0.0/16")),
                new SandboxEgressRule(SandboxEgressAction.Deny, IPNetwork.Parse("168.63.129.16/32")),
            ]);

        Assert.AreEqual(allowed ? 1UL : 0UL, Evaluate(policy, address, port, protocol));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-016 cgroup eBPF egress policy")]
    [DataRow("10.1.2.3", 443, Tcp, true)]
    [DataRow("10.1.2.3", 80, Tcp, false)]
    [DataRow("10.1.2.3", 443, Udp, false)]
    [DataRow("10.0.0.1", 443, Tcp, false)]
    [DataRow("11.0.0.1", 443, Tcp, false)]
    [DataRow("2001:db8:ffff::5", 53, Udp, true)]
    [DataRow("2001:db8:ffff::5", 53, Tcp, true)]
    [DataRow("2001:db8:ffff::5", 54, Udp, false)]
    [DataRow("2001:db9::5", 53, Udp, false)]
    [DataRow("::ffff:10.1.2.3", 443, Tcp, true)]
    [DataRow("::ffff:10.1.2.3", 444, Tcp, false)]
    public void Default_deny_policies_allow_only_matching_rules_in_order(string address, int port, uint protocol, bool allowed)
    {
        var policy = SandboxEgressPolicy.Create(
            SandboxEgressAction.Deny,
            [
                new SandboxEgressRule(SandboxEgressAction.Deny, IPNetwork.Parse("10.0.0.1/32")),
                new SandboxEgressRule(SandboxEgressAction.Allow, IPNetwork.Parse("10.0.0.0/8"), SandboxEgressProtocols.Tcp, 443, 443),
                new SandboxEgressRule(
                    SandboxEgressAction.Allow,
                    IPNetwork.Parse("2001:db8::/32"),
                    SandboxEgressProtocols.Tcp | SandboxEgressProtocols.Udp,
                    53,
                    53),
            ]);

        Assert.AreEqual(allowed ? 1UL : 0UL, Evaluate(policy, address, port, protocol));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-016 cgroup eBPF egress policy")]
    public void Egress_rules_reject_mapped_networks_and_inverted_port_ranges()
    {
        _ = Assert.Throws<ArgumentException>(() => SandboxEgressPolicy.Create(
            SandboxEgressAction.Allow,
            [new SandboxEgressRule(SandboxEgressAction.Deny, IPNetwork.Parse("::ffff:10.0.0.0/104"))]));
        _ = Assert.Throws<ArgumentException>(() => SandboxEgressPolicy.Create(
            SandboxEgressAction.Allow,
            [new SandboxEgressRule(SandboxEgressAction.Deny, IPNetwork.Parse("10.0.0.0/8"), FirstPort: 10, LastPort: 9)]));
        _ = Assert.Throws<ArgumentException>(() => SandboxEgressPolicy.Create(
            SandboxEgressAction.Allow,
            [new SandboxEgressRule(SandboxEgressAction.Deny, IPNetwork.Parse("10.0.0.0/8"), 0)]));
        _ = Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => SandboxEgressPolicy.Create((SandboxEgressAction)3, []));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-016 cgroup eBPF egress policy")]
    public void Networks_split_into_host_order_words_and_masks()
    {
        var (v4, v4Masks) = CgroupPrograms.Split(IPNetwork.Parse("10.0.0.0/8"));
        var (v6, v6Masks) = CgroupPrograms.Split(IPNetwork.Parse("2001:db8:ff00::/40"));

        Assert.AreSequenceEqual([0x0a000000U], v4);
        Assert.AreSequenceEqual([0xff000000U], v4Masks);
        Assert.AreSequenceEqual([0x20010db8U, 0xff000000U, 0U, 0U], v6);
        Assert.AreSequenceEqual([uint.MaxValue, 0xff000000U, 0U, 0U], v6Masks);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-016 cgroup eBPF egress policy")]
    public void The_largest_policies_stay_within_the_instruction_limit()
    {
        var rules = Enumerable.Range(0, SandboxEgressPolicy.MaximumRules)
            .Select(index => new SandboxEgressRule(
                SandboxEgressAction.Deny,
                IPNetwork.Parse(index % 2 == 0 ? $"10.{index}.0.0/16" : $"2001:db8:{index:x}::/48"),
                SandboxEgressProtocols.Tcp | SandboxEgressProtocols.Udp,
                1,
                1024))
            .ToArray();
        var policy = SandboxEgressPolicy.Create(SandboxEgressAction.Allow, rules);

        Assert.IsGreaterThanOrEqualTo(1, CgroupPrograms.GenerateEgressProgram(policy, AddressFamily.InterNetworkV6).Length);

        Assert.IsLessThanOrEqualTo(BpfAssembler.MaximumInstructions, CgroupPrograms.GenerateEgressProgram(policy, AddressFamily.InterNetworkV6).Length);
        Assert.IsGreaterThanOrEqualTo(1, CgroupPrograms.GenerateEgressProgram(policy, AddressFamily.InterNetwork).Length);
        Assert.IsLessThanOrEqualTo(BpfAssembler.MaximumInstructions, CgroupPrograms.GenerateEgressProgram(policy, AddressFamily.InterNetwork).Length);
    }

    private static ulong Evaluate(SandboxEgressPolicy policy, string address, int port, uint protocol)
    {
        var ip = IPAddress.Parse(address);
        var program = CgroupPrograms.GenerateEgressProgram(policy, ip.AddressFamily);
        return BpfInterpreter.Run(program, SocketAddress(ip, (ushort)port, protocol));
    }

    private static byte[] Device(SandboxDeviceType type, uint major, uint minor, SandboxDeviceAccess access)
    {
        var context = new byte[12];
        BinaryPrimitives.WriteUInt32LittleEndian(context, ((uint)access << 16) | (uint)type);
        BinaryPrimitives.WriteUInt32LittleEndian(context.AsSpan(CgroupPrograms.DeviceMajorOffset), major);
        BinaryPrimitives.WriteUInt32LittleEndian(context.AsSpan(CgroupPrograms.DeviceMinorOffset), minor);
        return context;
    }

    // struct bpf_sock_addr: user_ip4/user_ip6 and user_port hold network-order bytes.
    private static byte[] SocketAddress(IPAddress address, ushort port, uint protocol)
    {
        var context = new byte[40];
        var bytes = address.GetAddressBytes();
        bytes.CopyTo(context.AsSpan(bytes.Length == 4 ? CgroupPrograms.UserIp4Offset : CgroupPrograms.UserIp6Offset));
        BinaryPrimitives.WriteUInt16BigEndian(context.AsSpan(CgroupPrograms.UserPortOffset), port);
        BinaryPrimitives.WriteUInt32LittleEndian(context.AsSpan(CgroupPrograms.ProtocolOffset), protocol);
        return context;
    }
}
