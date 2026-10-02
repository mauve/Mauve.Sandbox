using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Mauve.Sandbox.Interop;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox.Bpf;

/// <summary>
/// Generates, loads, and attaches the cgroup device and egress programs. Programs are hand-assembled
/// from a small opcode subset, call no helpers, and contain no loops. They are attached with the legacy
/// BPF_PROG_ATTACH and BPF_F_ALLOW_MULTI, so they stay attached until the cgroup is removed and ancestor
/// programs keep applying.
/// </summary>
internal static class CgroupPrograms
{
    public const int ProgramTypeCgroupDevice = 15;
    public const int ProgramTypeCgroupSocketAddress = 18;
    public const int AttachCgroupDevice = 6;
    public const int AttachInet4Connect = 10;
    public const int AttachInet6Connect = 11;
    public const int AttachUdp4SendMessage = 14;
    public const int AttachUdp6SendMessage = 15;

    // struct bpf_cgroup_dev_ctx and struct bpf_sock_addr field offsets.
    public const short DeviceAccessTypeOffset = 0;
    public const short DeviceMajorOffset = 4;
    public const short DeviceMinorOffset = 8;
    public const short UserIp4Offset = 4;
    public const short UserIp6Offset = 8;
    public const short UserPortOffset = 24;
    public const short ProtocolOffset = 36;

    public const uint ProtocolTcp = 6;
    public const uint ProtocolUdp = 17;

    private const int CommandProgramLoad = 5;
    private const int CommandProgramAttach = 8;
    private const uint AllowMulti = 2;
    private const int AttributeSize = 128;
    private const int LogSize = 16 * 1024;

    // The programs call no helpers, so the license string gates nothing.
    private static readonly byte[] License = "Dual MIT/GPL\0"u8.ToArray();

    public static void AttachDevicePolicy(SafeHandle cgroup, SandboxDevicePolicy policy)
    {
        using var program = Load(ProgramTypeCgroupDevice, 0, GenerateDeviceProgram(policy), "ms_devices");
        Attach(cgroup, program, AttachCgroupDevice);
    }

    public static void AttachEgressPolicy(SafeHandle cgroup, SandboxEgressPolicy policy)
    {
        var inet4 = GenerateEgressProgram(policy, AddressFamily.InterNetwork);
        var inet6 = GenerateEgressProgram(policy, AddressFamily.InterNetworkV6);
        foreach (var (attachType, code) in new[]
                 {
                     (AttachInet4Connect, inet4),
                     (AttachUdp4SendMessage, inet4),
                     (AttachInet6Connect, inet6),
                     (AttachUdp6SendMessage, inet6),
                 })
        {
            using var program = Load(ProgramTypeCgroupSocketAddress, attachType, code, "ms_egress");
            Attach(cgroup, program, attachType);
        }
    }

    /// <summary>Allows (returns 1) a device access only when a rule matches and covers every requested bit.</summary>
    public static BpfInstruction[] GenerateDeviceProgram(SandboxDevicePolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var assembler = new BpfAssembler();
        assembler.LoadWord(2, 1, DeviceAccessTypeOffset);
        assembler.Move32(3, 2);
        assembler.And32(3, 0xffff);
        assembler.RightShift32(2, 16);
        assembler.LoadWord(4, 1, DeviceMajorOffset);
        assembler.LoadWord(5, 1, DeviceMinorOffset);
        foreach (var rule in policy.Rules)
        {
            var next = assembler.NewLabel();
            if (rule.Type != SandboxDeviceType.Any)
            {
                assembler.JumpIf(BpfOpcode.JumpNotEqual32Immediate, 3, (uint)rule.Type, next);
            }

            if (rule.Major is { } major)
            {
                assembler.JumpIf(BpfOpcode.JumpNotEqual32Immediate, 4, major, next);
            }

            if (rule.Minor is { } minor)
            {
                assembler.JumpIf(BpfOpcode.JumpNotEqual32Immediate, 5, minor, next);
            }

            assembler.Move32(6, 2);
            assembler.And32(6, ~(uint)rule.Access & 0xffff);
            assembler.JumpIf(BpfOpcode.JumpNotEqual32Immediate, 6, 0, next);
            assembler.Return(1);
            assembler.Mark(next);
        }

        assembler.Return(0);
        return assembler.Build();
    }

    /// <summary>
    /// Generates the program for one address family. The IPv6 program evaluates IPv4-mapped destinations
    /// (::ffff:a.b.c.d) against the IPv4 rules, so a dual-stack socket cannot bypass them.
    /// </summary>
    public static BpfInstruction[] GenerateEgressProgram(SandboxEgressPolicy policy, AddressFamily family)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var assembler = new BpfAssembler();
        var fallback = policy.DefaultAction == SandboxEgressAction.Allow ? 1 : 0;
        if (family == AddressFamily.InterNetwork)
        {
            assembler.LoadWord(2, 1, UserIp4Offset);
            assembler.ToHostOrder(2, 32);
            LoadPortAndProtocol(assembler, 3, 4);
            EmitRules(assembler, policy, AddressFamily.InterNetwork, [2], 3, 4, 5);
            assembler.Return(fallback);
            return assembler.Build();
        }

        byte[] words = [2, 3, 4, 5];
        for (var index = 0; index < words.Length; index++)
        {
            assembler.LoadWord(words[index], 1, (short)(UserIp6Offset + (index * 4)));
            assembler.ToHostOrder(words[index], 32);
        }

        LoadPortAndProtocol(assembler, 6, 7);
        var native = assembler.NewLabel();
        assembler.JumpIf(BpfOpcode.JumpNotEqual32Immediate, 2, 0, native);
        assembler.JumpIf(BpfOpcode.JumpNotEqual32Immediate, 3, 0, native);
        assembler.JumpIf(BpfOpcode.JumpNotEqual32Immediate, 4, 0xffff, native);
        EmitRules(assembler, policy, AddressFamily.InterNetwork, [5], 6, 7, 8);
        assembler.Return(fallback);
        assembler.Mark(native);
        EmitRules(assembler, policy, AddressFamily.InterNetworkV6, words, 6, 7, 8);
        assembler.Return(fallback);
        return assembler.Build();
    }

    /// <summary>Host-order 32-bit words and masks of a network.</summary>
    public static (uint[] Words, uint[] Masks) Split(IPNetwork network)
    {
        var bytes = network.BaseAddress.GetAddressBytes();
        var words = new uint[bytes.Length / 4];
        var masks = new uint[words.Length];
        var remaining = network.PrefixLength;
        for (var index = 0; index < words.Length; index++)
        {
            var bits = Math.Clamp(remaining, 0, 32);
            masks[index] = bits == 0 ? 0 : uint.MaxValue << (32 - bits);
            words[index] = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(index * 4)) & masks[index];
            remaining -= bits;
        }

        return (words, masks);
    }

    private static void LoadPortAndProtocol(BpfAssembler assembler, byte port, byte protocol)
    {
        assembler.LoadWord(port, 1, UserPortOffset);
        assembler.ToHostOrder(port, 16);
        assembler.LoadWord(protocol, 1, ProtocolOffset);
    }

    private static void EmitRules(
        BpfAssembler assembler,
        SandboxEgressPolicy policy,
        AddressFamily family,
        byte[] address,
        byte port,
        byte protocol,
        byte scratch)
    {
        foreach (var rule in policy.Rules)
        {
            if (rule.Destination.BaseAddress.AddressFamily != family)
            {
                continue;
            }

            var next = assembler.NewLabel();
            EmitProtocolCheck(assembler, rule.Protocols, protocol, next);
            var (words, masks) = Split(rule.Destination);
            for (var index = 0; index < words.Length; index++)
            {
                if (masks[index] == 0)
                {
                    continue;
                }

                assembler.Move32(scratch, address[index]);
                assembler.And32(scratch, masks[index]);
                assembler.JumpIf(BpfOpcode.JumpNotEqual32Immediate, scratch, words[index], next);
            }

            if (rule.FirstPort > 0)
            {
                assembler.JumpIf(BpfOpcode.JumpLess32Immediate, port, rule.FirstPort, next);
            }

            if (rule.LastPort < ushort.MaxValue)
            {
                assembler.JumpIf(BpfOpcode.JumpGreater32Immediate, port, rule.LastPort, next);
            }

            assembler.Return(rule.Action == SandboxEgressAction.Allow ? 1 : 0);
            assembler.Mark(next);
        }
    }

    private static void EmitProtocolCheck(BpfAssembler assembler, SandboxEgressProtocols protocols, byte protocol, int next)
    {
        if ((protocols & SandboxEgressProtocols.Any) != 0)
        {
            return;
        }

        var tcp = (protocols & SandboxEgressProtocols.Tcp) != 0;
        var udp = (protocols & SandboxEgressProtocols.Udp) != 0;
        if (tcp && udp)
        {
            var matched = assembler.NewLabel();
            assembler.JumpIf(BpfOpcode.JumpEqual32Immediate, protocol, ProtocolTcp, matched);
            assembler.JumpIf(BpfOpcode.JumpNotEqual32Immediate, protocol, ProtocolUdp, next);
            assembler.Mark(matched);
            return;
        }

        assembler.JumpIf(BpfOpcode.JumpNotEqual32Immediate, protocol, tcp ? ProtocolTcp : ProtocolUdp, next);
    }

    private static unsafe SafeFileHandle Load(int programType, int expectedAttachType, BpfInstruction[] code, string name)
    {
        var instructions = new byte[code.Length * BpfInstruction.Size];
        for (var index = 0; index < code.Length; index++)
        {
            code[index].WriteTo(instructions.AsSpan(index * BpfInstruction.Size));
        }

        var log = new byte[LogSize];
        var attribute = stackalloc byte[AttributeSize];
        for (var attempt = 0; attempt < 2; attempt++)
        {
            new Span<byte>(attribute, AttributeSize).Clear();
            fixed (byte* instructionPointer = instructions)
            fixed (byte* licensePointer = License)
            fixed (byte* logPointer = log)
            {
                var span = new Span<byte>(attribute, AttributeSize);
                BinaryPrimitives.WriteUInt32LittleEndian(span, (uint)programType);
                BinaryPrimitives.WriteUInt32LittleEndian(span[4..], (uint)code.Length);
                BinaryPrimitives.WriteUInt64LittleEndian(span[8..], (ulong)instructionPointer);
                BinaryPrimitives.WriteUInt64LittleEndian(span[16..], (ulong)licensePointer);
                if (attempt == 1)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(span[24..], 1);
                    BinaryPrimitives.WriteUInt32LittleEndian(span[28..], LogSize);
                    BinaryPrimitives.WriteUInt64LittleEndian(span[32..], (ulong)logPointer);
                }

                _ = Encoding.ASCII.GetBytes(name, span.Slice(48, 15));
                BinaryPrimitives.WriteUInt32LittleEndian(span[68..], (uint)expectedAttachType);
                var descriptor = LibC.SyscallBpf(LibC.SysBpf, CommandProgramLoad, attribute, AttributeSize);
                if (descriptor >= 0)
                {
                    return new SafeFileHandle((nint)descriptor, ownsHandle: true);
                }
            }

            var error = Marshal.GetLastPInvokeError();
            if (error is LibC.Eperm or LibC.Eacces || attempt == 1)
            {
                var verifier = Encoding.UTF8.GetString(log.AsSpan(0, Math.Max(0, log.AsSpan().IndexOf((byte)0)))).Trim();
                var detail = verifier.Length == 0 ? $"load {name}" : $"load {name}: {Truncate(verifier)}";
                throw Failure(error, detail);
            }
        }

        throw Failure(0, $"load {name}");
    }

    private static unsafe void Attach(SafeHandle cgroup, SafeFileHandle program, int attachType)
    {
        var addedCgroup = false;
        var addedProgram = false;
        try
        {
            cgroup.DangerousAddRef(ref addedCgroup);
            program.DangerousAddRef(ref addedProgram);
            var attribute = stackalloc byte[AttributeSize];
            var span = new Span<byte>(attribute, AttributeSize);
            span.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(span, (uint)cgroup.DangerousGetHandle());
            BinaryPrimitives.WriteUInt32LittleEndian(span[4..], (uint)program.DangerousGetHandle());
            BinaryPrimitives.WriteUInt32LittleEndian(span[8..], (uint)attachType);
            BinaryPrimitives.WriteUInt32LittleEndian(span[12..], AllowMulti);
            if (LibC.SyscallBpf(LibC.SysBpf, CommandProgramAttach, attribute, AttributeSize) != 0)
            {
                throw Failure(Marshal.GetLastPInvokeError(), $"attach program type {attachType}");
            }
        }
        finally
        {
            if (addedProgram)
            {
                program.DangerousRelease();
            }

            if (addedCgroup)
            {
                cgroup.DangerousRelease();
            }
        }
    }

    private static string Truncate(string verifier)
    {
        var flattened = verifier.ReplaceLineEndings(" | ");
        return flattened.Length <= 512 ? flattened : flattened[^512..];
    }

    private static SandboxException Failure(int error, string detail) =>
        error is LibC.Eperm or LibC.Eacces
            ? new SandboxException(SandboxErrorCodes.Unsupported, SandboxFailureCategory.Unsupported, SandboxStage.Cgroup, error, $"{detail}: eBPF cgroup programs need root (CAP_BPF and CAP_NET_ADMIN)")
            : new SandboxException(SandboxErrorCodes.BpfFailed, SandboxFailureCategory.Bpf, SandboxStage.Cgroup, error, detail);
}

