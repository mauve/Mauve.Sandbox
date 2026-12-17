using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Mauve.Sandbox.Interop;
using Mauve.Sandbox.Protocol;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox.Tests;

[TestClass]
public sealed class ProtocolTests
{
    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-002 Versioned bounded control protocol")]
    public void Spec_records_follow_the_launcher_order_and_layout()
    {
        var spec = SandboxBuilderTests.Valid()
            .WithEnvironment("A", "1")
            .WithHostname("box")
            .AddMount(SandboxMount.Tmpfs("/tmp", 1 << 20))
            .WithResourceLimit(SandboxResource.OpenFiles, 64, 128)
            .AddCapability(SandboxCapability.NetBindService)
            .WithLifetime(SandboxLifetime.Detached)
            .Build();

        var records = SpecRecords.Read(SpecWriter.Write(spec, [SandboxBarrier.BeforeExec], new Dictionary<int, SafeHandle>(), []));
        var tags = records.Select(record => (SpecTag)record.Tag).Distinct().ToArray();

        Assert.AreSequenceEqual(
            [
                SpecTag.Privilege, SpecTag.Namespaces, SpecTag.Network, SpecTag.UserIdMap, SpecTag.GroupIdMap,
                SpecTag.Identity, SpecTag.Capabilities, SpecTag.ResourceLimit, SpecTag.Environment, SpecTag.Argument,
                SpecTag.Executable, SpecTag.WorkingDirectory, SpecTag.Hostname, SpecTag.RootFileSystem, SpecTag.Mount,
                SpecTag.Descriptor, SpecTag.Seccomp, SpecTag.Lifetime, SpecTag.Barriers,
            ], tags);
        Assert.AreEqual("A=1", SpecRecords.Text(SpecRecords.Single(records, (ushort)SpecTag.Environment)));
        Assert.AreEqual("/bin/true", SpecRecords.Text(SpecRecords.Single(records, (ushort)SpecTag.Argument)));
        Assert.AreEqual(1UL << (int)SandboxCapability.NetBindService, SpecRecords.U64(SpecRecords.Single(records, (ushort)SpecTag.Capabilities), 0));
        Assert.AreEqual((uint)SandboxBarrier.BeforeExec, SpecRecords.U32(SpecRecords.Single(records, (ushort)SpecTag.Barriers)));
        Assert.AreEqual((uint)SandboxLifetime.Detached, SpecRecords.U32(SpecRecords.Single(records, (ushort)SpecTag.Lifetime)));

        var mount = SpecRecords.Single(records, (ushort)SpecTag.Mount);
        Assert.AreEqual(1U, SpecRecords.U32(mount));
        Assert.AreEqual(4U, SpecRecords.U32(mount, 12));
        Assert.AreEqual(1UL << 20, SpecRecords.U64(mount, 16));
        Assert.AreEqual("/tmp", Encoding.UTF8.GetString(mount, 32, 4));

        var limit = SpecRecords.Single(records, (ushort)SpecTag.ResourceLimit);
        Assert.AreEqual(64UL, SpecRecords.U64(limit, 8));
        Assert.AreEqual(128UL, SpecRecords.U64(limit, 16));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-005 Root filesystem, mounts, and exec reachability")]
    public void Root_file_system_options_serialize_as_rootfs_flags()
    {
        var spec = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystem("/", SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();

        var records = SpecRecords.Read(SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle>(), []));
        var root = SpecRecords.Single(records, (ushort)SpecTag.RootFileSystem);

        Assert.AreEqual(LauncherProtocol.RootFileSystemReadOnly | LauncherProtocol.RootFileSystemNoSetUid | LauncherProtocol.RootFileSystemNoDevices, SpecRecords.U32(root));
        Assert.AreEqual("/", SpecRecords.Text(root, 4));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-005 Root filesystem, mounts, and exec reachability")]
    public void Root_directory_handle_is_sent_by_descriptor_index()
    {
        using var root = new SafeFileHandle(0, ownsHandle: false);
        var spec = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystemHandle(root, SandboxMountOptions.ReadOnly | SandboxMountOptions.NoDevices)
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();
        var passed = new List<SafeHandle>();

        var records = SpecRecords.Read(SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle>(), passed));
        var entry = SpecRecords.Single(records, (ushort)SpecTag.RootFileSystemHandle);

        Assert.AreSequenceEqual([root], passed);
        Assert.AreEqual(LauncherProtocol.RootFileSystemReadOnly | LauncherProtocol.RootFileSystemNoDevices,
            SpecRecords.U32(entry));
        Assert.AreEqual(0U, SpecRecords.U32(entry, 4));
        Assert.DoesNotContain(record => record.Tag == (ushort)SpecTag.RootFileSystem, records);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-005 Root filesystem, mounts, and exec reachability")]
    public void Directory_handle_mount_is_sent_by_descriptor_index()
    {
        using var directory = new SafeFileHandle(0, ownsHandle: false);
        var spec = SandboxBuilderTests.Valid()
            .AddMount(SandboxMount.BindDirectoryHandle(directory, "/workspace"))
            .Build();
        var passed = new List<SafeHandle>();

        var records = SpecRecords.Read(SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle>(), passed));
        var mount = SpecRecords.Single(records, (ushort)SpecTag.Mount);

        Assert.AreSequenceEqual([directory], passed);
        Assert.AreEqual(7U, SpecRecords.U32(mount));
        Assert.AreEqual(0U, SpecRecords.U32(mount, 8));
        Assert.AreEqual("/workspace", Encoding.UTF8.GetString(mount, 32, 10));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-005 Root filesystem, mounts, and exec reachability")]
    public void File_handle_mount_is_sent_by_descriptor_index()
    {
        using var file = new SafeFileHandle(0, ownsHandle: false);
        var spec = SandboxBuilderTests.Valid()
            .AddMount(SandboxMount.BindFileHandle(file, "/workspace"))
            .Build();
        var passed = new List<SafeHandle>();

        var records = SpecRecords.Read(SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle>(), passed));
        var mount = SpecRecords.Single(records, (ushort)SpecTag.Mount);

        Assert.AreSequenceEqual([file], passed);
        Assert.AreEqual(8U, SpecRecords.U32(mount));
        Assert.AreEqual(0U, SpecRecords.U32(mount, 8));
        Assert.AreEqual("/workspace", Encoding.UTF8.GetString(mount, 32, 10));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-017 Generic filesystem mounts")]
    public void Filesystem_directory_parameter_passes_a_descriptor_index()
    {
        using var directory = new SafeFileHandle(0, ownsHandle: false);
        var spec = SandboxBuilderTests.Valid()
            .AddMount(SandboxMount.FileSystem("overlay", "overlay",
                [SandboxFileSystemParameter.Directory("lowerdir+", directory)], "/merged"))
            .Build();
        var passed = new List<SafeHandle>();

        var records = SpecRecords.Read(SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle>(), passed));
        var mount = SpecRecords.Single(records, (ushort)SpecTag.Mount);
        var parameterOffset = 32 + "/merged".Length + "overlay".Length + "overlay".Length;

        Assert.AreSequenceEqual([directory], passed);
        Assert.AreEqual(3U, SpecRecords.U32(mount, parameterOffset));
        Assert.AreEqual(4U, SpecRecords.U32(mount, parameterOffset + 8));
        Assert.AreEqual(0U, SpecRecords.U32(mount, parameterOffset + 12 + "lowerdir+".Length));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-006 Descriptor and stdio exposure policy")]
    public void Passed_descriptors_are_indexed_once_and_referenced_by_their_records()
    {
        using var shared = new SafeFileHandle(0, ownsHandle: false);
        using var pipeEnd = new SafeFileHandle(1, ownsHandle: false);
        var spec = SandboxBuilderTests.Valid()
            .WithDescriptor(5, SandboxDescriptor.Inherit(shared, SandboxDescriptorAccess.Read))
            .WithDescriptor(6, SandboxDescriptor.Inherit(shared, SandboxDescriptorAccess.Read, allowUnsafe: true))
            .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .WithStandardError(SandboxDescriptor.Close())
            .Build();
        var passed = new List<SafeHandle>();

        var records = SpecRecords.Read(SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle> { [1] = pipeEnd }, passed));
        var descriptors = records.Where(record => record.Tag == (ushort)SpecTag.Descriptor)
            .ToDictionary(record => SpecRecords.U32(record.Payload), record => record.Payload);

        Assert.AreSequenceEqual([pipeEnd, shared], passed);
        Assert.AreEqual((uint)DescriptorKind.Passed, SpecRecords.U32(descriptors[1], 4));
        Assert.AreEqual(0U, SpecRecords.U32(descriptors[1], 8));
        Assert.AreEqual((uint)SandboxDescriptorAccess.Write, SpecRecords.U32(descriptors[1], 12));
        Assert.AreEqual(1U, SpecRecords.U32(descriptors[5], 8));
        Assert.AreEqual(1U, SpecRecords.U32(descriptors[6], 8));
        Assert.AreEqual(0U, SpecRecords.U32(descriptors[5], 16));
        Assert.AreEqual(LauncherProtocol.DescriptorUnsafe, SpecRecords.U32(descriptors[6], 16));
        Assert.AreEqual((uint)DescriptorKind.Close, SpecRecords.U32(descriptors[2], 4));
        Assert.AreEqual(LauncherProtocol.NoIndex, SpecRecords.U32(descriptors[2], 8));
        Assert.AreEqual(0U, SpecRecords.U32(descriptors[2], 12));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-017 Generic filesystem mounts")]
    public void Filesystem_mounts_serialize_parameters_in_order()
    {
        var spec = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystemMount(
                "overlay",
                "overlay",
                [
                    SandboxFileSystemParameter.String("lowerdir+", "/lower1"),
                    SandboxFileSystemParameter.String("lowerdir+", "/lower2"),
                    SandboxFileSystemParameter.Flag("userxattr"),
                ],
                SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices | SandboxMountOptions.NoExecute)
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();

        var records = SpecRecords.Read(SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle>(), []));
        var root = SpecRecords.Single(records, (ushort)SpecTag.RootFileSystemMount);

        Assert.AreEqual((uint)MountType.FileSystem, SpecRecords.U32(root));
        Assert.AreEqual(14U, SpecRecords.U32(root, 4));
        Assert.AreEqual("/", Encoding.UTF8.GetString(root, 32, checked((int)SpecRecords.U32(root, 12))));
        Assert.Contains("overlay", Encoding.UTF8.GetString(root), StringComparison.Ordinal);
        Assert.Contains("lowerdir+", Encoding.UTF8.GetString(root), StringComparison.Ordinal);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-018 File-operation mode")]
    public void File_operation_batches_serialize_mode_directories_and_operations()
    {
        using var directory = new SafeFileHandle(0, ownsHandle: false);
        var builder = SandboxFileOperationBatch.Create();
        var root = builder.AddDirectory(directory);
        var batch = builder
            .WithUserMap(0, LibC.GetEffectiveUserId())
            .WithGroupMap(0, LibC.GetEffectiveGroupId())
            .ChangeOwner(root, "file", 0, 0)
            .Build();
        var passed = new List<SafeHandle>();

        var records = SpecRecords.Read(SpecWriter.Write(batch, passed));

        Assert.AreSequenceEqual([directory], passed);
        Assert.AreEqual((uint)SpecMode.FileOperations, SpecRecords.U32(SpecRecords.Single(records, (ushort)SpecTag.Mode)));
        Assert.AreEqual(0U, SpecRecords.U32(SpecRecords.Single(records, (ushort)SpecTag.OperationDirectory)));
        var operation = SpecRecords.Single(records, (ushort)SpecTag.FileOperation);
        Assert.AreEqual((uint)FileOperationKind.ChangeOwner, SpecRecords.U32(operation));
        Assert.AreEqual("file", SpecRecords.Text(operation, 48));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-007 Declarative seccomp via libseccomp")]
    public void Seccomp_rules_serialize_actions_predicates_and_names()
    {
        var policy = new SeccompPolicy(
            SeccompAction.Errno(1),
            [
                new SeccompRule("execve", SeccompAction.Allow),
                new SeccompRule(
                    "clone",
                    SeccompAction.Allow,
                    false,
                    new SeccompArgumentPredicate(0, SeccompComparison.MaskedEqual, 0, 0x7E020000)),
                new SeccompRule("clone3", SeccompAction.Errno(38), optional: true),
            ],
            logDenials: true);
        var spec = SandboxBuilderTests.Valid().WithSeccomp(policy).Build();

        var records = SpecRecords.Read(SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle>(), []));
        var header = SpecRecords.Single(records, (ushort)SpecTag.Seccomp);
        var rules = records.Where(record => record.Tag == (ushort)SpecTag.SeccompRule).Select(record => record.Payload).ToArray();

        Assert.AreEqual((uint)SeccompActionKind.Errno, SpecRecords.U32(header));
        Assert.AreEqual(1U, SpecRecords.U32(header, 4));
        Assert.AreEqual(LauncherProtocol.SeccompFlagLog, SpecRecords.U32(header, 8));
        Assert.HasCount(3, rules);
        Assert.AreEqual("execve", SpecRecords.Text(rules[0], 16));
        Assert.AreEqual(1U, SpecRecords.U32(rules[1], 12));
        Assert.AreEqual((uint)SeccompComparison.MaskedEqual, SpecRecords.U32(rules[1], 20));
        Assert.AreEqual(0x7E020000UL, SpecRecords.U64(rules[1], 32));
        Assert.AreEqual("clone", SpecRecords.Text(rules[1], 40));
        Assert.AreEqual(38U, SpecRecords.U32(rules[2], 4));
        Assert.AreEqual(LauncherProtocol.SeccompRuleOptional, SpecRecords.U32(rules[2], 8));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-002 Versioned bounded control protocol")]
    public void Oversized_specs_are_rejected_before_spawn()
    {
        var builder = SandboxBuilderTests.Valid();
        for (var index = 0; index < 70; index++)
        {
            _ = builder.WithEnvironment($"V{index}", new string('x', 4000));
        }

        var failure = Assert.ThrowsExactly<SandboxException>(
            () => SpecWriter.Write(builder.Build(), [], new Dictionary<int, SafeHandle>(), []));

        Assert.AreEqual(SandboxErrorCodes.SpecRejected, failure.Code);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-002 Versioned bounded control protocol")]
    public void Control_messages_are_framed_and_versioned()
    {
        var valid = Message(MessageType.Executed, []);
        var badMagic = (byte[])valid.Clone();
        badMagic[0] ^= 1;
        var badVersion = (byte[])valid.Clone();
        badVersion[4] = 3;
        var badLength = Message(MessageType.Stage, new byte[16]);
        BinaryPrimitives.WriteUInt32LittleEndian(badLength.AsSpan(8), 15);

        Assert.AreEqual(MessageType.Executed, ControlChannel.Parse(valid, null).Type);
        foreach (var malformed in new[] { badMagic, badVersion, badLength, valid[..11] })
        {
            Assert.AreEqual(SandboxErrorCodes.ProtocolViolation, Assert.ThrowsExactly<SandboxException>(() => ControlChannel.Parse(malformed, null)).Code);
        }
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-002 Versioned bounded control protocol")]
    public void Only_ready_and_notify_messages_may_carry_a_descriptor()
    {
        using var stray = new SafeFileHandle(0, ownsHandle: false);

        _ = Assert.ThrowsExactly<SandboxException>(() => ControlChannel.Parse(Message(MessageType.Executed, []), stray));
        _ = Assert.ThrowsExactly<SandboxException>(() => ControlChannel.Parse(Message(MessageType.Ready, new byte[8]), null));
        Assert.AreSame(stray, ControlChannel.Parse(Message(MessageType.Ready, new byte[8]), stray).Descriptor);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-002 Versioned bounded control protocol")]
    public void Failures_decode_stage_errno_category_and_bounded_detail()
    {
        var detail = "mount /proc"u8.ToArray();
        var payload = new byte[16 + detail.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(payload, (uint)SandboxStage.Mounts);
        BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(4), 13);
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(8), (uint)SandboxFailureCategory.DescriptorPolicy);
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(12), (uint)detail.Length);
        detail.CopyTo(payload, 16);

        var failure = SandboxProcess.DecodeFailure(payload);
        var truncated = SandboxProcess.DecodeFailure(payload.AsSpan(0, payload.Length - 1));

        Assert.AreEqual(SandboxErrorCodes.DescriptorRejected, failure.Code);
        Assert.AreEqual(SandboxStage.Mounts, failure.Stage);
        Assert.AreEqual(13, failure.ErrorNumber);
        Assert.AreEqual("mount /proc", failure.Detail);
        Assert.StartsWith("[MS-SANDBOX-0005]", failure.Message, StringComparison.Ordinal);
        Assert.AreEqual(SandboxErrorCodes.ProtocolViolation, truncated.Code);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-008 Lifetime, suspended start, and hooks")]
    public void Wait_status_decodes_exit_codes_signals_and_usage()
    {
        var exited = SandboxProcess.DecodeWaitStatus(3 << 8, 1500, 2500, 4096);
        var killed = SandboxProcess.DecodeWaitStatus(9, 0, 0, 0);
        var dumped = SandboxProcess.DecodeWaitStatus(0x80 | 31, 0, 0, 0);

        Assert.AreEqual(3, exited.ExitCode);
        Assert.IsNull(exited.Signal);
        Assert.AreEqual(TimeSpan.FromMicroseconds(1500), exited.UserTime);
        Assert.AreEqual(TimeSpan.FromMicroseconds(2500), exited.SystemTime);
        Assert.AreEqual(4096, exited.MaximumResidentSetKibibytes);
        Assert.IsNull(killed.ExitCode);
        Assert.AreEqual(9, killed.Signal);
        Assert.AreEqual(31, dumped.Signal);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-001 Verified launcher execution")]
    public void Elf_validation_accepts_only_native_64_bit_executables()
    {
        var header = new byte[20];
        header[0] = 0x7f;
        "ELF"u8.CopyTo(header.AsSpan(1));
        header[4] = 2;
        header[5] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(16), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(18), 62);

        LauncherProcess.ValidateElfHeader(header, Architecture.X64, "/launcher");
        AssertRejected(header, Architecture.Arm64);
        var bigEndian = (byte[])header.Clone();
        bigEndian[5] = 2;
        AssertRejected(bigEndian, Architecture.X64);
        var relocatable = (byte[])header.Clone();
        relocatable[16] = 1;
        AssertRejected(relocatable, Architecture.X64);
        AssertRejected(header[..19], Architecture.X64);
        AssertRejected(header, Architecture.X86);

        static void AssertRejected(byte[] header, Architecture architecture)
        {
            Assert.AreEqual(
                SandboxErrorCodes.LauncherVerificationFailed,
                Assert.ThrowsExactly<SandboxException>(() => LauncherProcess.ValidateElfHeader(header, architecture, "/launcher")).Code);
        }
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-011 Product-scoped diagnostic catalogue")]
    public void Diagnostic_catalogue_is_complete_and_stable()
    {
        var codes = SandboxErrorCodes.Definitions.Select(definition => definition.Code).ToArray();

        Assert.HasCount(codes.Length, codes.Distinct(StringComparer.Ordinal));
        foreach (var code in codes)
        {
            Assert.MatchesRegex("^MS-SANDBOX-[0-9]{4}$", code);
        }

        foreach (var definition in SandboxErrorCodes.Definitions)
        {
            Assert.StartsWith("FEAT-20-", definition.RequirementId, StringComparison.Ordinal);
        }
        foreach (var category in Enum.GetValues<SandboxFailureCategory>())
        {
            Assert.Contains(SandboxException.CodeFor(category), codes);
        }
    }

    private static byte[] Message(MessageType type, byte[] payload)
    {
        var message = new byte[LauncherProtocol.HeaderSize + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(message, LauncherProtocol.Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(4), LauncherProtocol.Version);
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(6), (ushort)type);
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(8), (uint)payload.Length);
        payload.CopyTo(message, LauncherProtocol.HeaderSize);
        return message;
    }
}
