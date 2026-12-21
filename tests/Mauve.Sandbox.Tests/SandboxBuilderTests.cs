using Mauve.Sandbox.Interop;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox.Tests;

[TestClass]
public sealed class SandboxBuilderTests
{
    private static readonly SeccompPolicy DenyByDefault = new(
        SeccompAction.Errno(1),
        [new SeccompRule("execve", SeccompAction.Allow), new SeccompRule("exit_group", SeccompAction.Allow)]);

    private static bool IsRoot => LibC.GetEffectiveUserId() == 0;

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-003 Fail-closed specification validation")]
    public void Build_requires_a_seccomp_policy()
    {
        var builder = SandboxBuilder.Create("/bin/true").WithRootFileSystem("/");

        var failure = Assert.ThrowsExactly<SandboxException>(builder.Build);

        Assert.AreEqual(SandboxErrorCodes.SpecRejected, failure.Code);
        Assert.AreEqual(SandboxFailureCategory.Spec, failure.Category);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-007 Declarative seccomp via libseccomp")]
    public void Build_requires_an_unconditional_execve_allow_unless_the_default_allows()
    {
        var conditional = new SeccompPolicy(
            SeccompAction.KillProcess,
            [new SeccompRule("execve", SeccompAction.Allow, false, new SeccompArgumentPredicate(0, SeccompComparison.Equal, 1))]);

        var failure = Assert.ThrowsExactly<SandboxException>(
            SandboxBuilder.Create("/bin/true").WithRootFileSystem("/").WithSeccomp(conditional).Build);

        Assert.Contains("execve", failure.Detail, StringComparison.Ordinal);
        _ = SandboxBuilder.Create("/bin/true").WithRootFileSystem("/").WithSeccomp(SeccompPolicy.AllowAll).Build();
        _ = SandboxBuilder.Create("/bin/true").WithRootFileSystem("/").WithSeccomp(DenyByDefault).Build();
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-005 Root filesystem, mounts, and exec reachability")]
    public void Build_requires_a_root_file_system_in_create_mode()
    {
        var failure = Assert.ThrowsExactly<SandboxException>(
            SandboxBuilder.Create("/bin/true").WithSeccomp(SeccompPolicy.AllowAll).Build);

        Assert.Contains("rootfs", failure.Detail, StringComparison.Ordinal);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-004 Privilege, namespaces, and identity mapping")]
    public void Build_rejects_missing_mandatory_namespaces_and_hostname_without_uts()
    {
        var withoutPid = Valid().WithNamespaces(SandboxNamespaces.User | SandboxNamespaces.Mount);
        var withoutUts = Valid().WithNamespaces(SandboxNamespaces.Required).WithHostname("box");

        Assert.Contains("mandatory", Assert.ThrowsExactly<SandboxException>(withoutPid.Build).Detail, StringComparison.Ordinal);
        Assert.Contains("UTS", Assert.ThrowsExactly<SandboxException>(withoutUts.Build).Detail, StringComparison.Ordinal);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-004 Privilege, namespaces, and identity mapping")]
    public void Network_namespace_follows_the_network_mode()
    {
        var isolated = Valid().WithNamespaces(SandboxNamespaces.Required).Build();
        var host = Valid().WithNetwork(SandboxNetwork.Host()).Build();

        Assert.IsTrue(isolated.Namespaces.HasFlag(SandboxNamespaces.Network));
        Assert.IsFalse(host.Namespaces.HasFlag(SandboxNamespaces.Network));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-004 Privilege, namespaces, and identity mapping")]
    public void Default_identity_matches_the_resolved_privilege()
    {
        var spec = Valid().Build();

        if (IsRoot)
        {
            Assert.AreEqual(SandboxPrivilege.Root, spec.Privilege);
            Assert.AreEqual(65534U, spec.UserId);
            Assert.AreEqual(new SandboxIdMapping(65534, 65534, 1), Assert.ContainsSingle(spec.UserIdMaps));
        }
        else
        {
            Assert.AreEqual(SandboxPrivilege.Rootless, spec.Privilege);
            Assert.AreEqual(LibC.GetEffectiveUserId(), spec.UserId);
            Assert.AreEqual(LibC.GetEffectiveGroupId(), spec.GroupId);
            var map = Assert.ContainsSingle(spec.UserIdMaps);
            Assert.AreEqual(LibC.GetEffectiveUserId(), map.Outside);
            Assert.AreEqual(1U, map.Count);
        }
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-004 Privilege, namespaces, and identity mapping")]
    public void Privilege_must_match_the_caller()
    {
        var mismatched = Valid().WithPrivilege(IsRoot ? SandboxPrivilege.Rootless : SandboxPrivilege.Root);

        var failure = Assert.ThrowsExactly<SandboxException>(mismatched.Build);

        Assert.AreEqual(IsRoot ? SandboxErrorCodes.SpecRejected : SandboxErrorCodes.Unsupported, failure.Code);
    }

    [TestMethod(Requires = SandboxTestLane.NonRoot)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-004 Privilege, namespaces, and identity mapping")]
    public void Rootless_accepts_the_caller_plus_subordinate_ranges_and_rejects_unsafe_maps()
    {
        var user = LibC.GetEffectiveUserId();
        var group = LibC.GetEffectiveGroupId();
        static SandboxBuilder Mapped(Func<SandboxBuilder, SandboxBuilder> maps)
        {
            return maps(Valid()).WithIdentity(0, 0, allowRoot: true);
        }

        var accepted = Mapped(b => b.MapUserIds(0, user).MapUserIds(1, 100000, 10).MapGroupIds(0, group).MapGroupIds(1, 100000, 10));
        Assert.HasCount(2, accepted.Build().UserIdMaps);

        var cases = new (string Detail, Func<SandboxBuilder, SandboxBuilder> Maps)[]
        {
            ("host id 0", b => b.MapUserIds(0, user).MapUserIds(1, 0, 10).MapGroupIds(0, group)),
            ("overlap", b => b.MapUserIds(0, user).MapUserIds(1, 100000, 10).MapUserIds(5, 100005, 10).MapGroupIds(0, group)),
            ("exactly once", b => b.MapUserIds(0, 100000, 10).MapGroupIds(0, group)),
            ("single-id", b => b.MapUserIds(0, user, 2).MapGroupIds(0, group)),
        };
        foreach (var (detail, maps) in cases)
        {
            var failure = Assert.ThrowsExactly<SandboxException>(Mapped(maps).Build);
            Assert.Contains(detail, failure.Detail, StringComparison.Ordinal);
        }

        using var namespaceHandle = new SafeFileHandle(0, ownsHandle: false);
        var joined = Valid().WithNetwork(SandboxNetwork.Join(namespaceHandle));
        Assert.Contains("network", Assert.ThrowsExactly<SandboxException>(joined.Build).Detail, StringComparison.Ordinal);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-004 Privilege, namespaces, and identity mapping")]
    public void Root_identity_requires_explicit_consent_and_a_mapping()
    {
        var user = LibC.GetEffectiveUserId();
        var group = LibC.GetEffectiveGroupId();
        var denied = Valid().MapUserIds(0, user).MapGroupIds(0, group).WithIdentity(0, 0);
        var unmapped = Valid().MapUserIds(0, user).MapGroupIds(0, group).WithIdentity(5, 5);

        Assert.Contains("root identity", Assert.ThrowsExactly<SandboxException>(denied.Build).Detail, StringComparison.Ordinal);
        Assert.Contains("not mapped", Assert.ThrowsExactly<SandboxException>(unmapped.Build).Detail, StringComparison.Ordinal);
    }

    [TestMethod(Requires = SandboxTestLane.NonRoot)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-004 Privilege, namespaces, and identity mapping")]
    public void Trusted_namespace_host_requires_a_multi_range_rootless_map()
    {
        var user = LibC.GetEffectiveUserId();
        var group = LibC.GetEffectiveGroupId();
        var single = Valid()
            .MapUserIds(0, user)
            .MapGroupIds(0, group)
            .WithIdentity(0, 0, allowRoot: true)
            .WithTrustedNamespaceHost();
        var singleUserMap = Valid()
            .MapUserIds(0, user)
            .MapGroupIds(0, group).MapGroupIds(1, 100000, 10)
            .WithIdentity(0, 0, allowRoot: true)
            .WithTrustedNamespaceHost();
        var singleGroupMap = Valid()
            .MapUserIds(0, user).MapUserIds(1, 100000, 10)
            .MapGroupIds(0, group)
            .WithIdentity(0, 0, allowRoot: true)
            .WithTrustedNamespaceHost();
        var nonRootIdentity = Valid()
            .MapUserIds(0, user).MapUserIds(1, 100000, 10)
            .MapGroupIds(0, group).MapGroupIds(1, 100000, 10)
            .WithIdentity(1, 1)
            .WithTrustedNamespaceHost();

        var failure = Assert.ThrowsExactly<SandboxException>(single.Build);

        Assert.AreEqual(SandboxErrorCodes.SpecRejected, failure.Code);
        Assert.Contains("host", failure.Detail, StringComparison.Ordinal);
        Assert.AreEqual(SandboxErrorCodes.SpecRejected, Assert.ThrowsExactly<SandboxException>(singleUserMap.Build).Code);
        Assert.AreEqual(SandboxErrorCodes.SpecRejected, Assert.ThrowsExactly<SandboxException>(singleGroupMap.Build).Code);
        Assert.AreEqual(SandboxErrorCodes.SpecRejected, Assert.ThrowsExactly<SandboxException>(nonRootIdentity.Build).Code);
        Assert.IsFalse(Valid().Build().TrustedNamespaceHost);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-006 Descriptor and stdio exposure policy")]
    public void Standard_descriptors_default_to_null_devices()
    {
        var spec = Valid().Build();

        Assert.AreSequenceEqual([0, 1, 2], spec.Descriptors.Keys.Order());
        Assert.AreEqual(SandboxDescriptorAccess.Read, spec.Descriptors[0].Access);
        Assert.AreEqual(SandboxDescriptorAccess.Write, spec.Descriptors[1].Access);
        Assert.AreEqual(SandboxDescriptorAccess.Write, spec.Descriptors[2].Access);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-006 Descriptor and stdio exposure policy")]
    [DataRow(-1)]
    [DataRow(1024)]
    public void Descriptor_targets_are_bounded(int target) => _ = Assert.Throws<ArgumentException>(() => Valid().WithDescriptor(target, SandboxDescriptor.Close()));

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-006 Descriptor and stdio exposure policy")]
    public void Descriptor_access_and_pipe_direction_are_validated()
    {
        _ = Assert.Throws<ArgumentException>(() => SandboxDescriptor.Null(SandboxDescriptorAccess.None));
        Assert.AreEqual(SandboxDescriptorAccess.Write, SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox).Access);
        Assert.AreEqual(SandboxDescriptorAccess.Read, SandboxDescriptor.Pipe(SandboxPipeDirection.ToSandbox).Access);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-012 Bounded environment and argv")]
    [DataRow("")]
    [DataRow("1ABC")]
    [DataRow("A-B")]
    [DataRow("A=B")]
    public void Environment_names_are_validated(string name) => _ = Assert.Throws<ArgumentException>(() => Valid().WithEnvironment(name, "value"));

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-003 Fail-closed specification validation")]
    [DataRow("relative/path")]
    [DataRow("/a/../b")]
    [DataRow("/a//b")]
    [DataRow("/a\nb")]
    public void Paths_must_be_absolute_and_normalized(string path) => _ = Assert.Throws<ArgumentException>(() => Valid().WithWorkingDirectory(path));

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-005 Root filesystem, mounts, and exec reachability")]
    public void Mounts_cannot_target_the_root() => _ = Assert.Throws<ArgumentException>(() => SandboxMount.Tmpfs("/", 4096));

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-005 Root filesystem, mounts, and exec reachability")]
    public void Root_file_system_accepts_bind_mount_restrictions()
    {
        var spec = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystem("/", SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();

        Assert.IsTrue(spec.ReadOnlyRoot);
        Assert.AreEqual(SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices, spec.RootFileSystemOptions);
        _ = Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => Valid().WithRootFileSystem("/", SandboxMountOptions.Recursive));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-005 Root filesystem, mounts, and exec reachability")]
    public void Root_directory_handle_is_exclusive_and_must_remain_open()
    {
        using var root = new SafeFileHandle(0, ownsHandle: false);
        var builder = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystemHandle(root, SandboxMountOptions.ReadOnly)
            .WithSeccomp(SeccompPolicy.AllowAll);
        var spec = builder.Build();

        Assert.IsNull(spec.RootFileSystem);
        Assert.IsTrue(spec.ReadOnlyRoot);
        Assert.Contains("exactly one", Assert.ThrowsExactly<SandboxException>(
            () => builder.WithRootFileSystem("/").Build()).Detail, StringComparison.Ordinal);
        root.Dispose();
        _ = Assert.ThrowsExactly<SandboxException>(() =>
            SandboxBuilder.Create("/bin/true").WithRootFileSystemHandle(root, SandboxMountOptions.None));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-005 Root filesystem, mounts, and exec reachability")]
    public void Directory_handle_mount_rejects_closed_handles_and_recursive_mounts()
    {
        using var directory = new SafeFileHandle(0, ownsHandle: false);
        _ = Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            SandboxMount.BindDirectoryHandle(directory, "/workspace", SandboxMountOptions.Recursive));
        _ = Assert.Throws<ArgumentException>(() => SandboxMount.BindDirectoryHandle(directory, "/"));
        directory.Dispose();
        _ = Assert.Throws<ArgumentException>(() => SandboxMount.BindDirectoryHandle(directory, "/workspace"));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-005 Root filesystem, mounts, and exec reachability")]
    public void File_handle_mount_rejects_closed_handles_and_recursive_mounts()
    {
        using var file = new SafeFileHandle(0, ownsHandle: false);
        _ = Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            SandboxMount.BindFileHandle(file, "/workspace", SandboxMountOptions.Recursive));
        _ = Assert.Throws<ArgumentException>(() => SandboxMount.BindFileHandle(file, "/"));
        file.Dispose();
        _ = Assert.Throws<ArgumentException>(() => SandboxMount.BindFileHandle(file, "/workspace"));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-017 Generic filesystem mounts")]
    public void Filesystem_mounts_validate_type_keys_parameters_and_root_exclusivity()
    {
        var mount = SandboxMount.FileSystem(
            "overlay",
            "overlay",
            [SandboxFileSystemParameter.Flag("userxattr"), SandboxFileSystemParameter.String("lowerdir+", "/lower")],
            "/merged");
        var spec = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystemMount("tmpfs", string.Empty, [])
            .WithSeccomp(SeccompPolicy.AllowAll)
            .AddMount(mount)
            .Build();

        Assert.AreEqual("overlay", mount.Source);
        Assert.AreEqual("/merged", mount.Target);
        Assert.IsNotNull(spec.RootFileSystemMount);
        Assert.Contains("exactly one", Assert.ThrowsExactly<SandboxException>(() => Valid().WithRootFileSystemMount("tmpfs", string.Empty, []).Build()).Detail, StringComparison.Ordinal);
        _ = Assert.Throws<ArgumentException>(() => SandboxMount.FileSystem("Overlay", string.Empty, [], "/merged"));
        _ = Assert.Throws<ArgumentException>(() => SandboxFileSystemParameter.Flag("lowerdir/"));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-017 Generic filesystem mounts")]
    public void Filesystem_directory_parameter_requires_a_valid_handle()
    {
        using var directory = new SafeFileHandle(0, ownsHandle: false);
        _ = Assert.Throws<ArgumentException>(() => SandboxFileSystemParameter.Directory("invalid/key", directory));
        directory.Dispose();
        _ = Assert.Throws<ArgumentException>(() => SandboxFileSystemParameter.Directory("lowerdir+", directory));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-018 File-operation mode")]
    public void File_operation_batches_validate_directories_paths_and_operations()
    {
        using var directory = new SafeFileHandle(0, ownsHandle: false);
        var builder = SandboxFileOperationBatch.Create();
        var root = builder.AddDirectory(directory);
        var batch = builder
            .WithUserMap(0, LibC.GetEffectiveUserId())
            .WithGroupMap(0, LibC.GetEffectiveGroupId())
            .ChangeOwner(root, "file", 0, 0)
            .ChangeMode(root, "file", 0x1A4)
            .MakeNode(root, "pipe", SandboxNodeType.Fifo, 0x1A4, 0, 0)
            .SetExtendedAttribute(root, "file", "user.test", [1, 2, 3])
            .CloneTree(root, ".", root, "clone", SandboxCloneOptions.None)
            .RemoveTree(root, "clone")
            .Build();

        Assert.HasCount(6, batch.Operations);
        var invalid = SandboxFileOperationBatch.Create();
        _ = invalid.AddDirectory(directory);
        _ = Assert.Throws<ArgumentException>(() => invalid.ChangeMode(0, "../escape", 0));
        _ = Assert.ThrowsExactly<SandboxException>(() => SandboxFileOperationBatch.Create().Build());
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-009 Join mode for exec into a running sandbox")]
    public void Join_mode_rejects_create_only_settings()
    {
        using var process = new SafeFileHandle(0, ownsHandle: false);
        using var cgroup = new SafeFileHandle(0, ownsHandle: false);
        var join = SandboxBuilder.JoinExisting(process, cgroup, "/bin/true")
            .WithSeccomp(SeccompPolicy.AllowAll)
            .WithIdentity(65534, 65534)
            .WithRootFileSystem("/");

        if (IsRoot)
        {
            Assert.Contains("join", Assert.ThrowsExactly<SandboxException>(join.Build).Detail, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains("root privilege", Assert.ThrowsExactly<SandboxException>(join.Build).Detail, StringComparison.Ordinal);
        }
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-007 Declarative seccomp via libseccomp")]
    public void Seccomp_policy_bounds_are_enforced()
    {
        _ = Assert.Throws<ArgumentException>(() => SeccompAction.Errno(4096));
        _ = Assert.Throws<ArgumentException>(() => new SeccompPolicy(SeccompAction.Notify, []));
        _ = Assert.Throws<ArgumentException>(() => new SeccompArgumentPredicate(6, SeccompComparison.Equal, 0).Validate());
        _ = Assert.Throws<ArgumentException>(() => new SeccompArgumentPredicate(0, SeccompComparison.None, 0).Validate());
        var rules = Enumerable.Range(0, 1025).Select(index => new SeccompRule($"call{index}", SeccompAction.Allow, optional: true));
        _ = Assert.Throws<ArgumentException>(() => new SeccompPolicy(SeccompAction.KillProcess, rules));
    }

    internal static SandboxBuilder Valid(params string[] argv) =>
        SandboxBuilder.Create(argv.Length == 0 ? "/bin/true" : argv[0], argv).WithRootFileSystem("/").WithSeccomp(SeccompPolicy.AllowAll);
}
