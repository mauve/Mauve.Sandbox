using Mauve.Sandbox.Interop;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox.Tests;

public sealed class SandboxBuilderTests
{
    private static readonly SeccompPolicy DenyByDefault = new(
        SeccompAction.Errno(1),
        [new SeccompRule("execve", SeccompAction.Allow), new SeccompRule("exit_group", SeccompAction.Allow)]);

    private static bool IsRoot => LibC.GetEffectiveUserId() == 0;

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-003")]
    public void Build_requires_a_seccomp_policy()
    {
        var builder = SandboxBuilder.Create("/bin/true").WithRootFileSystem("/");

        var failure = Assert.Throws<SandboxException>(builder.Build);

        Assert.Equal(SandboxErrorCodes.SpecRejected, failure.Code);
        Assert.Equal(SandboxFailureCategory.Spec, failure.Category);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-007")]
    public void Build_requires_an_unconditional_execve_allow_unless_the_default_allows()
    {
        var conditional = new SeccompPolicy(
            SeccompAction.KillProcess,
            [new SeccompRule("execve", SeccompAction.Allow, false, new SeccompArgumentPredicate(0, SeccompComparison.Equal, 1))]);

        var failure = Assert.Throws<SandboxException>(
            SandboxBuilder.Create("/bin/true").WithRootFileSystem("/").WithSeccomp(conditional).Build);

        Assert.Contains("execve", failure.Detail, StringComparison.Ordinal);
        _ = SandboxBuilder.Create("/bin/true").WithRootFileSystem("/").WithSeccomp(SeccompPolicy.AllowAll).Build();
        _ = SandboxBuilder.Create("/bin/true").WithRootFileSystem("/").WithSeccomp(DenyByDefault).Build();
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public void Build_requires_a_root_file_system_in_create_mode()
    {
        var failure = Assert.Throws<SandboxException>(
            SandboxBuilder.Create("/bin/true").WithSeccomp(SeccompPolicy.AllowAll).Build);

        Assert.Contains("rootfs", failure.Detail, StringComparison.Ordinal);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-004")]
    public void Build_rejects_missing_mandatory_namespaces_and_hostname_without_uts()
    {
        var withoutPid = Valid().WithNamespaces(SandboxNamespaces.User | SandboxNamespaces.Mount);
        var withoutUts = Valid().WithNamespaces(SandboxNamespaces.Required).WithHostname("box");

        Assert.Contains("mandatory", Assert.Throws<SandboxException>(withoutPid.Build).Detail, StringComparison.Ordinal);
        Assert.Contains("UTS", Assert.Throws<SandboxException>(withoutUts.Build).Detail, StringComparison.Ordinal);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-004")]
    public void Network_namespace_follows_the_network_mode()
    {
        var isolated = Valid().WithNamespaces(SandboxNamespaces.Required).Build();
        var host = Valid().WithNetwork(SandboxNetwork.Host()).Build();

        Assert.True(isolated.Namespaces.HasFlag(SandboxNamespaces.Network));
        Assert.False(host.Namespaces.HasFlag(SandboxNamespaces.Network));
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-004")]
    public void Default_identity_matches_the_resolved_privilege()
    {
        var spec = Valid().Build();

        if (IsRoot)
        {
            Assert.Equal(SandboxPrivilege.Root, spec.Privilege);
            Assert.Equal(65534U, spec.UserId);
            Assert.Equal(new SandboxIdMapping(65534, 65534, 1), Assert.Single(spec.UserIdMaps));
        }
        else
        {
            Assert.Equal(SandboxPrivilege.Rootless, spec.Privilege);
            Assert.Equal(LibC.GetEffectiveUserId(), spec.UserId);
            Assert.Equal(LibC.GetEffectiveGroupId(), spec.GroupId);
            var map = Assert.Single(spec.UserIdMaps);
            Assert.Equal(LibC.GetEffectiveUserId(), map.Outside);
            Assert.Equal(1U, map.Count);
        }
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-004")]
    public void Privilege_must_match_the_caller()
    {
        var mismatched = Valid().WithPrivilege(IsRoot ? SandboxPrivilege.Rootless : SandboxPrivilege.Root);

        var failure = Assert.Throws<SandboxException>(mismatched.Build);

        Assert.Equal(IsRoot ? SandboxErrorCodes.SpecRejected : SandboxErrorCodes.Unsupported, failure.Code);
    }

    [Fact(Requires = SandboxTestLane.NonRoot)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-004")]
    public void Rootless_accepts_the_caller_plus_subordinate_ranges_and_rejects_unsafe_maps()
    {
        var user = LibC.GetEffectiveUserId();
        var group = LibC.GetEffectiveGroupId();
        static SandboxBuilder Mapped(Func<SandboxBuilder, SandboxBuilder> maps)
        {
            return maps(Valid()).WithIdentity(0, 0, allowRoot: true);
        }

        var accepted = Mapped(b => b.MapUserIds(0, user).MapUserIds(1, 100000, 10).MapGroupIds(0, group).MapGroupIds(1, 100000, 10));
        Assert.Equal(2, accepted.Build().UserIdMaps.Count);

        var cases = new (string Detail, Func<SandboxBuilder, SandboxBuilder> Maps)[]
        {
            ("host id 0", b => b.MapUserIds(0, user).MapUserIds(1, 0, 10).MapGroupIds(0, group)),
            ("overlap", b => b.MapUserIds(0, user).MapUserIds(1, 100000, 10).MapUserIds(5, 100005, 10).MapGroupIds(0, group)),
            ("exactly once", b => b.MapUserIds(0, 100000, 10).MapGroupIds(0, group)),
            ("single-id", b => b.MapUserIds(0, user, 2).MapGroupIds(0, group)),
        };
        foreach (var (detail, maps) in cases)
        {
            var failure = Assert.Throws<SandboxException>(Mapped(maps).Build);
            Assert.Contains(detail, failure.Detail, StringComparison.Ordinal);
        }

        using var namespaceHandle = new SafeFileHandle(0, ownsHandle: false);
        var joined = Valid().WithNetwork(SandboxNetwork.Join(namespaceHandle));
        Assert.Contains("network", Assert.Throws<SandboxException>(joined.Build).Detail, StringComparison.Ordinal);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-004")]
    public void Root_identity_requires_explicit_consent_and_a_mapping()
    {
        var user = LibC.GetEffectiveUserId();
        var group = LibC.GetEffectiveGroupId();
        var denied = Valid().MapUserIds(0, user).MapGroupIds(0, group).WithIdentity(0, 0);
        var unmapped = Valid().MapUserIds(0, user).MapGroupIds(0, group).WithIdentity(5, 5);

        Assert.Contains("root identity", Assert.Throws<SandboxException>(denied.Build).Detail, StringComparison.Ordinal);
        Assert.Contains("not mapped", Assert.Throws<SandboxException>(unmapped.Build).Detail, StringComparison.Ordinal);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-006")]
    public void Standard_descriptors_default_to_null_devices()
    {
        var spec = Valid().Build();

        Assert.Equal([0, 1, 2], spec.Descriptors.Keys.Order());
        Assert.Equal(SandboxDescriptorAccess.Read, spec.Descriptors[0].Access);
        Assert.Equal(SandboxDescriptorAccess.Write, spec.Descriptors[1].Access);
        Assert.Equal(SandboxDescriptorAccess.Write, spec.Descriptors[2].Access);
    }

    [Theory]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-006")]
    [InlineData(-1)]
    [InlineData(1024)]
    public void Descriptor_targets_are_bounded(int target) => _ = Assert.ThrowsAny<ArgumentException>(() => Valid().WithDescriptor(target, SandboxDescriptor.Close()));

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-006")]
    public void Descriptor_access_and_pipe_direction_are_validated()
    {
        _ = Assert.ThrowsAny<ArgumentException>(() => SandboxDescriptor.Null(SandboxDescriptorAccess.None));
        Assert.Equal(SandboxDescriptorAccess.Write, SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox).Access);
        Assert.Equal(SandboxDescriptorAccess.Read, SandboxDescriptor.Pipe(SandboxPipeDirection.ToSandbox).Access);
    }

    [Theory]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-012")]
    [InlineData("")]
    [InlineData("1ABC")]
    [InlineData("A-B")]
    [InlineData("A=B")]
    public void Environment_names_are_validated(string name) => _ = Assert.ThrowsAny<ArgumentException>(() => Valid().WithEnvironment(name, "value"));

    [Theory]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-003")]
    [InlineData("relative/path")]
    [InlineData("/a/../b")]
    [InlineData("/a//b")]
    [InlineData("/a\nb")]
    public void Paths_must_be_absolute_and_normalized(string path) => _ = Assert.ThrowsAny<ArgumentException>(() => Valid().WithWorkingDirectory(path));

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public void Mounts_cannot_target_the_root() => _ = Assert.ThrowsAny<ArgumentException>(() => SandboxMount.Tmpfs("/", 4096));

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public void Root_file_system_accepts_bind_mount_restrictions()
    {
        var spec = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystem("/", SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();

        Assert.True(spec.ReadOnlyRoot);
        Assert.Equal(SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices, spec.RootFileSystemOptions);
        _ = Assert.Throws<ArgumentOutOfRangeException>(() => Valid().WithRootFileSystem("/", SandboxMountOptions.Recursive));
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public void Root_directory_handle_is_exclusive_and_must_remain_open()
    {
        using var root = new SafeFileHandle(0, ownsHandle: false);
        var builder = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystemHandle(root, SandboxMountOptions.ReadOnly)
            .WithSeccomp(SeccompPolicy.AllowAll);
        var spec = builder.Build();

        Assert.Null(spec.RootFileSystem);
        Assert.True(spec.ReadOnlyRoot);
        Assert.Contains("exactly one", Assert.Throws<SandboxException>(
            () => builder.WithRootFileSystem("/").Build()).Detail, StringComparison.Ordinal);
        root.Dispose();
        _ = Assert.Throws<SandboxException>(() =>
            SandboxBuilder.Create("/bin/true").WithRootFileSystemHandle(root, SandboxMountOptions.None));
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public void Directory_handle_mount_rejects_closed_handles_and_recursive_mounts()
    {
        using var directory = new SafeFileHandle(0, ownsHandle: false);
        _ = Assert.Throws<ArgumentOutOfRangeException>(() =>
            SandboxMount.BindDirectoryHandle(directory, "/workspace", SandboxMountOptions.Recursive));
        _ = Assert.Throws<ArgumentException>(() => SandboxMount.BindDirectoryHandle(directory, "/"));
        directory.Dispose();
        _ = Assert.Throws<ArgumentException>(() => SandboxMount.BindDirectoryHandle(directory, "/workspace"));
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public void File_handle_mount_rejects_closed_handles_and_recursive_mounts()
    {
        using var file = new SafeFileHandle(0, ownsHandle: false);
        _ = Assert.Throws<ArgumentOutOfRangeException>(() =>
            SandboxMount.BindFileHandle(file, "/workspace", SandboxMountOptions.Recursive));
        _ = Assert.Throws<ArgumentException>(() => SandboxMount.BindFileHandle(file, "/"));
        file.Dispose();
        _ = Assert.Throws<ArgumentException>(() => SandboxMount.BindFileHandle(file, "/workspace"));
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-017")]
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

        Assert.Equal("overlay", mount.Source);
        Assert.Equal("/merged", mount.Target);
        Assert.NotNull(spec.RootFileSystemMount);
        Assert.Contains("exactly one", Assert.Throws<SandboxException>(() => Valid().WithRootFileSystemMount("tmpfs", string.Empty, []).Build()).Detail, StringComparison.Ordinal);
        _ = Assert.ThrowsAny<ArgumentException>(() => SandboxMount.FileSystem("Overlay", string.Empty, [], "/merged"));
        _ = Assert.ThrowsAny<ArgumentException>(() => SandboxFileSystemParameter.Flag("lowerdir/"));
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-017")]
    public void Filesystem_directory_parameter_requires_a_valid_handle()
    {
        using var directory = new SafeFileHandle(0, ownsHandle: false);
        _ = Assert.Throws<ArgumentException>(() => SandboxFileSystemParameter.Directory("invalid/key", directory));
        directory.Dispose();
        _ = Assert.Throws<ArgumentException>(() => SandboxFileSystemParameter.Directory("lowerdir+", directory));
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-018")]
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

        Assert.Equal(6, batch.Operations.Count);
        var invalid = SandboxFileOperationBatch.Create();
        _ = invalid.AddDirectory(directory);
        _ = Assert.ThrowsAny<ArgumentException>(() => invalid.ChangeMode(0, "../escape", 0));
        _ = Assert.Throws<SandboxException>(() => SandboxFileOperationBatch.Create().Build());
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-009")]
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
            Assert.Contains("join", Assert.Throws<SandboxException>(join.Build).Detail, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains("root privilege", Assert.Throws<SandboxException>(join.Build).Detail, StringComparison.Ordinal);
        }
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-007")]
    public void Seccomp_policy_bounds_are_enforced()
    {
        _ = Assert.ThrowsAny<ArgumentException>(() => SeccompAction.Errno(4096));
        _ = Assert.ThrowsAny<ArgumentException>(() => new SeccompPolicy(SeccompAction.Notify, []));
        _ = Assert.ThrowsAny<ArgumentException>(() => new SeccompArgumentPredicate(6, SeccompComparison.Equal, 0).Validate());
        _ = Assert.ThrowsAny<ArgumentException>(() => new SeccompArgumentPredicate(0, SeccompComparison.None, 0).Validate());
        var rules = Enumerable.Range(0, 1025).Select(index => new SeccompRule($"call{index}", SeccompAction.Allow, optional: true));
        _ = Assert.ThrowsAny<ArgumentException>(() => new SeccompPolicy(SeccompAction.KillProcess, rules));
    }

    internal static SandboxBuilder Valid(params string[] argv) =>
        SandboxBuilder.Create(argv.Length == 0 ? "/bin/true" : argv[0], argv).WithRootFileSystem("/").WithSeccomp(SeccompPolicy.AllowAll);
}
