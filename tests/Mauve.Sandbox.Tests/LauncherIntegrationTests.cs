using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Mauve.Sandbox.Interop;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox.Tests;

/// <summary>
/// Runs the real <c>mauve-sandbox-launcher</c> built for the host. Seccomp export and launcher
/// verification need no privileges and always run. Sandbox creation needs unprivileged user
/// namespaces and is reported as skipped unless <c>MAUVE_SANDBOX_ROOTLESS_TESTS=1</c> is set, so a
/// default run visibly carries no rootless-lane evidence.
/// </summary>
public sealed class LauncherIntegrationTests
{
    private static readonly string LauncherPath = typeof(LauncherIntegrationTests).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Single(attribute => attribute.Key == "SandboxLauncherPath").Value!;

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-007")]
    public async Task Seccomp_export_renders_the_policy_for_the_native_architecture()
    {
        var policy = new SeccompPolicy(
            SeccompAction.Errno(1),
            [
                new SeccompRule("execve", SeccompAction.Allow),
                new SeccompRule("exit_group", SeccompAction.Allow),
                new SeccompRule("ptrace", SeccompAction.KillProcess),
                new SeccompRule("no_such_syscall_for_tests", SeccompAction.Allow, optional: true),
            ]);
        var spec = SandboxBuilderTests.Valid().WithSeccomp(policy).Build();

        var pfc = Encoding.ASCII.GetString(await Launcher().ExportSeccompAsync(spec, SeccompExportFormat.Pfc).ConfigureAwait(false));
        var bpf = await Launcher().ExportSeccompAsync(spec, SeccompExportFormat.Bpf).ConfigureAwait(false);

        Assert.Contains("execve", pfc, StringComparison.Ordinal);
        Assert.Contains("ptrace", pfc, StringComparison.Ordinal);
        Assert.Contains("KILL_PROCESS", pfc, StringComparison.Ordinal);
        Assert.Contains("ERRNO(1)", pfc, StringComparison.Ordinal);
        Assert.Contains(Environment.Is64BitProcess && RuntimeInformation.ProcessArchitecture
            == Architecture.X64 ? "x86_64" : "aarch64", pfc, StringComparison.Ordinal);
        Assert.DoesNotContain("x32", pfc, StringComparison.Ordinal);
        Assert.NotEmpty(bpf);
        Assert.Equal(0, bpf.Length % 8);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-007")]
    public async Task Policy_only_seccomp_export_needs_no_full_spec()
    {
        var policy = new SeccompPolicy(
            SeccompAction.KillProcess,
            [new SeccompRule("execve", SeccompAction.Allow), new SeccompRule("exit_group", SeccompAction.Allow)]);

        var pfc = Encoding.ASCII.GetString(
            await Launcher().ExportSeccompAsync(policy, SeccompExportFormat.Pfc).ConfigureAwait(false));

        Assert.Contains("execve", pfc, StringComparison.Ordinal);
        Assert.Contains("KILL_PROCESS", pfc, StringComparison.Ordinal);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-007")]
    public async Task Unknown_mandatory_syscalls_fail_closed_with_a_spec_failure()
    {
        var policy = new SeccompPolicy(
            SeccompAction.Allow,
            [new SeccompRule("no_such_syscall_for_tests", SeccompAction.KillProcess)]);
        var spec = SandboxBuilderTests.Valid().WithSeccomp(policy).Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(
            () => Launcher().ExportSeccompAsync(spec, SeccompExportFormat.Pfc)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.SpecRejected, failure.Code);
        Assert.Contains("no_such_syscall_for_tests", failure.Detail, StringComparison.Ordinal);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-010")]
    public async Task Rejected_launches_are_counted_with_their_diagnostic_code()
    {
        var outcomes = new System.Collections.Concurrent.ConcurrentBag<string>();
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == "Mauve.Sandbox" && instrument.Name == "mauve.sandbox.launches")
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == "outcome" && tag.Value is string outcome)
                {
                    outcomes.Add(outcome);
                }
            }
        });
        listener.Start();
        var policy = new SeccompPolicy(
            SeccompAction.Allow,
            [new SeccompRule("no_such_syscall_for_tests", SeccompAction.KillProcess)]);
        var spec = SandboxBuilderTests.Valid().WithSeccomp(policy).Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(() => Launcher().StartAsync(spec)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.SpecRejected, failure.Code);
        Assert.Contains(SandboxErrorCodes.SpecRejected, outcomes);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task Root_directory_handle_rejects_a_regular_file_before_namespaces()
    {
        using var file = File.OpenHandle(LauncherPath, FileMode.Open, FileAccess.Read);
        var spec = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystemHandle(file, SandboxMountOptions.None)
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(() => Launcher().StartAsync(spec)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.DescriptorRejected, failure.Code);
        Assert.Equal(SandboxStage.Descriptors, failure.Stage);
    }

    [Fact(Requires = SandboxTestLane.NonRoot)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task Root_directory_handle_fails_closed_for_rootless_launches()
    {
        using var root = OpenDirectory(Path.GetTempPath());
        var spec = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystemHandle(root, SandboxMountOptions.None)
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(() => Launcher().StartAsync(spec)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.Unsupported, failure.Code);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task Directory_handle_mount_rejects_a_regular_file_before_namespaces()
    {
        using var file = File.OpenHandle(LauncherPath, FileMode.Open, FileAccess.Read);
        var spec = SandboxBuilderTests.Valid()
            .AddMount(SandboxMount.BindDirectoryHandle(file, "/workspace"))
            .Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(() => Launcher().StartAsync(spec)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.DescriptorRejected, failure.Code);
        Assert.Equal(SandboxStage.Descriptors, failure.Stage);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task File_handle_mount_rejects_a_directory_before_namespaces()
    {
        using var directory = OpenDirectory(Path.GetTempPath());
        var spec = SandboxBuilderTests.Valid()
            .AddMount(SandboxMount.BindFileHandle(directory, "/workspace"))
            .Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(() => Launcher().StartAsync(spec)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.DescriptorRejected, failure.Code);
        Assert.Equal(SandboxStage.Descriptors, failure.Stage);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-017")]
    public async Task Filesystem_directory_parameter_rejects_a_regular_file_before_namespaces()
    {
        using var file = File.OpenHandle(LauncherPath, FileMode.Open, FileAccess.Read);
        var spec = SandboxBuilderTests.Valid()
            .AddMount(SandboxMount.FileSystem("overlay", "overlay",
                [SandboxFileSystemParameter.Directory("lowerdir+", file)], "/merged"))
            .Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(() => Launcher().StartAsync(spec)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.DescriptorRejected, failure.Code);
        Assert.Equal(SandboxStage.Descriptors, failure.Stage);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-017")]
    public async Task Root_filesystem_directory_parameter_rejects_a_regular_file_before_namespaces()
    {
        using var file = File.OpenHandle(LauncherPath, FileMode.Open, FileAccess.Read);
        var spec = SandboxBuilder.Create("/bin/true")
            .WithRootFileSystemMount("overlay", "overlay",
                [SandboxFileSystemParameter.Directory("lowerdir+", file)])
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(() => Launcher().StartAsync(spec)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.DescriptorRejected, failure.Code);
        Assert.Equal(SandboxStage.Descriptors, failure.Stage);
    }

    [Fact(Requires = SandboxTestLane.NonRoot)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-017")]
    public async Task Filesystem_directory_parameters_fail_closed_for_rootless_launches()
    {
        using var directory = OpenDirectory(Path.GetTempPath());
        var spec = SandboxBuilderTests.Valid()
            .AddMount(SandboxMount.FileSystem("overlay", "overlay",
                [SandboxFileSystemParameter.Directory("lowerdir+", directory)], "/merged"))
            .Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(() => Launcher().StartAsync(spec)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.Unsupported, failure.Code);
    }

    [Fact(Requires = SandboxTestLane.Privileged)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-017")]
    public async Task Filesystem_directory_parameters_survive_source_path_replacement()
    {
        var shell = Environment.GetEnvironmentVariable("MAUVE_E2E_SANDBOX_SHELL") ?? "/usr/bin/busybox";
        var parent = Path.GetFullPath(Path.Combine("artifacts", "sandbox-overlay-fd", Guid.NewGuid().ToString("N")));
        var root = Path.Combine(parent, "root");
        var lower = Path.Combine(parent, "lower");
        var original = Path.Combine(parent, "original");
        var upper = Path.Combine(parent, "upper");
        var work = Path.Combine(parent, "work");
        _ = Directory.CreateDirectory(Path.Combine(root, "bin"));
        _ = Directory.CreateDirectory(lower);
        _ = Directory.CreateDirectory(upper);
        _ = Directory.CreateDirectory(work);
        try
        {
            File.Copy(shell, Path.Combine(root, "bin", "busybox"));
            await File.WriteAllTextAsync(Path.Combine(lower, "value"), "pinned").ConfigureAwait(false);
            using var rootHandle = OpenDirectory(root);
            using var lowerHandle = OpenDirectory(lower);
            using var upperHandle = OpenDirectory(upper);
            using var workHandle = OpenDirectory(work);
            Directory.Move(lower, original);
            _ = Directory.CreateDirectory(lower);
            await File.WriteAllTextAsync(Path.Combine(lower, "value"), "replacement").ConfigureAwait(false);

            var spec = SandboxBuilder.Create("/bin/busybox", "/bin/busybox", "sh", "-c",
                    "read -r value < /merged/value; printf '%s' \"$value\"; echo output > /merged/result")
                .WithRootFileSystemHandle(rootHandle, SandboxMountOptions.None)
                .MapUserIds(0, 0)
                .MapGroupIds(0, 0)
                .WithIdentity(0, 0, allowRoot: true)
                .AddMount(SandboxMount.FileSystem("overlay", "overlay",
                [
                    SandboxFileSystemParameter.Directory("lowerdir+", lowerHandle),
                    SandboxFileSystemParameter.Directory("upperdir", upperHandle),
                    SandboxFileSystemParameter.Directory("workdir", workHandle),
                    SandboxFileSystemParameter.String("index", "off"),
                ], "/merged"))
                .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
                .WithSeccomp(SeccompPolicy.AllowAll)
                .Build();
            var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
            await using (sandbox.ConfigureAwait(false))
            {
                using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
                var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);
                Assert.Equal(0, status.ExitCode);
                Assert.Equal("pinned", await output.ReadToEndAsync().ConfigureAwait(false));
            }

            Assert.Equal("output\n", await File.ReadAllTextAsync(Path.Combine(upper, "result")).ConfigureAwait(false));
            Assert.Equal("replacement", await File.ReadAllTextAsync(Path.Combine(lower, "value")).ConfigureAwait(false));
            Assert.False(File.Exists(Path.Combine(original, "result")));
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }

    [Fact(Requires = SandboxTestLane.Privileged)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-017")]
    public async Task Root_filesystem_mount_accepts_directory_parameters()
    {
        var shell = Environment.GetEnvironmentVariable("MAUVE_E2E_SANDBOX_SHELL") ?? "/usr/bin/busybox";
        var parent = Path.GetFullPath(Path.Combine("artifacts", "sandbox-overlay-root-fd", Guid.NewGuid().ToString("N")));
        var lower = Path.Combine(parent, "lower");
        var upper = Path.Combine(parent, "upper");
        var work = Path.Combine(parent, "work");
        _ = Directory.CreateDirectory(Path.Combine(lower, "bin"));
        _ = Directory.CreateDirectory(upper);
        _ = Directory.CreateDirectory(work);
        try
        {
            File.Copy(shell, Path.Combine(lower, "bin", "busybox"));
            await File.WriteAllTextAsync(Path.Combine(lower, "value"), "pinned").ConfigureAwait(false);
            using var lowerHandle = OpenDirectory(lower);
            using var upperHandle = OpenDirectory(upper);
            using var workHandle = OpenDirectory(work);
            var spec = SandboxBuilder.Create("/bin/busybox", "/bin/busybox", "sh", "-c",
                    "read -r value < /value; printf '%s' \"$value\"; echo output > /result")
                .WithRootFileSystemMount("overlay", "overlay",
                [
                    SandboxFileSystemParameter.Directory("lowerdir+", lowerHandle),
                    SandboxFileSystemParameter.Directory("upperdir", upperHandle),
                    SandboxFileSystemParameter.Directory("workdir", workHandle),
                    SandboxFileSystemParameter.String("index", "off"),
                ])
                .MapUserIds(0, 0)
                .MapGroupIds(0, 0)
                .WithIdentity(0, 0, allowRoot: true)
                .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
                .WithSeccomp(SeccompPolicy.AllowAll)
                .Build();
            var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
            await using (sandbox.ConfigureAwait(false))
            {
                using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
                var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);
                Assert.Equal(0, status.ExitCode);
                Assert.Equal("pinned", await output.ReadToEndAsync().ConfigureAwait(false));
            }

            Assert.Equal("output\n", await File.ReadAllTextAsync(Path.Combine(upper, "result")).ConfigureAwait(false));
            Assert.False(File.Exists(Path.Combine(lower, "result")));
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }

    [Fact(Requires = SandboxTestLane.NonRoot)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task Directory_handle_mount_fails_closed_for_rootless_launches()
    {
        using var directory = OpenDirectory(Path.GetTempPath());
        var spec = SandboxBuilderTests.Valid()
            .AddMount(SandboxMount.BindDirectoryHandle(directory, "/workspace"))
            .Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(() => Launcher().StartAsync(spec)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.Unsupported, failure.Code);
    }

    [Fact(Requires = SandboxTestLane.NonRoot)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task File_handle_mount_fails_closed_for_rootless_launches()
    {
        using var file = File.OpenHandle(LauncherPath, FileMode.Open, FileAccess.Read);
        var spec = SandboxBuilderTests.Valid()
            .AddMount(SandboxMount.BindFileHandle(file, "/workspace"))
            .Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(() => Launcher().StartAsync(spec)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.Unsupported, failure.Code);
    }

    [Fact(Requires = SandboxTestLane.Privileged)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task File_handle_mount_survives_path_replacement_and_is_read_only()
    {
        var shell = Environment.GetEnvironmentVariable("MAUVE_E2E_SANDBOX_SHELL") ?? "/usr/bin/busybox";
        var parent = Path.Combine(Path.GetTempPath(), "mauve-sandbox-file-fd-" + Guid.NewGuid().ToString("N"));
        var root = Path.Combine(parent, "root");
        var source = Path.Combine(parent, "source");
        var original = Path.Combine(parent, "original");
        _ = Directory.CreateDirectory(Path.Combine(root, "bin"));
        try
        {
            File.Copy(shell, Path.Combine(root, "bin", "busybox"));
            await File.WriteAllTextAsync(source, "pinned").ConfigureAwait(false);
            using var file = File.OpenHandle(source, FileMode.Open, FileAccess.Read);
            using var rootHandle = OpenDirectory(root);
            File.Move(source, original);
            await File.WriteAllTextAsync(source, "replacement").ConfigureAwait(false);

            var spec = SandboxBuilder.Create("/bin/busybox", "/bin/busybox", "sh", "-c",
                    "read -r value < /workspace; printf '%s' \"$value\"; " +
                    "if echo changed > /workspace 2>/dev/null; then exit 2; fi")
                .WithRootFileSystemHandle(rootHandle, SandboxMountOptions.None)
                .MapUserIds(0, 0)
                .MapGroupIds(0, 0)
                .WithIdentity(0, 0, allowRoot: true)
                .AddMount(SandboxMount.BindFileHandle(file, "/workspace"))
                .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
                .WithSeccomp(SeccompPolicy.AllowAll)
                .Build();
            var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
            await using (sandbox.ConfigureAwait(false))
            {
                using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
                var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);
                Assert.Equal(0, status.ExitCode);
                Assert.Equal("pinned", await output.ReadToEndAsync().ConfigureAwait(false));
            }

            Assert.Equal("pinned", await File.ReadAllTextAsync(original).ConfigureAwait(false));
            Assert.Equal("replacement", await File.ReadAllTextAsync(source).ConfigureAwait(false));
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }

    [Fact(Requires = SandboxTestLane.Privileged)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task Directory_handle_mount_survives_path_replacement_and_is_read_only()
    {
        var shell = Environment.GetEnvironmentVariable("MAUVE_E2E_SANDBOX_SHELL") ?? "/usr/bin/busybox";
        var parent = Path.GetFullPath(Path.Combine("artifacts", "sandbox-mount-fd", Guid.NewGuid().ToString("N")));
        var root = Path.Combine(parent, "root");
        var source = Path.Combine(parent, "source");
        var original = Path.Combine(parent, "original");
        _ = Directory.CreateDirectory(Path.Combine(root, "bin"));
        _ = Directory.CreateDirectory(source);
        try
        {
            File.Copy(shell, Path.Combine(root, "bin", "busybox"));
            await File.WriteAllTextAsync(Path.Combine(source, "value"), "pinned").ConfigureAwait(false);
            using var directory = OpenDirectory(source);
            using var rootHandle = OpenDirectory(root);
            Directory.Move(source, original);
            _ = Directory.CreateDirectory(source);
            await File.WriteAllTextAsync(Path.Combine(source, "value"), "replacement").ConfigureAwait(false);

            var spec = SandboxBuilder.Create("/bin/busybox", "/bin/busybox", "sh", "-c",
                    "read -r value < /workspace/value; printf '%s' \"$value\"; " +
                    "if echo changed > /workspace/forbidden 2>/dev/null; then exit 2; fi")
                .WithRootFileSystemHandle(rootHandle, SandboxMountOptions.None)
                .MapUserIds(0, 0)
                .MapGroupIds(0, 0)
                .WithIdentity(0, 0, allowRoot: true)
                .AddMount(SandboxMount.BindDirectoryHandle(directory, "/workspace"))
                .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
                .WithSeccomp(SeccompPolicy.AllowAll)
                .Build();
            var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
            await using (sandbox.ConfigureAwait(false))
            {
                using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
                var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);
                Assert.Equal(0, status.ExitCode);
                Assert.Equal("pinned", await output.ReadToEndAsync().ConfigureAwait(false));
            }

            Assert.False(File.Exists(Path.Combine(original, "forbidden")));
            Assert.Equal("replacement", await File.ReadAllTextAsync(Path.Combine(source, "value")).ConfigureAwait(false));
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }

    [Fact(Requires = SandboxTestLane.Privileged | SandboxTestLane.DescriptorMountFixture)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task Descriptor_mounts_do_not_inherit_nested_mounts()
    {
        var fixture = Environment.GetEnvironmentVariable("MAUVE_SANDBOX_DESCRIPTOR_MOUNT_FIXTURE")!;
        var root = Path.Combine(fixture, "root");
        var workspace = Path.Combine(fixture, "workspace");
        Assert.True(File.Exists(Path.Combine(root, "sub", "mounted")));
        Assert.True(File.Exists(Path.Combine(workspace, "sub", "mounted")));
        Assert.False(File.Exists(Path.Combine(root, "sub", "underlying")));
        Assert.False(File.Exists(Path.Combine(workspace, "sub", "underlying")));

        using var rootHandle = OpenDirectory(root);
        using var workspaceHandle = OpenDirectory(workspace);
        var spec = SandboxBuilder.Create("/bin/busybox", "/bin/busybox", "sh", "-c",
                "test -f /sub/underlying && test ! -e /sub/mounted && " +
                "test -f /workspace/sub/underlying && test ! -e /workspace/sub/mounted")
            .WithRootFileSystemHandle(rootHandle, SandboxMountOptions.None)
            .MapUserIds(0, 0)
            .MapGroupIds(0, 0)
            .WithIdentity(0, 0, allowRoot: true)
            .AddMount(SandboxMount.BindDirectoryHandle(workspaceHandle, "/workspace"))
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();
        var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
        await using (sandbox.ConfigureAwait(false))
        {
            var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);
            Assert.Equal(0, status.ExitCode);
        }
    }

    [Fact(Requires = SandboxTestLane.Privileged)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task Root_directory_handle_survives_path_replacement_and_applies_read_only()
    {
        var shell = Environment.GetEnvironmentVariable("MAUVE_E2E_SANDBOX_SHELL") ?? "/usr/bin/busybox";
        var parent = Path.GetFullPath(Path.Combine("artifacts", "sandbox-root-fd", Guid.NewGuid().ToString("N")));
        var root = Path.Combine(parent, "root");
        var original = Path.Combine(parent, "original");
        _ = Directory.CreateDirectory(Path.Combine(root, "bin"));
        try
        {
            File.Copy(shell, Path.Combine(root, "bin", "busybox"));
            await File.WriteAllTextAsync(Path.Combine(root, "value"), "pinned").ConfigureAwait(false);
            using var handle = OpenDirectory(root);
            Directory.Move(root, original);
            _ = Directory.CreateDirectory(root);
            await File.WriteAllTextAsync(Path.Combine(root, "value"), "replacement").ConfigureAwait(false);

            var spec = SandboxBuilder.Create("/bin/busybox", "/bin/busybox", "sh", "-c",
                    "read -r value < /value; printf '%s' \"$value\"; if echo changed > /forbidden 2>/dev/null; then exit 2; fi")
                .WithRootFileSystemHandle(handle, SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid |
                    SandboxMountOptions.NoDevices)
                .MapUserIds(0, 0)
                .MapGroupIds(0, 0)
                .WithIdentity(0, 0, allowRoot: true)
                .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
                .WithSeccomp(SeccompPolicy.AllowAll)
                .Build();
            var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
            await using (sandbox.ConfigureAwait(false))
            {
                using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
                var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);
                Assert.Equal(0, status.ExitCode);
                Assert.Equal("pinned", await output.ReadToEndAsync().ConfigureAwait(false));
            }

            Assert.False(File.Exists(Path.Combine(original, "forbidden")));
            Assert.Equal("replacement", await File.ReadAllTextAsync(Path.Combine(root, "value")).ConfigureAwait(false));
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-001")]
    public async Task Launcher_with_a_mismatched_digest_is_never_executed()
    {
        var launcher = new SandboxLauncher(LauncherPath, new byte[32]);

        var failure = await Assert.ThrowsAsync<SandboxException>(
            () => launcher.ExportSeccompAsync(SandboxBuilderTests.Valid().Build(), SeccompExportFormat.Pfc)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.LauncherVerificationFailed, failure.Code);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-001")]
    public async Task Build_embedded_default_pin_is_the_deployed_runtime_launcher()
    {
        var runtimeIdentifier = SandboxLauncher.NormalizeRuntimeIdentifier(RuntimeInformation.RuntimeIdentifier, RuntimeInformation.ProcessArchitecture);
        Assert.NotNull(runtimeIdentifier);
        var expectedPath = Path.Join(AppContext.BaseDirectory, "runtimes", runtimeIdentifier, "native", "mauve-sandbox-launcher");
        string builtDigest;
        using (var built = File.OpenRead(LauncherPath))
        {
            builtDigest = Convert.ToHexStringLower(await SHA256.HashDataAsync(built).ConfigureAwait(false));
        }

        string deployedDigest;
        using (var deployed = File.OpenRead(expectedPath))
        {
            deployedDigest = Convert.ToHexStringLower(await SHA256.HashDataAsync(deployed).ConfigureAwait(false));
        }

        var launcher = new SandboxLauncher();
        var pfc = await launcher.ExportSeccompAsync(SandboxBuilderTests.Valid().Build(), SeccompExportFormat.Pfc).ConfigureAwait(false);

        Assert.Equal(expectedPath, SandboxLauncher.DefaultLauncherPath);
        Assert.Equal(expectedPath, launcher.LauncherPath);
        Assert.Equal(builtDigest, SandboxLauncher.DefaultLauncherSha256);
        Assert.Equal(builtDigest, deployedDigest);
        Assert.NotEmpty(pfc);
    }

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-001")]
    public void Default_pin_selects_the_runtime_launcher_for_the_runtime_identifier()
    {
        var digest = new string('a', 64);

        Assert.Equal(
            new SandboxLauncherPin("/opt/app/runtimes/linux-musl-arm64/native/mauve-sandbox-launcher", digest),
            SandboxLauncher.ResolveDefault("linux-musl-arm64", "/opt/app/", digest));
        Assert.Null(SandboxLauncher.ResolveDefault("linux-x64", "/opt/app/", string.Empty));
    }

    [Theory]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-001")]
    [InlineData("linux-x64", Architecture.X64, "linux-x64")]
    [InlineData("linux-arm64", Architecture.Arm64, "linux-arm64")]
    [InlineData("linux-musl-x64", Architecture.X64, "linux-musl-x64")]
    [InlineData("linux-musl-arm64", Architecture.Arm64, "linux-musl-arm64")]
    [InlineData("ubuntu.24.04-x64", Architecture.X64, "linux-x64")]
    [InlineData("fedora.40-arm64", Architecture.Arm64, "linux-arm64")]
    [InlineData("alpine.3.20-x64", Architecture.X64, "linux-musl-x64")]
    [InlineData("linux-riscv64", Architecture.RiscV64, null)]
    public void Runtime_identifier_selects_the_glibc_or_musl_launcher(string runtimeIdentifier, Architecture architecture, string? expected) =>
        Assert.Equal(expected, SandboxLauncher.NormalizeRuntimeIdentifier(runtimeIdentifier, architecture));

    [Fact]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-001")]
    public void Missing_default_pin_fails_closed()
    {
        var failure = Assert.Throws<SandboxException>(() => SandboxLauncher.RequireDefault(null));

        Assert.Equal(SandboxErrorCodes.DefaultLauncherUnavailable, failure.Code);
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-004")]
    public async Task Rootless_sandbox_runs_a_workload_with_piped_output()
    {
        var spec = SandboxBuilderTests.Valid("/bin/sh", "-c", "echo out; echo err >&2; exit 7")
            .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .WithStandardError(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .Build();

        var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
        try
        {
            using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
            using var error = new StreamReader(new FileStream(sandbox.TakePipe(2), FileAccess.Read, 1));
            var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);

            Assert.Equal(7, status.ExitCode);
            Assert.Equal("out\n", await output.ReadToEndAsync().ConfigureAwait(false));
            Assert.Equal("err\n", await error.ReadToEndAsync().ConfigureAwait(false));
            Assert.True(sandbox.ProcessId > 0);
            Assert.Contains(sandbox.StageTimings, timing => timing.Stage == SandboxStage.Confined);
        }
        finally
        {
            await sandbox.DisposeAsync().ConfigureAwait(false);
        }
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-004")]
    public async Task Rootless_sandbox_installs_subordinate_id_ranges_through_the_mapping_helpers()
    {
        var user = LibC.GetEffectiveUserId();
        var group = LibC.GetEffectiveGroupId();
        var (userStart, _) = SubordinateRange("/etc/subuid", user);
        var (groupStart, _) = SubordinateRange("/etc/subgid", user);
        var spec = SandboxBuilderTests.Valid("/bin/sh", "-c", "cat /proc/self/uid_map /proc/self/gid_map")
            .MapUserIds(0, user).MapUserIds(1, userStart, 65535)
            .MapGroupIds(0, group).MapGroupIds(1, groupStart, 65535)
            .WithIdentity(0, 0, allowRoot: true)
            .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .Build();

        var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
        try
        {
            using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
            var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);
            var maps = (await output.ReadToEndAsync().ConfigureAwait(false))
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                .ToArray();

            Assert.Equal(0, status.ExitCode);
            Assert.Equal(4, maps.Length);
            Assert.Equal(["0", user.ToString(CultureInfo.InvariantCulture), "1"], maps[0]);
            Assert.Equal(["1", userStart.ToString(CultureInfo.InvariantCulture), "65535"], maps[1]);
            Assert.Equal(["0", group.ToString(CultureInfo.InvariantCulture), "1"], maps[2]);
            Assert.Equal(["1", groupStart.ToString(CultureInfo.InvariantCulture), "65535"], maps[3]);
        }
        finally
        {
            await sandbox.DisposeAsync().ConfigureAwait(false);
        }
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-004")]
    public async Task Rootless_sandbox_rejects_a_range_outside_the_subordinate_allocation()
    {
        var user = LibC.GetEffectiveUserId();
        var group = LibC.GetEffectiveGroupId();
        var (userStart, userCount) = SubordinateRange("/etc/subuid", user);
        var spec = SandboxBuilderTests.Valid("/bin/true")
            .MapUserIds(0, user).MapUserIds(1, userStart, userCount + 1)
            .MapGroupIds(0, group)
            .WithIdentity(0, 0, allowRoot: true)
            .Build();

        var failure = await Assert.ThrowsAsync<SandboxException>(async () =>
        {
            var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
            await sandbox.DisposeAsync().ConfigureAwait(false);
        }).ConfigureAwait(false);

        Assert.Equal(SandboxStage.IdMap, failure.Stage);
    }

    private static async Task<string> HostOwnerAsync(string path)
    {
        var info = new System.Diagnostics.ProcessStartInfo("/usr/bin/stat") { RedirectStandardOutput = true };
        info.ArgumentList.Add("-c");
        info.ArgumentList.Add("%u:%g");
        info.ArgumentList.Add(path);
        using var process = System.Diagnostics.Process.Start(info)!;
        var text = await process.StandardOutput.ReadToEndAsync().ConfigureAwait(false);
        await process.WaitForExitAsync().ConfigureAwait(false);
        return text.Trim();
    }

    private static (uint Start, uint Count) SubordinateRange(string file, uint id)
    {
        var name = Environment.UserName;
        foreach (var line in File.ReadAllLines(file))
        {
            var fields = line.Split(':');
            if (fields.Length == 3 && (fields[0] == name || fields[0] == id.ToString(CultureInfo.InvariantCulture)) &&
                uint.TryParse(fields[1], out var start) && uint.TryParse(fields[2], out var count) && count >= 65535)
            {
                return (start, count);
            }
        }

        throw new InvalidOperationException($"{file} has no allocation of at least 65535 ids for {name}; the rootless lane requires one.");
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Rootless_capture_drains_both_workload_pipes_after_the_limit()
    {
        var spec = SandboxBuilderTests.Valid(
                "/bin/sh",
                "-c",
                "i=0; while [ \"$i\" -lt 4096 ]; do printf 0123456789abcdef; printf fedcba9876543210 >&2; i=$((i+1)); done")
            .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .WithStandardError(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .Build();

        var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
        await using (sandbox.ConfigureAwait(false))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));

            var result = await SandboxOutputCapture.CapturePipesAsync(
                sandbox.TakePipe(1), sandbox.TakePipe(2), 4096, timeout.Token).ConfigureAwait(false);
            var status = await sandbox.WaitForExitAsync(timeout.Token).ConfigureAwait(false);

            Assert.Equal(0, status.ExitCode);
            Assert.True(result.Truncated);
            Assert.Equal(4096, result.StandardOutput.Length + result.StandardError.Length);
            Assert.Equal(
                [.. Enumerable.Range(0, result.StandardOutput.Length).Select(index => "0123456789abcdef"u8[index % 16])],
                result.StandardOutput.ToArray());
            Assert.Equal(
                [.. Enumerable.Range(0, result.StandardError.Length).Select(index => "fedcba9876543210"u8[index % 16])],
                result.StandardError.ToArray());
        }
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Rootless_capture_cancels_pending_pipe_reads_and_closes_handles()
    {
        var spec = SandboxBuilderTests.Valid("/bin/sh", "-c", "read value || :")
            .WithStandardInput(SandboxDescriptor.Pipe(SandboxPipeDirection.ToSandbox))
            .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .WithStandardError(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .Build();

        var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
        await using (sandbox.ConfigureAwait(false))
        {
            using var input = sandbox.TakePipe(0);
            var output = sandbox.TakePipe(1);
            var error = sandbox.TakePipe(2);
            using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            _ = await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                SandboxOutputCapture.CapturePipesAsync(output, error, 4096, cancellation.Token)
                    .WaitAsync(TimeSpan.FromSeconds(1))).ConfigureAwait(false);

            Assert.True(output.IsClosed);
            Assert.True(error.IsClosed);
            input.Dispose();
            var status = await sandbox.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            Assert.Equal(0, status.ExitCode);
        }
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-019")]
    public async Task Rootless_capture_rejects_a_pipe_write_handle()
    {
        var spec = SandboxBuilderTests.Valid("/bin/sh", "-c", "read value || :")
            .WithStandardInput(SandboxDescriptor.Pipe(SandboxPipeDirection.ToSandbox))
            .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .Build();

        var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
        await using (sandbox.ConfigureAwait(false))
        {
            using var input = sandbox.TakePipe(0);
            using var output = sandbox.TakePipe(1);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            _ = await Assert.ThrowsAsync<ArgumentException>(() =>
                SandboxOutputCapture.CapturePipesAsync(input, output, 4096, timeout.Token)).ConfigureAwait(false);

            Assert.True(input.IsClosed);
            Assert.True(output.IsClosed);
            var status = await sandbox.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            Assert.Equal(0, status.ExitCode);
        }
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-005")]
    public async Task Rootless_bind_root_applies_mount_restrictions()
    {
        var spec = SandboxBuilder.Create("/bin/sh", "/bin/sh", "-c", "awk '$5==\"/\" { print $6; exit }' /proc/self/mountinfo")
            .WithRootFileSystem("/", SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
            .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();

        var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
        await using (sandbox.ConfigureAwait(false))
        {
            using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
            var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);
            var options = await output.ReadToEndAsync().ConfigureAwait(false);

            Assert.Equal(0, status.ExitCode);
            Assert.Contains("ro", options, StringComparison.Ordinal);
            Assert.Contains("nosuid", options, StringComparison.Ordinal);
            Assert.Contains("nodev", options, StringComparison.Ordinal);
        }
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-008")]
    public async Task Disposing_a_suspended_sandbox_aborts_without_exec()
    {
        var marker = Path.Combine(Path.GetTempPath(), $"mauve-sandbox-{Guid.NewGuid():N}");
        var spec = SandboxBuilderTests.Valid("/bin/sh", "-c", $"touch {marker}")
            .Build();

        var sandbox = await Launcher().CreateSuspendedAsync(spec).ConfigureAwait(false);
        Assert.True(sandbox.IsSuspended);
        await sandbox.DisposeAsync().ConfigureAwait(false);

        Assert.False(File.Exists(marker));
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-007")]
    public async Task Seccomp_errno_rules_apply_to_the_workload()
    {
        var policy = new SeccompPolicy(SeccompAction.Allow, [new SeccompRule("mkdir", SeccompAction.Errno(1), optional: true), new SeccompRule("mkdirat", SeccompAction.Errno(1))]);
        var spec = SandboxBuilderTests.Valid("/bin/sh", "-c", "mkdir /tmp/x")
            .WithSeccomp(policy)
            .AddMount(SandboxMount.Tmpfs("/tmp", 1 << 20))
            .Build();

        var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
        try
        {
            var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);

            Assert.NotEqual(0, status.ExitCode);
        }
        finally
        {
            await sandbox.DisposeAsync().ConfigureAwait(false);
        }
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-010")]
    public async Task Seccomp_kill_rules_are_reported_as_seccomp_exits()
    {
        var outcomes = new System.Collections.Concurrent.ConcurrentBag<string>();
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == "Mauve.Sandbox" && instrument.Name == "mauve.sandbox.exits")
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == "outcome" && tag.Value is string outcome)
                {
                    outcomes.Add(outcome);
                }
            }
        });
        listener.Start();
        var policy = new SeccompPolicy(
            SeccompAction.Allow,
            [new SeccompRule("mkdir", SeccompAction.KillProcess, optional: true), new SeccompRule("mkdirat", SeccompAction.KillProcess)]);
        var spec = SandboxBuilderTests.Valid("/bin/sh", "-c", "exec mkdir /tmp/x")
            .WithSeccomp(policy)
            .WithLifetime(SandboxLifetime.Supervised)
            .AddMount(SandboxMount.Tmpfs("/tmp", 1 << 20))
            .Build();

        var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
        try
        {
            var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);

            Assert.Equal(31, status.Signal);
            Assert.Contains("seccomp", outcomes);
        }
        finally
        {
            await sandbox.DisposeAsync().ConfigureAwait(false);
        }
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-018")]
    public async Task Rootless_file_operations_apply_bounded_batch()
    {
        var root = Path.Combine("artifacts", "sandbox-tests", Guid.NewGuid().ToString("N"));
        var source = Path.Combine(root, "source");
        var remove = Path.Combine(root, "remove-me");
        _ = Directory.CreateDirectory(source);
        _ = Directory.CreateDirectory(remove);
        await File.WriteAllTextAsync(Path.Combine(source, "file"), "content").ConfigureAwait(false);
        Assert.Equal(0, LibC.Link(Path.Combine(source, "file"), Path.Combine(source, "hard")));
        _ = File.CreateSymbolicLink(Path.Combine(source, "link"), "file");
        using var directory = OpenDirectory(root);
        var builder = SandboxFileOperationBatch.Create().WithPrivilege(SandboxPrivilege.Rootless);
        var directoryIndex = builder.AddDirectory(directory);
        var batch = builder
            .WithUserMap(0, LibC.GetEffectiveUserId())
            .WithGroupMap(0, LibC.GetEffectiveGroupId())
            .ChangeOwner(directoryIndex, "source/file", 0, 0)
            .MakeNode(directoryIndex, "pipe", SandboxNodeType.Fifo, 0x1A4, 0, 0)
            .SetExtendedAttribute(directoryIndex, "source/file", "user.test", [42])
            .CloneTree(directoryIndex, "source", directoryIndex, "clone", SandboxCloneOptions.None)
            .RemoveTree(directoryIndex, "remove-me")
            .Build();

        try
        {
            var result = await Launcher().RunFileOperationsAsync(batch).ConfigureAwait(false);

            Assert.Equal(5, result.CompletedOperations);
            Assert.True(File.Exists(Path.Combine(root, "clone", "file")));
            Assert.Equal("file", File.ResolveLinkTarget(Path.Combine(root, "clone", "link"), returnFinalTarget: false)!.Name);
            Assert.False(Directory.Exists(remove));
            unsafe
            {
                var value = stackalloc byte[1];
                Assert.Equal(1, (int)LibC.GetExtendedAttribute(Path.Combine(source, "file"), "user.test", value, 1));
                Assert.Equal(42, value[0]);
            }
        }
        finally
        {
            DeleteTree(root);
        }
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-018")]
    public async Task Rootless_file_operations_assign_mapped_subordinate_owners()
    {
        var user = LibC.GetEffectiveUserId();
        var group = LibC.GetEffectiveGroupId();
        var (userStart, _) = SubordinateRange("/etc/subuid", user);
        var (groupStart, _) = SubordinateRange("/etc/subgid", user);
        var root = Path.Combine("artifacts", "sandbox-tests", Guid.NewGuid().ToString("N"));
        _ = Directory.CreateDirectory(root);
        await File.WriteAllTextAsync(Path.Combine(root, "file"), "content").ConfigureAwait(false);
        using var directory = OpenDirectory(root);
        var builder = SandboxFileOperationBatch.Create().WithPrivilege(SandboxPrivilege.Rootless);
        var directoryIndex = builder.AddDirectory(directory);
        var batch = builder
            .WithUserMap(0, user).WithUserMap(1, userStart, 65535)
            .WithGroupMap(0, group).WithGroupMap(1, groupStart, 65535)
            .ChangeOwner(directoryIndex, "file", 1234, 4321)
            .Build();

        try
        {
            var result = await Launcher().RunFileOperationsAsync(batch).ConfigureAwait(false);

            Assert.Equal(1, result.CompletedOperations);
            Assert.Equal(
                string.Create(CultureInfo.InvariantCulture, $"{userStart + 1233}:{groupStart + 4320}"),
                await HostOwnerAsync(Path.Combine(root, "file")).ConfigureAwait(false));
        }
        finally
        {
            DeleteTree(root);
        }
    }

    [Fact(Requires = SandboxTestLane.Rootless)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-017")]
    public async Task Rootless_overlay_root_mount_runs_a_workload()
    {
        var root = Path.Combine("artifacts", "sandbox-overlay", Guid.NewGuid().ToString("N"));
        var lower1 = Path.Combine(root, "lower1");
        var lower2 = Path.Combine(root, "lower2");
        var upper = Path.Combine(root, "upper");
        var work = Path.Combine(root, "work");
        CreateShellRoot(lower1);
        _ = Directory.CreateDirectory(lower2);
        _ = Directory.CreateDirectory(upper);
        _ = Directory.CreateDirectory(work);
        var spec = SandboxBuilder.Create("/bin/sh", "/bin/sh", "-c", "echo ok")
            .WithPrivilege(SandboxPrivilege.Rootless)
            .WithRootFileSystemMount(
                "overlay",
                "overlay",
                [
                    SandboxFileSystemParameter.String("lowerdir+", Path.GetFullPath(lower2)),
                    SandboxFileSystemParameter.String("lowerdir+", Path.GetFullPath(lower1)),
                    SandboxFileSystemParameter.String("upperdir", Path.GetFullPath(upper)),
                    SandboxFileSystemParameter.String("workdir", Path.GetFullPath(work)),
                    SandboxFileSystemParameter.Flag("userxattr"),
                ])
            .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .WithSeccomp(SeccompPolicy.AllowAll)
            .Build();

        try
        {
            var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
            await using (sandbox.ConfigureAwait(false))
            {
                using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
                var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);

                Assert.Equal(0, status.ExitCode);
                Assert.Equal("ok\n", await output.ReadToEndAsync().ConfigureAwait(false));
            }
        }
        finally
        {
            DeleteTree(root);
        }
    }

    [Fact(Requires = SandboxTestLane.Privileged)]
    [Feature("FEAT-20")]
    [Requirement("FEAT-20-018")]
    public async Task Privileged_file_operations_create_device_and_chown()
    {
        var root = Path.Combine("artifacts", "sandbox-privileged-file-ops", Guid.NewGuid().ToString("N"));
        _ = Directory.CreateDirectory(root);
        await File.WriteAllTextAsync(Path.Combine(root, "owned"), "content").ConfigureAwait(false);
        using var directory = OpenDirectory(root);
        var builder = SandboxFileOperationBatch.Create().WithPrivilege(SandboxPrivilege.Root);
        var directoryIndex = builder.AddDirectory(directory);
        var batch = builder
            .WithUserMap(0, 0, 65536)
            .WithGroupMap(0, 0, 65536)
            .MakeNode(directoryIndex, "whiteout", SandboxNodeType.CharacterDevice, 0x180, 0, 0)
            .ChangeOwner(directoryIndex, "owned", 1000, 1000)
            .Build();

        try
        {
            var result = await Launcher().RunFileOperationsAsync(batch).ConfigureAwait(false);

            Assert.Equal(2, result.CompletedOperations);
            Assert.True(File.Exists(Path.Combine(root, "whiteout")));
        }
        finally
        {
            DeleteTree(root);
        }
    }

    private static SandboxLauncher Launcher()
    {
        using var stream = File.OpenRead(LauncherPath);
        return new SandboxLauncher(LauncherPath, SHA256.HashData(stream));
    }

    private static SafeFileHandle OpenDirectory(string path)
    {
        var descriptor = LibC.Open(path, LibC.OReadOnly | LibC.ODirectory | LibC.OCloexec, 0);
        if (descriptor < 0)
        {
            throw ProcessDescriptor.LastError("open test directory");
        }

        return new SafeFileHandle(descriptor, ownsHandle: true);
    }

    private static void CreateShellRoot(string root)
    {
        var (libraryDirectory, loader) = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
            ? ("aarch64-linux-gnu", "ld-linux-aarch64.so.1")
            : ("x86_64-linux-gnu", "ld-linux-x86-64.so.2");
        _ = Directory.CreateDirectory(Path.Combine(root, "bin"));
        _ = Directory.CreateDirectory(Path.Combine(root, "lib", libraryDirectory));
        _ = Directory.CreateDirectory(Path.Combine(root, "lib64"));
        File.Copy("/bin/sh", Path.Combine(root, "bin", "sh"));
        File.Copy($"/lib/{libraryDirectory}/libc.so.6", Path.Combine(root, "lib", libraryDirectory, "libc.so.6"));
        File.Copy($"/lib64/{loader}", Path.Combine(root, "lib64", loader));
    }

    private static void DeleteTree(string path)
    {
        if (!Directory.Exists(path))
        {
            return;
        }

        MakeWritable(path);
        Directory.Delete(path, recursive: true);
    }

    private static void MakeWritable(string path)
    {
        _ = LibC.ChangeMode(path, 0x1C0);
        foreach (var entry in Directory.EnumerateFileSystemEntries(path))
        {
            if (Directory.Exists(entry) && !File.Exists(entry))
            {
                MakeWritable(entry);
            }

            _ = LibC.ChangeMode(entry, 0x1C0);
        }
    }
}
