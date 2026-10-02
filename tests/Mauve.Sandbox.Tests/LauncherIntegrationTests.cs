using System.Reflection;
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

    [FeatureFact("FEAT-20", "FEAT-20-007")]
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
        Assert.Contains(Environment.Is64BitProcess && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture
            == System.Runtime.InteropServices.Architecture.X64 ? "x86_64" : "aarch64", pfc, StringComparison.Ordinal);
        Assert.DoesNotContain("x32", pfc, StringComparison.Ordinal);
        Assert.NotEmpty(bpf);
        Assert.Equal(0, bpf.Length % 8);
    }

    [FeatureFact("FEAT-20", "FEAT-20-007")]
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

    [FeatureFact("FEAT-20", "FEAT-20-007")]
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

    [FeatureFact("FEAT-20", "FEAT-20-010")]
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

    [FeatureFact("FEAT-20", "FEAT-20-001")]
    public async Task Launcher_with_a_mismatched_digest_is_never_executed()
    {
        var launcher = new SandboxLauncher(LauncherPath, new byte[32]);

        var failure = await Assert.ThrowsAsync<SandboxException>(
            () => launcher.ExportSeccompAsync(SandboxBuilderTests.Valid().Build(), SeccompExportFormat.Pfc)).ConfigureAwait(false);

        Assert.Equal(SandboxErrorCodes.LauncherVerificationFailed, failure.Code);
    }

    [FeatureFact("FEAT-20", "FEAT-20-004", Requires = SandboxTestLane.Rootless)]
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

    [FeatureFact("FEAT-20", "FEAT-20-008", Requires = SandboxTestLane.Rootless)]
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

    [FeatureFact("FEAT-20", "FEAT-20-007", Requires = SandboxTestLane.Rootless)]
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

    [FeatureFact("FEAT-20", "FEAT-20-010", Requires = SandboxTestLane.Rootless)]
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

    private static SandboxLauncher Launcher()
    {
        using var stream = File.OpenRead(LauncherPath);
        return new SandboxLauncher(LauncherPath, SHA256.HashData(stream));
    }
}
