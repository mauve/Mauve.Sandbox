using System.Reflection;
using System.Security.Cryptography;
using Mauve.Sandbox.Interop;
using Microsoft.Win32.SafeHandles;

namespace Mauve.Sandbox.Tests;

/// <summary>
/// Managed cgroup validation and accounting parsing always run. Cgroup creation, eBPF attachment, and
/// enforcement need root and a writable cgroup v2 hierarchy, and are reported
/// as skipped unless <c>MAUVE_SANDBOX_PRIVILEGED_TESTS=1</c> is set as uid 0.
/// </summary>
[TestClass]
public sealed class CgroupTests
{
    private const string PrivilegedParent = "/sys/fs/cgroup/mauve-sandbox-tests";

    private static readonly string LauncherPath = typeof(CgroupTests).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Single(attribute => attribute.Key == "SandboxLauncherPath").Value!;

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-013 Library-managed cgroups and resource accounting")]
    public void Limit_writes_are_verified_against_page_rounded_values()
    {
        var writes = SandboxCgroup.LimitWrites(
            new SandboxCgroupLimits
            {
                MemoryMaxBytes = (64 << 20) + 100,
                MemorySwapMaxBytes = 0,
                CpuWeight = 50,
                CpuQuota = TimeSpan.FromMilliseconds(50),
                PidsMax = 128,
            },
            4096).ToArray();

        Assert.AreSequenceEqual(
            [
                ("memory.max", "67108964", "67108864"),
                ("memory.swap.max", "0", "0"),
                ("cpu.weight", "50", "50"),
                ("cpu.max", "50000 100000", "50000 100000"),
                ("pids.max", "128", "128"),
            ], writes);
        Assert.AreSequenceEqual(["memory", "cpu", "pids"], SandboxCgroup.RequiredControllers(new SandboxCgroupLimits
        {
            MemoryMaxBytes = 1,
            CpuWeight = 1,
            PidsMax = 1,
        }));
        Assert.IsEmpty(SandboxCgroup.RequiredControllers(new SandboxCgroupLimits()));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-013 Library-managed cgroups and resource accounting")]
    [DataRow("")]
    [DataRow(".hidden")]
    [DataRow("a/b")]
    [DataRow("..")]
    [DataRow("name with space")]
    public void Invalid_cgroup_names_are_rejected(string name) => Assert.Throws<ArgumentException>(() => SandboxCgroup.ValidateName(name));

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-013 Library-managed cgroups and resource accounting")]
    public void Invalid_limits_and_options_are_rejected()
    {
        _ = Assert.Throws<ArgumentException>(() => SandboxCgroup.ValidateLimits(new SandboxCgroupLimits { MemoryMaxBytes = 0 }));
        _ = Assert.Throws<ArgumentException>(() => SandboxCgroup.ValidateLimits(new SandboxCgroupLimits { CpuWeight = 10001 }));
        _ = Assert.Throws<ArgumentException>(() => SandboxCgroup.ValidateLimits(new SandboxCgroupLimits { PidsMax = -1 }));
        _ = Assert.Throws<ArgumentException>(() => SandboxCgroup.ValidateLimits(new SandboxCgroupLimits { CpuPeriod = TimeSpan.FromMilliseconds(100) }));
        _ = Assert.Throws<ArgumentException>(() => SandboxCgroup.ValidateLimits(new SandboxCgroupLimits
        {
            CpuQuota = TimeSpan.FromMilliseconds(10),
            CpuPeriod = TimeSpan.FromSeconds(2),
        }));
        _ = Assert.Throws<ArgumentException>(() => SandboxBuilderTests.Valid().WithManagedCgroup(new SandboxCgroupOptions { ParentDirectory = "relative" }));
        _ = Assert.Throws<ArgumentException>(() => SandboxBuilderTests.Valid().WithManagedCgroup(new SandboxCgroupOptions
        {
            ParentDirectory = "/sys/fs/cgroup",
            DrainTimeout = TimeSpan.Zero,
        }));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-013 Library-managed cgroups and resource accounting")]
    public void Managed_cgroups_exclude_caller_cgroups()
    {
        using var directory = new SafeFileHandle(3, ownsHandle: false);
        var builder = SandboxBuilderTests.Valid()
            .WithCgroup(directory)
            .WithManagedCgroup(new SandboxCgroupOptions { ParentDirectory = "/sys/fs/cgroup" });

        var failure = Assert.ThrowsExactly<SandboxException>(builder.Build);

        Assert.AreEqual(SandboxErrorCodes.SpecRejected, failure.Code);
    }

    [TestMethod(Requires = SandboxTestLane.NonRoot)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-015 cgroup eBPF device allowlist")]
    public void Rootless_sandboxes_cannot_request_ebpf_policies()
    {
        var builder = SandboxBuilderTests.Valid()
            .WithPrivilege(SandboxPrivilege.Rootless)
            .WithManagedCgroup(new SandboxCgroupOptions
            {
                ParentDirectory = "/sys/fs/cgroup",
                Devices = SandboxDevicePolicy.StandardCharacterDevices,
            });

        var failure = Assert.ThrowsExactly<SandboxException>(builder.Build);

        Assert.AreEqual(SandboxErrorCodes.Unsupported, failure.Code);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-013 Library-managed cgroups and resource accounting")]
    public void Usage_is_read_from_cgroup_accounting_files()
    {
        var directory = Directory.CreateTempSubdirectory("mauve-sandbox-usage-");
        try
        {
            File.WriteAllText(Path.Combine(directory.FullName, "memory.peak"), "1048576\n");
            File.WriteAllText(Path.Combine(directory.FullName, "pids.peak"), "3\n");
            File.WriteAllText(
                Path.Combine(directory.FullName, "cpu.stat"),
                "usage_usec 1500\nuser_usec 1000\nsystem_usec 500\nnr_periods 0\n");
            File.WriteAllText(Path.Combine(directory.FullName, "memory.events"), "low 0\nhigh 0\nmax 2\noom 1\noom_kill 1\n");

            var usage = SandboxCgroupUsage.Read(directory.FullName);

            Assert.AreEqual(1048576, usage.MemoryPeakBytes);
            Assert.AreEqual(3, usage.PidsPeak);
            Assert.AreEqual(TimeSpan.FromMicroseconds(1500), usage.CpuUsage);
            Assert.AreEqual(TimeSpan.FromMicroseconds(1000), usage.CpuUser);
            Assert.AreEqual(TimeSpan.FromMicroseconds(500), usage.CpuSystem);
            Assert.AreEqual(1, usage.OomKills);
            Assert.AreEqual(new SandboxCgroupUsage(null, null, null, null, null, null), SandboxCgroupUsage.Read(Path.Combine(directory.FullName, "missing")));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [TestMethod(Requires = SandboxTestLane.Privileged)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-013 Library-managed cgroups and resource accounting")]
    public async Task Privileged_managed_cgroup_applies_limits_reports_usage_and_is_removed()
    {
        var spec = SandboxBuilderTests.Valid("/bin/sh", "-c", "cat /proc/self/cgroup; head -c 4194304 /dev/zero | tail -c 1 >/dev/null")
            .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .WithLifetime(SandboxLifetime.Supervised)
            .WithManagedCgroup(Options(new SandboxCgroupLimits { MemoryMaxBytes = 64L << 20, CpuWeight = 50, PidsMax = 32 }))
            .Build();
        var recorded = new System.Collections.Concurrent.ConcurrentBag<string>();
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == "Mauve.Sandbox" && instrument.Name.StartsWith("mauve.sandbox.cgroup.", StringComparison.Ordinal))
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((instrument, value, _, _) => recorded.Add($"{instrument.Name}:{value > 0}"));
        listener.SetMeasurementEventCallback<double>((instrument, value, _, _) => recorded.Add($"{instrument.Name}:{value > 0}"));
        listener.Start();

        var sandbox = await Launcher().StartAsync(spec, TestContext.CancellationToken).ConfigureAwait(false);
        string path;
        try
        {
            path = sandbox.Cgroup!.Path;
            Assert.AreEqual("67108864", (await File.ReadAllTextAsync(Path.Combine(path, "memory.max"), TestContext.CancellationToken).ConfigureAwait(false)).Trim());
            Assert.AreEqual("50", (await File.ReadAllTextAsync(Path.Combine(path, "cpu.weight"), TestContext.CancellationToken).ConfigureAwait(false)).Trim());
            Assert.AreEqual("32", (await File.ReadAllTextAsync(Path.Combine(path, "pids.max"), TestContext.CancellationToken).ConfigureAwait(false)).Trim());
            using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
            var status = await sandbox.WaitForExitAsync(TestContext.CancellationToken).ConfigureAwait(false);

            Assert.AreEqual(0, status.ExitCode);
            Assert.IsNotNull(status.CgroupUsage);
            Assert.IsTrue(status.CgroupUsage.MemoryPeakBytes > 0);
            Assert.IsTrue(status.CgroupUsage.CpuUsage > TimeSpan.Zero);
            Assert.IsTrue(status.CgroupUsage.PidsPeak >= 1);
            Assert.Contains("mauve.sandbox.cgroup.memory.peak:True", recorded);
            Assert.Contains("mauve.sandbox.cgroup.cpu.time:True", recorded);
            // The workload is in its own cgroup namespace rooted at the managed cgroup.
            Assert.AreEqual("0::/\n", await output.ReadToEndAsync(TestContext.CancellationToken).ConfigureAwait(false));
        }
        finally
        {
            await sandbox.DisposeAsync().ConfigureAwait(false);
        }

        Assert.IsFalse(Directory.Exists(path));
    }

    [TestMethod(Requires = SandboxTestLane.Privileged)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-013 Library-managed cgroups and resource accounting")]
    public async Task Privileged_dispose_kills_and_drains_running_workloads()
    {
        var spec = SandboxBuilderTests.Valid("/bin/sh", "-c", "sleep 300 & sleep 300")
            .WithManagedCgroup(Options(new SandboxCgroupLimits()))
            .Build();

        var sandbox = await Launcher().StartAsync(spec, TestContext.CancellationToken).ConfigureAwait(false);
        var path = sandbox.Cgroup!.Path;
        Assert.IsTrue(sandbox.Cgroup.IsPopulated());

        await sandbox.DisposeAsync().ConfigureAwait(false);

        Assert.IsFalse(Directory.Exists(path));
    }

    [TestMethod(Requires = SandboxTestLane.Privileged)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-015 cgroup eBPF device allowlist")]
    public async Task Privileged_device_policy_denies_unlisted_devices()
    {
        var policy = SandboxDevicePolicy.Allow([new SandboxDeviceRule(SandboxDeviceType.Character, 1, 3, SandboxDeviceAccess.ReadWrite)]);
        var output = await RunCapturedAsync(
            "/bin/sh",
            "echo null; : > /dev/null && echo null-ok; : < /dev/zero && echo zero-ok; true",
            Options(new SandboxCgroupLimits(), devices: policy)).ConfigureAwait(false);

        Assert.Contains("null-ok", output, StringComparison.Ordinal);
        Assert.DoesNotContain("zero-ok", output, StringComparison.Ordinal);
        Assert.Contains("Operation not permitted", output, StringComparison.Ordinal);
    }

    [TestMethod(Requires = SandboxTestLane.Privileged | SandboxTestLane.Bash)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-016 cgroup eBPF egress policy")]
    public async Task Privileged_egress_policy_denies_matching_connects_with_eperm()
    {
        var policy = SandboxEgressPolicy.Create(
            SandboxEgressAction.Allow,
            [new SandboxEgressRule(SandboxEgressAction.Deny, System.Net.IPNetwork.Parse("127.0.0.0/8"), SandboxEgressProtocols.Tcp, 9, 9)]);
        var output = await RunCapturedAsync(
            "/bin/bash",
            "(exec 3<>/dev/tcp/127.0.0.1/9); (exec 3<>/dev/tcp/127.0.0.1/10); (exec 3<>/dev/tcp/::ffff:127.0.0.1/9); true",
            Options(new SandboxCgroupLimits(), egress: policy)).ConfigureAwait(false);

        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(static line => line.Contains("/dev/tcp/", StringComparison.Ordinal))
            .ToArray();
        Assert.HasCount(3, lines, output);
        Assert.Contains("Operation not permitted", lines[0], StringComparison.Ordinal);
        Assert.Contains("Connection refused", lines[1], StringComparison.Ordinal);
        Assert.Contains("Operation not permitted", lines[2], StringComparison.Ordinal);
    }

    private static async Task<string> RunCapturedAsync(string shell, string script, SandboxCgroupOptions options)
    {
        var spec = SandboxBuilderTests.Valid(shell, "-c", script)
            .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .WithStandardError(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .WithManagedCgroup(options)
            .Build();
        var sandbox = await Launcher().StartAsync(spec).ConfigureAwait(false);
        try
        {
            using var output = new StreamReader(new FileStream(sandbox.TakePipe(1), FileAccess.Read, 1));
            using var error = new StreamReader(new FileStream(sandbox.TakePipe(2), FileAccess.Read, 1));
            var standardOutput = output.ReadToEndAsync();
            var standardError = error.ReadToEndAsync();
            _ = await sandbox.WaitForExitAsync().ConfigureAwait(false);
            return await standardOutput.ConfigureAwait(false) + await standardError.ConfigureAwait(false);
        }
        finally
        {
            await sandbox.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static SandboxCgroupOptions Options(
        SandboxCgroupLimits limits, SandboxDevicePolicy? devices = null, SandboxEgressPolicy? egress = null)
    {
        _ = Directory.CreateDirectory(PrivilegedParent);
        return new SandboxCgroupOptions
        {
            ParentDirectory = PrivilegedParent,
            NamePrefix = "test",
            Limits = limits,
            Devices = devices,
            Egress = egress,
        };
    }

    private static SandboxLauncher Launcher()
    {
        using var stream = File.OpenRead(LauncherPath);
        return new SandboxLauncher(LauncherPath, SHA256.HashData(stream));
    }

    public TestContext TestContext { get; set; } = null!;
}
