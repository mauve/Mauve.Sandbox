using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Mauve.Sandbox.Interop;
using Mauve.Sandbox.Protocol;

namespace Mauve.Sandbox.Tests;

/// <summary>
/// Landlock policy validation and wire encoding always run. Enforcement scenarios need unprivileged user
/// namespaces and are reported as skipped unless <c>MAUVE_SANDBOX_ROOTLESS_TESTS=1</c> is set.
/// </summary>
[TestClass]
public sealed class LandlockTests
{
    private static readonly string LauncherPath = typeof(LandlockTests).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Single(attribute => attribute.Key == "SandboxLauncherPath").Value!;

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-014 Landlock filesystem, port, and scope rules")]
    public void Rules_must_grant_only_handled_rights()
    {
        _ = Assert.Throws<ArgumentException>(() => LandlockPolicy.Create(
            LandlockFileSystemAccess.WriteFile,
            paths: [new LandlockPathRule("/tmp", LandlockFileSystemAccess.ReadFile)]));
        _ = Assert.Throws<ArgumentException>(() => LandlockPolicy.Create(
            LandlockFileSystemAccess.WriteFile,
            paths: [new LandlockPathRule("/tmp", LandlockFileSystemAccess.None)]));
        _ = Assert.Throws<ArgumentException>(() => LandlockPolicy.Create(
            LandlockFileSystemAccess.None,
            LandlockNetworkAccess.BindTcp,
            ports: [new LandlockPortRule(80, LandlockNetworkAccess.ConnectTcp)]));
        _ = Assert.Throws<ArgumentException>(() => LandlockPolicy.Create(LandlockFileSystemAccess.None));
        _ = Assert.Throws<ArgumentException>(() => LandlockPolicy.Create((LandlockFileSystemAccess)(1 << 16)));
        _ = Assert.Throws<ArgumentException>(() => LandlockPolicy.Create(
            LandlockFileSystemAccess.WriteFile,
            paths: [new LandlockPathRule("tmp/../x", LandlockFileSystemAccess.WriteFile)]));
        _ = Assert.Throws<ArgumentException>(() => LandlockPolicy.Create(
            LandlockFileSystemAccess.WriteFile,
            paths: Enumerable.Range(0, 65).Select(index => new LandlockPathRule($"/p{index}", LandlockFileSystemAccess.WriteFile))));
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-014 Landlock filesystem, port, and scope rules")]
    [DataRow(LandlockFileSystemAccess.AbiVersion1, LandlockNetworkAccess.None, LandlockScopes.None, 1)]
    [DataRow(LandlockFileSystemAccess.Refer, LandlockNetworkAccess.None, LandlockScopes.None, 2)]
    [DataRow(LandlockFileSystemAccess.Truncate, LandlockNetworkAccess.None, LandlockScopes.None, 3)]
    [DataRow(LandlockFileSystemAccess.None, LandlockNetworkAccess.ConnectTcp, LandlockScopes.None, 4)]
    [DataRow(LandlockFileSystemAccess.IoctlDevice, LandlockNetworkAccess.None, LandlockScopes.None, 5)]
    [DataRow(LandlockFileSystemAccess.Execute, LandlockNetworkAccess.None, LandlockScopes.Signal, 6)]
    public void Required_abi_tracks_the_newest_handled_right(
        LandlockFileSystemAccess fileSystem, LandlockNetworkAccess network, LandlockScopes scopes, int expected) => Assert.AreEqual(expected, LandlockPolicy.Create(fileSystem, network, scopes).RequiredAbiVersion);

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-014 Landlock filesystem, port, and scope rules")]
    public void Landlock_records_carry_the_kernel_bits()
    {
        var policy = LandlockPolicy.Create(
            LandlockFileSystemAccess.ReadExecute | LandlockFileSystemAccess.WriteFile,
            LandlockNetworkAccess.ConnectTcp,
            LandlockScopes.Signal,
            [new LandlockPathRule("/usr", LandlockFileSystemAccess.ReadExecute), new LandlockPathRule("/data", LandlockFileSystemAccess.WriteFile, Optional: true)],
            [new LandlockPortRule(443, LandlockNetworkAccess.ConnectTcp)]);
        var spec = SandboxBuilderTests.Valid().WithLandlock(policy).Build();

        var records = SpecRecords.Read(SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle>(), []));
        var header = SpecRecords.Single(records, (ushort)SpecTag.Landlock);
        var paths = records.Where(record => record.Tag == (ushort)SpecTag.LandlockPath).Select(record => record.Payload).ToArray();
        var port = SpecRecords.Single(records, (ushort)SpecTag.LandlockPort);

        Assert.AreEqual(0xfUL, SpecRecords.U64(header, 0));
        Assert.AreEqual(2UL, SpecRecords.U64(header, 8));
        Assert.AreEqual(2UL, SpecRecords.U64(header, 16));
        Assert.HasCount(2, paths);
        Assert.AreEqual(0xdUL, SpecRecords.U64(paths[0], 0));
        Assert.AreEqual(0U, SpecRecords.U32(paths[0], 8));
        Assert.AreEqual("/usr", SpecRecords.Text(paths[0], 16));
        Assert.AreEqual(LauncherProtocol.LandlockPathOptional, SpecRecords.U32(paths[1], 8));
        Assert.AreEqual(2UL, SpecRecords.U64(port, 0));
        Assert.AreEqual(443UL, SpecRecords.U64(port, 8));
    }

    [TestMethod(Requires = SandboxTestLane.Rootless | SandboxTestLane.Landlock)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-014 Landlock filesystem, port, and scope rules")]
    public async Task Landlock_restricts_writes_to_granted_paths()
    {
        var policy = LandlockPolicy.Create(
            LandlockFileSystemAccess.WriteFile | LandlockFileSystemAccess.MakeRegularFile,
            paths:
            [
                new LandlockPathRule("/tmp", LandlockFileSystemAccess.WriteFile | LandlockFileSystemAccess.MakeRegularFile),
                new LandlockPathRule("/does-not-exist", LandlockFileSystemAccess.WriteFile, Optional: true),
            ]);
        var spec = SandboxBuilderTests.Valid("/bin/sh", "-c", "echo a > /tmp/a || exit 10; if echo b > /mnt/b; then exit 11; fi; exit 0")
            .AddMount(SandboxMount.Tmpfs("/tmp", 1 << 20))
            .AddMount(SandboxMount.Tmpfs("/mnt", 1 << 20))
            .WithLandlock(policy)
            .Build();

        var sandbox = await Launcher().StartAsync(spec, TestContext.CancellationToken).ConfigureAwait(false);
        try
        {
            var status = await sandbox.WaitForExitAsync(TestContext.CancellationToken).ConfigureAwait(false);

            Assert.AreEqual(0, status.ExitCode);
            Assert.Contains(timing => timing.Stage == SandboxStage.Landlock, sandbox.StageTimings);
        }
        finally
        {
            await sandbox.DisposeAsync().ConfigureAwait(false);
        }
    }

    [TestMethod(Requires = SandboxTestLane.Rootless | SandboxTestLane.Landlock)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-014 Landlock filesystem, port, and scope rules")]
    public async Task Missing_required_landlock_paths_fail_the_launch()
    {
        var policy = LandlockPolicy.Create(
            LandlockFileSystemAccess.WriteFile,
            paths: [new LandlockPathRule("/does-not-exist", LandlockFileSystemAccess.WriteFile)]);
        var spec = SandboxBuilderTests.Valid().WithLandlock(policy).Build();

        var failure = await Assert.ThrowsExactlyAsync<SandboxException>(() => Launcher().StartAsync(spec, TestContext.CancellationToken)).ConfigureAwait(false);

        Assert.AreEqual(SandboxStage.Landlock, failure.Stage);
    }

    [TestMethod(Requires = SandboxTestLane.Rootless | SandboxTestLane.Landlock | SandboxTestLane.Bash)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-014 Landlock filesystem, port, and scope rules")]
    public async Task Network_rules_fail_closed_or_deny_unlisted_ports()
    {
        var policy = LandlockPolicy.Create(
            LandlockFileSystemAccess.None,
            LandlockNetworkAccess.ConnectTcp,
            ports: [new LandlockPortRule(7, LandlockNetworkAccess.ConnectTcp)]);
        var spec = SandboxBuilderTests.Valid("/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/9")
            .WithStandardError(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
            .WithLandlock(policy)
            .Build();

        if (LandlockPolicy.QueryAbiVersion() < 4)
        {
            var failure = await Assert.ThrowsExactlyAsync<SandboxException>(() => Launcher().StartAsync(spec, TestContext.CancellationToken)).ConfigureAwait(false);

            Assert.AreEqual(SandboxErrorCodes.Unsupported, failure.Code);
            Assert.AreEqual(SandboxStage.Landlock, failure.Stage);
            return;
        }

        var sandbox = await Launcher().StartAsync(spec, TestContext.CancellationToken).ConfigureAwait(false);
        try
        {
            using var error = new StreamReader(new FileStream(sandbox.TakePipe(2), FileAccess.Read, 1));
            var status = await sandbox.WaitForExitAsync(TestContext.CancellationToken).ConfigureAwait(false);

            Assert.AreNotEqual(0, status.ExitCode);
            Assert.Contains("Permission denied", await error.ReadToEndAsync(TestContext.CancellationToken).ConfigureAwait(false), StringComparison.Ordinal);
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

    public TestContext TestContext { get; set; } = null!;
}
