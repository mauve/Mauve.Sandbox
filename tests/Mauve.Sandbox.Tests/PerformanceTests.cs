using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Mauve.Sandbox.Bpf;
using Mauve.Sandbox.Interop;
using Mauve.Sandbox.Protocol;

namespace Mauve.Sandbox.Tests;

/// <summary>
/// Critical-path regression evidence for sandbox start (FEAT-20-020). Every measurement is compared with
/// the pinned <c>performance-baseline.json</c> and its explicit tolerance, and the measured values are
/// written with environment and artifact identity to <c>artifacts/perf/mauve-sandbox-&lt;arch&gt;.json</c>.
/// Allocation budgets are deterministic and always run; start latency needs unprivileged user
/// namespaces and is reported as skipped outside the rootless lane (<c>MAUVE_SANDBOX_ROOTLESS_TESTS=1</c>).
/// </summary>
[TestClass]
public sealed class PerformanceTests
{
    private const int LatencyIterations = 25;

    private static readonly string LauncherPath = typeof(PerformanceTests).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Single(attribute => attribute.Key == "SandboxLauncherPath").Value!;

    private static readonly string PerformanceOutputDirectory = typeof(PerformanceTests).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Single(attribute => attribute.Key == "SandboxPerformanceOutputDirectory").Value!;

    private static readonly Lock ResultsLock = new();

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-020 Start-latency and allocation regression evidence")]
    public void Spec_serialization_stays_within_the_allocation_baseline()
    {
        var spec = RepresentativeSpec();
        for (var index = 0; index < 50; index++)
        {
            _ = SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle>(), []);
        }

        var length = 0L;
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var index = 0; index < 1_000; index++)
        {
            length = checked(length + SpecWriter.Write(spec, [], new Dictionary<int, SafeHandle>(), []).Length);
        }

        var perCall = (GC.GetAllocatedBytesForCurrentThread() - before) / 1_000;
        Assert.IsGreaterThan(0, length);
        AssertWithinBaseline("specSerializationBytesPerCall", perCall);
    }

    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-020 Start-latency and allocation regression evidence")]
    public void Ebpf_program_generation_stays_within_the_allocation_baseline()
    {
        var device = SandboxDevicePolicy.StandardCharacterDevices;
        var egress = RepresentativeEgressPolicy();
        for (var index = 0; index < 50; index++)
        {
            _ = CgroupPrograms.GenerateDeviceProgram(device);
            _ = CgroupPrograms.GenerateEgressProgram(egress, AddressFamily.InterNetwork);
            _ = CgroupPrograms.GenerateEgressProgram(egress, AddressFamily.InterNetworkV6);
        }

        var instructions = 0L;
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var index = 0; index < 1_000; index++)
        {
            instructions = checked(instructions
                + CgroupPrograms.GenerateDeviceProgram(device).Length
                + CgroupPrograms.GenerateEgressProgram(egress, AddressFamily.InterNetwork).Length
                + CgroupPrograms.GenerateEgressProgram(egress, AddressFamily.InterNetworkV6).Length);
        }

        var perCall = (GC.GetAllocatedBytesForCurrentThread() - before) / 1_000;
        Assert.IsGreaterThan(0, instructions);
        AssertWithinBaseline("ebpfGenerationBytesPerPolicySet", perCall);
    }

    [TestMethod(Requires = SandboxTestLane.Rootless)]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-020 Start-latency and allocation regression evidence")]
    public async Task Rootless_start_to_exit_latency_stays_within_the_baseline()
    {
        var launcher = Launcher();
        var spec = RepresentativeSpec();
        for (var index = 0; index < 3; index++)
        {
            _ = await RunOnceAsync(launcher, spec).ConfigureAwait(false);
        }

        var samples = new double[LatencyIterations];
        for (var index = 0; index < samples.Length; index++)
        {
            samples[index] = await RunOnceAsync(launcher, spec).ConfigureAwait(false);
        }

        Array.Sort(samples);
        var medianMicroseconds = (long)samples[samples.Length / 2];
        AssertWithinBaseline("rootlessStartToExitMicrosecondsMedian", medianMicroseconds);
    }

    private static async Task<double> RunOnceAsync(SandboxLauncher launcher, SandboxSpec spec)
    {
        var started = Stopwatch.GetTimestamp();
        var sandbox = await launcher.StartAsync(spec).ConfigureAwait(false);
        try
        {
            var status = await sandbox.WaitForExitAsync().ConfigureAwait(false);
            Assert.AreEqual(0, status.ExitCode);
        }
        finally
        {
            await sandbox.DisposeAsync().ConfigureAwait(false);
        }

        return Stopwatch.GetElapsedTime(started).TotalMicroseconds;
    }

    private static SandboxSpec RepresentativeSpec()
    {
        string[] denied =
        [
            "kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module", "bpf",
            "perf_event_open", "ptrace", "mount", "umount2", "pivot_root", "unshare", "setns", "keyctl",
            "add_key", "request_key", "userfaultfd", "open_by_handle_at", "name_to_handle_at", "swapon",
            "swapoff", "reboot", "acct", "settimeofday", "clock_settime", "clock_adjtime", "adjtimex",
            "sethostname", "setdomainname", "quotactl", "lookup_dcookie", "fanotify_init", "move_mount",
            "open_tree", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr", "process_vm_readv",
            "process_vm_writev", "kcmp", "syslog", "vhangup",
        ];
        var rules = denied.Select(static name => new SeccompRule(name, SeccompAction.Errno(1), optional: true)).ToList();
        rules.Add(new SeccompRule("personality", SeccompAction.KillProcess));
        return SandboxBuilderTests.Valid("/bin/true")
            .WithSeccomp(new SeccompPolicy(SeccompAction.Allow, rules))
            .Build();
    }

    private static SandboxEgressPolicy RepresentativeEgressPolicy() =>
        SandboxEgressPolicy.Create(
            SandboxEgressAction.Allow,
            [
                new SandboxEgressRule(SandboxEgressAction.Deny, IPNetwork.Parse("169.254.0.0/16")),
                new SandboxEgressRule(SandboxEgressAction.Deny, IPNetwork.Parse("168.63.129.16/32")),
                new SandboxEgressRule(SandboxEgressAction.Deny, IPNetwork.Parse("fd00::/8")),
                new SandboxEgressRule(SandboxEgressAction.Allow, IPNetwork.Parse("10.0.0.0/8"), SandboxEgressProtocols.Tcp, 443, 443),
            ]);

    private static void AssertWithinBaseline(string metric, long measured)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "performance-baseline.json");
        using var baseline = JsonDocument.Parse(File.ReadAllBytes(path));
        var entry = baseline.RootElement.GetProperty("metrics").GetProperty(metric);
        var expected = entry.GetProperty("baseline").GetInt64();
        var tolerance = entry.GetProperty("tolerance").GetDouble();
        var limit = (long)Math.Ceiling(expected * tolerance);
        RecordResult(metric, measured, expected, limit);
        Assert.IsLessThanOrEqualTo(
            limit, measured,
            $"{metric} measured {measured}, above the pinned baseline {expected} x {tolerance} = {limit}.");
    }

    private static void RecordResult(string metric, long measured, long baseline, long limit)
    {
        var directory = PerformanceOutputDirectory;
        var path = Path.Combine(directory, RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "mauve-sandbox-arm64.json" : "mauve-sandbox-x64.json");
        lock (ResultsLock)
        {
            _ = Directory.CreateDirectory(directory);
            var previous = new Dictionary<string, (long Measured, long Baseline, long Limit)>(StringComparer.Ordinal);
            if (File.Exists(path))
            {
                using var existing = JsonDocument.Parse(File.ReadAllBytes(path));
                foreach (var property in existing.RootElement.GetProperty("metrics").EnumerateObject())
                {
                    previous[property.Name] = (
                        property.Value.GetProperty("measured").GetInt64(),
                        property.Value.GetProperty("baseline").GetInt64(),
                        property.Value.GetProperty("limit").GetInt64());
                }
            }

            previous[metric] = (measured, baseline, limit);
            using var stream = File.Create(path);
            using var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true });
            writer.WriteStartObject();
            writer.WriteStartObject("environment");
            writer.WriteString("kernel", File.ReadAllText("/proc/sys/kernel/osrelease").Trim());
            writer.WriteString("architecture", RuntimeInformation.ProcessArchitecture.ToString());
            writer.WriteString("runtime", RuntimeInformation.FrameworkDescription);
            writer.WriteNumber("processorCount", Environment.ProcessorCount);
            writer.WriteEndObject();
            writer.WriteStartObject("artifacts");
            writer.WriteString("launcherSha256", LauncherDigestHex());
            writer.WriteString("sandboxAssemblyMvid", typeof(SandboxLauncher).Assembly.ManifestModule.ModuleVersionId.ToString());
            writer.WriteEndObject();
            writer.WriteStartObject("metrics");
            foreach (var (name, value) in previous.OrderBy(static pair => pair.Key, StringComparer.Ordinal))
            {
                writer.WriteStartObject(name);
                writer.WriteNumber("measured", value.Measured);
                writer.WriteNumber("baseline", value.Baseline);
                writer.WriteNumber("limit", value.Limit);
                writer.WriteEndObject();
            }

            writer.WriteEndObject();
            writer.WriteEndObject();
        }
    }

    private static string LauncherDigestHex()
    {
        using var stream = File.OpenRead(LauncherPath);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    private static SandboxLauncher Launcher()
    {
        using var stream = File.OpenRead(LauncherPath);
        return new SandboxLauncher(LauncherPath, SHA256.HashData(stream));
    }
}
