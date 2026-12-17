using System.Diagnostics;
using System.Runtime.Versioning;

namespace Mauve.Sandbox.Tests;

[SupportedOSPlatform("linux")]
[TestClass]
public sealed class MappedUserNamespaceHelperTests
{
    [TestMethod]
    [TestProperty(Metadata.Requirement, "FEAT-20/FEAT-20-004 Privilege, namespaces, and identity mapping")]
    [DataRow("12345:200000:65536", true)]
    [DataRow("fixture:200000:65536", true)]
    [DataRow("54321:200000:65536", false)]
    public async Task Numeric_subordinate_group_owner_is_the_account_uid(string subgid, bool accepted)
    {
        var root = Path.Combine(Path.GetTempPath(), "mauve-userns-test-" + Guid.NewGuid().ToString("N"));
        var commands = Path.Combine(root, "commands");
        var repository = Path.Combine(root, "repository");
        var scriptDirectory = Path.Combine(repository, "eng");
        _ = Directory.CreateDirectory(commands);
        _ = Directory.CreateDirectory(scriptDirectory);
        try
        {
            File.Copy(
                Path.Combine(AppContext.BaseDirectory, "run-in-mapped-userns.sh"),
                Path.Combine(scriptDirectory, "run-in-mapped-userns.sh"));
            await File.WriteAllTextAsync(Path.Combine(root, "subuid"), "12345:100000:65536\n", TestContext.CancellationToken).ConfigureAwait(false);
            await File.WriteAllTextAsync(Path.Combine(root, "subgid"), subgid + "\n", TestContext.CancellationToken).ConfigureAwait(false);
            await WriteCommandAsync(commands, "id", """
                #!/bin/sh
                case "$1" in
                  -un) echo fixture ;;
                  -u) echo 12345 ;;
                  -g) echo 54321 ;;
                  *) exit 1 ;;
                esac
                """).ConfigureAwait(false);
            await WriteCommandAsync(commands, "awk", """
                #!/bin/sh
                case "$7" in
                  /etc/subuid) file="$TEST_SUBUID" ;;
                  /etc/subgid) file="$TEST_SUBGID" ;;
                  *) exit 1 ;;
                esac
                exec /usr/bin/awk "$1" "$2" "$3" "$4" "$5" "$6" "$file"
                """).ConfigureAwait(false);
            await WriteCommandAsync(commands, "unshare", "#!/bin/sh\nexec /bin/sleep 30\n").ConfigureAwait(false);
            await WriteCommandAsync(commands, "readlink", """
                #!/bin/sh
                case "$1" in
                  /proc/self/*) echo original ;;
                  *) echo holder ;;
                esac
                """).ConfigureAwait(false);
            await WriteCommandAsync(commands, "newuidmap", "#!/bin/sh\n: > \"$TEST_MAPPING_REACHED\"\nexit 42\n").ConfigureAwait(false);

            var start = new ProcessStartInfo("/bin/bash")
            {
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            start.ArgumentList.Add(Path.Combine(scriptDirectory, "run-in-mapped-userns.sh"));
            start.ArgumentList.Add("/bin/true");
            start.Environment["PATH"] = commands + ":/usr/bin:/bin";
            start.Environment["TEST_SUBUID"] = Path.Combine(root, "subuid");
            start.Environment["TEST_SUBGID"] = Path.Combine(root, "subgid");
            start.Environment["TEST_MAPPING_REACHED"] = Path.Combine(root, "mapping-reached");
            using var process = Process.Start(start) ?? throw new InvalidOperationException("Failed to start helper.");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try
            {
                await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            finally
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    await process.WaitForExitAsync(TestContext.CancellationToken).ConfigureAwait(false);
                }
            }

            var error = await process.StandardError.ReadToEndAsync(TestContext.CancellationToken).ConfigureAwait(false);
            Assert.AreEqual(accepted ? 42 : 69, process.ExitCode);
            Assert.AreEqual(accepted, File.Exists(Path.Combine(root, "mapping-reached")));
            if (!accepted)
            {
                Assert.Contains("[MS-SANDBOX-0105]", error, StringComparison.Ordinal);
                Assert.Contains("/etc/subgid", error, StringComparison.Ordinal);
            }
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static async Task WriteCommandAsync(string directory, string name, string content)
    {
        var path = Path.Combine(directory, name);
        await File.WriteAllTextAsync(path, content).ConfigureAwait(false);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    public TestContext TestContext { get; set; } = null!;
}
