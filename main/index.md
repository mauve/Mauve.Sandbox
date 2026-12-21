# Mauve.Sandbox

`Mauve.Sandbox` is a Native AOT-compatible .NET library that runs one Linux
program in an isolated, confined process. A fluent builder produces a validated,
immutable specification that a small, SHA-256-pinned native helper
(`mauve-sandbox-launcher`) enforces with namespaces, seccomp (libseccomp),
Landlock, cgroups v2 and eBPF. It needs no container engine.

- Documentation: <https://mauve.github.io/Mauve.Sandbox/latest/>
- NuGet package: [`Mauve.Sandbox`](https://www.nuget.org/packages/Mauve.Sandbox)
- Feature overview: [FEATURES.md](FEATURES.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Diagnostic codes: [docs/ERROR_CODES.md](docs/ERROR_CODES.md)
- Requirements: [FEAT-20](https://github.com/mauve/Mauve.Sandbox/blob/07004a78df1bd04c54d21494f7d77b37bff1cb6f/docs/Requirements/FEAT-20-Mauve-Sandbox.md)

## Install

```sh
dotnet add package Mauve.Sandbox
```

Mauve.Sandbox targets .NET 10 on Linux 6.8 or newer with cgroup v2. Its only
dependencies are the BCL and `Microsoft.Extensions.Logging.Abstractions`.

## Minimal example

```csharp
using Mauve.Sandbox;

var launcher = new SandboxLauncher();
var spec = SandboxBuilder.Create("/bin/sh", "/bin/sh", "-c", "echo hello")
    .WithPrivilege(SandboxPrivilege.Rootless)
    .WithRootFileSystem("/", SandboxMountOptions.ReadOnly | SandboxMountOptions.NoSetUid | SandboxMountOptions.NoDevices)
    .WithNetwork(SandboxNetwork.Isolated())
    .WithStandardInput(SandboxDescriptor.Null(SandboxDescriptorAccess.Read))
    .WithStandardOutput(SandboxDescriptor.Pipe(SandboxPipeDirection.FromSandbox))
    .WithStandardError(SandboxDescriptor.Null(SandboxDescriptorAccess.Write))
    .WithSeccomp(SeccompPolicy.AllowAll)
    .Build();

await using var sandbox = await launcher.StartAsync(spec);
var status = await sandbox.WaitForExitAsync();
```

The [package README](https://github.com/mauve/Mauve.Sandbox/blob/07004a78df1bd04c54d21494f7d77b37bff1cb6f/src/Mauve.Sandbox/README.md) covers seccomp, Landlock,
managed cgroups, descriptors, file operations, launcher pinning and rootless
identity maps in depth.

## Build and test

The repository uses the .NET 11 SDK (`global.json`).

```sh
dotnet restore Mauve.Sandbox.slnx
dotnet build Mauve.Sandbox.slnx -c Release
dotnet test Mauve.Sandbox.slnx -c Release --no-build
```

Rootless, privileged and QEMU lanes are environment-gated and reported as
skipped when unavailable; see [docs/validation-targets.md](https://github.com/mauve/Mauve.Sandbox/blob/07004a78df1bd04c54d21494f7d77b37bff1cb6f/docs/validation-targets.md)
and [docs/validation-gaps.md](https://github.com/mauve/Mauve.Sandbox/blob/07004a78df1bd04c54d21494f7d77b37bff1cb6f/docs/validation-gaps.md). Contributions: see
[CONTRIBUTING.md](https://github.com/mauve/Mauve.Sandbox/blob/07004a78df1bd04c54d21494f7d77b37bff1cb6f/CONTRIBUTING.md). Releases: see [docs/RELEASING.md](https://github.com/mauve/Mauve.Sandbox/blob/07004a78df1bd04c54d21494f7d77b37bff1cb6f/docs/RELEASING.md).

## License

MIT, see [LICENSE](https://github.com/mauve/Mauve.Sandbox/blob/07004a78df1bd04c54d21494f7d77b37bff1cb6f/LICENSE). The launcher statically links libseccomp
(LGPL-2.1); see [ADR-0018](https://github.com/mauve/Mauve.Sandbox/blob/07004a78df1bd04c54d21494f7d77b37bff1cb6f/docs/Architecture/ADR-0018-reusable-sandbox-and-libseccomp.md).
