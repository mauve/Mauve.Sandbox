# Mauve.Sandbox features

This guide is the feature overview for Mauve.Sandbox. Each section names the
owning requirement in [FEAT-20](https://github.com/mauve/Mauve.Sandbox/blob/d30c6f3d3cba33d7dc8ba381ba98567598a00a5e/docs/Requirements/FEAT-20-Mauve-Sandbox.md) and
its evidence status. **IMPLEMENTED** items are covered by portable tests;
**PROTECTED/ENVIRONMENT-GATED** items are evidence only where the named lane
ran; **PLANNED** items do not exist yet. See
[docs/validation-gaps.md](https://github.com/mauve/Mauve.Sandbox/blob/d30c6f3d3cba33d7dc8ba381ba98567598a00a5e/docs/validation-gaps.md) for per-requirement evidence.
Installation is described in the [README](index.md#install); every diagnostic
is listed in [ERROR_CODES.md](docs/ERROR_CODES.md).

## Build a validated specification

`SandboxBuilder.Create(path, argv0, args...)` produces an immutable spec. The
spec is validated in managed code and again by the launcher before any
privileged change, and bounds argv and environment size (FEAT-20-003,
FEAT-20-012). **IMPLEMENTED.**

```csharp
var spec = SandboxBuilder.Create("/bin/true", "/bin/true")
    .WithPrivilege(SandboxPrivilege.Rootless)
    .WithRootFileSystem("/")
    .WithSeccomp(SeccompPolicy.AllowAll)
    .Build();
```

## Run through a verified launcher

The launcher must match a pinned SHA-256 digest and is executed through its
verified file descriptor. Control data uses a versioned, bounded
`SOCK_SEQPACKET` protocol separate from workload stdio (FEAT-20-001,
FEAT-20-002). Per-RID pins are embedded at build time for `linux-x64`,
`linux-arm64`, `linux-musl-x64` and `linux-musl-arm64`. **IMPLEMENTED**;
cross-built launchers for RIDs other than the build host and NuGet packaging
with the `runtimes/<rid>/native` layout are **PLANNED** (see the
[release status](https://github.com/mauve/Mauve.Sandbox/blob/d30c6f3d3cba33d7dc8ba381ba98567598a00a5e/docs/RELEASING.md)).

## Choose privilege, namespaces and identity

Root, rootless or automatic privilege; user, mount, pid, net, ipc, uts, cgroup
and time namespaces; uid/gid maps through `newuidmap`/`newgidmap`, capabilities
and ambient raise (FEAT-20-004). **IMPLEMENTED**; the kernel lanes are
**PROTECTED/ENVIRONMENT-GATED** (`MAUVE_SANDBOX_ROOTLESS_TESTS=1`,
`MAUVE_SANDBOX_PRIVILEGED_TESTS=1`).

## Control the file system and descriptors

Path or new-mount-API roots, ordered tmpfs, bind, proc, device, symlink and
generic filesystem mounts including overlay, pinned handle binds (FEAT-20-005,
FEAT-20-017), and a per-descriptor exposure policy that rejects unsafe
descriptors unless overridden (FEAT-20-006). **IMPLEMENTED.**

## Restrict system calls, files and resources

- Declarative seccomp policies compiled by libseccomp, with argument
  predicates, user notification, denial logging and PFC/BPF export
  (FEAT-20-007).
- Landlock file-system rules, TCP port rules and scopes (FEAT-20-014); port and
  scope rules need Landlock ABI 4 and 6 and fail closed on older kernels.
- Library-managed cgroups with memory, CPU and pids limits, usage on exit,
  kill and drain (FEAT-20-013), and cgroup eBPF device and egress policies
  (FEAT-20-015, FEAT-20-016).

Program generation and validation are **IMPLEMENTED**; kernel enforcement is
**PROTECTED/ENVIRONMENT-GATED**.

## Manage lifetime

Detached or supervised workloads, suspended start, lifecycle hooks and join
mode for exec into a running sandbox (FEAT-20-008, FEAT-20-009), bounded
concurrent output capture (FEAT-20-019). **IMPLEMENTED.**

## Run file operations without workload code

Launcher-executed chown, chmod, mknod, xattr, clone and remove batches validate
the whole batch up front and run only enumerated operations (FEAT-20-018).
**IMPLEMENTED.**

## Observe and diagnose

Structured logging with `LoggerMessage` source generation, the
`Mauve.Sandbox` meter, and the product-scoped `MS-SANDBOX-NNNN` catalogue
(FEAT-20-010, FEAT-20-011). Start-latency and allocation regressions are
tracked as performance evidence (FEAT-20-020). **IMPLEMENTED.**

## Known limits

- Linux 6.8 or newer and cgroup v2 only; no other operating systems.
- Rootless eBPF device and egress policies are rejected.
- The LGPL-2.1 relink kit for the statically linked libseccomp is **PLANNED**;
  see [ADR-0018](https://github.com/mauve/Mauve.Sandbox/blob/d30c6f3d3cba33d7dc8ba381ba98567598a00a5e/docs/Architecture/ADR-0018-reusable-sandbox-and-libseccomp.md).
- Seccomp user-notification supervision helpers are **PLANNED**.
