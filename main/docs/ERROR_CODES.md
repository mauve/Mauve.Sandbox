# Mauve.Sandbox diagnostic codes

Every visible Mauve.Sandbox warning or error carries a stable `MS-SANDBOX-NNNN` code. Codes `0001`–`0099` are runtime diagnostics catalogued in `SandboxErrorCodes` (`Definitions`); codes `01xx` are emitted by the repository's build and verification scripts. Codes are never reused.

## Runtime diagnostics

| Code | Severity | Requirement | Meaning | Operator action |
| --- | --- | --- | --- | --- |
| `MS-SANDBOX-0001` | Error | FEAT-20-002 | The sandbox launcher failed while preparing or starting the sandbox. | Inspect the reported stage, errno, and detail; fix the host condition or spec value it names. |
| `MS-SANDBOX-0002` | Error | FEAT-20-003 | The sandbox specification was rejected before any privilege or namespace change. | Correct the reported spec value; the sandbox was not created. |
| `MS-SANDBOX-0003` | Error | FEAT-20-001 | The sandbox launcher binary is missing, is not a native ELF executable, or does not match its pinned SHA-256 digest. | Reinstall the launcher from a verified build and update the pinned digest only through the release process. |
| `MS-SANDBOX-0004` | Error | FEAT-20-004 | The host kernel or privilege level does not support a requested sandbox feature. | Run on a kernel with the required namespace, seccomp, or capability support, or remove the feature from the spec. |
| `MS-SANDBOX-0005` | Error | FEAT-20-006 | A descriptor exposed to the sandbox violated the descriptor policy (type, access mode, or filesystem). | Expose a safe descriptor with the declared access mode, or mark it unsafe explicitly after review. |
| `MS-SANDBOX-0006` | Error | FEAT-20-002 | The sandbox control protocol was violated or the launcher exited unexpectedly. | Ensure the launcher and Mauve.Sandbox versions match; inspect the launcher exit status. |
| `MS-SANDBOX-0007` | Information | FEAT-20-010 | A sandboxed workload executed. | No action required. |
| `MS-SANDBOX-0008` | Information | FEAT-20-010 | A supervised sandboxed workload exited. | Inspect the exit code or signal if the exit was unexpected. |
| `MS-SANDBOX-0009` | Warning | FEAT-20-006 | A descriptor was exposed to the sandbox with the descriptor safety policy disabled. | Review that the descriptor cannot be used to escape the sandbox; prefer a safe descriptor kind. |
| `MS-SANDBOX-0010` | Error | FEAT-20-008 | A sandbox lifecycle hook failed, so the launch was aborted. | Inspect the hook exception; the workload was not executed. |
| `MS-SANDBOX-0011` | Warning | FEAT-20-001 | The sandbox launcher process could not be reaped through its pidfd. | Ensure no other code reaps arbitrary children with waitpid(-1); the launcher status is unavailable. |
| `MS-SANDBOX-0012` | Warning | FEAT-20-010 | A sandboxed workload was terminated by SIGSYS, which indicates a seccomp kill action. | Review which syscall the workload attempted; adjust the workload or the seccomp policy after a security review. |
| `MS-SANDBOX-0013` | Error | FEAT-20-013 | A library-managed cgroup could not be created, configured, or verified. | Check that the parent is a delegated cgroup v2 directory without member processes and that the requested controllers are available. |
| `MS-SANDBOX-0014` | Warning | FEAT-20-013 | A library-managed cgroup could not be drained or removed after the sandbox ended. | Inspect the cgroup for remaining processes and remove it manually; check that nothing else holds it. |
| `MS-SANDBOX-0015` | Error | FEAT-20-015 | A cgroup eBPF device or egress program could not be loaded or attached. | Run as root on a kernel with CONFIG_BPF_SYSCALL and CONFIG_CGROUP_BPF, and inspect the reported errno and verifier detail. |
| `MS-SANDBOX-0016` | Information | FEAT-20-013 | Resource usage of a library-managed cgroup was recorded when the sandbox ended. | No action required; compare the peak memory and CPU time with the configured limits. |
| `MS-SANDBOX-0017` | Error | FEAT-20-018 | A launcher-executed file operation failed; detail includes the bounded operation index and failure reason. | Inspect the operation index and errno, fix the input tree or requested operation, and retry the batch. |
| `MS-SANDBOX-0018` | Error | FEAT-20-001 | No default sandbox launcher digest was embedded for the process runtime identifier (glibc or musl, x64 or arm64), or a supplied build-time launcher file is missing. | Build Mauve.Sandbox on a host with the target runtime identifier or supply the matching MauveSandboxLauncher<Rid>File property, or pass an explicit launcher path and digest at run time. |

## Build and verification diagnostics

| Code | Severity | Requirement | Meaning | Operator action |
| --- | --- | --- | --- | --- |
| `MS-SANDBOX-0101` | Error | FEAT-20-005 | A repository script or helper was invoked with missing or invalid arguments. | Read the printed usage line and rerun with the documented arguments. |
| `MS-SANDBOX-0102` | Error | FEAT-20-001 | A required command is not installed for the launcher or verification build. | Install the listed commands and rerun. |
| `MS-SANDBOX-0103` | Error | FEAT-20-001 | A fetched libseccomp source tarball does not match its pinned SHA-256 in `eng/versions.env`. | Delete the cached tarball and refetch; never bypass the pin. |
| `MS-SANDBOX-0104` | Error | FEAT-20-001 | The native launcher build was asked for an unsupported runtime identifier. | Build with `linux-x64`, `linux-arm64`, `linux-musl-x64` or `linux-musl-arm64`. |
| `MS-SANDBOX-0105` | Error | FEAT-20-004 | The caller lacks at least 65535 subordinate ids in `/etc/subuid` and `/etc/subgid` for the mapped-userns helper. | Provision the allocation for the caller in both files and retry. |
