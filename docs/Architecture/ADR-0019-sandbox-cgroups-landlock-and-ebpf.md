# ADR-0019: Sandbox-managed cgroups, Landlock, and hand-assembled cgroup eBPF

**Status:** Accepted

## Context

ADR-0018 made `Mauve.Sandbox` a reusable, Fleet-independent sandbox. Callers
could pass only a cgroup they created themselves, so each consumer had to
re-implement creation, limits, kill and drain, and usage accounting. The
sandbox had no filesystem access control beyond mounts, no device policy beyond
the minimal `/dev`, and no egress control apart from network namespaces and the
caller's firewall.

The kernel offers three mechanisms for these gaps:

- cgroup v2 with `CLONE_INTO_CGROUP` and `cgroup.kill`;
- Landlock, an unprivileged filesystem, TCP-port, and scope access-control LSM;
- cgroup eBPF programs (`BPF_PROG_TYPE_CGROUP_DEVICE` and
  `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`).

The repository forbids container runtimes and keeps native dependencies to the
pinned libseccomp (ADR-0018).

## Decision

1. **Library-managed cgroups.** `SandboxBuilder.WithManagedCgroup` creates a
   uniquely named child of a caller-supplied delegated cgroup v2 parent. It
   writes and reads back `memory.max`, `memory.swap.max`, `cpu.weight`,
   `cpu.max`, and `pids.max`. It requires `cgroup.kill`.
   - The launcher enters the cgroup through the descriptor it receives, so the
     workload starts inside it.
   - When the workload exits, the library reads `memory.peak`, `cpu.stat`,
     `pids.peak`, and `memory.events`. It logs them as `MS-SANDBOX-0016` and
     records them in the meter.
   - Disposal writes `cgroup.kill`, waits within a bound for
     `cgroup.events populated 0`, and removes the directory.
   - A failure creating or configuring the cgroup is `MS-SANDBOX-0013` and
     fails the launch.
   - Managed and caller-owned cgroups are mutually exclusive.
2. **Landlock in the launcher.** A `LandlockPolicy` travels in the spec. It
   names the filesystem, network, and scope rights it handles, plus path and
   TCP-port rules (each at most 64).
   - The launcher validates the policy with the rest of the spec. It also
     queries the Landlock ABI before reporting the spec stage, and fails as
     unsupported when the kernel cannot enforce every handled right. It never
     silently weakens the policy.
   - The launcher applies the ruleset after descriptors are arranged and
     immediately before seccomp and exec, setting NO_NEW_PRIVS explicitly.
   - Descriptors that are already open are unaffected. Optional paths that do
     not exist are skipped; missing required paths fail the launch.
   - Landlock is unprivileged, so it is allowed in rootless and join modes.
3. **Hand-assembled cgroup eBPF in managed code.** `Mauve.Sandbox` generates
   small eBPF programs with an internal assembler: a device allowlist, and an
   ordered egress rule list for IPv4/IPv6 connect and unconnected UDP sendmsg.
   - It loads them with `bpf(2)` and attaches them to the cgroup with
     `BPF_F_ALLOW_MULTI`. The programs call no helpers and use no maps; the
     kernel verifier checks them.
   - A managed cgroup attaches them before the workload enters it. A
     caller-owned cgroup uses the public `SandboxBpf` attach methods.
   - Failures are `MS-SANDBOX-0015`. eBPF policies need root and are rejected
     for rootless specs. Verifying a policy inherited
     from an ancestor is not provided: an unprivileged caller (and root in a
     helper-mapped user namespace) gets EPERM from `BPF_PROG_QUERY`. Rootless
     callers therefore run without eBPF; callers needing it must use root.
   - IPv4-mapped IPv6 destinations are evaluated by the IPv4 rules, and rules
     cannot name mapped networks.
4. **Fleet adoption (in Mauve.Fleet, not this repository).** Fleet keeps its own generation cgroup (staging,
   ADR-0002). When the cgroup is staged, Fleet attaches the standard device
   allowlist and an egress denial of the Azure platform endpoints (IMDS
   link-local and Wireserver).
   - The nftables rules remain, so the endpoints are denied twice (defence in
     depth).
   - When a workload stops, Fleet logs the drained cgroup's usage as
     `MF-WORKLOAD-0004`.
   - Fleet does not use Landlock: arbitrary OCI workloads have no generic
     filesystem policy that is stricter than their private overlay root, and
     the appliance kernel does not enable `CONFIG_SECURITY_LANDLOCK`.

## Rejected alternatives

- **libbpf with clang-built programs.** It brings an ELF/BTF loader, libelf,
  zlib, and a clang toolchain to the build, all for programs of a few dozen
  instructions. The managed assembler is instead covered by an interpreter
  that checks the verifier's constraints, plus privileged kernel tests.
- **Device control through mount layout only.** A workload with `CAP_MKNOD`
  inside its user namespace, or a bind-mounted host node, would bypass it. The
  device program is enforced by the kernel on every open and mknod.
- **Landlock applied from managed code before spawn.** A Landlock domain is
  inherited, so it would also confine the launcher's own root preparation. It
  must be applied inside the launcher after mounts and descriptor
  arrangement.
- **Egress by nftables only.** That works for one shared network namespace,
  but not for reusable consumers that join or create namespaces. The cgroup
  hook follows the process regardless of namespace.

## Consequences

- `Mauve.Sandbox` covers cgroup lifecycle and accounting, so a consumer needs no
  cgroup code of its own.
- The launcher grows by the Landlock parser and applier. Its bounds are the
  64-rule limits, the known-bit masks, and normalized absolute paths.
- Fleet's appliance kernel already has `CONFIG_BPF_SYSCALL` and
  `CONFIG_CGROUP_BPF`. Staging fails closed if the programs cannot be attached.
- Raw, packet, and unconnected ICMP ping sockets are not governed by the egress
  programs. Seccomp socket-family rules and capability reduction must
  accompany them.
