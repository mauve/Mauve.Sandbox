# ADR-0018: Reusable Mauve.Sandbox boundary, control protocol, and libseccomp in the launcher

**Status:** Accepted

> This ADR was written in Mauve.Fleet and moved with `Mauve.Sandbox` into its own
> repository. References to Fleet describe its original consumer; Fleet-side
> adoption is tracked in the Mauve.Fleet repository.

## Context

The workload launcher (`mauve-fleet-launcher`) and its managed callers hard-coded
Fleet policy: the network namespace path, workload identity, mount layout, and a
raw-BPF seccomp allowlist that the launcher and a managed `SeccompFilterBuilder`
duplicated. Neither filter checked `seccomp_data.arch`, so on a host with
compat syscall support (ia32/x32 on x86_64, arm32 on arm64) an allowed native
number could be issued through another ABI and run a different syscall. The
launcher also reported the workload PID on the same pipe as workload stdout and
wrote its own errors to workload stderr. A managed name-to-number table mapped
names to x86_64 numbers on every architecture.

The sandbox is useful beyond the appliance, so it became its own product.
FEAT-09 required raw BPF with no libseccomp, the naming conventions required a
`Mauve.Fleet.*` root, and diagnostics required the `MF-` prefix.

## Decision

1. **Separate product root.** The sandbox is `Mauve.Sandbox` (managed) and
   `native/mauve-sandbox-launcher` (C17). It is a separate product root and repository. It depends only on the BCL and
   `Microsoft.Extensions.Logging.Abstractions`, never on a `Mauve.Fleet*` project
   or package, and contains no Fleet paths or `MF-` codes. This repository has no
   Fleet reference by construction; Mauve.Fleet expresses its policy as
   `FleetSandboxProfile` in `Mauve.Fleet.Kernel` on top of the published package.
2. **Mechanism, not policy.** Interop needed by the sandbox (posix_spawn,
   pidfd, SCM_RIGHTS, waitid, namespace and process helpers) moves into
   `Mauve.Sandbox` and is removed from `Mauve.Fleet.Kernel`.
3. **Control protocol.** The launcher argv carries only `--control-fd N`. The
   caller sends a versioned, bounded binary spec over a `SOCK_SEQPACKET` socket
   and receives stage, ready (with pidfd), failure, exit, and seccomp-notify
   messages. Workload stdio never carries control data or launcher diagnostics.
   The launcher validates the whole spec before any namespace or privilege change.
4. **Descriptor model.** Every child descriptor, including stdio, is explicitly
   configured, type-checked by the launcher, and everything else is closed with
   `close_range` before exec.
5. **libseccomp 2.6.0, statically linked into the launcher.** Policies are
   declarative rules. The launcher resolves names for the native architecture
   only, sets `SCMP_FLTATR_ACT_BADARCH=KILL_PROCESS` and NO_NEW_PRIVS, and
   fails closed on an unknown mandatory syscall. The source tarball is pinned by
   SHA-256 in `eng/versions.env`, fetched and verified by
   `eng/fetch-libseccomp.sh`, and built by `eng/build-libseccomp.sh` for the
   local launcher build and for every RID in the release workflow.
   The managed `SeccompFilterBuilder` and the managed syscall table are deleted;
   libseccomp is the single source of truth. An `--export-pfc`/`--export-bpf`
   mode renders a policy without privileges for audits and tests.
6. **Diagnostics.** Sandbox diagnostics use the `MS-SANDBOX-NNNN` prefix,
   catalogued in `src/Mauve.Sandbox/SandboxErrorCodes.cs` and documented in
   `docs/ERROR_CODES.md`.

### Licence obligations

libseccomp is LGPL-2.1-only. Static linking requires that every distribution of
the launcher offers what is needed to relink it with a modified libseccomp:
the launcher object files, the exact libseccomp source tarball, the build script
and flags, and the licence text. LGPL-2.1 has no anti-tivoization clause, so the
signed UKI remains acceptable. Publishing the relink kit as a release asset is
**PLANNED** and MUST land before the first release that ships this launcher.

### Threat model of the parser

libseccomp and the spec parser run in the privileged launcher before
confinement. Bounds: spec size, rule count, at most six argument predicates per
rule, bounded name lengths, and a closed set of actions and comparison
operators. Parsing and filter compilation complete before any namespace,
mount, or identity change, and a parse failure exits without side effects.

## Rejected alternatives

- **Managed BPF compiler (no dependency).** Smallest launcher, but we would own
  per-architecture syscall tables, 64-bit argument comparisons, jump layout,
  and the optimiser; table drift had already happened.
- **libseccomp in the managed AOT binary.** Moves the LGPL relink obligation to
  the whole appliance binary and breaks portable managed builds.
- **Named profiles compiled into the launcher.** Every policy change needs a
  launcher rebuild and re-pin, and per-consumer policies are impossible.

## Consequences

- FEAT-09 no longer forbids libseccomp; it now requires a native-arch-only filter
  with BADARCH kill.
- The launcher is larger and includes third-party C that processes caller data;
  the parser bounds above and the pinned source mitigate this.
- Fleet keeps its policy (default-v1 parity). default-v2 tightens it and remains
  **PARTIAL**: it has run under QEMU on x86_64 only, not aarch64 or Azure.
- `Mauve.Sandbox` lives in its own repository without Fleet dependencies.
