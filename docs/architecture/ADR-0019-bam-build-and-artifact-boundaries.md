# ADR-0019: BAM builds and disposable artifact carriers

## Status

Accepted. Migration is **PARTIAL**; checker integration, image production,
local launcher replacement, and release automation remain **PLANNED**.
This decision supersedes FEAT-04's Docker-stage and host-publish placement,
not its input integrity, image layout, userspace, or signing requirements.

## Context

BAM is a private build system whose GitHub checker runs unconditionally for
pull requests and main pushes. Actions cannot trigger it. Its sandbox blocks
network access; package-manager and HTTP downloads happen through BAM before
commands execute. It produces OCI images, while Fleet consumers need files.

Local runs prove locked solution/tool and generated Functions restore,
warning-free solution compilation, complete portable managed/lint gates,
native x64 AOT publishes, serial smoke, verified dual-target Alpine payload
staging, and exact named-target export. They do not prove appliance images,
arm64 execution, native boot, protected signing, or remote handoff.

## Decision

Use one repository-owned `bam.js` graph for all first-party compilation and
ordinary packaging, locally and in the checker. Develop with source-built
`bam-local` before installing BAM or configuring GitHub/GHCR. Legacy host and
Docker routes remain transitional definitions until their replacements pass;
they are not a supported fallback in the completed migration.

Build on x86_64 using native and cross toolchains for x86_64 and aarch64.
Never execute foreign-CPU binaries through binfmt or qemu-user. Native runtime
and architecture-matched QEMU system boot tests run after extraction.
User-facing workload Dockerfiles and Dockerfile workload input remain outside
the first-party build boundary.

Pin base images, sources, tool archives, and package locks. Download inputs
through BAM APIs, verify before execution/extraction, and retain mandatory
warning-failing gates. Store intermediates and outputs in captured layer
storage. Source inputs may be read from BAM workspace mounts without retaining
source copies in layers. JavaScript is
a build-description language only, checked by pinned quick-lint-js; reusable
product and orchestration logic retains its existing compiled tool boundaries.
ADR-0018 remains the explicit temporary advisory-audit exception.

Run formatter checks outside BAM as a separate mandatory source-quality gate.
Governance and analyzer checks may also run outside BAM; compilation retains
compiler/analyzer enforcement. Host source analysis and dependency restore do
not authorize host artifact production. Merge/release acceptance must combine
successful build evidence with every required external check for the exact
source; BAM success alone does not establish those checks.

OCI images are disposable artifact carriers, not shipped products. Local
export selects the exact completed named target. Eventual cross-host handoff
uses immutable GHCR digests, never local cache paths or daemon state.
Consumers verify source, purpose, target, required outputs, and checksums.
Build receipts must distinguish dirty developer outputs from clean immutable
release inputs and bind input identities and mandatory gate evidence.

Build marker-enabled test artifacts and separate marker-free unsigned release
candidates in the initial graph. Release keys never enter BAM layers. Protected
post-build signing may replace only the expected UKI in the prebuilt VHD and
finalize its UKI-derived identity/footer, manifest, checksums, and compression.
No source compilation is permitted downstream.

Independent artifact-bound release approval is deferred to phase 2; production
signing/publication remains blocked until that boundary is implemented and
verified. Live Azure, protected signing, and native boot require their exact
environment gates. Existing authorization is not inherited.

## Consequences

All compilation and ordinary packaging must finish before the checker succeeds.
Missing BAM features stop migration for an explicit decision; downstream host
artifact builds, online sandbox restores, ignored failures, or weaker integrity
are not repairs.
Actions consume exact outputs and do not invoke BAM.

Roll out locally first: governance and managed/lint gates, both image targets,
carriers and launchers, then release contracts. Install the checker and enable
GHCR/downstream workflows only after local acceptance. Private mirrored
toolchain access must work before rollout; public musl.cc downloads are an
approved local-only input source with the same recorded SHA-256 pins.

## Rejected alternatives

Retaining host dotnet or Docker as a parallel production build path would make
the checker incomplete. Executing foreign architectures would violate the
native/cross boundary. Treating mutable carrier tags or successful checks as
artifact provenance would allow source/output substitution. Signing inside
BAM would expose protected authority to cacheable builds.
