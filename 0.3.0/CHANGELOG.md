# Changelog

All notable changes to this project will be documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-21

### Added

- Stream explicitly selected sandbox output pipes by child descriptor number
  with bounded buffering and per-descriptor completion.

## [0.2.0] - 2026-12-21

### Added

- An explicit trusted rootless host mode for nested sandboxes, allowing group
  changes and optional PID-namespace sharing.

## [0.1.0] - 2026-12-17

### Added

- First standalone release of `Mauve.Sandbox`, extracted with its history from
  Mauve.Fleet: verified native launcher execution, versioned control protocol,
  fail-closed specification validation, namespaces and identity maps, mounts,
  descriptor policy, libseccomp policies, Landlock, managed cgroups, eBPF
  device and egress policy, file-operation mode, lifecycle hooks, join mode
  and structured telemetry.
- Stable `MS-SANDBOX-NNNN` diagnostic codes, including the `01xx` build and
  script codes.
