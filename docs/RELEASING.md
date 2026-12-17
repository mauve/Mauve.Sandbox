# Releasing Mauve.Sandbox

## Status

No version has been published. `0.1.0` is prepared in `CHANGELOG.md`. The
launcher currently builds only for the build host's runtime identifier, so the
package built by the release workflow carries the launchers produced by its
build matrix; the LGPL-2.1 relink kit required by ADR-0018 is **PLANNED**, so
publish only after it exists or after accepting that gap explicitly.

## Prerequisites (external controls)

The workflows do not provision these.

- Repository variables `PRODUCT_HOSTED_ENABLED`, `DOCS_HOSTED_ENABLED` and
  `RELEASE_HOSTED_ENABLED` set to `true` once the controls below are verified.
- On nuget.org, the owner account can create the `Mauve.Sandbox` package ID and
  a NuGet Trusted Publishing policy exists for this repository, workflow
  `release.yml`, environment `nuget-staging`, limited to staging. No long-lived
  API key is used.
- The `nuget-staging` GitHub environment requires maintainer review and is
  restricted to `v*` tags; tag creation is protected.
- GitHub Pages serves the `gh-pages` branch.

## Prepare

1. Run `bash scripts/verify.sh` on the intended commit.
2. Move entries from `Unreleased` to `## [X.Y.Z] - YYYY-MM-DD` in
   `CHANGELOG.md`; merge to `main`.
3. Confirm the version is unused on nuget.org, then push an annotated tag:

   ```sh
   git tag -a v0.1.0 -m "Release v0.1.0"
   git push origin v0.1.0
   ```

The release workflow requires a matching dated changelog section, an annotated
tag on `main`, builds the launchers on glibc x64 and arm64 runners and the musl
launchers with the pinned cross toolchains, packs once, verifies the package
layout with `scripts/verify-packages.sh`, stages it through Trusted
Publishing after approval, attests it, publishes the GitHub release and dispatches the documentation publish.

## Documentation

`docs.yml` publishes the site on pushes to `main` (folder `main`) and for each
release (folder `X.Y.Z`, plus `latest` and a root mirror of the newest stable
release) with `scripts/build-docs.sh` and the `DocsTool` publish step.
Verify locally with `bash scripts/verify-docs.sh`.
