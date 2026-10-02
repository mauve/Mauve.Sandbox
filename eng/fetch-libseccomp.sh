#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=eng/common.sh
source "$(dirname "$0")/common.sh"
# shellcheck source=image/versions.env
source "${repo_root}/image/versions.env"

# Downloads and SHA-256-verifies the pinned libseccomp source tarball,
# caching it under artifacts/cache. Prints the cached tarball's path.
(($# == 0)) || {
  printf '[MF-BUILD-0001] usage: %s\n' "$0" >&2
  exit 64
}
require_commands curl sha256sum

tarball="${artifacts_dir}/cache/libseccomp-${LIBSECCOMP_VERSION}.tar.gz"
mkdir -p "$(dirname "${tarball}")"
if [[ -f "${tarball}" && "$(sha256_file "${tarball}")" == "${LIBSECCOMP_SHA256}" ]]; then
  printf '%s\n' "${tarball}"
  exit 0
fi

partial="${tarball}.partial"
rm -f "${partial}"
curl --connect-timeout 15 --max-time 300 --fail --silent --show-error --location \
  --retry 5 --retry-all-errors --retry-delay 2 \
  --output "${partial}" "${LIBSECCOMP_URL}"
if [[ "$(sha256_file "${partial}")" != "${LIBSECCOMP_SHA256}" ]]; then
  rm -f "${partial}"
  printf '[MF-BUILD-0003] Checksum mismatch for libseccomp %s.\n' "${LIBSECCOMP_VERSION}" >&2
  exit 65
fi
mv "${partial}" "${tarball}"
printf '%s\n' "${tarball}"
