#!/usr/bin/env bash
# Builds mauve-sandbox-launcher for one runtime identifier and prints the output path.
# Usage: scripts/build-launcher.sh <linux-x64|linux-arm64|linux-musl-x64|linux-musl-arm64>
# glibc launchers use the host toolchain on a matching host; musl launchers are cross-built
# statically with the pinned musl toolchains from eng/versions.env.
set -euo pipefail
# shellcheck source=eng/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../eng/common.sh"
# shellcheck source=eng/versions.env
source "${repo_root}/eng/versions.env"

(($# == 1)) || {
  printf '[MS-SANDBOX-0101] usage: %s <runtime-identifier>\n' "$0" >&2
  exit 64
}
rid="$1"
require_commands curl sha256sum tar dotnet

properties=("-p:Configuration=Release" "-p:NativeRuntimeIdentifier=${rid}")
case "${rid}" in
  linux-x64 | linux-arm64) ;;
  linux-musl-x64 | linux-musl-arm64)
    if [[ "${rid}" == linux-musl-x64 ]]; then
      url="${MUSL_CROSS_X64_URL}"
      sha256="${MUSL_CROSS_X64_SHA256}"
      triplet=x86_64-linux-musl
    else
      url="${MUSL_CROSS_ARM64_URL}"
      sha256="${MUSL_CROSS_ARM64_SHA256}"
      triplet=aarch64-linux-musl
    fi
    toolchain_root="${artifacts_dir}/cache/${triplet}-cross"
    if [[ ! -x "${toolchain_root}/bin/${triplet}-gcc" ]]; then
      archive="${artifacts_dir}/cache/${triplet}-cross.tgz"
      mkdir -p "${artifacts_dir}/cache"
      curl --fail --silent --show-error --location --retry 5 --retry-all-errors \
        --output "${archive}" "${url}"
      if [[ "$(sha256_file "${archive}")" != "${sha256}" ]]; then
        rm -f "${archive}"
        printf '[MS-SANDBOX-0103] Checksum mismatch for %s.\n' "${url}" >&2
        exit 65
      fi
      rm -rf "${toolchain_root}"
      mkdir -p "${toolchain_root}"
      tar -xzf "${archive}" -C "${toolchain_root}" --strip-components=1
    fi
    properties+=("-p:NativeCompiler=${toolchain_root}/bin/${triplet}-gcc" "-p:NativeHostTriplet=${triplet}")
    ;;
  *)
    printf '[MS-SANDBOX-0104] Unsupported runtime identifier %s.\n' "${rid}" >&2
    exit 64
    ;;
esac

dotnet msbuild "${repo_root}/native/mauve-sandbox-launcher/mauve-sandbox-launcher.proj" \
  -t:Build -nologo -v:q "${properties[@]}" >&2
printf '%s\n' "${repo_root}/native/mauve-sandbox-launcher/bin/Release/${rid}/mauve-sandbox-launcher"
