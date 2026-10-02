#!/usr/bin/env bash
set -euo pipefail

# Builds the pinned libseccomp source tarball as a static library for the
# native sandbox launcher. Used by the local launcher build
# (native/mauve-sandbox-launcher/mauve-sandbox-launcher.proj), the image
# build (eng/docker/Dockerfile "launcher" stage), and the published LGPL
# relink kit, so all three compile libseccomp identically. gperf is not
# required: the release tarball ships the generated syscall lookup table.
usage() {
  printf '[MF-BUILD-0001] usage: %s --source <tarball> --sha256 <hex> --cc <compiler> --output <dir> [--host <triplet>]\n' "$0" >&2
  exit 64
}
source_tarball=
sha256=
compiler=
output=
host=
while (($#)); do
  case "$1" in
    --source) source_tarball="${2:-}"; shift 2 ;;
    --sha256) sha256="${2:-}"; shift 2 ;;
    --cc) compiler="${2:-}"; shift 2 ;;
    --output) output="${2:-}"; shift 2 ;;
    --host) host="${2:-}"; shift 2 ;;
    *) usage ;;
  esac
done
[[ -f "${source_tarball}" && -n "${sha256}" && -n "${compiler}" && -n "${output}" ]] || usage

stamp="${output}/.build-stamp"
expected_stamp="${sha256} ${compiler} ${host}"
if [[ -f "${stamp}" && "$(<"${stamp}")" == "${expected_stamp}" &&
  -f "${output}/lib/libseccomp.a" ]]; then
  exit 0
fi
printf '%s  %s\n' "${sha256}" "${source_tarball}" | sha256sum -c --status - || {
  printf '[MF-BUILD-0003] Checksum mismatch for %s.\n' "${source_tarball}" >&2
  exit 65
}

rm -rf "${output}"
work="${output}/src"
mkdir -p "${work}"
tar -xzf "${source_tarball}" -C "${work}" --strip-components=1
configure_args=(
  "CC=${compiler}"
  "CFLAGS=-O2 -pipe -fstack-protector-strong -fPIE"
  GPERF=/bin/false
  --enable-static
  --disable-shared
  "--prefix=${output}"
)
[[ -z "${host}" ]] || configure_args+=("--host=${host}")
(cd "${work}" && ./configure "${configure_args[@]}" >/dev/null)
make -C "${work}/src" -j"$(nproc)" >/dev/null
make -C "${work}/src" install >/dev/null
make -C "${work}/include" install >/dev/null
printf '%s' "${expected_stamp}" > "${stamp}"
