#!/usr/bin/env bash
# Download the pinned Grype release for this runner and check it against its SHA-256.
# Prints the path to the binary. Grype is Apache-2.0 (https://github.com/anchore/grype).
set -euo pipefail

GRYPE_VERSION="0.122.1"
case "${RUNNER_OS:-$(uname -s)}-${RUNNER_ARCH:-$(uname -m)}" in
  Linux-X64|Linux-x86_64)    platform=linux_amd64;  sha=f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538 ;;
  Linux-ARM64|Linux-aarch64) platform=linux_arm64;  sha=819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da ;;
  macOS-ARM64|Darwin-arm64)  platform=darwin_arm64; sha=8bbb3c01695d1e954875cf9f7403c5d3cdb652caf763867955fad520e3cd6c00 ;;
  macOS-X64|Darwin-x86_64)   platform=darwin_amd64; sha=8063aef11b52e6da342068aa6980e92f40b28849eff990c8375a0a8e6b6dfbc5 ;;
  *) echo "::error title=Firebreak::no pinned Grype build for ${RUNNER_OS:-$(uname -s)} ${RUNNER_ARCH:-$(uname -m)}" >&2; exit 1 ;;
esac

dir="$1"
mkdir -p "$dir"
tarball="$dir/grype.tar.gz"
curl -sSfL -o "$tarball" \
  "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_${platform}.tar.gz"
echo "${sha}  ${tarball}" | shasum -a 256 -c - >&2
tar -xzf "$tarball" -C "$dir" grype
echo "$dir/grype"
