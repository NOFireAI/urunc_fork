#!/usr/bin/env bash

# Copyright (c) 2023-2026, Nubificus LTD
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Build the boot initrd of a generic container boot: the initrd that
# com.urunc.unikernel.bootInitrd points at, paired with a Linux kernel through
# com.urunc.unikernel.bootKernel. It contains only what has to run before the
# container's own rootfs takes over.
#
# The layout: one static C binary, urunit, in three roles
#   /urunit        early init, PID 1 supervisor and exec agent in one binary
#   /init          symlink to urunit (the role is picked from argv[0])
#   /dev /newroot /proc /run /sys   empty mountpoints for the early init
#
# The archive is left uncompressed (cpio newc), because urunc appends the
# per-container urunit configuration to a copy of it and the kernel walks the
# concatenated archives.
#
# Environment:
#   URUNIT        path to a static urunit binary for the target arch; built by
#                 build-urunit.sh from the commit urunit.pin names when unset
#   TARGET_ARCH   x86_64|amd64 or aarch64|arm64 (default: the host arch)
#   URUNIT_SRC    a local urunit checkout for build-urunit.sh to build
#   CNTR_TOOL     container tool that builds urunit (default: podman)
#
# Usage: ./build-container-initrd.sh [INITRD_OUT]
set -euo pipefail

INITRD="${1:-/opt/urunc/share/guest/container-initrd}"
here="$(cd "$(dirname "$0")" && pwd)"

case "${TARGET_ARCH:-$(uname -m)}" in
  arm64|aarch64) urunit_arch=arm64 ;;
  x86_64|amd64)  urunit_arch=amd64 ;;
  *) echo "ERROR: unsupported TARGET_ARCH=${TARGET_ARCH:-$(uname -m)}" >&2; exit 1 ;;
esac

command -v cpio >/dev/null || { echo "ERROR: cpio is required (apt-get install -y cpio)" >&2; exit 1; }

stage="$(mktemp -d)"
build_dir=""
initrd_tmp=""
trap 'rm -rf "$stage"; if [ -n "$build_dir" ]; then rm -rf "$build_dir"; fi; if [ -n "$initrd_tmp" ]; then rm -f "$initrd_tmp"; fi' EXIT

if [ -n "${URUNIT:-}" ]; then
  [ -s "$URUNIT" ] || { echo "ERROR: URUNIT is missing or empty: $URUNIT" >&2; exit 1; }
  urunit_bin="$URUNIT"
else
  build_dir="$(mktemp -d)"
  urunit_bin="$build_dir/urunit"
  TARGET_ARCH="$urunit_arch" "$here/build-urunit.sh" "$urunit_bin"
fi

install -m0755 "$urunit_bin" "$stage/urunit"
# The role is picked from argv[0]: /init is the early init.
( cd "$stage" && ln -s urunit init )
# Mountpoints the early init uses.
mkdir -p "$stage/proc" "$stage/sys" "$stage/dev" "$stage/newroot" "$stage/run"

mkdir -p "$(dirname "$INITRD")"
# Containers that start meanwhile copy the initrd, so it is written next to
# its final path and renamed over it: they see the old or the new archive,
# never a partial one, and a failed build leaves the old one in place.
initrd_tmp="$(mktemp "$INITRD.XXXXXX")"
( cd "$stage" && find . -mindepth 1 -print | LC_ALL=C sort | cpio -o -H newc --quiet ) > "$initrd_tmp"
chmod 0644 "$initrd_tmp"
mv -f "$initrd_tmp" "$INITRD"
initrd_tmp=""

case "$(uname -s)" in
  Darwin) initrd_size="$(stat -f%z "$INITRD")" ;;
  *)      initrd_size="$(stat -c%s "$INITRD")" ;;
esac
echo "Container boot initrd: $INITRD ($initrd_size bytes, cpio newc, uncompressed)"
echo "Pass it as com.urunc.unikernel.bootInitrd together with a kernel as com.urunc.unikernel.bootKernel."
