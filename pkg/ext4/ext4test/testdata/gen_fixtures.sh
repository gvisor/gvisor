#!/usr/bin/env bash
# Copyright 2026 The gVisor Authors.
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

# Generates compressed real-Linux dirty JBD2 journal fixtures using
# losetup + dmsetup (dm-error) + mount -t ext4 -o commit=3600 so unprivileged
# `make unit-tests` can exercise genuine Linux -> gVisor JBD2 crash replay.
#
# Usage:
#   sudo ./pkg/ext4/ext4test/testdata/gen_fixtures.sh \
#     [--block-size 4096] [--inode-size 256] [--features "..."] [--size-mb 16]
# Environment overrides: EXT4_BLOCK_SIZE, EXT4_INODE_SIZE, EXT4_FEATURES,
# EXT4_SIZE_MB.

set -euo pipefail

BLOCK_SIZE="${EXT4_BLOCK_SIZE:-4096}"
INODE_SIZE="${EXT4_INODE_SIZE:-256}"
FEATURES="${EXT4_FEATURES:-64bit,extent,flex_bg,dir_index,metadata_csum,metadata_csum_seed,sparse_super}"
DEFAULT_SIZE_MB="${EXT4_SIZE_MB:-16}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --block-size) BLOCK_SIZE="$2"; shift 2 ;;
    --inode-size) INODE_SIZE="$2"; shift 2 ;;
    --features) FEATURES="$2"; shift 2 ;;
    --size-mb) DEFAULT_SIZE_MB="$2"; shift 2 ;;
    *) echo "error: unknown flag $1" >&2; exit 2 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: must run as root (sudo $0)" >&2
  exit 1
fi

OUT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK_DIR="$(mktemp -d /tmp/ext4-fixtures.XXXXXX)"

ACTIVE_MNT=""
ACTIVE_DM=""
ACTIVE_LOOP=""

cleanup_active() {
  if [[ -n "${ACTIVE_MNT}" ]]; then
    umount -f "${ACTIVE_MNT}" 2>/dev/null || umount -l "${ACTIVE_MNT}" 2>/dev/null || true
    ACTIVE_MNT=""
  fi
  if [[ -n "${ACTIVE_DM}" ]]; then
    dmsetup remove --force "${ACTIVE_DM}" 2>/dev/null || true
    ACTIVE_DM=""
  fi
  if [[ -n "${ACTIVE_LOOP}" ]]; then
    losetup -d "${ACTIVE_LOOP}" 2>/dev/null || true
    ACTIVE_LOOP=""
  fi
}

cleanup() {
  cleanup_active
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

mkfs_ext4() {
  local img="$1"
  local out
  if out="$(mkfs.ext4 -q -F -b "${BLOCK_SIZE}" -I "${INODE_SIZE}" -O "${FEATURES},^orphan_file" "${img}" 2>&1)"; then
    return 0
  fi
  if [[ "${out}" == *"Invalid filesystem option set"* ]]; then
    mkfs.ext4 -q -F -b "${BLOCK_SIZE}" -I "${INODE_SIZE}" -O "${FEATURES}" "${img}"
    return $?
  fi
  echo "${out}" >&2
  return 1
}

capture_dirty() {
  local name="$1"
  local size_mb="$2"
  local workload_fn="$3"

  local img="${WORK_DIR}/${name}.ext4"
  local mnt="${WORK_DIR}/mnt_${name}"
  local dm_name="ext4fix_${name}_$$"
  mkdir -p "${mnt}"

  truncate -s "${size_mb}M" "${img}"
  mkfs_ext4 "${img}"

  local loop_dev
  loop_dev="$(losetup -f --show "${img}")"
  ACTIVE_LOOP="${loop_dev}"

  local sectors=$(( size_mb * 2048 ))
  dmsetup create "${dm_name}" --table "0 ${sectors} linear ${loop_dev} 0"
  ACTIVE_DM="${dm_name}"
  mount -t ext4 -o commit=3600,data=ordered "/dev/mapper/${dm_name}" "${mnt}"
  ACTIVE_MNT="${mnt}"

  "${workload_fn}" "${mnt}"

  # Switch the device-mapper target to `error` after fsync so umount cannot
  # checkpoint the committed JBD2 journal back to home locations.
  # --nolockfs is critical: without it, dmsetup suspend calls freeze_bdev() ->
  # ext4_freeze() -> jbd2_journal_flush(), which checkpoints and empties the
  # journal before suspending.
  dmsetup suspend --nolockfs "${dm_name}"
  dmsetup load "${dm_name}" --table "0 ${sectors} error"
  dmsetup resume --nolockfs "${dm_name}"

  umount -f "${mnt}" 2>/dev/null || umount -l "${mnt}"
  ACTIVE_MNT=""
  dmsetup remove --force "${dm_name}"
  ACTIVE_DM=""
  losetup -d "${loop_dev}"
  ACTIVE_LOOP=""

  # Verify the captured image actually contains committed JBD2 transactions.
  debugfs -R "logdump -a" "${img}" | grep -q "Found expected sequence"
  gzip -n -9 -c "${img}" > "${OUT_DIR}/linux_dirty_${name}.ext4.gz"
  echo "generated ${OUT_DIR}/linux_dirty_${name}.ext4.gz ($(stat -c%s "${OUT_DIR}/linux_dirty_${name}.ext4.gz") bytes)"
}

workload_basic() {
  local mnt="$1"
  mkdir -p "${mnt}/dir"
  printf 'hello-from-linux-jbd2\n' > "${mnt}/dir/file1.txt"
  dd if=/dev/zero bs=4096 count=8 2>/dev/null | tr '\0' 'A' > "${mnt}/dir/file2.bin"
  mv "${mnt}/dir/file1.txt" "${mnt}/dir/file1_renamed.txt"
  sync -f "${mnt}/dir/file1_renamed.txt"
}

workload_revoke() {
  local mnt="$1"
  mkdir -p "${mnt}/rdir"
  for i in $(seq 1 80); do
    printf 'x' > "${mnt}/rdir/f_${i}"
  done
  sync -f "${mnt}/rdir"
  rm -rf "${mnt}/rdir"
  dd if=/dev/zero bs=4096 count=16 2>/dev/null | tr '\0' 'R' > "${mnt}/reused.bin"
  sync -f "${mnt}/reused.bin"
}

workload_wrap() {
  local mnt="$1"
  for i in $(seq 1 60); do
    printf 'tx-%03d\n' "${i}" > "${mnt}/w_${i}.txt"
    sync -f "${mnt}/w_${i}.txt"
  done
}

workload_orphan() {
  local mnt="$1"
  python3 -c '
import os, sys, time
mnt = sys.argv[1]
fd = os.open(os.path.join(mnt, "orphan_live"), os.O_RDWR | os.O_CREAT, 0o644)
os.write(fd, b"O" * 16384)
os.fsync(fd)
os.unlink(os.path.join(mnt, "orphan_live"))
dfd = os.open(mnt, os.O_RDONLY)
os.fsync(dfd)
os.close(dfd)
' "${mnt}"
}

workload_htree_xattr() {
  local mnt="$1"
  mkdir -p "${mnt}/htree"
  for i in $(seq 1 260); do
    printf '%d' "${i}" > "${mnt}/htree/entry_${i}_long_filename.txt"
  done
  if command -v setfattr >/dev/null 2>&1; then
    setfattr -n user.k1 -v val1 "${mnt}/htree/entry_1_long_filename.txt"
    setfattr -n user.big -v "$(printf 'Z%.0s' {1..1500})" "${mnt}/htree/entry_1_long_filename.txt"
  fi
  sync -f "${mnt}/htree"
}

capture_dirty basic "${DEFAULT_SIZE_MB}" workload_basic
capture_dirty revoke "${DEFAULT_SIZE_MB}" workload_revoke
capture_dirty wrap "${DEFAULT_SIZE_MB}" workload_wrap
capture_dirty orphan "${DEFAULT_SIZE_MB}" workload_orphan
capture_dirty htree_xattr "${DEFAULT_SIZE_MB}" workload_htree_xattr
