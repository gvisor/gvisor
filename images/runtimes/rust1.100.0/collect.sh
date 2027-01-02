#!/bin/bash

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

# Copies the test binaries that `cargo test --no-run` built to $2/libtest
# (binaries that use the libtest harness) and $2/standalone (binaries that do
# not). $1 is the JSON output of that cargo command, which gives the path and
# the root source file of each test binary. Each binary is named after its
# crate, and after its target if it is an integration test or a benchmark.
# Benchmark binaries that do not use libtest only measure performance, so they
# are not copied.
#
# The script fails if it finds a test binary that it cannot name, or no
# libtest binary.

set -euo pipefail

cargo_json="$1"
out_dir="$2"
mkdir -p "${out_dir}/libtest" "${out_dir}/standalone"

# In each artifact record, "src_path" comes before "executable". Records of
# library artifacts have "executable":null, so the pattern skips them.
sed -n 's/.*"src_path":"\([^"]*\)".*"executable":"\([^"]*\)".*/\1 \2/p' "${cargo_json}" | sort -u |
while read -r src bin; do
  # src is a path in the library workspace, for example
  # /root/library/std/tests/env.rs.
  rel="${src#*/library/}"
  crate="${rel%%/*}"
  target="$(basename "${bin}")"
  target="${target%-*}"
  case "${rel#*/}" in
    tests/* | benches/*) name="${crate}-${target}" ;;
    lib.rs | src/lib.rs) name="${crate}" ;;
    *) echo "unknown test root ${src} for ${bin}" >&2; exit 1 ;;
  esac
  # Every libtest binary has the help text of the --include-ignored flag.
  if grep -q -a -F "Run ignored and not ignored tests" "${bin}"; then
    dest="${out_dir}/libtest/${name}"
  elif [[ "${rel#*/}" == benches/* ]]; then
    continue
  else
    dest="${out_dir}/standalone/${name}"
  fi
  if [[ -e "${out_dir}/libtest/${name}" || -e "${out_dir}/standalone/${name}" ]]; then
    echo "duplicate test binary name ${name} for ${bin}" >&2
    exit 1
  fi
  cp "${bin}" "${dest}"
done

if [[ -z "$(ls -A "${out_dir}/libtest")" ]]; then
  echo "no libtest binaries in ${cargo_json}" >&2
  exit 1
fi
