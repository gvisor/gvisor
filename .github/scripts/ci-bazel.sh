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

set -euo pipefail

if [[ $# -lt 2 || ( $1 != test && $1 != nondeterminism ) ||
      ( $2 != --config=remote_amd64 && $2 != --config=remote_arm64 ) ]]; then
  echo "Usage: bash .github/scripts/ci-bazel.sh {test|nondeterminism} --config=remote_{amd64|arm64} [target ...]" >&2
  exit 2
fi

mode=$1
config=$2
shift 2
if [[ $# -eq 0 ]]; then
  set -- //...
fi

# Bazel takes a single comma-separated value for each tag filter.
excluded_tags=(
  -local             # Must use the coordinator's host environment.
  -no-remote         # Target explicitly disallows remote execution and caching.
  -no-remote-exec    # Target explicitly disallows remote execution.
  -requires-kvm      # TODO: Route to executors with hardware virtualization.
  -requires-gpu      # TODO: Route to GPU executors with declared drivers.
  -requires-slimvm   # TODO: Declare the slimvm worker requirements.
  -runsc_kvm         # TODO: Route runsc KVM tests to hardware KVM executors.
  -runsc_slimvm      # TODO: Declare the slimvm worker requirements.
  -allsave           # TODO: Qualify the save/restore suite on remote workers.
  -nogo              # TODO: Move these legacy aspect checks to declared NoGo validation.
  -perf              # TODO: Run performance tests on isolated benchmark workers.
  # TODO(https://github.com/gvisor/gvisor/pull/15153): Declare
  # the TLDK toolchain inputs. The plugin cgo compile lacks CC.
  -network_plugins
)
excluded_targets=(
  -//test/benchmarks/...             # TODO: Declare the workload images and benchmark workers.
  -//test/compatibility/...          # TODO: Load the compatibility images from declared archives.
  -//test/e2e/...                    # TODO: Declare the images and Docker runtime setup.
  -//test/fuse_host:fusehost_test    # TODO: Route to a worker that supports nested mount namespaces.
  -//test/gpu/...                    # TODO: Declare GPU images and worker capabilities.
  -//test/iptables/...               # TODO: Declare the iptables fixture and its network setup.
  -//test/kubernetes/...             # TODO: Provision a test-owned Kubernetes cluster.
  -//test/moby/...                   # TODO: Declare the Moby integration inputs and Docker daemon.
  -//test/packetdrill/...            # TODO: Declare packetdrill and the network namespace setup.
  -//test/packetimpact/...           # TODO: Declare the packetimpact images and network topology.
  -//test/root/...                   # TODO: Supply a test-owned Docker daemon and declared images.
  -//test/rtnetlink/...              # TODO: Declare iproute2 and netcat in the test runfiles.
  -//test/runtimes/...               # TODO: Load runtime images from declared archives.
  -//test/tpu/...                    # TODO: Route to executors with TPU devices.
  -//examples/sandboxexec/go/docprocessor:docprocessor_test  # TODO: Supply a namespace-capable worker.
  -//pkg/sentry/devices/nvproxy:nvproxy_driver_parity_test   # TODO: Declare the NVIDIA driver archives (gVisor #18332).
  -//runsc/sandbox:sandbox_test                              # TODO: Declare the sandbox test capabilities.
  -//runsc/specutils:specutils_test                          # TODO: Support namespace cleanup on remote workers.
  -//sandboxexec/sandbox:sandbox_test                        # TODO: Supply a namespace-capable worker.
  -//sandboxexec/sandbox/python:sandbox_py_test              # TODO: Supply a namespace-capable worker.

  # TODO(https://github.com/gvisor/gvisor/pull/16597): Re-enable
  # RSEQ after the fixture uses the C++ toolchain.
  -//test/syscalls/linux:rseq_test
  -//test/syscalls/linux/rseq:rseq_binary
  -//test/syscalls:rseq_test_kcfi
  -//test/syscalls:rseq_test_native
  -//test/syscalls:rseq_test_runsc_ptrace
  -//test/syscalls:rseq_test_runsc_systrap_directfs
  -//test/syscalls:rseq_test_runsc_systrap_shared

  # TODO(https://github.com/gvisor/gvisor/pull/16507): Build the
  # coverage binaries with rules_go. These archives currently pull
  # in //tools:go_cover_toolchain, whose script needs host patch.
  -//debian:gvisor-release-coverage-tar-bz2
  -//debian:gvisor-release-coverage-tar-bz2_mtree
  -//debian:gvisor-release-coverage-tar-zstd
  -//debian:gvisor-release-coverage-tar-zstd_mtree
  -//debian:gvisor-release-race-coverage-tar-bz2
  -//debian:gvisor-release-race-coverage-tar-bz2_mtree
  -//debian:gvisor-release-race-coverage-tar-zstd
  -//debian:gvisor-release-race-coverage-tar-zstd_mtree
)
# Runtime failures are recorded in these invocations.
# https://app.buildbuddy.io/invocation/4f37ba7f-72cd-42b2-9c06-23a75b18b9bc
# https://app.buildbuddy.io/invocation/452969c2-2ee3-42e6-847e-68d5d1057097
# https://app.buildbuddy.io/invocation/241bd9ce-0c03-4338-86dd-1eddd24a5f41
# https://app.buildbuddy.io/invocation/301abc77-6768-4241-9be3-68a2a568780f
# https://app.buildbuddy.io/invocation/70b63763-ab4d-4d32-a3af-2663eb6009c2
runtime_failures=(
  # TODO: Diagnose the 300-second timeouts on both executor architectures.
  -//shim/tests:shim_test
  -//test/syscalls:fuse_test_native
  -//test/syscalls:kill_test_native
  -//test/syscalls:packet_mmap_test_native
  -//test/syscalls:tuntap_test_native

  # TODO: Diagnose the missing ARM64 syscall trace events, including
  # signalfd and fcntl.
  -//test/trace:trace_test

  # TODO: Supply the descriptor limit required by the pipe and UDP
  # tests. Both pipe2 and socket reported EMFILE.
  -//test/syscalls:pipe_test_native
  -//test/syscalls:pipe_test_runsc_ptrace
  -//test/syscalls:pipe_test_runsc_systrap_directfs
  -//test/syscalls:pipe_test_runsc_systrap_overlay
  -//test/syscalls:pipe_test_runsc_systrap_shared
  -//test/syscalls:socket_ipv4_udp_unbound_loopback_nogotsan_test_runsc_systrap_hostnet

  # TODO: Qualify ping on the workers. The ptrace variant timed out on
  # ARM64, and both systrap variants exited unsuccessfully on both
  # architectures.
  -//test/syscalls:ping_socket_test_runsc_ptrace
  -//test/syscalls:ping_socket_test_runsc_systrap_directfs
  -//test/syscalls:ping_socket_test_runsc_systrap_shared

  # TODO: Diagnose the single-shard failures in the ARM64 loopback
  # tests.
  -//test/syscalls:socket_inet_loopback_test_runsc_ptrace
  -//test/syscalls:socket_inet_loopback_test_runsc_systrap_shared
  # TODO: Diagnose the single-shard ARM64 timerfd failure.
  -//test/syscalls:timerfd_test_runsc_systrap_directfs
  # TODO: Diagnose the ARM64 POSIX timer overrun counts of 3 and 4
  # where the test expects 2.
  # https://gvisor.buildbuddy.io/invocation/ee0c9ff5-c4d5-4d50-be0b-163702600e3b
  -//test/syscalls:timers_test_runsc_systrap_directfs
  -//test/syscalls:timers_test_runsc_systrap_shared
  # TODO: Diagnose the ARM64 SIGPROF distribution test's child abort.
  -//test/syscalls:itimer_test_runsc_systrap_directfs

  # TODO: Diagnose why the AMD64 systrap vDSO clock occasionally
  # returns a time earlier than the preceding syscall read.
  # https://app.buildbuddy.io/invocation/a9ba5c7e-1502-456d-819d-954f3765c43d
  -//test/syscalls:vdso_clock_gettime_test_runsc_systrap_directfs
  -//test/syscalls:vdso_clock_gettime_test_runsc_systrap_shared

  # TODO: Qualify these native syscall tests on the Firecracker workers. For
  # example, mount and UNIX credential tests hit EPERM on both
  # architectures. The linked logs contain the individual failures.
  -//test/syscalls:32bit_test_native
  -//test/syscalls:affinity_test_native
  -//test/syscalls:capabilities_test_native
  -//test/syscalls:cgroup2_transfer_test_native  # Cgroup mount returned EPERM.
  -//test/syscalls:chown_test_native             # UID/GID changes returned EINVAL.
  -//test/syscalls:dup_test_native
  -//test/syscalls:exec_binary_test_native
  -//test/syscalls:exec_test_native
  -//test/syscalls:keys_test_native
  -//test/syscalls:mknod_test_native             # mknod returned EPERM.
  -//test/syscalls:mount_test_native             # mount returned EPERM.
  -//test/syscalls:mq_test_native
  -//test/syscalls:msgqueue_test_native
  -//test/syscalls:network_namespace_test_native  # IPv6 bind returned EADDRNOTAVAIL.
  -//test/syscalls:pidfd_test_native
  -//test/syscalls:posix_acl_test_native
  -//test/syscalls:prctl_setuid_test_native
  -//test/syscalls:priority_test_native  # Priority changes returned EACCES.
  -//test/syscalls:proc_test_native      # Reading a child fd returned EIO.
  -//test/syscalls:ptrace_test_native
  -//test/syscalls:pty_test_native       # ARM64 poll reported POLLOUT before the master input flush.
  -//test/syscalls:pty_root_test_native
  -//test/syscalls:rlimits_test_native
  -//test/syscalls:semaphore_test_native
  -//test/syscalls:shm_test_native
  -//test/syscalls:socket_abstract_test_native
  -//test/syscalls:socket_domain_test_native
  -//test/syscalls:socket_filesystem_test_native
  -//test/syscalls:socket_ip_tcp_loopback_test_native
  -//test/syscalls:socket_ip_udp_loopback_test_native
  -//test/syscalls:socket_netlink_test_native
  -//test/syscalls:socket_unix_pair_test_native
  -//test/syscalls:sticky_test_native
  -//test/syscalls:uidgid_test_native
  -//test/syscalls:xattr_test_native
)

if [[ $config == --config=remote_arm64 ]]; then
  # TODO: Re-enable these after diagnosing their failures under full-suite load.
  # https://app.buildbuddy.io/invocation/7df1d193-eb2b-48a3-9cfe-ccd704ee0f79
  runtime_failures+=(
    -//test/syscalls:pipe_external_test_runsc_ptrace      # Missing POLLHUP after closing the writer.
    -//test/syscalls:semaphore_test_runsc_systrap_shared   # Shard logged a watchdog startup warning.
    -//test/syscalls:socket_inet_loopback_test_native      # Poll timed out after closing the listener.
    -//test/syscalls:timers_test_runsc_ptrace              # Received zero of three expected timer signals.
  )
fi

tag_filters=$(IFS=,; echo "${excluded_tags[*]}")
selection=("$config" "--build_tag_filters=$tag_filters")

if [[ $mode == nondeterminism ]]; then
  printf -v command '%q ' build "${selection[@]}" "$@" -- "${excluded_targets[@]}"
  exec bb detect nondeterminism --bazel_command="$command"
fi

exec bazel test --test_output=errors "${selection[@]}" "--test_tag_filters=$tag_filters" \
  "$@" -- "${excluded_targets[@]}" "${runtime_failures[@]}"
