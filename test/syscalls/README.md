# gVisor system call test suite

This is a test suite for Linux system calls. It runs under both gVisor and
Linux, and ensures compatibility between the two.

When adding support for a new syscall (or syscall argument) to gVisor, a
corresponding syscall test should be added. It's usually recommended to write
the test first and make sure that it passes on Linux before making changes to
gVisor.

This document outlines the general guidelines for tests and specific rules that
must be followed for new tests.

## Running the tests

Each test file generates test targets that run in different environments,
including:

*   a `native` target that runs directly on the host machine
*   `runsc_systrap_directfs` and `runsc_systrap_shared` targets that run inside
    runsc using the systrap platform, with directfs or with shared file access
*   a `runsc_ptrace` target that runs inside runsc using the ptrace platform
*   a `runsc_kvm` target that runs inside runsc using the KVM platform.

Many tests also have targets for other configurations, such as `_overlay` and
`_save`. For example, the test in `access_test.cc` generates the following
targets, and more:

*   `//test/syscalls:access_test_native`
*   `//test/syscalls:access_test_runsc_systrap_directfs`
*   `//test/syscalls:access_test_runsc_systrap_shared`
*   `//test/syscalls:access_test_runsc_ptrace`
*   `//test/syscalls:access_test_runsc_kvm`

Any of these targets can be run directly via `bazel test`.

```bash
$ bazel test //test/syscalls:access_test_native
$ bazel test //test/syscalls:access_test_runsc_systrap_directfs
$ bazel test //test/syscalls:access_test_runsc_systrap_shared
$ bazel test //test/syscalls:access_test_runsc_ptrace
$ bazel test //test/syscalls:access_test_runsc_kvm
```

To run all the tests on a particular platform, you can filter by the platform
tag:

```bash
# Run all tests in native environment:
$ bazel test --test_tag_filters=native //test/syscalls/...

# Run all tests in runsc with systrap:
$ bazel test --test_tag_filters=runsc_systrap //test/syscalls/...

# Run all tests in runsc with ptrace:
$ bazel test --test_tag_filters=runsc_ptrace //test/syscalls/...

# Run all tests in runsc with kvm:
$ bazel test --test_tag_filters=runsc_kvm //test/syscalls/...
```

You can also run all the tests on every platform. (Warning, this may take a
while to run.)

```bash
# Run all tests on every platform:
$ bazel test //test/syscalls/...
```

### Debug logs

The `runsc` targets write Sentry debug logs to the test's undeclared outputs.
Bazel puts them in `bazel-testlogs/<package>/<target>/test.outputs/`, or in
`bazel-testlogs/<package>/<target>/shard_*_of_<N>/test.outputs/` if the target
has `N` shards. With `--zip_undeclared_test_outputs`, these directories contain
an `outputs.zip` instead, which `make syscall-test-boot-log` cannot read. The
test runner deletes the logs of a passing test; give it `--keep-logs` to keep
them.

System call traces and packet logs are on for `runsc_ptrace` targets and off for
the others. System call traces make each system call much slower, and packet
logs write lines for each network packet, which makes the logs of network tests
large. To change these settings, give the test runner flags with `--test_arg`:

```bash
# Log each system call, and keep the logs of passing tests:
$ bazel test --test_arg=--strace --test_arg=--keep-logs \
    //test/syscalls:access_test_runsc_systrap_directfs

# Log each network packet:
$ bazel test --test_arg=--log-packets //test/syscalls:tcp_socket_test_runsc_systrap_directfs

# Turn off the Sentry debug logs:
$ bazel test --test_arg=--debug=false //test/syscalls:access_test_runsc_systrap_directfs

# Turn off the Sentry debug logs, system call traces and packet logs on ptrace:
$ bazel test --test_arg=--debug=false --test_arg=--strace=false \
    --test_arg=--log-packets=false //test/syscalls:access_test_runsc_ptrace
```

## Linux kernels used by CI

Our [CI pipeline][syscall-jobs] runs syscall tests on AMD64 and ARM64 workers,
release-candidate Linux kernels on both architectures, and ARM64 kernels with 64
KiB pages. Release-candidate workers track the latest
[Ubuntu mainline kernel builds][mainline-kernels].

The [Bazel configurations][syscall-filters] select native Linux and gVisor tests
on AMD64, ptrace and systrap tests on ARM64, and systrap tests in the ARM64 64
KiB lane. Release-candidate and 64 KiB jobs run on `master`; use a recent
[master pipeline run][master-runs] when checking those configurations.

Worker provisioning is managed separately from this repository, and kernel
versions change as worker images are updated. When investigating a
kernel-dependent failure, use the job's Environment and Timeline tabs to
identify its worker, and record that worker's kernel release (`uname -r`) with
the test result.

[syscall-jobs]: https://github.com/gvisor/gvisor/blob/783e129aa/.buildkite/pipeline.yaml#L409-L453
[syscall-filters]: https://github.com/gvisor/gvisor/blob/783e129aa/.bazelrc#L48-L51
[mainline-kernels]: https://kernel.ubuntu.com/mainline/
[master-runs]: https://buildkite.com/gvisor/pipeline?branch=master

## Writing new tests

Whenever we add support for a new syscall, or add support for a new argument or
option for a syscall, we should always add a new test (perhaps many new tests).

In general, it is best to write the test first and make sure it passes on Linux
by running the test on the `native` platform on a Linux machine. This ensures
that the gVisor implementation matches actual Linux behavior. Sometimes man
pages contain errors, so always check the actual Linux behavior.

gVisor uses the [Google Test][googletest] test framework, with a few custom
matchers and guidelines, described below.

### Syscall matchers

When testing an individual system call, use the following syscall matchers,
which will match the value returned by the syscall and the errno.

```cc
SyscallSucceeds()
SyscallSucceedsWithValue(...)
SyscallFails()
SyscallFailsWithErrno(...)
```

### Use test utilities (RAII classes)

The test utilities are written as RAII classes. These utilities should be
preferred over custom test harnesses.

Local class instances should be preferred, wherever possible, over full test
fixtures.

A test utility should be created when there is more than one test that requires
that same functionality, otherwise the class should be test local.

## Save/Restore support in tests

Syscall tests call `MaybeSave` at points where a checkpoint can be taken.
To prevent checkpoints during part of a test, keep a scoped
`DisableSave` instance from `test/util/save_util.h` alive for that part.

On a Linux host that supports the systrap tests, select either checkpoint suite
by name or run both in one invocation:

```sh
bazel test --keep_going //test/syscalls:save_restore //test/syscalls:save_resume
```

The ordinary syscall CI configurations exclude checkpoint tests with
`-allsave`. Use the suite labels without those configurations.

[googletest]: https://github.com/abseil/googletest
