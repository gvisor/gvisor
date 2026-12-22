# Remote execution

`--config=remote_amd64` and `--config=remote_arm64` make matching BuildBuddy
Linux executors available to Bazel. They require a BuildBuddy account
with remote execution access and an API key.
Install the [BuildBuddy CLI](https://www.buildbuddy.io/cli/) and authenticate
from this repository:

```sh
bb login
```

The CLI saves the selected API key for this repository. Alternatively, supply
`BUILDBUDDY_API_KEY` in the environment, as described in the
[Remote Bazel authentication guide](https://www.buildbuddy.io/docs/remote-bazel/#authorization).

BuildBuddy's [managed Linux coordinators][remote-runner] run on AMD64.
The `--arch=amd64` option selects the coordinator that runs Bazel.
The gVisor `--config=remote_arm64` option selects ARM64 remote executors
and the ARM64 test target platform. From the repository root, run the
CI script with a narrow target pattern while iterating:

```sh
bb remote --os=linux --arch=amd64 --script='
  bash .github/scripts/ci-bazel.sh test --config=remote_arm64 \
    //test/syscalls:uname_test_native
'
```

Omit the target pattern to use `//...`. The hosted coordinator configures
the remote execution and build event headers for the script. When running
the script directly on your machine, its plain `bazel` command needs the
`x-buildbuddy-api-key` in both `--remote_header` and `--bes_header`. Supply
these in a private Bazel rc or as command arguments. See
[BuildBuddy RBE with GitHub Actions][gha] for an example.

[gha]: https://www.buildbuddy.io/docs/rbe-github-actions/
[remote-runner]: https://www.buildbuddy.io/docs/remote-bazel/#configuring-the-remote-runner

Use `--config=remote_amd64` for the AMD64 equivalent. For `bazel test`, each
config also sets the matching Linux target platform. For a direct
`bazel build`, also pass `--platforms=//tools/bazeldefs:rbe_linux_arm64` or
`--platforms=//tools/bazeldefs:rbe_linux_amd64` to select the target. BuildBuddy
uses the execution platform's `Arch` property to route actions.

Compilation and ordinary tests use OCI workers. Tests that create
namespaces request Firecracker microVMs and IPv6 on their test actions:

-   `namespaces = True`: the test runs as an unprivileged user (UID 1000)
    and creates user namespaces, for example to run `runsc --rootless`.
-   `privileged = True`: the test runs as root. For example, syscall tests
    request this through `with_test_requirements`.

Request the narrowest requirement that the test needs, and write the reason
in a comment next to the request. The reason says what the test does that
needs the requirement:

1.  No requirement, if the test neither creates namespaces nor needs root.
2.  `namespaces = True`, if the test creates namespaces but does not need root
    in the initial user namespace. For example, the test runs rootless
    `runsc`, or uses `specutils.MaybeRunAsRoot` or `testutil.RunTestsAsRoot`.
    "runsc creates namespaces" is not a reason for `privileged`: rootless
    `runsc` creates them too.
3.  `privileged = True`, if the test needs root in the initial user
    namespace. For example, the test creates device nodes, creates cgroups, or
    tests behavior that `runsc` has only when it runs as root.

Before you request `privileged`, run the test with `namespaces = True` on
AMD64 and ARM64, and write in the reason what fails without root. If only
some test cases need root, keep the test at `namespaces` and run those cases
as root with `go_test_run`. See `cmd_test` in `//runsc/cmd/BUILD` for an
example. For other languages, declare a second test with
`privileged = True`.

These tests get `GVISOR_TEST_REQUIRE_NAMESPACES=1`, and privileged tests also
get `GVISOR_TEST_REQUIRE_ROOT=1`. A test can read these variables to fail
instead of skipping when it does not get the feature, for example through
`testutil.SkipWithoutNamespaces`.

Only Firecracker supports all the namespace features that gVisor tests need.
OCI containers can forbid some of them: for example, the
`executor.oci.seccomp_disable_new_userns` experiment makes some OCI tasks
fail to create user namespaces. Firecracker starts a kernel for each test
action, so it is slower; only tests that need namespaces or root use it.

Per-test properties take precedence over these defaults. `exec.bzl`
translates these requirements into BuildBuddy execution properties.

The executor starts the action timeout before it boots the VM
([buildbuddy-io/buildbuddy#14636][vm-timeout]). So a small Firecracker test
that does not set `timeout` gets a `moderate` timeout.

[vm-timeout]: https://github.com/buildbuddy-io/buildbuddy/issues/14636

The remote configuration enables cache chunking and writes detailed timing
profiles, `bazel-remote-grpc.log`, and `execution_log.binpb.zst`. With
`bb remote`, Bazel writes these files on the coordinator. To download the logs
from the invocation, run Bazel in a `bb remote --script` command and point
`--remote_grpc_log` and `--execution_log_compact_file` at files under
`$BUILDBUDDY_ARTIFACTS_DIRECTORY`.
