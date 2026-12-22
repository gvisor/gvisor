# Remote execution

`--config=remote_amd64` and `--config=remote_arm64` make BuildBuddy Linux
executors available to Bazel, and prefer those of the named architecture.
They require a BuildBuddy account with remote execution access and an API key.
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
The gVisor `--config=remote_arm64` option prefers ARM64 remote executors
and selects the ARM64 test target platform. From the repository root, run the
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

With these configs, actions other than tests run by default on an execution
platform whose image has no files except `/tmp`. If an action fails there
because it needs a program or a library of the image, read
`tools/bazeldefs/host_tools.bzl`. It says what to do, and lists what runs in an
image with host tools instead. Bazel runs tests with Bash, so the target
platforms in this package, which `bazel test` uses with these configs, have the
`has_host_tools` constraint value.

Compilation and ordinary tests use OCI workers. Native, ptrace and
systrap syscall tests request Firecracker and IPv6 on their test
actions. Per-test properties take precedence over these defaults.
`exec.bzl` translates these requirements into BuildBuddy execution
properties.

The remote configuration enables cache chunking and writes detailed timing
profiles, `bazel-remote-grpc.log`, and `execution_log.binpb.zst`. With
`bb remote`, Bazel writes these files on the coordinator. To download the logs
from the invocation, run Bazel in a `bb remote --script` command and point
`--remote_grpc_log` and `--execution_log_compact_file` at files under
`$BUILDBUDDY_ARTIFACTS_DIRECTORY`.
