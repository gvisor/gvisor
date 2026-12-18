# Remote execution

`--config=remote_amd64` and `--config=remote_arm64` run builds and tests on
BuildBuddy's matching Linux executors. They require a BuildBuddy account
with remote execution access and an API key.
Install the [BuildBuddy CLI](https://www.buildbuddy.io/cli/) and authenticate
from this repository:

```sh
bb login
```

The CLI saves the selected API key for this repository. Alternatively, supply
`BUILDBUDDY_API_KEY` in the environment, as described in the
[Remote Bazel authentication guide](https://www.buildbuddy.io/docs/remote-bazel/#authorization).

Select the executor architecture explicitly. For example, run the ARM64
native syscall smoke from an AMD64 coordinator:

```sh
bb remote --os=linux --arch=amd64 test --config=remote_arm64 \
  //test/syscalls:uname_test_native
```

The configuration sets the BuildBuddy executor endpoint. The BuildBuddy CLI
and hosted Workflows supply authentication. When invoking Bazel directly
from another CI system, supply the API key from its secret store through
both `--remote_header` and `--bes_header` using `x-buildbuddy-api-key`. See [BuildBuddy RBE with GitHub Actions][gha] for an
example.

[gha]: https://www.buildbuddy.io/docs/rbe-github-actions/

Use `--config=remote_amd64` for the AMD64 equivalent. Each config selects
both the execution platform and the Linux target platform. The workflow
runs the same target selection once per executor architecture from an
AMD64 coordinator. BuildBuddy uses the execution platform's `Arch`
property to route actions to the matching workers.

Compilation and ordinary tests use OCI workers. Native, ptrace and
systrap syscall tests request Firecracker and IPv6 on their test
actions. Per-test properties take precedence over these defaults.

The BuildBuddy workflow starts with `//...`. Its exclusions list the
test families and individual targets that still need hardware, host
setup or preloaded images supplied by Buildkite. New compatible tests
enter the workflow through the normal target pattern. The scheduled
nondeterminism check builds the same selection on AMD64.

The remote configuration enables cache chunking and writes detailed timing
profiles, `bazel-remote-grpc.log`, and `execution_log.binpb.zst`. With
`bb remote`, Bazel writes these files on the coordinator. To download the logs
from the invocation, run Bazel in a `bb remote --script` command and point
`--remote_grpc_log` and `--execution_log_compact_file` at files under
`$BUILDBUDDY_ARTIFACTS_DIRECTORY`.

The configuration allows 400 concurrent actions. Coordinator memory and remote
worker capacity still limit the number of actions that can run at once.
