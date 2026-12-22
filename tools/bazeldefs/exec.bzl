"""Linux platforms, their toolchains and remote execution requirements.

This file is the only place that sets BuildBuddy execution properties. Other
files state execution requirements through its functions.

Execution property reference:
https://www.buildbuddy.io/docs/rbe-platforms/#execution-properties
"""

# A multi-architecture Ubuntu image, so that executors of all architectures
# have the same userspace. Only tests, the rules_go builder and the
# targets of the macros that use with_host_tools run on it.
# https://www.buildbuddy.io/docs/rbe-platforms/#runner-container-support
_CONTAINER_IMAGE = "docker://docker.io/library/ubuntu@sha256:b8b6ee6aa931ecd9d0d952abc34dc0e5f7c6a30c6bb71b079fe399fde0329c02"

# A multi-architecture image that has only /tmp: see host_tools.bzl.
# https://github.com/tamird/rbe-image/blob/9ac13cd23/image/BUILD.bazel
_HERMETIC_CONTAINER_IMAGE = "docker://ghcr.io/tamird/rbe-image@sha256:5eeb21a126e75b95a3ad822021a7a2d6f6e1f8b069610740edff4f603dde9919"

def linux_architecture(name, cpu):
    """Declares the platforms and toolchains of one Linux architecture.

    The targets are:
      linux_<name>: the target platform.
      linux_<name>_musl: the target platform for binaries that link musl.
      rbe_linux_<name>: the remote execution platform with host tools.
      rbe_linux_<name>_hermetic: the remote execution platform whose image has
        no programs or libraries.
      test_toolchain_<name>: selects the platform with host tools for tests.
      native_toolchain_<name>: runs programs of this architecture without an
        emulator.

    Args:
      name: the architecture in BuildBuddy: "amd64" or "arm64".
      cpu: the same architecture in @platforms//cpu and @llvm//platforms.
    """
    constraint_values = [
        "@platforms//cpu:" + cpu,
        "@platforms//os:linux",
    ]

    # The target platforms set :has_host_tools to keep the default test
    # toolchain of Bazel from matching the hermetic platform: see
    # test_toolchain_<name>.
    #
    # Keep Go's pure/cgo mode in its build settings, not the target platform:
    # Bazel 9 also uses target constraints to select a test execution platform.
    native.platform(
        name = "linux_" + name,
        constraint_values = constraint_values + [":has_host_tools"],
        visibility = ["//visibility:public"],
    )
    native.platform(
        name = "linux_%s_musl" % name,
        constraint_values = [":has_host_tools"],
        parents = ["@llvm//platforms:linux_%s_musl" % cpu],
    )

    # Actions run in OCI containers. A test can request a different isolation
    # type through with_test_requirements.
    exec_properties = {
        # https://www.buildbuddy.io/docs/rbe-platforms/#action-scheduling-properties
        "Arch": name,
        "OSFamily": "linux",
        # https://www.buildbuddy.io/docs/rbe-platforms/#action-isolation-and-hermeticity-properties
        "workload-isolation-type": "oci",
    }
    native.platform(
        name = "rbe_linux_" + name,
        exec_properties = exec_properties | {"container-image": _CONTAINER_IMAGE},
        parents = [":linux_" + name],
        visibility = ["//visibility:public"],
    )
    native.platform(
        name = "rbe_linux_%s_hermetic" % name,
        constraint_values = [
            ":no_host_tools",
            # Tools built for this platform link musl statically, since its
            # image has no C library.
            "@llvm//constraints/libc:musl",
        ],
        exec_properties = exec_properties | {"container-image": _HERMETIC_CONTAINER_IMAGE},
        parents = [":linux_" + name],
    )

    # Bazel runs each test with Bash, on the first execution platform that has a
    # toolchain of this type for the target platform. The default toolchain of
    # Bazel matches an execution platform only if it has all the constraint
    # values that the target platform sets explicitly. No execution platform
    # with host tools has musl, so for the musl target platforms the default
    # toolchain matches none, and Bazel runs the test on the first execution
    # platform: the hermetic one. This toolchain matches the platform with host
    # tools for every Linux target platform of its architecture.
    native.toolchain(
        name = "test_toolchain_" + name,
        exec_compatible_with = constraint_values + [":has_host_tools"],
        target_compatible_with = constraint_values,
        toolchain = "@bazel_tools//tools/test:empty_toolchain",
        toolchain_type = "@bazel_tools//tools/test:default_test_toolchain_type",
    )

    # Bazel prefers an execution platform that has an optional toolchain. Without
    # this toolchain, a program built for this architecture would have one only
    # on an execution platform of another architecture, for QEMU, so Bazel would
    # run it there.
    native.toolchain(
        name = "native_toolchain_" + name,
        exec_compatible_with = constraint_values,
        target_compatible_with = constraint_values,
        toolchain = ":native_toolchain",
        toolchain_type = "@rules_qemu//qemu:toolchain_type",
    )

def test_requirements(cpus = None, memory_mib = None):
    """Describes what a test needs from the machine that runs it.

    Args:
      cpus: the number of CPUs that the test needs.
      memory_mib: the memory to give the test action, in MiB.

    Returns:
      A value to pass to with_test_requirements.
    """
    for name, value in (("cpus", cpus), ("memory_mib", memory_mib)):
        if value != None and (type(value) != "int" or value <= 0):
            fail("%s must be a positive int, got: %r" % (name, value))
    return struct(cpus = cpus, memory_mib = memory_mib)

def with_test_requirements(kwargs, requirements = None, privileged = False):
    """Adds runtime requirements of a test to its rule arguments.

    The requirements apply only to the test action, so build actions keep the
    platform defaults. Execution properties already in kwargs take precedence.

    Args:
      kwargs: the test rule arguments. This function does not change them.
      requirements: the result of test_requirements, or None.
      privileged: the test runs as root on its own kernel, so that it can
        create namespaces and change system state. The kernel has IPv6
        enabled.

    Returns:
      A copy of kwargs that includes the requirements.
    """
    props = {}
    if requirements and requirements.cpus != None:
        # https://www.buildbuddy.io/docs/rbe-platforms/#runner-resource-allocation
        # A Firecracker VM gets this many vCPUs, plus any executor
        # overprovisioning, up to the executor's limits.
        # https://github.com/buildbuddy-io/buildbuddy/blob/662525e20/enterprise/server/remote_execution/containers/firecracker/firecracker.go#L738-L748
        props["test.EstimatedCPU"] = str(requirements.cpus)
    if requirements and requirements.memory_mib != None:
        # https://www.buildbuddy.io/docs/rbe-platforms/#runner-resource-allocation
        # A Firecracker VM gets this value as its total memory, in place of
        # the default estimate: 20, 100, 300 or 800 MB for a small, medium,
        # large or enormous test, plus 200 MB for the Firecracker runtime. The
        # executor does not raise the memory of a VM that sets this value, or
        # that has IPv6, after the VM runs out of memory. A number without a
        # unit is a count of bytes.
        # https://github.com/buildbuddy-io/buildbuddy/blob/662525e20/enterprise/server/tasksize/tasksize.go#L172-L197
        # https://github.com/buildbuddy-io/buildbuddy/blob/662525e20/enterprise/server/tasksize/tasksize.go#L593-L615
        # https://github.com/buildbuddy-io/buildbuddy/blob/662525e20/enterprise/server/tasksize/tasksize.go#L658-L688
        # https://github.com/buildbuddy-io/buildbuddy/blob/662525e20/server/util/platform/platform.go#L783-L797
        props["test.EstimatedMemory"] = str(requirements.memory_mib * 1024 * 1024)
    if privileged:
        # https://www.buildbuddy.io/docs/rbe-microvms/
        # https://www.buildbuddy.io/docs/rbe-platforms/#action-isolation-and-hermeticity-properties
        props["test.workload-isolation-type"] = "firecracker"

        # https://www.buildbuddy.io/docs/rbe-platforms/#runner-container-support
        props["test.dockerUser"] = "root"

        # Firecracker otherwise boots with ipv6.disable=1. This property is
        # not documented.
        # https://github.com/buildbuddy-io/buildbuddy/blob/662525e20/server/util/platform/platform.go#L188-L191
        props["test.network-enable-ipv6"] = "true"

        # The VM runs only this test action, so the test runner may let
        # native tests keep the VM's root user.
        # https://www.buildbuddy.io/docs/rbe-platforms/#action-command-modification
        props["test.env-overrides"] = "GVISOR_TEST_DEDICATED_KERNEL=1"
    return kwargs | {"exec_properties": props | kwargs.get("exec_properties", {})}
