"""Remote execution platforms and requirements.

This file is the only place that sets BuildBuddy execution properties. Other
files state execution requirements through its functions.

Execution property reference:
https://www.buildbuddy.io/docs/rbe-platforms/#execution-properties
"""

# A multi-architecture Ubuntu image, so that executors of all architectures
# have the same userspace. Only tests, the actions of the targets that
# tools/host_tools/host_tools.py lists and the rules_go builder run on it.
# https://www.buildbuddy.io/docs/rbe-platforms/#runner-container-support
_CONTAINER_IMAGE = "docker://docker.io/library/ubuntu@sha256:b8b6ee6aa931ecd9d0d952abc34dc0e5f7c6a30c6bb71b079fe399fde0329c02"

# A multi-architecture image that has only /tmp: see //tools/host_tools.
# https://github.com/tamird/rbe-image/blob/9ac13cd23/image/BUILD.bazel
_HERMETIC_CONTAINER_IMAGE = "docker://ghcr.io/tamird/rbe-image@sha256:5eeb21a126e75b95a3ad822021a7a2d6f6e1f8b069610740edff4f603dde9919"

def remote_linux_platform(name, arch, parent, hermetic = False, **kwargs):
    """Defines a Linux remote execution platform.

    Actions run in OCI containers. A test can request a different isolation
    type through with_test_requirements.

    Args:
      name: the platform name.
      arch: the executor architecture: "amd64" or "arm64".
      parent: the platform that supplies the constraint values.
      hermetic: run actions in an image that has no programs or libraries.
        Only actions that need no host tools can run there.
      **kwargs: additional platform arguments.
    """
    native.platform(
        name = name,
        exec_properties = {
            # https://www.buildbuddy.io/docs/rbe-platforms/#action-scheduling-properties
            "Arch": arch,
            "OSFamily": "linux",
            "container-image": _HERMETIC_CONTAINER_IMAGE if hermetic else _CONTAINER_IMAGE,
            # https://www.buildbuddy.io/docs/rbe-platforms/#action-isolation-and-hermeticity-properties
            "workload-isolation-type": "oci",
        },
        constraint_values = [
            Label(":no_host_tools"),
            # Tools built for this platform link musl statically, since its
            # image has no C library.
            Label("@llvm//constraints/libc:musl"),
        ] if hermetic else [],
        parents = [parent],
        **kwargs,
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
