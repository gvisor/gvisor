load("//tools:defs.bzl", "bzl_library")
load(":defs.bzl", "no_emulator_toolchain")
load(":exec.bzl", "remote_linux_platform")
load(":host_tools.bzl", "HOST_TOOLS_MARKERS", "host_tools_genrule")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//:sandbox"],
    licenses = ["notice"],
)

[
    remote_linux_platform(
        name = "rbe_linux_" + arch,
        arch = arch,
        parent = ":linux_" + arch,
        visibility = ["//visibility:public"],
    )
    for arch in [
        "amd64",
        "arm64",
    ]
]

# Whether an execution platform has programs and libraries of its own, such
# as Bash and the C library.
constraint_setting(
    name = "host_tools",
    default_constraint_value = ":has_host_tools",
)

constraint_value(
    name = "has_host_tools",
    constraint_setting = ":host_tools",
    # READ GUIDANCE IN host_tools.bzl IF BAZEL SAYS THAT THIS IS NOT VISIBLE.
    # Outside this package, targets get it from the macros in host_tools.bzl.
    visibility = ["//visibility:private"],
)

constraint_value(
    name = "no_host_tools",
    constraint_setting = ":host_tools",
)

[
    remote_linux_platform(
        name = "rbe_linux_%s_hermetic" % arch,
        arch = arch,
        hermetic = True,
        parent = ":linux_" + arch,
    )
    for arch in [
        "amd64",
        "arm64",
    ]
]

# Bazel runs each test with Bash, on the first execution platform that has a
# toolchain of this type for the target platform. The default toolchain of
# Bazel matches an execution platform only if it has all the constraint values
# that the target platform sets explicitly. No execution platform with host
# tools has musl, so for the musl target platforms the default toolchain
# matches none, and Bazel runs the test on the first execution platform: the
# hermetic one. These toolchains match the platforms with host tools for every
# Linux target platform of their architecture.
[
    toolchain(
        name = "test_toolchain_" + arch,
        exec_compatible_with = [
            cpu,
            "@platforms//os:linux",
            ":has_host_tools",
        ],
        target_compatible_with = [
            cpu,
            "@platforms//os:linux",
        ],
        toolchain = "@bazel_tools//tools/test:empty_toolchain",
        toolchain_type = "@bazel_tools//tools/test:default_test_toolchain_type",
    )
    for arch, cpu in {
        "amd64": "@platforms//cpu:x86_64",
        "arm64": "@platforms//cpu:aarch64",
    }.items()
]

# Bazel fails here for each entry of HOST_TOOLS in host_tools.bzl that has no
# target "<name>_is_in_HOST_TOOLS": <name> does not use a macro for host tools,
# or does not exist. Remove the entry.
filegroup(
    name = "HOST_TOOLS_has_no_unused_entries",
    srcs = HOST_TOOLS_MARKERS,
)

bzl_library(
    name = "host_tools_bzl",
    srcs = ["host_tools.bzl"],
    visibility = ["//visibility:private"],
)

bzl_library(
    name = "host_tools_rules_bzl",
    srcs = [
        "foreign_cc.bzl",
        "host_tools_rules.bzl",
    ],
    visibility = ["//visibility:private"],
    deps = [
        ":host_tools_bzl",
        "//tools/nogo:defs_bzl",
        "//website:defs_bzl",
    ],
)

bzl_library(
    name = "exec_bzl",
    srcs = ["exec.bzl"],
    visibility = ["//visibility:private"],
)

bzl_library(
    name = "platforms_bzl",
    srcs = ["platforms.bzl"],
    visibility = ["//:sandbox"],
)

bzl_library(
    name = "tags_bzl",
    srcs = ["tags.bzl"],
    visibility = ["//visibility:private"],
)

bzl_library(
    name = "defs_bzl",
    srcs = ["defs.bzl"],
    visibility = ["//visibility:private"],
    deps = [
        ":host_tools_bzl",
        "@bazel_skylib//rules/directory:providers",
        "@rules_cc//cc/common",
    ],
)

bzl_library(
    name = "go_bzl",
    srcs = ["go.bzl"],
    visibility = ["//visibility:private"],
    deps = [
        ":defs_bzl",
        ":host_tools_bzl",
    ],
)

# Keep Go's pure/cgo mode in its build settings, not the target platform:
# Bazel 9 also uses target constraints to select a test execution platform.
platform(
    name = "linux_amd64",
    constraint_values = [
        "@platforms//cpu:x86_64",
        "@platforms//os:linux",
        # Keeps the default test toolchain of Bazel from matching the hermetic
        # platforms: see the test toolchains above.
        ":has_host_tools",
    ],
    visibility = ["//visibility:public"],
)

platform(
    name = "linux_arm64",
    constraint_values = [
        "@platforms//cpu:aarch64",
        "@platforms//os:linux",
        # See linux_amd64.
        ":has_host_tools",
    ],
    visibility = ["//visibility:public"],
)

# The musl platforms of @llvm.
[
    platform(
        name = "linux_%s_musl" % arch,
        # See linux_amd64.
        constraint_values = [":has_host_tools"],
        parents = ["@llvm//platforms:linux_%s_musl" % cpu],
    )
    for arch, cpu in {
        "amd64": "x86_64",
        "arm64": "aarch64",
    }.items()
]

config_setting(
    name = "amd64",
    constraint_values = [
        "@platforms//cpu:x86_64",
    ],
)

config_setting(
    name = "arm64",
    constraint_values = [
        "@platforms//cpu:aarch64",
    ],
)

config_setting(
    name = "riscv64",
    constraint_values = [
        "@platforms//cpu:riscv64",
    ],
)

# Runs cat, grep, cut and sed from Bash.
# TODO(https://github.com/gvisor/gvisor/pull/18880): remove.
host_tools_genrule(
    name = "version",
    outs = ["version.txt"],
    cmd = "cat bazel-out/stable-status.txt | grep STABLE_VERSION | cut -d' ' -f2- | sed 's/^[^[:digit:]]*//g' >$@",
    stamp = 1,
    tags = [
        "manual",
        "nobuilder",
        "notap",
    ],
    visibility = ["//:sandbox"],
)

# The emulator toolchain where no QEMU toolchain in MODULE.bazel matches, such
# as for a target platform that has the CPU of the execution platform. Bazel
# prefers an execution platform that has an optional toolchain, so without this
# one, it would run a program of the target platform under QEMU on another CPU
# instead of natively.
toolchain(
    name = "no_emulator",
    toolchain = ":no_emulator_toolchain",
    toolchain_type = "@rules_qemu//qemu:toolchain_type",
)

no_emulator_toolchain(name = "no_emulator_toolchain")
