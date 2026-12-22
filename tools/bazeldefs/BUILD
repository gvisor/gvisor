load("//tools:defs.bzl", "bzl_library")
load(":defs.bzl", "native_toolchain")
load(":exec.bzl", "linux_architecture")
load(":host_tools.bzl", "HOST_TOOLS_MARKERS", "host_tools_genrule")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//:sandbox"],
    licenses = ["notice"],
)

[
    linux_architecture(
        name = arch,
        cpu = cpu,
    )
    for arch, cpu in {
        "amd64": "x86_64",
        "arm64": "aarch64",
    }.items()
]

# The implementation of native_toolchain_amd64 and native_toolchain_arm64.
native_toolchain(name = "native_toolchain")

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
