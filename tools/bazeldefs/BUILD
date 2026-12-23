load("//tools:defs.bzl", "bzl_library")
load(":exec.bzl", "remote_linux_platform")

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
        "@bazel_skylib//rules/directory:providers",
        "@rules_cc//cc/common",
    ],
)

bzl_library(
    name = "go_bzl",
    srcs = ["go.bzl"],
    visibility = ["//visibility:private"],
    deps = [":defs_bzl"],
)

# Keep Go's pure/cgo mode in its build settings, not the target platform:
# Bazel 9 also uses target constraints to select a test execution platform.
platform(
    name = "linux_amd64",
    constraint_values = [
        "@platforms//cpu:x86_64",
        "@platforms//os:linux",
    ],
    visibility = ["//visibility:public"],
)

platform(
    name = "linux_arm64",
    constraint_values = [
        "@platforms//cpu:aarch64",
        "@platforms//os:linux",
    ],
    visibility = ["//visibility:public"],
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

[
    config_setting(
        name = "linux_%s_cgo" % arch,
        constraint_values = [
            "@platforms//cpu:" + cpu,
            "@platforms//os:linux",
        ],
        flag_values = {"@io_bazel_rules_go//go/config:pure": "false"},
    )
    for arch, cpu in {
        "amd64": "x86_64",
        "arm64": "aarch64",
    }.items()
]

config_setting(
    name = "riscv64",
    constraint_values = [
        "@platforms//cpu:riscv64",
    ],
)

genrule(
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

# Static Go tests with cgo target a musl platform. The default test toolchain
# needs an executor with the same libc, but static tests run on any executor
# with the same CPU.
[
    toolchain(
        name = "static_test_%s" % cpu,
        exec_compatible_with = [
            "@platforms//cpu:" + cpu,
            "@platforms//os:linux",
        ],
        target_compatible_with = [
            "@llvm//constraints/libc:musl",
            "@platforms//cpu:" + cpu,
            "@platforms//os:linux",
        ],
        toolchain = "@bazel_tools//tools/test:empty_toolchain",
        toolchain_type = "@bazel_tools//tools/test:default_test_toolchain_type",
    )
    for cpu in ("aarch64", "x86_64")
]
