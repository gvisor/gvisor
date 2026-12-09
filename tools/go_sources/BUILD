load("//tools:defs.bzl", "bzl_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

bzl_library(
    name = "defs_bzl",
    srcs = ["defs.bzl"],
    visibility = ["//:sandbox"],
    deps = [
        "@bazel_lib//lib:write_source_files",
        "@bazel_skylib//lib:shell",
        "@io_bazel_rules_go//go:def",
    ],
)
