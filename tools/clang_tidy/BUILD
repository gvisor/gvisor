load("//tools:defs.bzl", "bzl_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

bzl_library(
    name = "clang_tidy_bzl",
    srcs = ["clang_tidy.bzl"],
    visibility = ["//visibility:private"],
    deps = ["@rules_cc//cc/common"],
)
