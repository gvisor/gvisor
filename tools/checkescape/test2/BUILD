load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "test2",
    srcs = ["test2.go"],
    deps = ["//tools/checkescape/test1"],
)

starlark_sources()
