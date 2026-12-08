load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//visibility:public"],
    licenses = ["notice"],
)

go_library(
    name = "pool",
    srcs = [
        "pool.go",
    ],
    deps = [
        "//pkg/sync",
    ],
)

go_test(
    name = "pool_test",
    size = "small",
    srcs = [
        "pool_test.go",
    ],
    embed = [":pool"],
)

starlark_sources()
