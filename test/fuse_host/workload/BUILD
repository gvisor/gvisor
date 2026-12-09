load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "workload",
    srcs = ["workload.go"],
    visibility = ["//test/fuse_host:__pkg__"],
    deps = [
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

starlark_sources()
