load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "errors",
    srcs = ["errors.go"],
    importpath = "gvisor.dev/gvisor/pkg/errors",
    visibility = ["//:sandbox"],
    deps = ["//pkg/abi/linux/errno"],
)

starlark_sources()
