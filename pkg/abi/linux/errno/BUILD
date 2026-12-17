load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "errno",
    srcs = ["errno.go"],
    hostlayout = True,
    importpath = "gvisor.dev/gvisor/pkg/abi/linux/errno",
    visibility = ["//visibility:public"],
)

starlark_sources()
