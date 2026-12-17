load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "prependable",
    srcs = ["prependable.go"],
    importpath = "gvisor.dev/gvisor/pkg/tcpip/prependable",
    visibility = ["//visibility:public"],
)

starlark_sources()
