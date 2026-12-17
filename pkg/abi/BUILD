load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "abi",
    srcs = [
        "abi.go",
        "abi_linux.go",
        "flag.go",
    ],
    hostlayout = True,
    importpath = "gvisor.dev/gvisor/pkg/abi",
    visibility = ["//:sandbox"],
)

starlark_sources()
