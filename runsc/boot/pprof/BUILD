load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "pprof",
    srcs = ["pprof.go"],
    importpath = "gvisor.dev/gvisor/runsc/boot/pprof",
    visibility = [
        "//runsc:__subpackages__",
    ],
)

starlark_sources()
