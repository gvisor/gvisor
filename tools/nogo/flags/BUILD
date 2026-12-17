load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "flags",
    srcs = ["flags.go"],
    importpath = "gvisor.dev/gvisor/tools/nogo/flags",
    visibility = ["//tools:__subpackages__"],
    deps = ["//runsc/flag"],
)

starlark_sources()
