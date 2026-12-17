load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "alias",
    srcs = ["aliases.go"],
    importpath = "gvisor.dev/gvisor/runsc/cmd/alias",
    visibility = ["//runsc:__subpackages__"],
    deps = [
        "//runsc/cmd/alias/bwrap",
        "//runsc/cmd/util",
    ],
)

starlark_sources()
