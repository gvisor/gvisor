load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "version",
    srcs = ["version.go"],
    importpath = "gvisor.dev/gvisor/runsc/version",
    visibility = ["//:sandbox"],
)

starlark_sources()
