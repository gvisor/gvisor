load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "flag",
    srcs = ["flag.go"],
    importpath = "gvisor.dev/gvisor/runsc/flag",
    visibility = ["//:sandbox"],
)

starlark_sources()
