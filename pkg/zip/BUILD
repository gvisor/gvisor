load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "zip",
    srcs = ["zip.go"],
    importpath = "gvisor.dev/gvisor/pkg/zip",
    visibility = ["//:sandbox"],
)

starlark_sources()
