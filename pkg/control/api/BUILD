load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "api",
    srcs = ["fs.go"],
    importpath = "gvisor.dev/gvisor/pkg/control/api",
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/urpc",
    ],
)

starlark_sources()
