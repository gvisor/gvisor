load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "marshal",
    srcs = [
        "marshal.go",
        "util.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/marshal",
    visibility = [
        "//:sandbox",
    ],
    deps = ["//pkg/hostarch"],
)

starlark_sources()
