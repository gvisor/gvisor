load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "escape",
    testonly = 1,
    srcs = ["escape.go"],
    deps = [
        "//pkg/hostarch",
        "//pkg/marshal",
        "//tools/go_marshal/test",
    ],
)

starlark_sources()
