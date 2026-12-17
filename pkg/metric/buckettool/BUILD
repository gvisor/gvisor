load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "buckettool",
    srcs = ["buckettool.go"],
    deps = [
        "//pkg/log",
        "//pkg/metric",
        "//runsc/flag",
    ],
)

starlark_sources()
