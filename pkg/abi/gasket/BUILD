load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "gasket",
    srcs = [
        "gasket.go",
    ],
    hostlayout = True,
    marshal = True,
    visibility = ["//pkg/sentry:internal"],
    deps = ["//pkg/abi/linux"],
)

starlark_sources()
