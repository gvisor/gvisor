load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "fsmetric",
    srcs = ["fsmetric.go"],
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/metric",
        "//pkg/metric:metric_go_proto",
    ],
)

starlark_sources()
