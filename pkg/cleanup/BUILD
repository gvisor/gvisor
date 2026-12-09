load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "cleanup",
    srcs = ["cleanup.go"],
    visibility = ["//:sandbox"],
    deps = [
    ],
)

go_test(
    name = "cleanup_test",
    srcs = ["cleanup_test.go"],
    embed = [":cleanup"],
)

starlark_sources()
