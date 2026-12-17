load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "tpu",
    srcs = ["tpu.go"],
    hostlayout = True,
    importpath = "gvisor.dev/gvisor/pkg/abi/tpu",
    visibility = ["//pkg/sentry:internal"],
)

starlark_sources()
