load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "interrupt",
    srcs = [
        "interrupt.go",
    ],
    visibility = ["//pkg/sentry:internal"],
    deps = ["//pkg/atomicbitops"],
)

go_test(
    name = "interrupt_test",
    size = "small",
    srcs = ["interrupt_test.go"],
    embed = [":interrupt"],
    deps = ["//pkg/atomicbitops"],
)

starlark_sources()
