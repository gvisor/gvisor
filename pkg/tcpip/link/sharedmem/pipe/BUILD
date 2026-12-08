load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "pipe",
    srcs = [
        "pipe.go",
        "pipe_unsafe.go",
        "rx.go",
        "tx.go",
    ],
    visibility = [
        "//visibility:public",
    ],
    deps = [
        "//pkg/atomicbitops",
    ],
)

go_test(
    name = "pipe_test",
    srcs = [
        "pipe_test.go",
    ],
    embed = [":pipe"],
    deps = ["//pkg/sync"],
)

starlark_sources()
