load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "contexttest",
    testonly = 1,
    srcs = ["contexttest.go"],
    importpath = "gvisor.dev/gvisor/pkg/sentry/kernel/contexttest",
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/context",
        "//pkg/sentry/contexttest",
        "//pkg/sentry/kernel",
        "//pkg/sentry/pgalloc",
        "//pkg/sentry/platform",
    ],
)

starlark_sources()
