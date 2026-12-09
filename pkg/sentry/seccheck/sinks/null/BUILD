load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "null",
    srcs = ["null.go"],
    importpath = "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/null",
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/fd",
        "//pkg/sentry/seccheck",
    ],
)

starlark_sources()
