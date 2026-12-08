load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "sentry",
    srcs = [
        "sentry.go",
        "syscall.go",
    ],
    hostlayout = True,
    importpath = "gvisor.dev/gvisor/pkg/abi/sentry",
    visibility = ["//:sandbox"],
)

starlark_sources()
