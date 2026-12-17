load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "checkpointfiles",
    srcs = ["checkpointfiles.go"],
    importpath = "gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles",
    visibility = ["//:sandbox"],
)

starlark_sources()
