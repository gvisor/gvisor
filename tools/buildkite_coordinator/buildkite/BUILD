load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "buildkite",
    srcs = [
        "client.go",
        "stacks.go",
    ],
    importpath = "gvisor.dev/gvisor/tools/buildkite_coordinator/buildkite",
    visibility = ["//tools/buildkite_coordinator:__subpackages__"],
)

starlark_sources()
