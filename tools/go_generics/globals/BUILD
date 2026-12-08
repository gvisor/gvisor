load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "globals",
    srcs = [
        "globals_visitor.go",
        "scope.go",
    ],
    importpath = "gvisor.dev/gvisor/tools/go_generics/globals",
    stateify = False,
    visibility = ["//tools/go_generics:__pkg__"],
)

starlark_sources()
