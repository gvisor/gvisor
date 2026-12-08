load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "stucktasks",
    srcs = ["stucktasks.go"],
    deps = ["//runsc/flag"],
)

starlark_sources()
