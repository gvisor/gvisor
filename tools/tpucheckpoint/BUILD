load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "tpucheckpoint",
    srcs = ["tpucheckpoint.go"],
    visibility = ["//:sandbox"],
    deps = [
        "//tools/tpucheckpoint/tpucontrol",
    ],
)

starlark_sources()
