load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "hostlayoutgen",
    srcs = [
        "hostlayoutgen.go",
        "hostlayoutgen_template.go",
    ],
    visibility = ["//visibility:public"],
)

starlark_sources()
