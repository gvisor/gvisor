load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "maintainers_gen",
    srcs = ["maintainers_gen.go"],
    visibility = ["//governance:__pkg__"],
    deps = ["@in_gopkg_yaml_v3//:go_default_library"],
)

starlark_sources()
