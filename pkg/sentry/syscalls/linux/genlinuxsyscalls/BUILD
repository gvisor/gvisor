load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "genlinuxsyscalls",
    srcs = ["genlinuxsyscalls.go"],
    visibility = ["//pkg/sentry/syscalls/linux:__pkg__"],
)

starlark_sources()
