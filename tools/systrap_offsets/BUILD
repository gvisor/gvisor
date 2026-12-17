load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_binary(
    name = "gen_stub",
    srcs = ["main.go"],
    pure = True,
    visibility = ["//pkg/sentry/platform/systrap/sysmsg:__pkg__"],
)

starlark_sources()
