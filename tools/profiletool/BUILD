load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "profiletool",
    srcs = ["profiletool.go"],
    visibility = [
        "//:sandbox",
    ],
    deps = [
        "//pkg/log",
        "//runsc/flag",
        "@com_github_google_pprof//profile:go_default_library",
    ],
)

starlark_sources()
