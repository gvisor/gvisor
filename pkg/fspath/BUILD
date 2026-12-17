load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//visibility:public"],
)

licenses(["notice"])

go_library(
    name = "fspath",
    srcs = [
        "builder.go",
        "fspath.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/fspath",
    deps = [
        "//pkg/gohacks",
    ],
)

go_test(
    name = "fspath_test",
    size = "small",
    srcs = [
        "builder_test.go",
        "fspath_test.go",
    ],
    embed = [":fspath"],
)

starlark_sources()
