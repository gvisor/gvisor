load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "statefile",
    srcs = [
        "statefile.go",
    ],
    visibility = ["//:sandbox"],
    deps = ["//pkg/compressio"],
)

go_test(
    name = "statefile_test",
    size = "small",
    srcs = [
        "statefile_integrity_test.go",
        "statefile_test.go",
    ],
    embed = [":statefile"],
    deps = ["//pkg/compressio"],
)

starlark_sources()
