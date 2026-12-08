load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "oomscore",
    srcs = ["oomscore.go"],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/log",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "oomscore_test",
    size = "small",
    srcs = ["oomscore_test.go"],
    embed = [":oomscore"],
)

starlark_sources()
