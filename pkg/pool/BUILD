load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//visibility:public"],
    licenses = ["notice"],
)

go_library(
    name = "pool",
    srcs = [
        "pool.go",
    ],
    deps = [
        "//pkg/sync",
    ],
)

go_test(
    name = "pool_test",
    size = "small",
    srcs = [
        "pool_test.go",
    ],
    embed = [":pool"],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_pool_state_autogen.go": ":pool_state_autogen",
    },
)
