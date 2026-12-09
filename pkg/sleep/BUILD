load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "sleep",
    srcs = [
        "sleep_unsafe.go",
    ],
    visibility = ["//:sandbox"],
    deps = ["//pkg/sync"],
)

go_test(
    name = "sleep_test",
    size = "medium",
    srcs = [
        "goroutineleak_test.go",
        "sleep_test.go",
    ],
    embed = [":sleep"],
    deps = ["//pkg/atomicbitops"],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_sleep_unsafe_state_autogen.go": ":sleep_unsafe_state_autogen",
    },
)
