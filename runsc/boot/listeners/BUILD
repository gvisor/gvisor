load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "listeners",
    srcs = ["listeners.go"],
    visibility = [
        "//runsc:__subpackages__",
    ],
)

go_test(
    name = "listeners_test",
    size = "small",
    srcs = ["listeners_test.go"],
    embed = [":listeners"],
)
