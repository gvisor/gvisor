load("//tools:defs.bzl", "go_binary", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "docgen",
    srcs = ["main.go"],
    pure = True,
    visibility = ["//website:__subpackages__"],
)

go_test(
    name = "docgen_test",
    size = "small",
    srcs = [
        "main.go",
        "main_test.go",
    ],
)
