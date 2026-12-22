load("//tools:defs.bzl", "bzl_library", "go_binary", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "versionfile",
    srcs = ["main.go"],
    pure = True,
    visibility = ["//:sandbox"],
)

go_test(
    name = "versionfile_test",
    size = "small",
    srcs = [
        "main.go",
        "main_test.go",
    ],
    tags = ["hermetic"],
)

bzl_library(
    name = "defs_bzl",
    srcs = ["defs.bzl"],
)
