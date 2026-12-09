load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "runner",
    testonly = 1,
    srcs = ["main.go"],
    pure = True,
    visibility = ["//test/nftables:__subpackages__"],
    deps = [
        "//test/nftables",
    ],
)

starlark_sources()
