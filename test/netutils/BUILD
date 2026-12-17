load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "netutils",
    testonly = 1,
    srcs = ["utils.go"],
    importpath = "gvisor.dev/gvisor/test/netutils",
    visibility = [
        "//test/iptables:__subpackages__",
        "//test/netutils:__subpackages__",
        "//test/nftables:__subpackages__",
    ],
    deps = ["//pkg/test/testutil"],
)

starlark_sources()
