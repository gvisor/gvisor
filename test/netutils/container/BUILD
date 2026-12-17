load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "container",
    testonly = True,
    srcs = ["container.go"],
    visibility = [
        "//test/iptables:__subpackages__",
        "//test/nftables:__subpackages__",
    ],
    deps = [
        "//pkg/log",
        "//pkg/test/dockerutil",
        "//test/netutils",
    ],
)

starlark_sources()
