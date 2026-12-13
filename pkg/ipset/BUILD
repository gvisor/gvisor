load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "ipset",
    srcs = [
        "bitmap.go",
        "dump.go",
        "element.go",
        "hash.go",
        "ipset.go",
        "kadt.go",
        "listset.go",
        "registry.go",
        "set.go",
        "types.go",
    ],
    visibility = [
        "//pkg/sentry/socket/netlink/netfilter:__pkg__",
        "//pkg/tcpip:__pkg__",
        "//pkg/tcpip/stack:__pkg__",
    ],
    deps = ["//pkg/tcpip"],
)

go_test(
    name = "ipset_test",
    size = "small",
    srcs = [
        "ipset_test.go",
        "listset_limits_test.go",
        "registry_state_test.go",
    ],
    embed = [":ipset"],
    deps = ["//pkg/state", "//pkg/tcpip/faketime"],
)
