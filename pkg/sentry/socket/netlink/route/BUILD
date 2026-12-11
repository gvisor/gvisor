load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "route",
    srcs = [
        "link_stats.go",
        "protocol.go",
    ],
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/errors/linuxerr",
        "//pkg/marshal/primitive",
        "//pkg/sentry/inet",
        "//pkg/sentry/kernel",
        "//pkg/sentry/socket/netlink",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/syserr",
        "//pkg/tcpip/header",
    ],
)

go_test(
    name = "route_test",
    size = "small",
    srcs = [
        "link_stats_test.go",
        "protocol_test.go",
    ],
    embed = [":route"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/buffer",
        "//pkg/marshal/primitive",
        "//pkg/sentry/inet",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/sentry/socket/netstack",
        "//pkg/syserr",
        "//pkg/tcpip/header",
        "//pkg/tcpip/link/loopback",
        "//pkg/tcpip/stack",
    ],
)
