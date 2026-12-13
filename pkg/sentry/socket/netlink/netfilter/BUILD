load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "netfilter",
    srcs = [
        "ctnetlink.go",
        "ipset.go",
        "protocol.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/sentry/socket/netlink/netfilter",
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/atomicbitops",
        "//pkg/bits",
        "//pkg/context",
        "//pkg/log",
        "//pkg/marshal/primitive",
        "//pkg/sentry/inet",
        "//pkg/sentry/kernel",
        "//pkg/sentry/socket/netlink",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/sentry/socket/netstack",
        "//pkg/syserr",
        "//pkg/tcpip",
        "//pkg/tcpip/header",
        "//pkg/tcpip/ipset",
        "//pkg/tcpip/nftables",
        "//pkg/tcpip/stack",
    ],
)

go_test(
    name = "ctnetlink_test",
    size = "small",
    srcs = [
        "ctnetlink_request_test.go",
        "ctnetlink_test.go",
    ],
    embed = [":netfilter"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/marshal/primitive",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/syserr",
        "//pkg/tcpip/header",
        "//pkg/tcpip/stack",
    ],
)
