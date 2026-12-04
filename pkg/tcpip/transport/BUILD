load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "transport",
    srcs = [
        "datagram.go",
        "transport.go",
    ],
    visibility = ["//visibility:public"],
    deps = ["//pkg/tcpip"],
)

go_test(
    name = "datagram_test",
    size = "small",
    srcs = ["datagram_test.go"],
    deps = [
        ":transport",
        "//pkg/tcpip",
        "//pkg/tcpip/checker",
        "//pkg/tcpip/header",
        "//pkg/tcpip/link/channel",
        "//pkg/tcpip/link/loopback",
        "//pkg/tcpip/network/ipv4",
        "//pkg/tcpip/network/ipv6",
        "//pkg/tcpip/stack",
        "//pkg/tcpip/testutil",
        "//pkg/tcpip/transport/icmp",
        "//pkg/tcpip/transport/raw",
        "//pkg/tcpip/transport/udp",
        "//pkg/waiter",
        "@com_github_google_go_cmp//cmp:go_default_library",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_transport_state_autogen.go": ":transport_state_autogen",
    },
)
