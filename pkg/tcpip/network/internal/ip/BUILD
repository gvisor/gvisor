load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "ip",
    srcs = [
        "duplicate_address_detection.go",
        "errors.go",
        "generic_multicast_protocol.go",
        "reject_with_reset.go",
        "stats.go",
    ],
    visibility = [
        "//pkg/tcpip/network/arp:__pkg__",
        "//pkg/tcpip/network/ipv4:__pkg__",
        "//pkg/tcpip/network/ipv6:__pkg__",
    ],
    deps = [
        "//pkg/buffer",
        "//pkg/sync",
        "//pkg/tcpip",
        "//pkg/tcpip/header",
        "//pkg/tcpip/stack",
    ],
)

go_test(
    name = "ip_x_test",
    size = "small",
    srcs = [
        "duplicate_address_detection_test.go",
        "generic_multicast_protocol_test.go",
    ],
    deps = [
        ":ip",
        "//pkg/sync",
        "//pkg/tcpip",
        "//pkg/tcpip/faketime",
        "//pkg/tcpip/header",
        "//pkg/tcpip/stack",
        "@com_github_google_go_cmp//cmp:go_default_library",
        "@com_github_google_go_cmp//cmp/cmpopts:go_default_library",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_ip_state_autogen.go": ":ip_state_autogen",
    },
)
