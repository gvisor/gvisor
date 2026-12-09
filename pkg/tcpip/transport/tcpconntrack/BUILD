load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "tcpconntrack",
    srcs = ["tcp_conntrack.go"],
    importpath = "gvisor.dev/gvisor/pkg/tcpip/transport/tcpconntrack",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/tcpip/header",
        "//pkg/tcpip/seqnum",
    ],
)

go_test(
    name = "tcpconntrack_test",
    size = "small",
    srcs = ["tcp_conntrack_test.go"],
    deps = [
        ":tcpconntrack",
        "//pkg/refs",
        "//pkg/tcpip/header",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_tcpconntrack_state_autogen.go": ":tcpconntrack_state_autogen",
    },
)
