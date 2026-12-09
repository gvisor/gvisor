load("//tools:defs.bzl", "go_library")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "tcp",
    srcs = ["tcp.go"],
    importpath = "gvisor.dev/gvisor/pkg/tcpip/internal/tcp",
    visibility = ["//pkg/tcpip:__subpackages__"],
    deps = [
        "//pkg/tcpip",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_tcp_state_autogen.go": ":tcp_state_autogen",
    },
)
