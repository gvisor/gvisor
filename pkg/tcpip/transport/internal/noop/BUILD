load("//tools:defs.bzl", "go_library")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "noop",
    srcs = ["endpoint.go"],
    importpath = "gvisor.dev/gvisor/pkg/tcpip/transport/internal/noop",
    visibility = ["//pkg/tcpip/transport/raw:__pkg__"],
    deps = [
        "//pkg/tcpip",
        "//pkg/tcpip/stack",
        "//pkg/waiter",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_noop_state_autogen.go": ":noop_state_autogen",
    },
)
