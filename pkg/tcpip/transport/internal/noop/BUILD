load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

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

starlark_sources()
