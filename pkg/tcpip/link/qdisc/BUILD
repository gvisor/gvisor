load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "qdisc",
    srcs = ["packet_buffer_circular_list.go"],
    importpath = "gvisor.dev/gvisor/pkg/tcpip/link/qdisc",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/tcpip/stack",
    ],
)

starlark_sources()
