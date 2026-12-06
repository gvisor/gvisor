load("//tools:defs.bzl", "go_library")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "parse",
    srcs = ["parse.go"],
    importpath = "gvisor.dev/gvisor/pkg/tcpip/header/parse",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/tcpip",
        "//pkg/tcpip/header",
        "//pkg/tcpip/stack",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_parse_state_autogen.go": ":parse_state_autogen",
    },
)
