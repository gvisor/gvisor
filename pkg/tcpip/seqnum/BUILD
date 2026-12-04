load("//tools:defs.bzl", "go_library")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "seqnum",
    srcs = ["seqnum.go"],
    importpath = "gvisor.dev/gvisor/pkg/tcpip/seqnum",
    visibility = ["//visibility:public"],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_seqnum_state_autogen.go": ":seqnum_state_autogen",
    },
)
