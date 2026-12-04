load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "checksum_test",
    srcs = ["checksum_test.go"],
    embed = [":checksum"],
)

go_library(
    name = "checksum",
    srcs = [
        "checksum.go",
        "checksum_unsafe.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/tcpip/checksum",
    visibility = ["//visibility:public"],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_checksum_state_autogen.go": ":checksum_state_autogen",
        "zz_generated_checksum_unsafe_state_autogen.go": ":checksum_unsafe_state_autogen",
    },
)
