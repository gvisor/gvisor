load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_generics:defs.bzl", "go_template_instance")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_template_instance(
    name = "reassembler_list",
    out = "reassembler_list.go",
    package = "fragmentation",
    prefix = "reassembler",
    template = "//pkg/ilist:generic_list",
    types = {
        "Element": "*reassembler",
        "Linker": "*reassembler",
    },
)

go_library(
    name = "fragmentation",
    srcs = [
        "fragmentation.go",
        "reassembler.go",
        "reassembler_list.go",
    ],
    visibility = [
        "//pkg/tcpip/network/ipv4:__pkg__",
        "//pkg/tcpip/network/ipv6:__pkg__",
    ],
    deps = [
        "//pkg/buffer",
        "//pkg/log",
        "//pkg/sync",
        "//pkg/tcpip",
        "//pkg/tcpip/header",
        "//pkg/tcpip/stack",
    ],
)

go_test(
    name = "fragmentation_test",
    size = "small",
    srcs = [
        "fragmentation_test.go",
        "main_test.go",
        "reassembler_test.go",
    ],
    embed = [":fragmentation"],
    deps = [
        "//pkg/buffer",
        "//pkg/refs",
        "//pkg/tcpip/faketime",
        "//pkg/tcpip/network/internal/testutil",
        "//pkg/tcpip/stack",
        "@com_github_google_go_cmp//cmp:go_default_library",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_fragmentation_state_autogen.go": ":fragmentation_state_autogen",
        "zz_generated_reassembler_list.go": ":reassembler_list",
    },
)
