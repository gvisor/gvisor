load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "ports",
    srcs = [
        "flags.go",
        "ports.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/tcpip/ports",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/rand",
        "//pkg/sync",
        "//pkg/tcpip",
    ],
)

go_test(
    name = "ports_test",
    srcs = ["ports_test.go"],
    embed = [":ports"],
    deps = [
        "//pkg/rand",
        "//pkg/tcpip",
        "//pkg/tcpip/testutil",
        "@com_github_google_go_cmp//cmp:go_default_library",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_ports_state_autogen.go": ":ports_state_autogen",
    },
)
