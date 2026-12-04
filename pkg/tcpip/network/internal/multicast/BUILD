load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "multicast",
    srcs = [
        "route_table.go",
    ],
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/tcpip",
        "//pkg/tcpip/stack",
    ],
)

go_test(
    name = "multicast_test",
    size = "small",
    srcs = ["route_table_test.go"],
    embed = [":multicast"],
    deps = [
        "//pkg/buffer",
        "//pkg/refs",
        "//pkg/tcpip",
        "//pkg/tcpip/faketime",
        "//pkg/tcpip/stack",
        "//pkg/tcpip/testutil",
        "@com_github_google_go_cmp//cmp:go_default_library",
        "@com_github_google_go_cmp//cmp/cmpopts:go_default_library",
    ],
)

go_test(
    name = "multicast_x_test",
    size = "small",
    srcs = ["example_test.go"],
    deps = [
        ":multicast",
        "//pkg/buffer",
        "//pkg/refs",
        "//pkg/tcpip",
        "//pkg/tcpip/faketime",
        "//pkg/tcpip/stack",
        "//pkg/tcpip/testutil",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_multicast_state_autogen.go": ":multicast_state_autogen",
    },
)
