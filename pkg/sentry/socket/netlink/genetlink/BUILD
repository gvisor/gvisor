load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "genetlink",
    srcs = [
        "controller.go",
        "genetlink.go",
    ],
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/marshal/primitive",
        "//pkg/sentry/kernel",
        "//pkg/sentry/socket/netlink",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/sync",
        "//pkg/syserr",
    ],
)

go_test(
    name = "genetlink_test",
    size = "small",
    srcs = [
        "genetlink_test.go",
    ],
    embed = [":genetlink"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/marshal/primitive",
        "//pkg/sentry/socket/netlink",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/syserr",
    ],
)
