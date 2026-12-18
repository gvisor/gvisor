load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "rdma",
    srcs = ["protocol.go"],
    importpath = "gvisor.dev/gvisor/pkg/sentry/socket/netlink/rdma",
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/ib",
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/log",
        "//pkg/marshal/primitive",
        "//pkg/rdma",
        "//pkg/sentry/kernel",
        "//pkg/sentry/socket/netlink",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/syserr",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "rdma_test",
    size = "small",
    srcs = ["protocol_test.go"],
    embed = [":rdma"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/abi/linux/errno",
        "//pkg/marshal/primitive",
        "//pkg/rdma",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/syserr",
    ],
)
