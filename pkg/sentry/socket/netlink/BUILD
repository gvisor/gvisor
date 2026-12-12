load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "netlink",
    srcs = [
        "dump.go",
        "provider.go",
        "socket.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/sentry/socket/netlink",
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/abi/linux/errno",
        "//pkg/atomicbitops",
        "//pkg/context",
        "//pkg/errors/linuxerr",
        "//pkg/hostarch",
        "//pkg/marshal",
        "//pkg/marshal/primitive",
        "//pkg/sentry/arch",
        "//pkg/sentry/fsimpl/sockfs",
        "//pkg/sentry/inet",
        "//pkg/sentry/kernel",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/ktime",
        "//pkg/sentry/socket",
        "//pkg/sentry/socket/control",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/sentry/socket/netlink/port",
        "//pkg/sentry/socket/unix",
        "//pkg/sentry/socket/unix/transport",
        "//pkg/sentry/vfs",
        "//pkg/sync",
        "//pkg/syserr",
        "//pkg/usermem",
        "//pkg/waiter",
    ],
)

go_test(
    name = "netlink_test",
    size = "small",
    srcs = [
        "dump_lifecycle_test.go",
        "dump_test.go",
    ],
    embed = [":netlink"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/marshal/primitive",
        "//pkg/sentry/inet",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/sentry/socket/unix/transport",
        "//pkg/sentry/vfs",
        "//pkg/state",
        "//pkg/syserr",
        "//pkg/usermem",
    ],
)

go_test(
    name = "link_dump_test",
    size = "small",
    srcs = ["link_dump_test.go"],
    embed = [":netlink"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/buffer",
        "//pkg/context",
        "//pkg/marshal/primitive",
        "//pkg/sentry/inet",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/sentry/socket/netlink/route",
        "//pkg/sentry/socket/netstack",
        "//pkg/sentry/vfs",
        "//pkg/syserr",
        "//pkg/tcpip/link/channel",
        "//pkg/tcpip/stack",
        "//pkg/usermem",
        "//pkg/waiter",
    ],
)
