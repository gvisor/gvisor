load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "hostinet_test",
    size = "small",
    srcs = [
        "connect_test.go",
        "stack_test.go",
    ],
    embed = [":hostinet"],
    tags = [
        "requires-net:ipv4",
        "requires-net:loopback",
    ],
    deps = [
        "//pkg/abi/linux",
        "//pkg/fdnotifier",
        "//pkg/fdnotifier/fdnotifiertest",
        "//pkg/sentry/inet",
        "//pkg/syserr",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_library(
    name = "hostinet",
    srcs = [
        "hostinet.go",
        "netlink.go",
        "save_restore.go",
        "socket.go",
        "socket_unsafe.go",
        "sockopt.go",
        "sockopt_impl.go",
        "stack.go",
        "stack_unsafe.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/sentry/socket/hostinet",
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/atomicbitops",
        "//pkg/binary",
        "//pkg/context",
        "//pkg/errors/linuxerr",
        "//pkg/fdnotifier",
        "//pkg/hostarch",
        "//pkg/log",
        "//pkg/marshal",
        "//pkg/marshal/primitive",
        "//pkg/safemem",
        "//pkg/sentry/arch",
        "//pkg/sentry/fsimpl/sockfs",
        "//pkg/sentry/hostfd",
        "//pkg/sentry/inet",
        "//pkg/sentry/kernel",
        "//pkg/sentry/ktime",
        "//pkg/sentry/socket",
        "//pkg/sentry/socket/control",
        "//pkg/sentry/socket/netlink/nlmsg",
        "//pkg/sentry/vfs",
        "//pkg/sync",
        "//pkg/syserr",
        "//pkg/tcpip",
        "//pkg/tcpip/stack",
        "//pkg/usermem",
        "//pkg/waiter",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
