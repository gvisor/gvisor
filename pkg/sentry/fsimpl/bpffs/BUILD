load("//tools:defs.bzl", "go_library", "go_test")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "bpffs",
    srcs = ["bpffs.go"],
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/atomicbitops",
        "//pkg/context",
        "//pkg/ebpf",
        "//pkg/errors/linuxerr",
        "//pkg/fspath",
        "//pkg/sentry/fsimpl/kernfs",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/vfs",
    ],
)

go_test(
    name = "bpffs_test",
    size = "small",
    srcs = ["bpffs_test.go"],
    deps = [
        ":bpffs",
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/ebpf",
        "//pkg/errors/linuxerr",
        "//pkg/fspath",
        "//pkg/refs",
        "//pkg/sentry/contexttest",
        "//pkg/sentry/fsimpl/ebpffd",
        "//pkg/sentry/fsimpl/nsfs",
        "//pkg/sentry/fsimpl/tmpfs",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/pgalloc",
        "//pkg/sentry/vfs",
        "//pkg/state",
    ],
)
