load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "vfsbackend",
    testonly = True,
    srcs = ["backend.go"],
    importpath = "gvisor.dev/gvisor/pkg/sentry/fsimpl/ext4/vfsbackend",
    stateify = False,
    visibility = [
        "//pkg/sentry/fsimpl/ext4:__pkg__",
        "//test/ext4:__pkg__",
    ],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/errors",
        "//pkg/errors/linuxerr",
        "//pkg/ext4",
        "//pkg/ext4/ext4test",
        "//pkg/fspath",
        "//pkg/hostarch",
        "//pkg/sentry/contexttest",
        "//pkg/sentry/fsimpl/ext4",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/memmap",
        "//pkg/sentry/pgalloc",
        "//pkg/sentry/vfs",
        "//pkg/sync",
        "//pkg/usermem",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
