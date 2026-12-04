load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "ext4",
    srcs = [
        "alloc.go",
        "bufcache.go",
        "checksum.go",
        "device.go",
        "dir.go",
        "extent.go",
        "format.go",
        "fs.go",
        "hash.go",
        "htree.go",
        "jbd2.go",
        "layout.go",
        "orphan.go",
        "tx.go",
        "xattr.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/ext4",
    marshal = True,
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/errors/linuxerr",
        "//pkg/sync",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "ext4_test",
    size = "small",
    srcs = [
        "bench_test.go",
        "ext4_test.go",
        "format_test.go",
        "jbd2_test.go",
    ],
    embed = [":ext4"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/errors/linuxerr",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
