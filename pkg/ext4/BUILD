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
        "ext4.go",
        "extent_layout.go",
        "extent_read.go",
        "extent_truncate.go",
        "extent_write.go",
        "format.go",
        "fs.go",
        "hash.go",
        "htree.go",
        "htree_write.go",
        "inode_layout.go",
        "jbd2_commit.go",
        "jbd2_layout.go",
        "jbd2_replay.go",
        "namespace.go",
        "orphan.go",
        "superblock.go",
        "tx.go",
        "xattr.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/ext4",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/abi/ext4",
        "//pkg/abi/linux",
        "//pkg/errors/linuxerr",
        "//pkg/log",
        "//pkg/sync",
        "@org_golang_x_sys//unix:go_default_library",
        "@org_golang_x_time//rate:go_default_library",
    ],
)

go_test(
    name = "ext4_test",
    size = "small",
    srcs = [
        "bench_test.go",
        "device_test.go",
        "ext4_test.go",
        "format_test.go",
        "jbd2_test.go",
        "read_test.go",
        "superblock_test.go",
    ],
    embed = [":ext4"],
    deps = [
        "//pkg/abi/ext4",
        "//pkg/abi/linux",
        "//pkg/errors/linuxerr",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "compatibility_test",
    size = "medium",
    srcs = [
        "compatibility_test.go",
    ],
    data = [
        "//pkg/ext4/ext4test:testdata",
    ],
    deps = [
        ":ext4",
        "//pkg/abi/ext4",
        "//pkg/errors",
        "//pkg/errors/linuxerr",
        "//pkg/ext4/ext4test",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
