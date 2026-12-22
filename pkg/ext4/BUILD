load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "ext4",
    srcs = [
        "checksum.go",
        "device.go",
        "ext4.go",
        "extent_layout.go",
        "format.go",
        "inode_layout.go",
        "jbd2_layout.go",
        "superblock.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/ext4",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/abi/ext4",
        "//pkg/abi/linux",
        "//pkg/errors/linuxerr",
        "//pkg/log",
        "@org_golang_x_sys//unix:go_default_library",
        "@org_golang_x_time//rate:go_default_library",
    ],
)

go_test(
    name = "ext4_test",
    size = "small",
    srcs = [
        "device_test.go",
        "format_test.go",
        "superblock_test.go",
    ],
    embed = [":ext4"],
    deps = [
        "//pkg/abi/ext4",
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
        "//pkg/ext4/ext4test",
    ],
)
