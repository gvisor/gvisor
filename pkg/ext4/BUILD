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
        "superblock.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/ext4",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/abi/ext4",
        "//pkg/errors/linuxerr",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "ext4_test",
    size = "small",
    srcs = [
        "superblock_test.go",
    ],
    embed = [":ext4"],
    deps = [
        "//pkg/abi/ext4",
    ],
)
