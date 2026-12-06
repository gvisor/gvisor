load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "ext4",
    srcs = [
        "device.go",
        "wire.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/ext4",
    marshal = True,
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/errors/linuxerr",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "ext4_test",
    size = "small",
    srcs = [
        "wire_test.go",
    ],
    embed = [":ext4"],
)
