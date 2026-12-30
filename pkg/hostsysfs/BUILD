load("//tools:defs.bzl", "go_library", "go_test")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "hostsysfs",
    srcs = [
        "collect.go",
        "snapshot.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/hostsysfs",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/log",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "hostsysfs_test",
    srcs = [
        "collect_test.go",
        "snapshot_test.go",
    ],
    embed = [":hostsysfs"],
)
