load("//tools:defs.bzl", "go_binary")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "workload",
    testonly = True,
    srcs = ["workload.go"],
    pure = True,
    static = True,
    visibility = ["//test/ext4:__pkg__"],
    deps = [
        "//pkg/ext4/ext4test",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
