load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "erofs",
    testonly = 1,
    srcs = ["erofs.go"],
    importpath = "gvisor.dev/gvisor/test/runner/erofs",
    visibility = ["//test/runner:__pkg__"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/erofs",
        "//pkg/hostarch",
        "//pkg/log",
        "//pkg/test/testutil",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
