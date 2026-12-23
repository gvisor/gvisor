load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "ext4backend",
    testonly = True,
    srcs = ["backend.go"],
    importpath = "gvisor.dev/gvisor/pkg/ext4/ext4backend",
    stateify = False,
    visibility = [
        "//pkg/ext4:__pkg__",
        "//test/ext4:__pkg__",
    ],
    deps = [
        "//pkg/abi/ext4",
        "//pkg/errors",
        "//pkg/errors/linuxerr",
        "//pkg/ext4",
        "//pkg/ext4/ext4test",
        "//pkg/sync",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
