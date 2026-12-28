load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "fdnotifiertest",
    testonly = 1,
    srcs = ["fdnotifiertest.go"],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/fdnotifier",
        "//pkg/waiter",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
