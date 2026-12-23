load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "rseqtest",
    testonly = True,
    srcs = ["rseqtest_unsafe.go"],
    visibility = [
        "//pkg/sentry/platform/ptrace:__pkg__",
        "//pkg/sentry/platform/systrap:__pkg__",
    ],
    deps = ["@org_golang_x_sys//unix:go_default_library"],
)
