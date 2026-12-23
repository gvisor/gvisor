load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "rseqtest",
    testonly = True,
    srcs = ["rseqtest_unsafe.go"],
    visibility = ["//pkg/sentry/platform:__subpackages__"],
    deps = [
        "//pkg/sentry/platform/internal/rseq",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
