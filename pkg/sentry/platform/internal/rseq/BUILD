load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "rseq",
    srcs = ["rseq_unsafe.go"],
    visibility = ["//pkg/sentry/platform:__subpackages__"],
    deps = ["@org_golang_x_sys//unix:go_default_library"],
)
