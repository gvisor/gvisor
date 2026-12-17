load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "testutil",
    testonly = 1,
    srcs = [
        "testutil.go",
        "testutil_amd64.go",
        "testutil_amd64.s",
        "testutil_arm64.go",
        "testutil_arm64.s",
    ],
    visibility = ["//pkg/sentry/platform/kvm:__pkg__"],
    deps = ["//pkg/sentry/arch"],
)

starlark_sources()
