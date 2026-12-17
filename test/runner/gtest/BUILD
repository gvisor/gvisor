load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "gtest",
    srcs = ["gtest.go"],
    importpath = "gvisor.dev/gvisor/test/runner/gtest",
    visibility = ["//:sandbox"],
)

go_test(
    name = "gtest_test",
    size = "small",
    srcs = ["gtest_test.go"],
    data = ["//test/util:posix_error_test"],
    embed = [":gtest"],
    deps = ["//pkg/test/testutil"],
)

starlark_sources()
