load("//tools:defs.bzl", "go_library", "go_test")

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
    # Bazel builds `data` for the platform of the test, which is musl for a
    # static test. `posix_error_test` does not link for musl, because a `cc_test`
    # links libc++ dynamically.
    static = False,
    deps = ["//pkg/test/testutil"],
)
