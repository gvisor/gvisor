load("@io_bazel_rules_go//go:def.bzl", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "headers_test",
    size = "small",
    srcs = ["headers_test.go"],
    args = ["-manifest=$(rlocationpath @license_header_sources//:manifest)"],
    data = [
        "@license_header_sources//:files",
        "@license_header_sources//:manifest",
    ],
    tags = ["manual"],
    deps = [
        "@com_github_google_go_cmp//cmp:go_default_library",
        "@io_bazel_rules_go//go/runfiles",
    ],
)
