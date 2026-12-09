load("//tools:defs.bzl", "go_binary", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "update",
    srcs = [
        "metadata.go",
        "update.go",
    ],
    deps = [
        "//pkg/sentry/devices/nvproxy",
        "//pkg/sentry/devices/nvproxy/nvconf",
        "//tools/licensecheck",
        "@com_github_google_go_github_v84//github:go_default_library",
    ],
)

go_test(
    name = "update_test",
    size = "small",
    srcs = [
        "metadata.go",
        "update.go",
        "update_test.go",
    ],
    deps = [
        "//pkg/sentry/devices/nvproxy",
        "//pkg/sentry/devices/nvproxy/nvconf",
        "//tools/licensecheck",
        "@com_github_google_go_github_v84//github:go_default_library",
    ],
)

go_test(
    name = "metadata_test",
    size = "small",
    srcs = [
        "metadata.go",
        "metadata_test.go",
    ],
    deps = ["//tools/licensecheck"],
)
