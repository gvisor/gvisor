load("//tools:defs.bzl", "go_binary")

package(default_applicable_licenses = ["//:license"])

filegroup(
    name = "go_export_sources",
    srcs = glob(
        ["*.go"],
        exclude = ["*_test.go"],
    ),
    visibility = ["//:__pkg__"],
)

go_binary(
    name = "checkescape",
    srcs = ["main.go"],
    deps = [
        "//tools/checkescape",
        "@org_golang_x_tools//go/analysis:go_default_library",
        "@org_golang_x_tools//go/analysis/singlechecker:go_default_library",
    ],
)
