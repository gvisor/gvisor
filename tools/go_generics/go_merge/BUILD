load("//tools:defs.bzl", "go_binary", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "go_merge",
    srcs = ["main.go"],
    pure = True,
    visibility = ["//:sandbox"],
    deps = [
        "//tools/constraintutil",
    ],
)

go_test(
    name = "go_merge_test",
    size = "small",
    srcs = [
        "main.go",
        "main_test.go",
    ],
    deps = ["//tools/constraintutil"],
)

# @unused
glaze_ignore = [
    "main.go",
    "main_test.go",
]

starlark_sources()
