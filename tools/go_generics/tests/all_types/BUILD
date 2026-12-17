load("//tools:starlark_sources.bzl", "starlark_sources")
load("//tools/go_generics/tests:defs.bzl", "go_generics_test")

package(default_applicable_licenses = ["//:license"])

go_generics_test(
    name = "all_types",
    inputs = ["input.go"],
    output = "output.go",
    types = {
        "T": "Q",
    },
)

# @unused
glaze_ignore = [
    "input.go",
    "output.go",
]

starlark_sources()
