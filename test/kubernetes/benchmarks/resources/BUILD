load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//test/kubernetes:__subpackages__"],
    licenses = ["notice"],
)

filegroup(
    name = "files",
    srcs = glob(["*"]),
    visibility = [
        "//test/kubernetes/benchmarks:__subpackages__",
    ],
)

starlark_sources()
