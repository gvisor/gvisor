load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "vllm",
    testonly = True,
    srcs = [
        "vllm.go",
    ],
    stateify = False,
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/test/dockerutil",
        "//pkg/test/llmutil",
        "//pkg/test/testutil",
    ],
)

starlark_sources()
