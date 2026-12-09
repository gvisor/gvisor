load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "criutil",
    testonly = 1,
    srcs = ["criutil.go"],
    importpath = "gvisor.dev/gvisor/pkg/test/criutil",
    nogo = False,
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/test/dockerutil",
        "//pkg/test/testutil",
    ],
)

starlark_sources()
