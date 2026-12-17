load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "cxproxy",
    srcs = [
        "cxproxy.go",
        "geometry.go",
    ],
    visibility = [
        "//pkg/sentry:internal",
        "//runsc:__subpackages__",
    ],
    deps = [
        "//pkg/abi/ib",
        "//pkg/cleanup",
        "//pkg/errors/linuxerr",
        "//pkg/hostarch",
        "//pkg/sentry/devices/rdmaproxy",
        "//pkg/sentry/kernel",
    ],
)

starlark_sources()
