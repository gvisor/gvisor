load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "secbenchdef",
    srcs = [
        "secbenchdef.go",
        "special_unsafe.go",
    ],
    importpath = "gvisor.dev/gvisor/test/secbench/secbenchdef",
    visibility = [
        "//:sandbox",
    ],
    deps = [
        "//pkg/abi/linux",
        "//pkg/bpf",
        "//pkg/seccomp",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

starlark_sources()
