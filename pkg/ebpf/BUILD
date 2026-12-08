load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "ebpf",
    srcs = [
        "ebpf.go",
        "types.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/ebpf",
    imports = ["gvisor.dev/gvisor/pkg/abi/linux"],
    visibility = ["//visibility:public"],
    deps = ["//pkg/abi/linux"],
)

starlark_sources()
