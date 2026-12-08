load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "k8sctx",
    srcs = [
        "k8sctx.go",
    ],
    nogo = False,
    visibility = [
        "//visibility:public",
    ],
    deps = [
        "//test/kubernetes/testcluster",
    ],
)

starlark_sources()
