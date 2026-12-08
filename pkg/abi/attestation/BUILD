load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "attestation",
    srcs = ["attestation.go"],
    hostlayout = True,
    importpath = "gvisor.dev/gvisor/pkg/abi/attestation",
    visibility = ["//visibility:public"],
)

starlark_sources()
