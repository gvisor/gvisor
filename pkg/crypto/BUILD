load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "crypto",
    srcs = [
        "crypto.go",
        "crypto_stdlib.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/crypto",
    visibility = ["//:sandbox"],
)

starlark_sources()
