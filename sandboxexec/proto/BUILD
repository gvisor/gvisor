load("//tools:defs.bzl", "proto_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

proto_library(
    name = "sandbox_options",
    srcs = ["sandbox_options.proto"],
    visibility = ["//:sandbox"],
)

starlark_sources()
