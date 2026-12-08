load("//tools:defs.bzl", "cc_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

cc_binary(
    name = "compressor",
    srcs = ["compressor.c"],
    visibility = ["//debian:__pkg__"],
    deps = ["@llvm_zstd//:zstd"],
)

starlark_sources()
