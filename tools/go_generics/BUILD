load("//tools:defs.bzl", "bzl_library", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "go_generics",
    srcs = [
        "imports.go",
        "main.go",
        "remove.go",
    ],
    pure = True,
    visibility = ["//:sandbox"],
    deps = ["//tools/go_generics/globals"],
)

bzl_library(
    name = "defs_bzl",
    srcs = ["defs.bzl"],
    visibility = ["//visibility:private"],
)

starlark_sources()
