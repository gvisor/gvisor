load("//tools:defs.bzl", "bzl_library", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_binary(
    name = "go_marshal",
    srcs = ["main.go"],
    pure = True,
    visibility = ["//:sandbox"],
    deps = [
        "//tools/go_marshal/gomarshal",
    ],
)

config_setting(
    name = "marshal_config_verbose",
    values = {"define": "gomarshal=verbose"},
    visibility = ["//:sandbox"],
)

bzl_library(
    name = "defs_bzl",
    srcs = ["defs.bzl"],
    visibility = ["//visibility:private"],
)

starlark_sources()
