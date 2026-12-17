load("//tools:defs.bzl", "proto_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

licenses(["notice"])

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//:sandbox"],
)

proto_library(
    name = "points",
    srcs = [
        "common.proto",
        "container.proto",
        "sentry.proto",
        "syscall.proto",
    ],
)

starlark_sources()
