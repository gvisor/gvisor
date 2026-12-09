load("//tools:defs.bzl", "go_library", "proto_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "memevent",
    srcs = ["memory_events.go"],
    visibility = ["//:sandbox"],
    deps = [
        ":memory_events_go_proto",
        "//pkg/eventchannel",
        "//pkg/log",
        "//pkg/metric",
        "//pkg/sentry/kernel",
        "//pkg/sentry/usage",
        "//pkg/sync",
    ],
)

proto_library(
    name = "memory_events",
    srcs = ["memory_events.proto"],
    visibility = ["//visibility:public"],
)

starlark_sources()
