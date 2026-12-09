load("//tools:defs.bzl", "proto_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//test/packetimpact:__subpackages__"],
    licenses = ["notice"],
)

proto_library(
    name = "posix_server",
    srcs = ["posix_server.proto"],
    has_services = 1,
)

starlark_sources()
