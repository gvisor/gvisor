load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "doc_processor",
    srcs = ["main.go"],
    deps = ["//examples/sandboxexec/go/docprocessor"],
)

starlark_sources()
