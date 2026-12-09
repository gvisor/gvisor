load("//tools:defs.bzl", "go_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "gvisor_k8s_tool",
    srcs = ["main.go"],
    deps = [
        "//runsc/flag",
        "//tools/gvisor_k8s_tool/cmd/install",
        "@com_github_google_subcommands//:go_default_library",
    ],
)

starlark_sources()
