load("//tools:defs.bzl", "go_library")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "context",
    srcs = [
        "context.go",
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/log",
        "//pkg/waiter",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_context_state_autogen.go": ":context_state_autogen",
    },
)
