load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "wire",
    srcs = [
        "load.go",
        "wire.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/state/wire",
    marshal = False,
    stateify = False,
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/gohacks",
    ],
)

go_test(
    name = "wire_test",
    srcs = ["wire_test.go"],
    embed = [":wire"],
)

starlark_sources()
