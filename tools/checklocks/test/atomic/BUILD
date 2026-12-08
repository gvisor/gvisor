load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "atomic",
    srcs = ["atomic.go"],
    importpath = "gvisor.dev/gvisor/tools/checklocks/test/atomic",
    marshal = False,
    stateify = False,
    visibility = ["//tools/checklocks/test/crosspkg:__pkg__"],
    deps = ["//pkg/atomicbitops"],
)

starlark_sources()
