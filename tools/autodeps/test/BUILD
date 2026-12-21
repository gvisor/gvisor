load("//pkg/sync/locking:locking.bzl", "declare_mutex")
load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

declare_mutex(
    name = "value_mutex",
    out = "value_mutex.go",
    package = "test",
    prefix = "value",
)

# deps has a select(). The macro adds the generated-code deps as aliases,
# including //pkg/hostarch, which deps already has.
go_library(
    name = "test",
    srcs = [
        "test.go",
        "value_mutex.go",
    ],
    importpath = "gvisor.dev/gvisor/tools/autodeps/test",
    marshal = True,
    visibility = ["//visibility:private"],
    # keep
    deps = ["//pkg/hostarch"] + select({
        "//conditions:default": [],
    }),
)
