load("//pkg/sync/locking:locking.bzl", "declare_mutex")
load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

declare_mutex(
    name = "value_mutex",
    out = "value_mutex.go",
    package = "listdeps",
    prefix = "value",
)

# deps names generated-code deps with a repository prefix. The macro must not
# add them again.
go_library(
    name = "listdeps",
    srcs = [
        "listdeps.go",
        "value_mutex.go",
    ],
    marshal = True,
    visibility = ["//visibility:private"],
    deps = [
        "@//pkg/marshal",
        "@//pkg/sync",
    ],
)
