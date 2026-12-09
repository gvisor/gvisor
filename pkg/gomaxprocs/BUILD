load("//pkg/sync/locking:locking.bzl", "declare_mutex")
load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

declare_mutex(
    name = "gomaxprocs_mutex",
    out = "gomaxprocs_mutex.go",
    package = "gomaxprocs",
    prefix = "gomaxprocs",
)

go_library(
    name = "gomaxprocs",
    srcs = [
        "gomaxprocs.go",
        "gomaxprocs_mutex.go",
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/log",
        "//pkg/sync",
        "//pkg/sync/locking",
    ],
)

go_test(
    name = "gomaxprocs_test",
    size = "small",
    srcs = ["gomaxprocs_test.go"],
    embed = [":gomaxprocs"],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_gomaxprocs_mutex.go": ":gomaxprocs_mutex",
        "zz_generated_gomaxprocs_state_autogen.go": ":gomaxprocs_state_autogen",
    },
)
