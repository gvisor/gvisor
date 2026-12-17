load("//tools:defs.bzl", "go_library")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "profile",
    srcs = ["profile.go"],
    importpath = "gvisor.dev/gvisor/runsc/profile",
    visibility = [
        "//runsc:__subpackages__",
    ],
    deps = [
        "//pkg/log",
        "//pkg/sentry/control/controlapi",
        "//runsc/config",
        "//runsc/donation",
        "//runsc/flag",
    ],
)

starlark_sources()
