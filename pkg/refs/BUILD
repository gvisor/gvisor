load("//tools:defs.bzl", "go_library")
load("//tools/go_generics:defs.bzl", "go_template")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_template(
    name = "refs_template",
    srcs = [
        "refs_template.go.tmpl",
    ],
    opt_consts = [
        "enableLogging",
    ],
    types = [
        "T",
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/log",
        "//pkg/refs",
    ],
)

go_library(
    name = "refs",
    srcs = [
        "refcounter.go",
        "refs_map.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/refs",
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/atomicbitops",
        "//pkg/context",
        "//pkg/log",
        "//pkg/sync",
    ],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_refs_state_autogen.go": ":refs_state_autogen",
    },
)
