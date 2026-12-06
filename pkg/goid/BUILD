load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "goid",
    srcs = [
        "goid.go",
        "templates/goid_amd64.tmpl.s",
        "templates/goid_arm64.tmpl.s",
    ],
    stateify = False,
    visibility = ["//visibility:public"],
)

go_test(
    name = "goid_test",
    size = "small",
    srcs = [
        "goid_test.go",
    ],
    embed = [":goid"],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_goid_asm_impl_amd64.s": ":goid_asm_render_arch",
        "zz_generated_goid_asm_impl_arm64.s": ":goid_asm_render_arch",
    },
)
