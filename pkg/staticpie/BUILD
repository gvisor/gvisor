load("@bazel_lib//lib:run_binary.bzl", "run_binary")
load("//tools:arch.bzl", "arch_genrule")
load("//tools:defs.bzl", "go_library")
load("//tools/staticpie:defs.bzl", "staticpie_blob")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

staticpie_blob(
    name = "relocate",
    src = "relocate.c",
    visibility = ["//tools/staticpie/genasm:__pkg__"],
)

run_binary(
    name = "relocate_asm",
    srcs = [
        ":relocate_linked",
        ":relocate_object",
    ],
    outs = ["relocate.s.arch"],
    args = [
        "$(location :relocate_object)",
        "$(location :relocate_linked)",
        "$@",
    ],
    tool = "//tools/staticpie/genasm",
)

arch_genrule(
    name = "relocate_asm_arch",
    src = ":relocate_asm",
    template = "relocate_%s.s",
)

go_library(
    name = "staticpie",
    srcs = [
        "staticpie.go",
        "staticpie_amd64.s",
        "staticpie_arm64.s",
        ":relocate_asm_arch",
    ],
    stateify = False,
    visibility = ["//:sandbox"],
)
