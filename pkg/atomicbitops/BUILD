load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "atomicbitops",
    srcs = [
        "32b_32bit.go",
        "32b_64bit.go",
        "aligned_32bit_unsafe.go",
        "aligned_64bit.go",
        "atomicbitops.go",
        "atomicbitops_amd64.s",
        "atomicbitops_arm64.go",
        "atomicbitops_arm64.s",
        "atomicbitops_float64.go",
        "atomicbitops_float64_unsafe.go",
        "atomicbitops_noasm.go",
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/cpuid",
        "//pkg/sync",
        "@org_golang_x_sys//cpu:go_default_library",
    ],
)

go_test(
    name = "atomicbitops_benchmark_test",
    size = "small",
    srcs = ["atomicbitops_benchmark_test.go"],
    embed = [":atomicbitops"],
)

go_test(
    name = "atomicbitops_test",
    size = "small",
    srcs = [
        "aligned_test.go",
        "atomicbitops_test.go",
    ],
    embed = [":atomicbitops"],
    deps = ["//pkg/sync"],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_atomicbitops_32bit_state_autogen.go": ":atomicbitops_32bit_state_autogen",
        "zz_generated_atomicbitops_32bit_unsafe_state_autogen.go": ":atomicbitops_32bit_unsafe_state_autogen",
        "zz_generated_atomicbitops_64bit_state_autogen.go": ":atomicbitops_64bit_state_autogen",
        "zz_generated_atomicbitops_arm64_state_autogen.go": ":atomicbitops_arm64_state_autogen",
        "zz_generated_atomicbitops_state_autogen.go": ":atomicbitops_state_autogen",
        "zz_generated_atomicbitops_unsafe_state_autogen.go": ":atomicbitops_unsafe_state_autogen",
    },
)
