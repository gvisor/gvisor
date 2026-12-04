load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "rand",
    srcs = [
        "rand.go",
        "rand_linux.go",
        "rng.go",
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/sync",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "rand_test",
    srcs = ["rng_test.go"],
    embed = [":rand"],
)

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_rand_linux_state_autogen.go": ":rand_linux_state_autogen",
        "zz_generated_rand_state_autogen.go": ":rand_state_autogen",
    },
)
