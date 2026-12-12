load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "client",
    srcs = [
        "client.go",
    ],
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/abi/linux",
        "//runsc/config",
        "//runsc/container",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "client_test",
    size = "small",
    srcs = [
        "client_test.go",
    ],
    embed = [":client"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/control/server",
        "//runsc/boot/sentryapi",
        "//runsc/config",
        "//runsc/container",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
