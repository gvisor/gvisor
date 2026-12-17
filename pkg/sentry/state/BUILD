load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "state",
    srcs = [
        "state.go",
        "state_metadata.go",
        "state_tsc.go",
        "state_unsafe.go",
    ],
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/hostarch",
        "//pkg/log",
        "//pkg/sentry/arch",
        "//pkg/sentry/kernel",
        "//pkg/sentry/platform",
        "//pkg/sentry/state/stateio",
        "//pkg/sentry/time",
        "//pkg/sentry/vfs",
        "//pkg/sentry/watchdog",
        "//pkg/state/statefile",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "state_test",
    size = "small",
    srcs = [
        "state_arm64_test.go",
        "state_test.go",
    ],
    embed = [":state"],
    deps = [
        "//pkg/hostarch",
        "//pkg/sentry/arch",
        "//pkg/state/statefile",
    ],
)
