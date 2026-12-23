load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "remote",
    srcs = ["remote.go"],
    importpath = "gvisor.dev/gvisor/pkg/sentry/seccheck/sinks/remote",
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/atomicbitops",
        "//pkg/cleanup",
        "//pkg/context",
        "//pkg/fd",
        "//pkg/log",
        "//pkg/sentry/seccheck",
        "//pkg/sentry/seccheck/points:points_go_proto",
        "//pkg/sentry/seccheck/sinks/remote/wire",
        "@org_golang_google_protobuf//proto:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "remote_test",
    size = "small",
    srcs = ["remote_test.go"],
    data = [
        "//examples/seccheck:server_cc",
    ],
    embed = [":remote"],
    # Bazel builds `data` for the platform of the test, which is musl for a
    # static test. `server_cc` does not compile for musl, where `stdin` is a
    # macro, because a protobuf field has this name.
    static = False,
    deps = [
        "//pkg/fd",
        "//pkg/sentry/seccheck",
        "//pkg/sentry/seccheck/points:points_go_proto",
        "//pkg/sentry/seccheck/sinks/remote/test",
        "//pkg/sentry/seccheck/sinks/remote/wire",
        "//pkg/test/testutil",
        "@com_github_cenkalti_backoff//:go_default_library",
        "@org_golang_google_protobuf//proto:go_default_library",
        "@org_golang_google_protobuf//types/known/anypb:go_default_library",
    ],
)
