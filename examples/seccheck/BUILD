load("//tools:defs.bzl", "cc_binary")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

cc_binary(
    name = "server_cc",
    srcs = ["server.cc"],
    visibility = ["//:sandbox"],
    deps = [
        # any_cc_proto placeholder,
        "//pkg/sentry/seccheck/points:points_cc_proto",
        "@com_google_absl//absl/cleanup",
        "@com_google_absl//absl/strings",
        "@com_google_protobuf//:protobuf",
    ],
)

starlark_sources()
