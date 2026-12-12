load("//tools:defs.bzl", "cc_flags_supplier", "go_binary", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

exports_files(["blob.lds"])

cc_flags_supplier(
    name = "no_pie_cc_flags",
    features = ["-pie"],
    visibility = ["//:sandbox"],
)

go_binary(
    name = "staticpie",
    srcs = [
        "convert.go",
        "main.go",
    ],
    pure = True,
    visibility = ["//:sandbox"],
)

go_test(
    name = "staticpie_test",
    size = "small",
    srcs = [
        "convert.go",
        "convert_test.go",
    ],
    data = [
        "//tools/staticpie/testbinary",
        "//tools/staticpie/testbinary:testbinary_dynamic_pie",
    ],
    deps = [
        "//pkg/abi/linux",
        "//pkg/test/testutil",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "sentry_test",
    size = "small",
    srcs = [
        "convert.go",
        "sentry_test.go",
    ],
    data = ["//runsc/cmd/sentry:gvisor_sentry"],
    deps = ["//pkg/test/testutil"],
)
