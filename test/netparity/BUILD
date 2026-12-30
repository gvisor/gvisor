load("//tools:defs.bzl", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "netparity_test",
    size = "large",
    srcs = [
        "agent_test.go",
        "cases_test.go",
        "netparity_test.go",
    ],
    data = [
        "//:release",
    ],
    local = True,
    pure = True,
    tags = [
        "exclusive",
        "manual",
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/test/testutil",
        "//runsc/config",
        "//runsc/sandbox",
        "//runsc/specutils",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
