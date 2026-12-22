load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "ext4interop",
    testonly = True,
    srcs = [
        "linux_backend.go",
        "runsc_backend.go",
    ],
    importpath = "gvisor.dev/gvisor/test/ext4",
    stateify = False,
    deps = [
        "//pkg/ext4/ext4test",
        "//pkg/test/testutil",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "backend_test",
    size = "small",
    srcs = [
        "linux_backend_test.go",
        "runsc_backend_test.go",
    ],
    embed = [":ext4interop"],
)

go_test(
    name = "ext4_interop_test",
    size = "large",
    srcs = [
        "interop_test.go",
    ],
    data = [
        "//:release",
        "//pkg/ext4/ext4test:testdata",
        "//test/ext4/workload",
    ],
    embed = [":ext4interop"],
    local = True,
    pure = True,
    tags = ["manual"],
    deps = [
        "//pkg/ext4/ext4backend",
        "//pkg/ext4/ext4test",
        "//pkg/sentry/fsimpl/ext4/vfsbackend",
        "//runsc/specutils",
        "@com_github_moby_sys_capability//:go_default_library",
    ],
)
