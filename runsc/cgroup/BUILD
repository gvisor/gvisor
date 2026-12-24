load("//tools:defs.bzl", "go_library", "go_test", "test_requirements")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

# This test has its own target, because it needs a privileged worker.
# gazelle:exclude memory_limit_test.go

go_library(
    name = "cgroup",
    srcs = [
        "cgroup.go",
        "cgroup_v2.go",
        "cgroup_v2_unsafe.go",
        "devices.go",
        "devices_unsafe.go",
        "systemd.go",
    ],
    importpath = "gvisor.dev/gvisor/runsc/cgroup",
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/cleanup",
        "//pkg/log",
        "@com_github_cenkalti_backoff//:go_default_library",
        "@com_github_coreos_go_systemd_v22//dbus:go_default_library",
        "@com_github_godbus_dbus_v5//:go_default_library",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_x_sync//errgroup:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "cgroup_test",
    size = "small",
    srcs = [
        "cgroup_test.go",
        "cgroup_v2_test.go",
        "devices_test.go",
        "systemd_test.go",
    ],
    embed = [":cgroup"],
    deps = [
        "//pkg/test/capabilitytest",
        "//pkg/test/testutil",
        "@com_github_coreos_go_systemd_v22//dbus:go_default_library",
        "@com_github_godbus_dbus_v5//:go_default_library",
        "@com_github_google_go_cmp//cmp:go_default_library",
        "@com_github_google_go_cmp//cmp/cmpopts:go_default_library",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "memory_limit_test",
    srcs = ["memory_limit_test.go"],
    data = [
        "//:release",  # keep
        "//runsc",  # keep
    ],
    # The test creates cgroups with memory limits, for which it needs to be
    # root in the initial cgroup namespace.
    privileged = True,
    # Leave room for the memory limits that the test uses up.
    requirements = test_requirements(memory_mib = 1024),
    deps = [
        ":cgroup",
        "//pkg/test/testutil",
        "//runsc/specutils",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
