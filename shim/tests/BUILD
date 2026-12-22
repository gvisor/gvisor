load("//tools:defs.bzl", "go_test", "go_test_run")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "shim_test",
    srcs = [
        "gvisor_task_service_test.go",
        "metric_server_test.go",
        "shim_test.go",
    ],
    # As an unprivileged user, the tests give their sandboxes a user
    # namespace, and runsc creates namespaces in it.
    namespaces = True,
    deps = [
        "//pkg/shim/v1/taskserver:task_server_go_proto",
        "//shim/shimutils",
        "@com_github_containerd_containerd_api//events:go_default_library",
        "@com_github_containerd_containerd_api//runtime/task/v3:go_default_library",
        "@com_github_containerd_containerd_api//types/task:go_default_library",
        "@com_github_containerd_ttrpc//:go_default_library",
        "@com_github_containerd_typeurl_v2//:go_default_library",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_google_grpc//codes:go_default_library",
        "@org_golang_google_grpc//status:go_default_library",
        "@org_golang_google_protobuf//types/known/anypb:go_default_library",
        "@org_golang_x_sync//errgroup:go_default_library",
    ],
)

go_test_run(
    name = "shim_root_test",
    # TODO(https://github.com/gvisor/gvisor/pull/18816): Run the metric server
    # tests after they unmount runsc's null network namespace. As root, their
    # temporary directory cleanup fails with EBUSY.
    args = ["-test.skip=^TestMetricServer(MultipleSandboxes|Lifecycle)$$"],
    # As root, shimutils gives the sandboxes no user namespace, as containerd
    # does, and TestDeleteContainer checks the deleted task, which the shim
    # cannot delete rootless.
    privileged = True,
    test = ":shim_test",
)

go_test(
    name = "lifecycle_benchmark_test",
    size = "large",
    srcs = ["lifecycle_bench_test.go"],
    args = [
        "-test.bench=.",
        "-test.run=^$$",
        "-test.benchtime=30x",
        "-test.v",
        "--test_platforms=kvm,systrap",
    ],
    data = [
        "//:release",
    ],
    tags = [
        "manual",
        "notap",
        "requires-kvm",
    ],
    deps = [
        "//pkg/cleanup",
        "//pkg/log",
        "//pkg/test/testutil",
        "//runsc/config",
        "//runsc/flag",
        "//runsc/specutils",
        "//shim/shimutils",
        "@com_github_containerd_containerd_api//runtime/task/v3:go_default_library",
        "@com_github_containerd_typeurl_v2//:go_default_library",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
