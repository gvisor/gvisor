load("//tools:defs.bzl", "go_library", "go_test", "go_test_run", "test_requirements")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "cmd",
    srcs = [
        "checkpoint.go",
        "cmd.go",
        "cpu_features.go",
        "create.go",
        "debug.go",
        "delete.go",
        "do.go",
        "events.go",
        "exec.go",
        "features.go",
        "forward.go",
        "fscheckpoint.go",
        "gofer.go",
        "install.go",
        "install_sidecars.go",
        "kill.go",
        "list.go",
        "metric_export.go",
        "metric_server.go",
        "mitigate.go",
        "mitigate_extras.go",
        "path.go",
        "pause.go",
        "pidfile.go",
        "platforms.go",
        "portforward.go",
        "ps.go",
        "read.go",
        "read_control.go",
        "restore.go",
        "resume.go",
        "run.go",
        "sandboxexec.go",
        "spec.go",
        "start.go",
        "state.go",
        "tar.go",
        "update.go",
        "usage.go",
        "wait.go",
        "write_control.go",
    ],
    force_add_state_pkg = True,
    visibility = ["//runsc:__subpackages__"],
    deps = [
        "//pkg/cleanup",
        "//pkg/cpuid",
        "//pkg/lisafs",
        "//pkg/log",
        "//pkg/prometheus",
        "//pkg/sentry/control/controlapi",
        "//pkg/sentry/fscheckpoint",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/platform/platformdesc",
        "//pkg/sentry/state/checkpointfiles",
        "//pkg/state/statefile",
        "//pkg/unet",
        "//pkg/urpc",
        "//runsc/boot/pprof",
        "//runsc/boot/sentryapi",
        "//runsc/client",
        "//runsc/cmd/metricserver/metricservercmd",
        "//runsc/cmd/nvproxy",
        "//runsc/cmd/sandboxsetup",
        "//runsc/cmd/sentry/forwardcmd",
        "//runsc/cmd/util",
        "//runsc/config",
        "//runsc/console",
        "//runsc/container",
        "//runsc/flag",
        "//runsc/gofer/fs",
        "//runsc/gofer/fs/extension",
        "//runsc/gofer/fs/filter",
        "//runsc/gofer/net/egressfilter",
        "//runsc/gvisorbinaries",
        "//runsc/metricserver/containermetrics",
        "//runsc/mitigate",
        "//runsc/profile",
        "//runsc/sandbox",
        "//runsc/specutils",
        "//runsc/version",
        "//sandboxexec/proto:sandbox_options_go_proto",
        "@com_github_google_subcommands//:go_default_library",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_google_protobuf//encoding/prototext:go_default_library",
        "@org_golang_google_protobuf//proto:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "cmd_test",
    size = "medium",
    # Under the race detector, this test can take more than the 300 seconds of
    # a medium test on the ARM64 executors.
    timeout = "long",
    srcs = [
        "bootposture_test.go",
        "capability_test.go",
        "debug_test.go",
        "delete_test.go",
        "do_test.go",
        "exec_test.go",
        "features_test.go",
        "gofer_test.go",
        "install_test.go",
        "list_test.go",
        "main_test.go",
        "mitigate_test.go",
        "passfd_test.go",
        "path_test.go",
        "pidfile_test.go",
        "ps_test.go",
        "read_test.go",
        "sandboxexec_test.go",
        "spec_test.go",
        "stagedmount_test.go",
        "statefile_fixture_test.go",
        "statefile_test.go",
        "tar_test.go",
    ],
    data = [
        "//:release",  # keep
        "//runsc",  # keep
        "//test/cmd/test_app",
    ],
    embed = [":cmd"],
    # runsc's rootless path, which these tests run, re-executes into a new
    # user namespace.
    namespaces = True,
    # Under the race detector, the test and the runsc processes that it starts
    # use about 500 MiB. With the default memory, the VM evicts and reloads file
    # pages until the test times out.
    requirements = test_requirements(memory_mib = 1024),
    deps = [
        "//pkg/abi/linux",
        "//pkg/atomicbitops",
        "//pkg/control/server",
        "//pkg/log",
        "//pkg/sentry/control/controlapi",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/state/checkpointfiles",
        "//pkg/state",
        "//pkg/state/statefile",
        "//pkg/state/wire",
        "//pkg/sync",
        "//pkg/test/sandboxposture",
        "//pkg/test/testutil",
        "//runsc/boot/sentryapi",
        "//runsc/cgroup",
        "//runsc/cmd/sandboxsetup",
        "//runsc/cmd/sentry/sentrycmd",
        "//runsc/cmd/util",
        "//runsc/config",
        "//runsc/container",
        "//runsc/flag",
        "//runsc/gofer/fs/filter",
        "//runsc/gofer/net/egressfilter",
        "//runsc/gvisorbinaries",
        "//runsc/mitigate",
        "//runsc/sandbox",
        "//runsc/specutils",
        "//sandboxexec/proto:sandbox_options_go_proto",
        "@com_github_google_go_cmp//cmp:go_default_library",
        "@com_github_google_go_cmp//cmp/cmpopts:go_default_library",
        "@com_github_google_subcommands//:go_default_library",
        "@com_github_moby_sys_capability//:go_default_library",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@com_github_opencontainers_runtime_spec//specs-go/features:go_default_library",
        "@org_golang_google_protobuf//proto:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test_run(
    name = "cmd_bootposture_root_test",
    size = "medium",
    args = ["-test.run=^TestBootPosture$$"],
    # Docker and containerd run runsc as root, so check the Sentry's posture
    # as root in the initial user namespace too. cmd_test checks it in a user
    # namespace. The no_directfs cases run only here: they run the Sentry as
    # UID 65534, which a user namespace made by an unprivileged user does not
    # map.
    privileged = True,
    # TestBootPosture skips under the race detector.
    target_compatible_with = select({
        "//tools:gotsan": ["@platforms//:incompatible"],
        "//conditions:default": [],
    }),
    test = ":cmd_test",
)

go_test_run(
    name = "cmd_stagedmount_root_test",
    size = "medium",
    # This test can take more than the 300 seconds of a medium test on the
    # ARM64 executors.
    timeout = "long",
    args = ["-test.run=^TestStagedMount"],
    # As root in the initial user namespace, the gofer could create the
    # mount point in the host's root. cmd_test checks it in a user namespace.
    privileged = True,
    # TestStagedMount skips under the race detector.
    target_compatible_with = select({
        "//tools:gotsan": ["@platforms//:incompatible"],
        "//conditions:default": [],
    }),
    test = ":cmd_test",
)

go_test_run(
    name = "cmd_tpu_root_test",
    size = "small",
    args = ["-test.run=^TestFindAllTPUs$$"],
    # TestFindAllTPUs creates device nodes with mknod, which needs root in the
    # initial user namespace.
    privileged = True,
    test = ":cmd_test",
)
