load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

filegroup(
    name = "testdata",
    srcs = glob(
        ["testdata/*.ext4.gz"],
        allow_empty = True,
    ),
    visibility = ["//visibility:public"],
)

exports_files(["testdata/gen_fixtures.sh"])

go_library(
    name = "ext4test",
    testonly = True,
    srcs = [
        "backend.go",
        "crash_predicates.go",
        "dag.go",
        "e2fsprogs.go",
        "journal_fuzz.go",
        "ops.go",
        "recorddev.go",
        "snapshot.go",
        "suites.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/ext4/ext4test",
    stateify = False,
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/abi/ext4",
        "//pkg/ext4",
        "//pkg/sync",
        "@com_github_google_go_cmp//cmp:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "ext4test_test",
    size = "small",
    srcs = [
        "ext4test_test.go",
    ],
    data = [":testdata"],
    embed = [":ext4test"],
    deps = [
        "//pkg/abi/ext4",
        "//pkg/ext4",
        "//pkg/sync",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
