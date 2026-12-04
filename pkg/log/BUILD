load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "log",
    srcs = [
        "bug.go",
        "file.go",
        "file_linux.go",
        "file_other.go",
        "glog.go",
        "json.go",
        "json_k8s.go",
        "log.go",
        "rate_limited.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/log",
    marshal = False,
    stateify = False,
    visibility = [
        "//visibility:public",
    ],
    deps = [
        "//pkg/linewriter",
        "//pkg/sync",
        "@org_golang_x_time//rate:go_default_library",
    ] + select({
        "@io_bazel_rules_go//go/platform:android": [
            "@org_golang_x_sys//unix:go_default_library",
        ],
        "@io_bazel_rules_go//go/platform:linux": [
            "@org_golang_x_sys//unix:go_default_library",
        ],
        "//conditions:default": [],
    }),
)

go_test(
    name = "log_test",
    size = "small",
    srcs = [
        "bug_test.go",
        "file_linux_test.go",
        "file_test.go",
        "json_test.go",
        "log_test.go",
    ],
    embed = [":log"],
    deps = select({
        "@io_bazel_rules_go//go/platform:android": [
            "@org_golang_x_sys//unix:go_default_library",
        ],
        "@io_bazel_rules_go//go/platform:linux": [
            "@org_golang_x_sys//unix:go_default_library",
        ],
        "//conditions:default": [],
    }),
)
