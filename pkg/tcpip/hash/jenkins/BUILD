load("//tools:defs.bzl", "go_library", "go_test")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "jenkins",
    srcs = ["jenkins.go"],
    visibility = ["//visibility:public"],
)

go_test(
    name = "jenkins_test",
    size = "small",
    srcs = [
        "jenkins_test.go",
    ],
    embed = [":jenkins"],
)

starlark_sources()
