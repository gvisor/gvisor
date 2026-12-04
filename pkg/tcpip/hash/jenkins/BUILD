load("//tools:defs.bzl", "go_library", "go_test")
load("//tools/go_sources:defs.bzl", "go_generated_sources")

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

go_generated_sources(
    name = "update_generated_sources",
    files = {
        "zz_generated_jenkins_state_autogen.go": ":jenkins_state_autogen",
    },
)
