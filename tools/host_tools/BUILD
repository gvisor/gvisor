load("@rules_python//python:py_library.bzl", "py_library")
load("@rules_python//python:py_test.bzl", "py_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

py_library(
    name = "host_tools",
    srcs = ["host_tools.py"],
    imports = ["."],
)

py_test(
    name = "host_tools_test",
    srcs = ["host_tools_test.py"],
    deps = [":host_tools"],
)
