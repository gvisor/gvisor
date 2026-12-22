load("@rules_python//python:py_binary.bzl", "py_binary")
load("@rules_python//python:py_library.bzl", "py_library")
load("@rules_python//python:py_test.bzl", "py_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

py_library(
    name = "buildkite_lib",
    srcs = ["buildkite.py"],
    imports = ["."],
)

py_binary(
    name = "buildkite",
    srcs = ["buildkite.py"],
    # rules_python writes the build data of a stamped binary with Bash.
    # TODO(https://github.com/bazel-contrib/rules_python/commit/fc37a8922):
    # Remove with the update to rules_python 2.6.0, which has this change.
    stamp = 0,
)

py_test(
    name = "buildkite_test",
    srcs = ["buildkite_test.py"],
    data = [":buildkite"],
    deps = [":buildkite_lib"],
)
