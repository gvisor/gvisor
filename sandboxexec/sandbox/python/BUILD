load("@rules_python//python:py_library.bzl", "py_library")
load("//tools:defs.bzl", "py_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

py_library(
    name = "sandbox_py",
    srcs = [
        "gvisor/__init__.py",
        "gvisor/sandbox.py",
    ],
    imports = ["."],
    visibility = ["//:__subpackages__"],
)

exports_files(
    ["gvisor/sandbox.py"],
    visibility = ["//:__subpackages__"],
)

py_test(
    name = "init_py_test",
    size = "small",
    srcs = ["tests/init_test.py"],
    data = [
        "//sandboxexec/sandbox:testdata/init_amd64.hex",
        "//sandboxexec/sandbox:testdata/init_arm64.hex",
    ],
    main = "tests/init_test.py",
    deps = [
        ":sandbox_py",
        "@rules_python//python/runfiles",
    ],
)

py_test(
    name = "sandbox_py_test",
    srcs = ["tests/sandbox_test.py"],
    data = [
        "//:release",
        "//test/busybox:bin",
    ],
    main = "tests/sandbox_test.py",
    # As an unprivileged user, the Sandbox runs rootless runsc, which creates
    # user namespaces.
    namespaces = True,
    tags = ["nogotsan"],
    deps = [
        ":sandbox_py",
        "@rules_python//python/runfiles",
    ],
)

py_test(
    name = "sandbox_py_root_test",
    srcs = ["tests/sandbox_test.py"],
    data = [
        "//:release",
        "//test/busybox:bin",
    ],
    main = "tests/sandbox_test.py",
    # As root, the Sandbox lets runsc put the sandboxes in cgroups and allows
    # network="sandbox", so run the tests as root too.
    privileged = True,
    tags = ["nogotsan"],
    deps = [
        ":sandbox_py",
        "@rules_python//python/runfiles",
    ],
)
