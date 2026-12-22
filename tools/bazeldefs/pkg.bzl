"""Packaging rules."""

load("@rules_pkg//pkg:pkg.bzl", _pkg_deb = "pkg_deb", _pkg_tar = "pkg_tar")
load("@rules_pkg//pkg:zip.bzl", _pkg_zip = "pkg_zip")
load("@tar.bzl//tar:tar.bzl", _tar = "tar")
load(":host_tools.bzl", "NEEDS_HOST_TOOLS")

# Each of these rules runs a py_binary. Its interpreter needs the C library, and
# rules_python starts it with a Bash script.
# TODO(https://github.com/gvisor/gvisor/pull/18859): use a static interpreter.
# TODO(https://github.com/bazel-contrib/rules_python/issues/2500): start it
# without Bash.
def pkg_deb(exec_compatible_with = [], **kwargs):
    _pkg_deb(exec_compatible_with = exec_compatible_with + NEEDS_HOST_TOOLS, **kwargs)

def pkg_tar(exec_compatible_with = [], **kwargs):
    _pkg_tar(exec_compatible_with = exec_compatible_with + NEEDS_HOST_TOOLS, **kwargs)

def pkg_zip(exec_compatible_with = [], **kwargs):
    _pkg_zip(exec_compatible_with = exec_compatible_with + NEEDS_HOST_TOOLS, **kwargs)

tar = _tar
