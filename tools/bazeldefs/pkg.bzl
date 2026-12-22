"""Packaging rules."""

load("@rules_pkg//pkg:pkg.bzl", _pkg_deb = "pkg_deb", _pkg_tar = "pkg_tar")
load("@rules_pkg//pkg:zip.bzl", _pkg_zip = "pkg_zip")
load("@tar.bzl//tar:tar.bzl", _tar = "tar")
load(":host_tools.bzl", "requires_host_tools")

def pkg_deb(exec_compatible_with = [], **kwargs):
    _pkg_deb(exec_compatible_with = exec_compatible_with + requires_host_tools(rule = "@rules_pkg//pkg:pkg.bzl%pkg_deb"), **kwargs)

def pkg_tar(exec_compatible_with = [], **kwargs):
    _pkg_tar(exec_compatible_with = exec_compatible_with + requires_host_tools(rule = "@rules_pkg//pkg:pkg.bzl%pkg_tar"), **kwargs)

def pkg_zip(exec_compatible_with = [], **kwargs):
    _pkg_zip(exec_compatible_with = exec_compatible_with + requires_host_tools(rule = "@rules_pkg//pkg:zip.bzl%pkg_zip"), **kwargs)

tar = _tar
