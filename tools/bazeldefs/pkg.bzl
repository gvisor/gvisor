"""Packaging rules."""

load("@rules_pkg//pkg:pkg.bzl", _pkg_deb = "pkg_deb", _pkg_tar = "pkg_tar")
load("@rules_pkg//pkg:zip.bzl", _pkg_zip = "pkg_zip")

# rules_pkg exports only legacy macros, but inherit_attrs needs the rules.
load("@rules_pkg//pkg/private/deb:deb.bzl", "pkg_deb_impl")  # buildifier: disable=bzl-visibility
load("@rules_pkg//pkg/private/tar:tar.bzl", "pkg_tar_impl")  # buildifier: disable=bzl-visibility
load("@rules_pkg//pkg/private/zip:zip.bzl", "pkg_zip_impl")  # buildifier: disable=bzl-visibility
load("@tar.bzl//tar:tar.bzl", _tar = "tar")
load(":host_tools.bzl", "with_host_tools")

# Each of these rules runs a py_binary. Its interpreter needs the C library, and
# rules_python starts it with a Bash script.
# TODO(https://github.com/gvisor/gvisor/pull/18859): use a static interpreter.
# TODO(https://github.com/bazel-contrib/rules_python/issues/2500): start it
# without Bash.
pkg_deb = macro(
    attrs = {"out": attr.output()},
    implementation = with_host_tools(_pkg_deb, any_target = True),
    inherit_attrs = pkg_deb_impl,
)

pkg_tar = macro(
    attrs = {
        # These would let any target run any program with host tools.
        "compressor": None,
        "compressor_args": None,
        # The legacy macro reads these, so they cannot be a select.
        "extension": attr.string(configurable = False),
        "files": attr.label_keyed_string_dict(
            allow_files = True,
            configurable = False,
        ),
        "out": attr.output(),
    },
    implementation = with_host_tools(_pkg_tar, any_target = True),
    inherit_attrs = pkg_tar_impl,
)

pkg_zip = macro(
    attrs = {"out": attr.output()},
    implementation = with_host_tools(_pkg_zip, any_target = True),
    inherit_attrs = pkg_zip_impl,
)

tar = _tar
