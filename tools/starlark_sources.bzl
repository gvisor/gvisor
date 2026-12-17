"""Collect Starlark formatter inputs across Bazel package boundaries."""

_STARLARK_SOURCES = "starlark_sources"

# Call starlark_sources() in every new Bazel package. Parents collect each
# child by this fixed target name.
# buildifier: disable=unnamed-macro
def starlark_sources(extra_srcs = []):
    """Expose this package's Starlark files and its immediate subpackages' files.

    Args:
        extra_srcs: Source labels under paths excluded from package discovery.
    """
    package = native.package_name()
    prefix = "//"
    exclude = []
    if package:
        prefix = "%s%s/" % (prefix, package)
    else:
        # Bazel's globber can report the ignored bazel-<workspace> output symlink
        # as a package because its target contains the root BUILD file.
        exclude.append("bazel-*")

    children = native.subpackages(
        include = ["**"],
        exclude = exclude,
        allow_empty = True,
    )
    native.filegroup(
        name = _STARLARK_SOURCES,
        srcs = native.glob([
            "**/*.bzl",
            "**/BUILD",
            "**/MODULE.bazel",
        ], allow_empty = True) + extra_srcs + [
            prefix + child + ":" + _STARLARK_SOURCES
            for child in children
        ],
        visibility = ["//:__subpackages__"],
    )
