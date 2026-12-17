load("//tools:starlark_sources.bzl", "starlark_sources")
load("//tools/go_generics:defs.bzl", "go_template")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//:sandbox"],
    licenses = ["notice"],
)

go_template(
    name = "generic_fstree",
    srcs = [
        "genericfstree.go",
    ],
    types = [
        "Dentry",
        "Filesystem",
    ],
)

starlark_sources()
