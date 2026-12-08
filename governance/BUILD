load("//governance/tools/maintainers:defs.bzl", "governance_files")
load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

exports_files(
    ["licensing.yaml"],
    visibility = ["//tools/licensecheck:__pkg__"],
)

exports_files(
    [
        "bots.schema.json",
        "bots.yaml",
    ],
    visibility = ["//:__pkg__"],
)

governance_files(name = "generated")

starlark_sources()
