load("//tools:starlark_sources.bzl", "starlark_sources")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

exports_files([
    "upstream/dpdk/BUILD",
    "upstream/tldk/BUILD",
] + glob(["*.patch"]))

starlark_sources(extra_srcs = [
    "upstream/dpdk/BUILD",
    "upstream/tldk/BUILD",
])
