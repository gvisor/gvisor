"""Source archives for the NVIDIA driver differ and ABI test."""

load("@bazel_tools//tools/build_defs/repo:http.bzl", "http_archive")
load(":driver_pins.bzl", "DRIVER_PINS")

def _repo_name(version):
    return "nvidia_driver_" + version.replace(".", "_")

_DRIVER_SOURCES = {
    version: _repo_name(version) if pin else None
    for version, pin in DRIVER_PINS.items()
}

# Both programs start in their repository's runfiles directory. COPYING
# marks the root of each archive; the parser also needs its header tree.
DRIVER_SOURCE_DATA = [
    "@nvidia_sources//:" + repo + suffix
    for repo in _DRIVER_SOURCES.values()
    if repo
    for suffix in ["_copying", "_sources"]
]

DRIVER_SOURCE_ENV = {
    "NVIDIA_DRIVER_SOURCES": json.encode({
        version: "$(rootpath @nvidia_sources//:%s_copying)" % repo if repo else None
        for version, repo in _DRIVER_SOURCES.items()
    }),
}

def _source_aliases_impl(ctx):
    aliases = ['package(default_visibility = ["//visibility:public"])']
    for repo in ctx.attr.archives:
        aliases.extend([
            "alias(name = %r, actual = %r)" % (repo + "_copying", "@" + repo + "//:COPYING"),
            "alias(name = %r, actual = %r)" % (repo + "_sources", "@" + repo + "//:sources"),
        ])
    ctx.file("BUILD.bazel", "\n".join(aliases) + "\n")

_source_aliases = repository_rule(
    implementation = _source_aliases_impl,
    attrs = {"archives": attr.string_list(mandatory = True)},
)

def _driver_sources_impl(ctx):
    for version, pin in DRIVER_PINS.items():
        if pin:
            commit, sha256 = pin
            http_archive(
                name = _repo_name(version),
                build_file = Label("//tools/nvidia_driver_differ:upstream/BUILD"),
                sha256 = sha256,
                strip_prefix = "open-gpu-kernel-modules-" + commit,
                urls = ["https://github.com/NVIDIA/open-gpu-kernel-modules/archive/" + commit + ".tar.gz"],
            )
    _source_aliases(
        name = "nvidia_sources",
        archives = [repo for repo in _DRIVER_SOURCES.values() if repo],
    )
    return ctx.extension_metadata(
        root_module_direct_deps = [],
        root_module_direct_dev_deps = ["nvidia_sources"],
        reproducible = True,
    )

driver_sources = module_extension(implementation = _driver_sources_impl)
