"""Configuration for the TLDK plugin build and dependency test."""

load("@bazel_skylib//rules/directory:providers.bzl", "DirectoryInfo")
load("@with_cfg.bzl//:with_cfg.bzl", "with_cfg")
load("//tools:deps.bzl", "deps_test_rule")

_SETTINGS = {
    "//external/tools/plugin-stack:tldk": True,
    "@io_bazel_rules_go//go/config:pure": False,
}

def _plugin_build():
    builder = with_cfg(native.filegroup)
    for setting, value in _SETTINGS.items():
        builder = builder.set(Label(setting), value)
    return builder.set("compilation_mode", "opt").set("strip", "sometimes").build()

plugin_build, _plugin_build_transition = _plugin_build()

plugin_deps_test = deps_test_rule(analysis_test_transition(settings = _SETTINGS))

def _directory_file_impl(ctx):
    directory = ctx.attr.directory[DirectoryInfo]
    want = directory.path + "/" + ctx.attr.path
    files = [f for f in directory.transitive_files.to_list() if f.path == want]
    if len(files) != 1:
        fail("{} contains no file {}".format(directory.human_readable, ctx.attr.path))
    return [DefaultInfo(files = depset(files))]

directory_file = rule(
    implementation = _directory_file_impl,
    doc = "Selects the file at `path` in `directory`.",
    attrs = {
        "directory": attr.label(mandatory = True, providers = [DirectoryInfo]),
        "path": attr.string(mandatory = True),
    },
)
