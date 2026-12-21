"""Build configuration for the TLDK plugin binary."""

load("@bazel_skylib//rules/directory:providers.bzl", "DirectoryInfo")
load("@with_cfg.bzl//:with_cfg.bzl", "with_cfg")

plugin_build, _plugin_build_transition = with_cfg(native.filegroup).set(
    Label("//external/tools/plugin-stack:tldk"),
    True,
).set(
    Label("@io_bazel_rules_go//go/config:pure"),
    False,
).set(
    "compilation_mode",
    "opt",
).set(
    "strip",
    "sometimes",
).build()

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
