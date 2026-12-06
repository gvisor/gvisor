"""Configuration for the TLDK plugin build and dependency test."""

load("@with_cfg.bzl//:with_cfg.bzl", "with_cfg")
load("//tools:deps.bzl", "deps_test")

def _plugin(kind):
    return with_cfg(kind).set(
        Label("//external/tools/plugin-stack:tldk"),
        True,
    ).set(
        Label("@io_bazel_rules_go//go/config:pure"),
        False,
    )

plugin_build, _plugin_build_transition = _plugin(native.filegroup).set(
    "compilation_mode",
    "opt",
).set(
    "strip",
    "sometimes",
).build()

plugin_deps_test, _plugin_deps_test_transition = _plugin(deps_test).build()
