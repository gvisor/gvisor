"""Architecture variants of maintained test declarations."""

load("//tools/bazeldefs:defs.bzl", "linux_architecture_settings")

_CPU_CONSTRAINTS = {
    "amd64": Label("@platforms//cpu:x86_64"),
    "arm64": Label("@platforms//cpu:aarch64"),
}

def _amd64_config(_settings, _attr):
    return linux_architecture_settings["amd64"]

def _arm64_config(_settings, _attr):
    return linux_architecture_settings["arm64"]

def _test_impl(ctx):
    return ctx.super()

def _test_rule(parent, configure):
    return rule(
        implementation = _test_impl,
        parent = parent,
        cfg = transition(
            implementation = configure,
            inputs = [],
            outputs = ["//command_line_option:cpu", "//command_line_option:platforms"],
        ),
    )

def test_architecture_rules(parent):
    """Extends a test rule with the two native Linux target configurations."""
    return {
        "amd64": _test_rule(parent, _amd64_config),
        "arm64": _test_rule(parent, _arm64_config),
    }

def test_architecture_variants(name, architectures, test_rules, kwargs, *, constrain_test_group = False):
    """Adds explicit, manual variants from the original test's complete attributes.

    Args:
        name: Original test name; variants append an architecture suffix.
        architectures: Target architectures to instantiate.
        test_rules: Architecture to configured test rule mapping.
        kwargs: Complete attributes of the original test declaration.
        constrain_test_group: Match the worker CPU for rules_cc tests.
    """
    if len(architectures) != len(depset(architectures).to_list()):
        fail("duplicate test architectures: %s" % architectures)
    for architecture in architectures:
        if architecture not in test_rules:
            fail("unsupported test architecture: %s" % architecture)
        attributes = dict(kwargs)

        if constrain_test_group:
            # rules_cc replaces Bazel's test execution group, which normally
            # matches the target platform through the default test toolchain.
            groups = dict(attributes.get("exec_group_compatible_with") or {})
            groups["test"] = groups.get("test", []) + [
                Label("@platforms//os:linux"),
                _CPU_CONSTRAINTS[architecture],
            ]
            attributes["exec_group_compatible_with"] = groups

        # Wildcard cquery includes manual targets. Mark these incompatible
        # unless the configuration provides native workers for both CPUs.
        attributes["target_compatible_with"] = (attributes.get("target_compatible_with") or []) + select({
            "//tools/bazeldefs:multi_arch_test_workers": [],
            "//conditions:default": ["@platforms//:incompatible"],
        })
        attributes["tags"] = attributes.get("tags", []) + ["manual"]
        test_rules[architecture](name = name + "_" + architecture, **attributes)
