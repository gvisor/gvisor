"""Architecture variants of maintained test declarations."""

load("//tools/bazeldefs:defs.bzl", "LINUX_ARCHITECTURES", "MUSL_PLATFORM_BY_ARCH")

def _test_config(_settings, attr):
    settings = dict(LINUX_ARCHITECTURES[attr.test_architecture].settings)
    if attr.test_musl:
        platform = MUSL_PLATFORM_BY_ARCH[Label("//tools/bazeldefs:" + attr.test_architecture)]
        settings["//command_line_option:platforms"] = str(platform)
    return settings

def _test_impl(ctx):
    return ctx.super()

def test_architecture_rule(parent):
    """Extends a test rule with a target architecture transition."""
    return rule(
        implementation = _test_impl,
        parent = parent,
        attrs = {
            "test_architecture": attr.string(mandatory = True, values = sorted(LINUX_ARCHITECTURES)),
            "test_musl": attr.bool(),
        },
        cfg = transition(
            implementation = _test_config,
            inputs = [],
            outputs = ["//command_line_option:cpu", "//command_line_option:platforms"],
        ),
    )

def test_architecture_variants(name, platforms, test_rule, kwargs, *, constrain_test_group = False):
    """Adds explicit, manual variants from the original test's complete attributes.

    Args:
        name: Original test name; variants append an architecture suffix.
        platforms: Target platform labels to instantiate.
        test_rule: Rule with the target architecture transition.
        kwargs: Complete attributes of the original test declaration.
        constrain_test_group: Match the worker CPU for rules_cc tests.
    """
    if len(platforms) != len(depset(platforms).to_list()):
        fail("duplicate test platforms: %s" % platforms)
    architectures = {entry.settings["//command_line_option:platforms"]: arch for arch, entry in LINUX_ARCHITECTURES.items()}
    variants = []
    for label in platforms:
        if label not in architectures:
            fail("unsupported test platform: %s" % label)
        architecture = architectures[label]
        platform = LINUX_ARCHITECTURES[architecture]
        attributes = dict(kwargs)

        if constrain_test_group:
            # rules_cc replaces Bazel's test execution group, which normally
            # matches the target platform through the default test toolchain.
            groups = dict(attributes.get("exec_group_compatible_with") or {})
            groups["test"] = groups.get("test", []) + [
                Label("@platforms//os:linux"),
                platform.cpu_constraint,
            ]
            attributes["exec_group_compatible_with"] = groups

        # Wildcard cquery includes manual targets. Mark these incompatible
        # unless the configuration provides native workers for both CPUs.
        attributes["target_compatible_with"] = (attributes.get("target_compatible_with") or []) + select({
            "//tools/bazeldefs:multi_arch_test_workers": [],
            "//conditions:default": ["@platforms//:incompatible"],
        })
        attributes["tags"] = attributes.get("tags", []) + ["manual"]
        variant = name + "_" + architecture
        test_rule(name = variant, test_architecture = architecture, **attributes)
        variants.append(":" + variant)

    if variants:
        # Select explicitly with --define=multi_arch_test_workers=true and
        # register an execution platform for each requested architecture.
        native.test_suite(
            name = name + "_all_architectures",
            tags = ["manual"],
            tests = variants,
        )
