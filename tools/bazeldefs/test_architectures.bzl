"""Test variants that build and run for a given Linux architecture."""

load("//tools/bazeldefs:defs.bzl", "LINUX_ARCHITECTURES")

_PLATFORMS = "//command_line_option:platforms"

def _architecture_transition_impl(_settings, attr):
    # Use the platform that --config=remote_<arch> sets for tests, so that the
    # variant for that architecture has the configuration of the other tests.
    return {_PLATFORMS: str(Label("//tools/bazeldefs:rbe_linux_" + attr.test_architecture))}

_architecture_transition = transition(
    implementation = _architecture_transition_impl,
    inputs = [],
    outputs = [_PLATFORMS],
)

def _architecture_test_impl(ctx):
    return ctx.super()

def test_architecture_rule(parent):
    """Extends a test rule with a target architecture transition."""
    return rule(
        implementation = _architecture_test_impl,
        parent = parent,
        attrs = {
            "test_architecture": attr.string(mandatory = True, values = sorted(LINUX_ARCHITECTURES.keys())),
        },
        cfg = _architecture_transition,
    )

def test_architecture_variants(name, architectures, test_rule, kwargs):
    """Adds a test variant for each architecture.

    A variant runs on an executor of its architecture, but its build actions
    run on the executors that the build prefers, so they must not run target
    binaries.

    Args:
        name: name of the test; each variant appends an architecture suffix.
        architectures: Linux architecture names.
        test_rule: rule with the target architecture transition.
        kwargs: complete attributes of the test.
    """
    groups = kwargs.get("exec_group_compatible_with") or {}
    if type(groups) != "dict":
        fail("test architecture variants require exec_group_compatible_with to be a dict")
    for architecture in architectures:
        if architecture not in LINUX_ARCHITECTURES:
            fail("unknown test architecture: %s" % architecture)
        attributes = dict(kwargs)

        # Run the test on an executor of the variant's architecture.
        attributes["exec_group_compatible_with"] = groups | {
            "test": groups.get("test", []) + [
                Label("@platforms//os:linux"),
                LINUX_ARCHITECTURES[architecture].cpu_constraint,
            ],
        }

        # Only a configuration with executors of each architecture can run
        # the variants.
        attributes["target_compatible_with"] = (attributes.get("target_compatible_with") or []) + select({
            Label("//tools/bazeldefs:all_architecture_executors_enabled"): [],
            "//conditions:default": [Label("@platforms//:incompatible")],
        })
        test_rule(name = name + "_" + architecture, test_architecture = architecture, **attributes)
