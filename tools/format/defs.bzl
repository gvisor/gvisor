"""Buildifier checks for declared Starlark sources."""

load("@aspect_rules_lint//lint:buildifier.bzl", "lint_buildifier_aspect")
load("@aspect_rules_lint//lint:lint_test.bzl", "lint_test")

_buildifier = lint_buildifier_aspect(
    args = ["--mode=check"],
    binary = Label("@buildifier_prebuilt//:buildifier"),
    rule_kinds = ["filegroup"],
    # gVisor uses native shell and proto rules. Keep this list in sync with lint.sh.
    warnings = "-duplicated-name,-list-append,-native-py,-native-sh-binary,-native-sh-library,-native-sh-test,-native-proto",
)

buildifier_test = lint_test(aspect = _buildifier)
