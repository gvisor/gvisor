"""Rules of rules_foreign_cc, for targets in HOST_TOOLS."""

load("@rules_foreign_cc//foreign_cc:defs.bzl", _make = "make")
load(":host_tools.bzl", "with_host_tools")

# Runs make and its own build script with Bash and coreutils.
make = macro(
    implementation = with_host_tools(_make),
    inherit_attrs = _make,
)
