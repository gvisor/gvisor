"""Rules of other packages of this repository, for targets in HOST_TOOLS."""

load("//tools/nogo:defs.bzl", _nogo_objdump = "nogo_objdump")
load("//website:defs.bzl", _docs = "docs")
load(":host_tools.bzl", "with_host_tools")

# Runs a generated Bash script that runs grep, awk, sed and tar.
# TODO(https://github.com/gvisor/gvisor/pull/18665): remove.
docs = macro(
    implementation = with_host_tools(_docs),
    inherit_attrs = _docs,
)

# Runs go build from Bash.
# TODO(https://github.com/bazel-contrib/rules_go/pull/4772): remove.
nogo_objdump = macro(
    implementation = with_host_tools(_nogo_objdump),
    inherit_attrs = _nogo_objdump,
)
