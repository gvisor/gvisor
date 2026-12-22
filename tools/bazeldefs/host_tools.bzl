"""The build actions that need programs or libraries of the execution platform.

The remote_<arch> configs in .bazelrc register a hermetic execution platform
first for each architecture (see exec.bzl). Its image has no shell, no programs
and no libraries, so an action that runs there can use only its declared
inputs: an action that uses a file of the image fails. A Go tool that runs
there must set pure = True, because a cgo binary needs the C library.

An action runs on the hermetic platform unless its target or rule has
exec_compatible_with = requires_host_tools(...). This gives the constraint
value //tools/bazeldefs:has_host_tools, which only the other platforms have.
requires_host_tools fails for a target or rule that is not in HOST_TOOLS, so
each one has a reason here. Nothing prevents a target from naming the
constraint value directly, but that is visible in review.

This covers build actions only. Nothing here restricts what a test uses from
the machine that runs it: Bazel runs each test with Bash, so all tests run in
the image of the platforms with host tools. The target platforms in
tools/bazeldefs/BUILD have has_host_tools explicitly, which keeps tests off
the hermetic platforms; for the musl target platforms, the test toolchains
there do this.
"""

# Each key is a target of this repository, or a rule as "<.bzl file>%<name>".
# Each value is the reason that the actions need host tools, with a TODO if a
# change that removes the need is known. Give the reason at the use of
# requires_host_tools too.
HOST_TOOLS = {
    # Targets.
    "//debian:generate-changelog": "A genrule that runs cat and printf. TODO(https://github.com/gvisor/gvisor/pull/18880): remove.",
    "//test/syscalls/linux/rseq:rseq_binary": "A genrule that runs the C compiler from Bash. TODO(https://github.com/gvisor/gvisor/pull/16597): build with freestanding_cc_binary.",
    "//tools/bazeldefs:version": "A genrule that runs cat, grep, cut and sed. TODO(https://github.com/gvisor/gvisor/pull/18880): remove.",
    "//website:css": "A genrule that runs Bash, cat and tar. TODO(https://github.com/gvisor/gvisor/pull/18665): remove.",
    "//website:files": "A genrule that runs Bash, tar and Docker. TODO(https://github.com/gvisor/gvisor/pull/18665): remove.",
    "//website:syscallmd": "A genrule that runs Bash and tar. TODO(https://github.com/gvisor/gvisor/pull/18665): remove.",

    # Rules and macros of this repository.
    "//tools/bazeldefs:go.bzl%go_cov": "A genrule that runs Bash scripts, which build a Go toolchain with make.bash or build with it. TODO(https://github.com/gvisor/gvisor/pull/16507): build the coverage binaries with rules_go.",
    "//tools/nogo:defs.bzl%nogo_objdump": "Builds cmd/objdump with a Bash command line, which gives go build an absolute GOCACHE. TODO(https://github.com/bazel-contrib/rules_go/pull/4772): use the objdump of the Go SDK.",
    "//website:defs.bzl%docs": "Runs a generated Bash script that runs grep, awk, sed and tar. TODO(https://github.com/gvisor/gvisor/pull/18665): remove.",

    # Rules of other modules. The macros in tools/bazeldefs that wrap them
    # apply the constraint.
    "@bazel_skylib//rules:build_test.bzl%build_test": "Makes each marker file with a genrule that runs touch from Bash. TODO(https://github.com/gvisor/gvisor/pull/18879): remove.",
    # TODO(https://github.com/gvisor/gvisor/pull/18859): the interpreter
    # still needs the C library of the image; with a static interpreter, only
    # the Bash bootstrap of rules_python remains. Until then, precompiling
    # Python sources, which rules_python does not do by default, would fail
    # on the hermetic platform.
    "@rules_pkg//pkg:pkg.bzl%pkg_deb": "Runs a py_binary; rules_python starts it with a Bash script.",
    "@rules_pkg//pkg:pkg.bzl%pkg_tar": "Runs a py_binary; rules_python starts it with a Bash script.",
    "@rules_pkg//pkg:zip.bzl%pkg_zip": "Runs a py_binary; rules_python starts it with a Bash script.",
    "@rules_foreign_cc//foreign_cc:defs.bzl%make": "Runs make and the build script of rules_foreign_cc with Bash and coreutils.",

    # A rule of another module. Nothing calls requires_host_tools for it: a patch
    # in MODULE.bazel adds //tools/bazeldefs:has_host_tools to its
    # exec_compatible_with.
    "@io_bazel_rules_go//go/private/rules:binary.bzl%go_tool_binary": "Builds the builder with binary_wrapper.sh, a Bash script. See //tools:rules_go_tool_binary_host_tools.patch. TODO(https://github.com/bazel-contrib/rules_go/pull/4864): build it without a shell.",
}

def requires_host_tools(name = None, rule = None):
    """Returns the exec_compatible_with for actions that need host tools.

    Give exactly one of the arguments.

    Args:
      name: the name of a target of the current package. Its key in HOST_TOOLS
        is "//<package>:<name>".
      rule: the key of a rule in HOST_TOOLS.

    Returns:
      The constraint values of the execution platforms that have host tools.
    """
    if (name == None) == (rule == None):
        fail("requires_host_tools takes exactly one of name and rule")
    if rule != None and "%" not in rule:
        fail("%s is not a rule: give it as \"<.bzl file>%%<name>\"" % rule)
    key = rule or "//%s:%s" % (native.package_name(), name)
    if key not in HOST_TOOLS:
        fail("%s is not in HOST_TOOLS in //tools/bazeldefs:host_tools.bzl, which gives the reason that each target and rule needs host tools" % key)

    # rule() and targets both take the label as a string.
    return [str(Label(":has_host_tools"))]
