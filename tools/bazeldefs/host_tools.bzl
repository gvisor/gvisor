"""Rules whose actions run in an image with programs and libraries.

The remote_<arch> configs in .bazelrc register a hermetic execution platform
first for each architecture: see exec.bzl. Its image has no shell, no programs
and no libraries, so an action that uses an undeclared file fails there. A Go
tool that runs there must set pure = True: --config=race enables cgo for tools
too, and their cgo binaries need the C library. A build without the remote
configs runs on the local machine, which has host tools, so it does not find
such an action.

A target gets host tools from a symbolic macro in this package. A target of
another package that names :has_host_tools itself fails in every build, because
the value is private. Bazel does not check these other ways, so do not use them:
- exec_compatible_with of rule(), aspect() or exec_group(). Only a patch of
  rules_go in MODULE.bazel uses it.
- exec_compatible_with or exec_group_compatible_with with another constraint
  value that the hermetic platforms do not have, such as
  @llvm//constraints/libc:unconstrained.
- An exec_properties attribute that sets another image.
- A tag such as local or no-remote, which runs the action on the local machine.
"""

_GUIDANCE = """%s needs host tools, but is not in HOST_TOOLS.

Do not add to HOST_TOOLS to make a build pass. An action with host tools can
use files that nobody declared, so its result depends on the image. Use the
first of these that works:
  1. A rule that needs no shell. //tools:defs.bzl has tar, expand_template and
     copy_file_action; run_binary of @bazel_lib runs one program.
  2. A small Go tool with pure = True, which run_binary or ctx.actions.run
     starts, in place of a genrule or run_shell.
  3. A toolchain or a tool attribute that declares the program.
  4. For a rule of another module: an update, or a fix that is sent there and
     is a patch in MODULE.bazel until a release has it.
Only if none of them works, add the target to HOST_TOOLS in
//tools/bazeldefs:host_tools.bzl. Say there and next to the target what its
actions run, with a TODO for the change that will remove the entry."""

# READ GUIDANCE ABOVE BEFORE YOU ADD AN ENTRY. The goal is an empty list.
# :HOST_TOOLS_has_no_unused_entries fails if a target in the list does not use a
# macro for host tools.
#
# These also get host tools, but are not entries:
# - All targets of pkg_tar, pkg_deb, pkg_zip and build_test, whose macros set
#   any_target. A new any_target needs the same justification as an entry.
# - The builder of rules_go, from a patch in MODULE.bazel.
HOST_TOOLS = [
    # Runs cat and printf.
    # TODO(https://github.com/gvisor/gvisor/pull/18880): remove.
    Label("//debian:generate-changelog"),
    # Run Bash scripts that build a Go toolchain and use it.
    # TODO(https://github.com/gvisor/gvisor/pull/16507): remove.
    Label("//runsc/cmd/sentry:gvisor_sentry_coverage"),
    Label("//runsc/cmd/sentry:gvisor_sentry_race_coverage"),
    Label("//runsc:runsc_coverage"),
    Label("//runsc:runsc_race_coverage"),
    Label("//tools:go_cover_toolchain"),
    # Runs the C compiler from Bash.
    # TODO(https://github.com/gvisor/gvisor/pull/16597): remove.
    Label("//test/syscalls/linux/rseq:rseq_binary"),
    # Runs cat, grep, cut and sed.
    # TODO(https://github.com/gvisor/gvisor/pull/18880): remove.
    Label("//tools/bazeldefs:version"),
    # Runs go build for cmd/objdump from Bash, to set an absolute GOCACHE.
    # TODO(https://github.com/bazel-contrib/rules_go/pull/4772): remove.
    Label("//tools/nogo:objdump"),
    # Run tar and, for :files, Docker. The docs targets also run grep, awk and
    # sed.
    # TODO(https://github.com/gvisor/gvisor/pull/18665): remove.
    Label("//website/blog:posts"),
    Label("//website:css"),
    Label("//website:docs"),
    Label("//website:files"),
    Label("//website:syscallmd"),
    # Runs make and the Bash build script of rules_foreign_cc. A build of TLDK
    # and DPDK with cc_library would not need them; none is in progress.
    Label("@libpluginstack//:libpluginstack"),
]

def _marker(name):
    return name + "_is_in_HOST_TOOLS"

# Each exists only if its target uses with_host_tools.
HOST_TOOLS_MARKERS = [
    target.same_package_label(_marker(target.name))
    for target in HOST_TOOLS
]

# Not a macro: it returns the implementation of one, which has a name argument.
# buildifier: disable=unnamed-macro
def with_host_tools(rule, any_target = False):
    """Returns a symbolic macro implementation that adds host tools to a rule.

    Bazel checks the visibility of :has_host_tools from the package that defines
    the macro, so only a macro() in this package can use the result.

    Args:
      rule: the rule or legacy macro to call.
      any_target: whether targets that are not in HOST_TOOLS can use the macro.
        Set it only for a rule that always runs the same programs. Say next to
        it which, with a TODO for the change that will remove it.
    """

    def implementation(name, visibility, exec_compatible_with, **kwargs):
        if not any_target:
            target = native.package_relative_label(name)
            if target not in HOST_TOOLS:
                fail(_GUIDANCE % target)
            native.filegroup(name = _marker(name))
        rule(
            name = name,
            visibility = visibility,
            exec_compatible_with = (exec_compatible_with or []) + [Label(":has_host_tools")],
            # Inherited attributes that the caller does not set are None, which
            # legacy macros do not expect.
            **{key: value for key, value in kwargs.items() if value != None},
        )

    return implementation

host_tools_genrule = macro(
    doc = "A genrule for a target in HOST_TOOLS.",
    implementation = with_host_tools(native.genrule),
    inherit_attrs = native.genrule,
)
