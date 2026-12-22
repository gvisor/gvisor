# Copyright 2026 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Checks C and C++ sources and headers with clang-tidy.

The clang_tidy aspect runs clang-tidy once for each file that a target in this
repository compiles, with the arguments and inputs of the compile action. With
the parse_headers feature (see REPO.bazel), each header in hdrs or srcs has a
compile action of its own, so clang-tidy checks it as its own translation unit.
That action parses the header as C++, so a target with C headers disables the
feature, and clang-tidy checks its headers with the arguments of a C source.
Any other header, such as one in textual_hdrs, is an analysis error.

The aspect checks only files that a compile action uses: not files that a
genrule compiles, test data, or sources that only another architecture builds.
It is an analysis error if a rule has a source in this repository without a
compile action that the aspect recognizes, unless _NON_COMPILING_RULES has the
rule.

.bazelrc applies the aspect to every build. The checks are validation actions,
so a finding fails the build unless the build uses --norun_validations. That
flag does not prevent the analysis errors.
"""

load("@rules_cc//cc/common:cc_info.bzl", "CcInfo")

ClangTidyInfo = provider(
    doc = "The clang-tidy outputs of a target and its dependencies.",
    fields = {"outputs": "depset of File: one for each checked compile action."},
)

_COMPILE_MNEMONICS = ("BPFCompile", "CppCompile")

# The rules that can have C and C++ sources without a compile action. They copy
# the sources, group them, or give them to a command.
_NON_COMPILING_RULES = ("_run_binary", "filegroup", "genrule", "pkg_tar_impl")

_HEADER_EXTENSIONS = ("h", "hh", "hpp")
_OBJECT_EXTENSIONS = ("a", "lo", "o", "so")
_SOURCE_EXTENSIONS = ("c", "cc", "cpp", "cxx")

# The arguments to check a C header as its own translation unit, in which the
# static functions that it defines have no callers.
_C_HEADER_ARGUMENTS = ["-xc-header", "-Wno-unused-function"]

# Bazel also uses CppCompile for assembly, which clang-tidy cannot parse.
_ASSEMBLY_EXTENSIONS = ("s", "S", "asm")

def _fail(label, path):
    """Fails, so that the check of a file is not skipped silently."""
    fail(("clang-tidy cannot check {} (extension \"{}\") in {}. Rename a header to .h, and list it " +
          "in hdrs or srcs with the parse_headers feature. Rename a source to .c or .cc.").format(
        path,
        path.rpartition(".")[2],
        label,
    ))

def _source(label, action):
    """Returns the path of the C or C++ file that an action compiles, or None."""

    # The source is immediately before the output, both when the action compiles
    # a source and when it parses a header, which has no -c argument.
    source = action.argv[action.argv.index("-o") - 1]
    extension = source.rpartition(".")[2]
    if extension in _ASSEMBLY_EXTENSIONS:
        return None
    if extension not in _SOURCE_EXTENSIONS + _HEADER_EXTENSIONS:
        _fail(label, source)
    return source

def _transitive_outputs(ctx):
    outputs = []
    for name in dir(ctx.rule.attr):
        value = getattr(ctx.rule.attr, name)
        if type(value) == "Target":
            dependencies = [value]
        elif type(value) == "list":
            dependencies = value
        elif type(value) == "dict":
            dependencies = value.keys() + value.values()
        else:
            continue
        for dependency in dependencies:
            if type(dependency) != "Target":
                continue
            if ClangTidyInfo in dependency:
                outputs.append(dependency[ClangTidyInfo].outputs)
            elif [file for file in dependency.files.to_list() if not file.is_source]:
                # Only a source file has no rule for the aspect to visit.
                fail("the clang_tidy aspect did not visit {}, in {} of {}".format(
                    dependency.label,
                    name,
                    ctx.label,
                ))
    return outputs

def _clang_tidy_impl(target, ctx):
    # Third-party code is not checked. External repositories do not depend on
    # C or C++ targets in this repository, so they have nothing to propagate.
    if target.label.workspace_name:
        return [ClangTidyInfo(outputs = depset())]

    # Generated files are checked by the checks of their generator, if any. A
    # target can compile a source more than once, for example with and without
    # -fPIC; the flags differ only in code generation.
    compiles = {}
    compile_actions = [
        action
        for action in getattr(target, "actions", [])
        if action.mnemonic in _COMPILE_MNEMONICS
    ]
    for action in compile_actions:
        source = _source(target.label, action)
        if source != None and not source.startswith(("bazel-out/", "external/")):
            compiles.setdefault(source, (action, []))

    if ctx.rule.kind not in _NON_COMPILING_RULES:
        for attribute in ("src", "srcs"):
            for file in getattr(ctx.rule.files, attribute, []):
                if (file.extension in _SOURCE_EXTENSIONS and file.is_source and
                    not file.owner.workspace_name and file.path not in compiles):
                    fail(("clang-tidy cannot check {} in {}: no action of {} with a mnemonic in " +
                          "_COMPILE_MNEMONICS compiles it").format(file.path, target.label, ctx.rule.kind))

    # Check the headers that have no compile action with the arguments of a C
    # source of the same target. A genrule can have headers in srcs too, but
    # does not provide CcInfo.
    if CcInfo in target or compile_actions:
        c_actions = [action for source, (action, _) in compiles.items() if source.endswith(".c")]
        for attribute in ("hdrs", "srcs", "textual_hdrs"):
            for file in getattr(ctx.rule.files, attribute, []):
                if not file.is_source or file.owner.workspace_name or file.path in compiles:
                    continue
                if (attribute == "srcs" and
                    file.extension in _SOURCE_EXTENSIONS + _ASSEMBLY_EXTENSIONS + _OBJECT_EXTENSIONS):
                    continue
                if not c_actions:
                    _fail(target.label, file.path)
                compiles[file.path] = (c_actions[0], _C_HEADER_ARGUMENTS)

    outputs = []

    # Before Bazel discovers the inputs of a compile action, action.inputs does
    # not have the headers that the action can include.
    headers = target[CcInfo].compilation_context.headers if CcInfo in target else depset()
    for source, (action, extra_arguments) in compiles.items():
        # The action always writes the serialized diagnostics file, so it is
        # the output. clang-tidy writes its findings to stdout, and Bazel
        # shows them when the action fails.
        output = ctx.actions.declare_file("{}.clang_tidy/{}.dia".format(target.label.name, source))
        ctx.actions.run(
            executable = ctx.executable._clang_tidy,
            inputs = depset([ctx.file._config], transitive = [action.inputs, headers]),
            outputs = [output],
            # clang-tidy ignores the source and the output in the arguments of
            # the compile action, and checks only the source before "--".
            arguments = [
                "--config-file=" + ctx.file._config.path,
                "--quiet",
                source,
                "--",
            ] + action.argv[1:] + extra_arguments + [
                "-serialize-diagnostics",
                output.path,
            ],
            env = action.env,
            mnemonic = "ClangTidy",
            progress_message = "Checking {} with clang-tidy".format(source),
        )
        outputs.append(output)

    outputs = depset(outputs, transitive = _transitive_outputs(ctx))
    return [ClangTidyInfo(outputs = outputs), OutputGroupInfo(
        _validation = outputs,
        clang_tidy = outputs,
    )]

# Propagates along every attribute, because some targets reach their C and C++
# only through a rule with a transition, such as the kcfi_executable of a syscall
# test. A file is checked again in each configuration: a build of //... checks the
# syscall tests twice, although KCFI adds only a sanitizer flag.
clang_tidy = aspect(
    implementation = _clang_tidy_impl,
    attr_aspects = ["*"],
    # Also visits the rule that generates a file in an attribute, such as the
    # executable that a freestanding binary rule exposes.
    apply_to_generating_rules = True,
    attrs = {
        "_clang_tidy": attr.label(
            default = "@llvm//tools:clang-tidy",
            allow_single_file = True,
            executable = True,
            cfg = "exec",
        ),
        "_config": attr.label(
            default = "//:.clang-tidy",
            allow_single_file = True,
        ),
    },
    provides = [ClangTidyInfo],
)
