# Copyright 2026 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Declare tracked source files for the license header test."""

def _license_header_sources(ctx):
    git = ctx.which("git")
    if git == None:
        fail("Git is required to list tracked source files")
    root = ctx.path(ctx.attr._module).dirname
    git = [git, "-C", str(root)]
    index = ctx.execute(git + ["rev-parse", "--path-format=absolute", "--git-path", "index"])
    if index.return_code:
        fail("Cannot locate the Git index: " + index.stderr)
    ctx.watch(ctx.path(index.stdout.rstrip("\n")))

    result = ctx.execute(git + [
        "ls-files",
        "--cached",
        "--deduplicate",
        "-z",
        "--",
        "*.c",
        "*.cc",
        "*.go",
        "*.h",
        "*.mk",
        "*.proto",
        "*.py",
        "*.s",
        "*.S",
        "*.sh",
        ":(glob)**/Makefile",
        ":(exclude,top)external/",
        ":(exclude,top)images/",
        ":(exclude,top)tools/bazeldefs/",
    ])
    if result.return_code:
        fail("Cannot list tracked source files: " + result.stderr)

    files = []
    names = []
    for name in result.stdout.split("\000")[:-1]:
        source = root.get_child(name)
        ctx.watch(source)
        if not str(source.realpath).startswith(str(root.realpath) + "/"):
            fail("Source resolves outside the checkout: " + name)

        # Numeric paths avoid Bazel label restrictions on Git filenames.
        path = "sources/" + str(len(names))
        ctx.symlink(source, path)
        names.append(name)
        files.append(path)

    ctx.file("manifest", "\000".join(names) + "\000")
    ctx.file("BUILD.bazel", "\n".join([
        'exports_files(["manifest"])',
        'filegroup(name = "files", srcs = %s, visibility = ["//visibility:public"])' % repr(files),
    ]))

license_header_sources = repository_rule(
    implementation = _license_header_sources,
    attrs = {"_module": attr.label(default = "//:MODULE.bazel")},
    local = True,
)
