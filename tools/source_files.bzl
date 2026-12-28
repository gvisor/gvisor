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

"""Make source files from all packages available to one target."""

# Starlark has no recursion and no unbounded loops. This is the maximum depth
# of the source tree.
_MAX_DEPTH = 32

def _source_files_impl(ctx):
    root = ctx.path(ctx.attr._root).dirname
    count = 0
    directories = [root]
    for _ in range(_MAX_DEPTH):
        subdirectories = []
        for directory in directories:
            # Bazel runs this rule again when a file or directory is added to or
            # removed from a directory that readdir has listed.
            children = directory.readdir()
            if directory != root and any([child.basename == ".git" for child in children]):
                # This is a different checkout, such as a Git worktree.
                continue
            for child in children:
                name = str(child).removeprefix(str(root) + "/")
                if child.basename == ".git":
                    continue
                if child.is_dir:
                    # Do not follow links such as bazel-bin.
                    if str(child.realpath) == str(directory.realpath.get_child(child.basename)):
                        subdirectories.append(child)
                elif ("/" + name).endswith(tuple(ctx.attr.suffixes)):
                    # A file with the name BUILD would start a new package here.
                    link = name + ".source" if child.basename == "BUILD" else name
                    ctx.symlink(child, "files/" + link)
                    count += 1
        directories = subdirectories
    if directories:
        fail("The source tree is deeper than %d directories: %s" % (_MAX_DEPTH, directories))
    if not count:
        fail("No source file ends with one of %s" % ctx.attr.suffixes)
    ctx.file("BUILD.bazel", """\
filegroup(
    name = "files",
    srcs = glob(["files/**"]),
    visibility = ["//visibility:public"],
)
""")

source_files = repository_rule(
    doc = """Links the source files of this module below files/ in a new repo.

    The link to a file with the name BUILD has the name BUILD.source.

    A glob does not enter subpackages, so a target cannot otherwise depend on
    the files of all packages.""",
    implementation = _source_files_impl,
    attrs = {
        "suffixes": attr.string_list(
            doc = "Include the files whose path, with a leading slash, ends with one of these.",
            mandatory = True,
        ),
        "_root": attr.label(default = "//:MODULE.bazel"),
    },
)
