#!/usr/bin/env python3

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

"""Checks which targets run build actions with host tools.

The remote_<arch> configs in .bazelrc register a hermetic execution platform
first for each architecture (see tools/bazeldefs/exec.bzl). Its image has no
shell, no programs and no libraries, so an action that runs there can use only
its declared inputs: an action that uses a file of the image fails. A Go tool
that runs there must set pure = True, because a cgo binary needs the C library.

A target with exec_compatible_with = NEEDS_HOST_TOOLS runs its actions in an
image with host tools. HOST_TOOLS below lists the targets that may have it. This
script asks Bazel which targets have it, and fails if the two differ.

It cannot see other ways to get host tools, which a reviewer must notice:
- A patch in MODULE.bazel that adds the constraint to another module.
- An exec_compatible_with of rule(), aspect() or exec_group(), which Bazel does
  not report. Give it to the targets instead.
- An exec_properties attribute that sets another image.
- A tag such as local or no-remote, which runs the action on the machine of the
  user.

Bazel runs each test with Bash, so all tests run in the image with host tools.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import json
import subprocess
import sys
from typing import Any, NamedTuple

GUIDANCE = """\
Do not add to HOST_TOOLS to make a build pass. An action with host tools can
use files that nobody declared, so its result depends on the image. Use the
first of these that works:
  1. A rule that needs no shell. //tools:defs.bzl has tar, expand_template,
     copy_file_action and coreutil; run_binary of @bazel_lib runs one program.
  2. A small Go tool with pure = True, which run_binary or ctx.actions.run
     starts, in place of a genrule or run_shell.
  3. A toolchain or a tool attribute that declares the program.
  4. For a rule of another module: an update, or a fix that is sent there and
     is a patch in MODULE.bazel until a release has it.
Only if none of them works, add an entry to HOST_TOOLS:
  - The key is the target. If a macro always runs the same program, the key can
    be "<.bzl file>%<name of the macro>", which covers all its targets.
  - The value says what the actions run and which change will remove the entry,
    or what is necessary if nobody works on that change yet.
  - Say the same next to NEEDS_HOST_TOOLS, with a TODO for that change."""


class Need(NamedTuple):
  runs: str  # What the actions use from the image.
  until: str  # The change that removes the entry, or what is necessary.


_COVERAGE = Need(
    runs="Bash scripts that build a Go toolchain and use it",
    until="https://github.com/gvisor/gvisor/pull/16507",
)
_PYTHON = Need(
    runs="Bash and the C library, to start the Python tool of rules_pkg",
    until=(
        "https://github.com/gvisor/gvisor/pull/18859 (static interpreter) and"
        " https://github.com/bazel-contrib/rules_python/issues/2500 (no Bash)"
    ),
)
_TEST = Need(
    runs="tests, which Bazel starts with Bash",
    until="a Bazel that starts tests without Bash",
)

# READ GUIDANCE ABOVE BEFORE YOU ADD AN ENTRY. The goal is an empty list.
HOST_TOOLS = {
    "//debian:generate-changelog": Need(
        runs="cat and printf, from a genrule",
        until="https://github.com/gvisor/gvisor/pull/18880",
    ),
    "//runsc/cmd/sentry:gvisor_sentry_coverage": _COVERAGE,
    "//runsc/cmd/sentry:gvisor_sentry_race_coverage": _COVERAGE,
    "//runsc:runsc_coverage": _COVERAGE,
    "//runsc:runsc_race_coverage": _COVERAGE,
    "//test/syscalls/linux/rseq:rseq_binary": Need(
        runs="the C compiler, from a genrule",
        until="https://github.com/gvisor/gvisor/pull/16597",
    ),
    "//tools/bazeldefs:test_toolchain_amd64": _TEST,
    "//tools/bazeldefs:test_toolchain_arm64": _TEST,
    "//tools/bazeldefs:version": Need(
        runs="cat, grep, cut and sed, from a genrule",
        until="https://github.com/gvisor/gvisor/pull/18880",
    ),
    "//tools/nogo:objdump": Need(
        runs="go build for cmd/objdump, from Bash, to set an absolute GOCACHE",
        until="https://github.com/bazel-contrib/rules_go/pull/4772",
    ),
    "//tools:go_cover_toolchain": _COVERAGE,
    "//website:css": Need(
        runs="cat and tar, from a genrule",
        until="https://github.com/gvisor/gvisor/pull/18665",
    ),
    "//website:files": Need(
        runs="tar and Docker, from a genrule",
        until="https://github.com/gvisor/gvisor/pull/18665",
    ),
    "//website:syscallmd": Need(
        runs="tar, from a genrule",
        until="https://github.com/gvisor/gvisor/pull/18665",
    ),
    "@libpluginstack//:libpluginstack": Need(
        runs="make and the Bash build script of rules_foreign_cc",
        until="a build of TLDK and DPDK with cc_library; none is in progress",
    ),
    "tools/bazeldefs/defs.bzl%build_test": Need(
        runs="touch, from a genrule",
        until="https://github.com/gvisor/gvisor/pull/18879",
    ),
    "tools/bazeldefs/pkg.bzl%pkg_deb": _PYTHON,
    "tools/bazeldefs/pkg.bzl%pkg_tar": _PYTHON,
    "tools/bazeldefs/pkg.bzl%pkg_zip": _PYTHON,
    "website/defs.bzl%docs": Need(
        runs="a generated Bash script with grep, awk, sed and tar",
        until="https://github.com/gvisor/gvisor/pull/18665",
    ),
}

# The external repositories are those whose root BUILD file is in this
# repository. Add each new one here.
# deps(//...) would fetch every container image that the repository uses.
_QUERY = r"""
let all = //... + @libpluginstack//:all + @ltp//:all + @plugin_dpdk//:all in
attr(exec_compatible_with, "//tools/bazeldefs:has_host_tools\b", $all)
+ attr(exec_group_compatible_with, "//tools/bazeldefs:has_host_tools\b", $all)
"""


def keys(rule: Mapping[str, Any]) -> list[str]:
  """Returns the keys that can list a rule of the query output."""
  # Each stack entry is "<file>:<line>:<column>: <function>".
  frames = [frame.split(":") for frame in rule["instantiationStack"]]
  return [rule["name"]] + [
      f"{path}%{function.strip()}" for path, _, _, function in frames
  ]


def problems(
    rules: Iterable[Mapping[str, Any]], allowed: Iterable[str]
) -> list[str]:
  """Compares the rules that need host tools with the list of allowed keys."""
  unused = set(allowed)
  listed = frozenset(unused)
  result = []
  for rule in rules:
    matches = listed.intersection(keys(rule))
    unused -= matches
    if not matches:
      result.append(
          f"{rule['name']} needs host tools, but is not in HOST_TOOLS."
      )
  result.extend(
      f"{key} is in HOST_TOOLS, but nothing needs it. Remove the entry."
      for key in sorted(unused)
  )
  return result


def main() -> None:
  output = subprocess.run(
      [
          "bazel",
          "query",
          "--output=streamed_jsonproto",
          "--proto:instantiation_stack",
          _QUERY,
      ],
      check=True,
      stdout=subprocess.PIPE,
      text=True,
  ).stdout
  found = problems(
      [json.loads(line)["rule"] for line in output.splitlines()], HOST_TOOLS
  )
  if found:
    sys.exit("\n".join([f"{__file__}:", *found, "", GUIDANCE]))


if __name__ == "__main__":
  main()
