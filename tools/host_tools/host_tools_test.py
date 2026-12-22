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

"""Tests for host_tools.py."""

import unittest

import host_tools

_GENRULE = {
    "name": "//a:b",
    "instantiationStack": ["a/BUILD:1:2: <toplevel>"],
}
_MACRO = {
    "name": "//a:c",
    "instantiationStack": [
        "a/BUILD:3:4: <toplevel>",
        "x/defs.bzl:5:6: outer",
        "/external/y/defs.bzl:7:8: inner",
    ],
}


class ProblemsTest(unittest.TestCase):

  def test_listed(self):
    self.assertEqual(
        host_tools.problems([_GENRULE, _MACRO], ["//a:b", "x/defs.bzl%outer"]),
        [],
    )

  def test_unlisted(self):
    self.assertEqual(
        host_tools.problems([_GENRULE, _MACRO], ["x/defs.bzl%outer"]),
        ["//a:b needs host tools, but is not in HOST_TOOLS."],
    )

  def test_macro_of_same_name_in_other_file(self):
    self.assertEqual(
        host_tools.problems([_MACRO], ["//a:c", "z/defs.bzl%outer"]),
        [
            "z/defs.bzl%outer is in HOST_TOOLS, but nothing needs it."
            " Remove the entry."
        ],
    )


if __name__ == "__main__":
  unittest.main()
