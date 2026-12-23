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

"""Tests for the init program of the gVisor sandbox Python binding."""

import os
import platform
import tempfile
import unittest

from gvisor import sandbox
from python.runfiles import runfiles


def golden(goarch: str) -> bytes:
  """Returns the init program for goarch that the Go binding's test checks."""
  path = runfiles.Create().Rlocation(
      f"gvisor/sandboxexec/sandbox/testdata/init_{goarch}.hex"
  )
  with open(path) as f:
    return bytes.fromhex(f.read().strip())


class InitTest(unittest.TestCase):

  def test_init_program(self):
    for machine, goarch in [("x86_64", "amd64"), ("aarch64", "arm64")]:
      with self.subTest(machine=machine):
        # pylint: disable-next=protected-access
        self.assertEqual(sandbox._init_program(machine), golden(goarch))
    with self.assertRaises(sandbox.Error):
      # pylint: disable-next=protected-access
      sandbox._init_program("mips")

  def test_init_file(self):
    with tempfile.TemporaryDirectory() as temp_dir:
      # pylint: disable-next=protected-access
      fd = sandbox._init_file(temp_dir)
      try:
        # The file has no name.
        self.assertEqual(os.listdir(temp_dir), [])
        # pylint: disable-next=protected-access
        want = sandbox._init_program(platform.machine())
        self.assertEqual(os.pread(fd, len(want) + 1, 0), want)
        self.assertEqual(os.fstat(fd).st_mode & 0o777, 0o555)
        with self.assertRaises(OSError):
          os.pwrite(fd, b"\0", 0)
      finally:
        os.close(fd)


if __name__ == "__main__":
  unittest.main()
