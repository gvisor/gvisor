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

"""Tests publishing one prepared image to multiple registries."""

import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

IMAGES_MAKEFILE = pathlib.Path(sys.argv.pop(1)).resolve()
PRIMARY = "primary.example/cache"
SECONDARY = "secondary.example/cache"


class ImagePushTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    temp = tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR"))
    self.addCleanup(temp.cleanup)
    self.root = pathlib.Path(temp.name)
    self.bin = self.root / "bin"
    self.bin.mkdir()
    self.log = self.root / "commands"
    self.env = dict(os.environ, COMMAND_LOG=str(self.log))
    self.env["PATH"] = str(self.bin) + os.pathsep + self.env["PATH"]

    tools = self.root / "tools"
    tools.mkdir()
    (tools / "images.mk").write_bytes(IMAGES_MAKEFILE.read_bytes())
    for name in ("alpine", "busybox"):
      image = self.root / "images" / "basic" / name
      image.mkdir(parents=True)
      (image / "image.tar").write_text(name)
    # A fake Bazel context builder, invoked by the real image rule.
    (self.root / "Makefile").write_text(
        "copy:\n"
        "\t@echo prepare >> \"$$COMMAND_LOG\"\n"
        "\t@tar -cf \"$(DESTINATION)\" images/basic\n"
    )
    sha256sum = shlex.quote(shutil.which("sha256sum"))
    self._tool(
        "sha256sum",
        'if [[ "$1" == - ]]; then echo hash >> "$COMMAND_LOG"; fi\n'
        f'exec {sha256sum} "$@"',
    )
    self._tool(
        "docker",
        'echo "$*" >> "$COMMAND_LOG"\n'
        'if [[ "$1" == run ]]; then\n'
        '  for prefix in $MISSING_PREFIXES; do\n'
        '    if [[ "$5" == "$prefix/"* ]]; then exit 1; fi\n'
        '  done\n'
        'fi\n'
        'if [[ "$1 $2" == "image push" && "$3" == "$FAIL_PUSH" ]]; then\n'
        '  exit 1\n'
        'fi',
    )

  def _tool(self, name, script):
    path = self.bin / name
    path.write_text("#!/bin/bash\n" + script + "\n")
    path.chmod(0o755)

  def _push(
      self, *missing, additional=SECONDARY, latest=True, fail_push="",
      targets=("push-basic_alpine",), options=()
  ):
    result = subprocess.run(
        [
            os.environ.get("MAKE", "make"),
            "--no-print-directory",
            "-f",
            "tools/images.mk",
            "ARCH=x86_64",
            f"REMOTE_IMAGE_PREFIX={PRIMARY}",
            f"ADDITIONAL_REMOTE_IMAGE_PREFIXES={additional}",
            f"DOCKER_PUSH_AS_LATEST={str(latest).lower()}",
            *options,
            *targets,
        ],
        cwd=self.root,
        env=dict(
            self.env, MISSING_PREFIXES=" ".join(missing), FAIL_PUSH=fail_push
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    if not fail_push:
      self.assertEqual(result.returncode, 0, result.stderr)
    return result, self.log.read_text().splitlines()

  def _refs(self, commands, operation):
    return [
        command.removeprefix(operation)
        for command in commands
        if command.startswith(operation)
    ]

  def test_cached_in_both_registries(self):
    _, commands = self._push()
    self.assertEqual(commands.count("prepare"), 1)
    self.assertEqual(commands.count("hash"), 1)
    refs = self._refs(
        commands, "run --rm gcr.io/go-containerregistry/crane manifest "
    )
    self.assertEqual(len(refs), 2)
    self.assertTrue(refs[0].startswith(PRIMARY + "/"))
    self.assertEqual(refs[1], refs[0].replace(PRIMARY, SECONDARY, 1))
    self.assertFalse(self._refs(commands, "load "))
    self.assertFalse(self._refs(commands, "image push "))

  def test_repairs_missing_secondary(self):
    _, commands = self._push(SECONDARY)
    refs = self._refs(commands, "image push ")
    self.assertEqual(len(refs), 2)
    self.assertTrue(refs[0].startswith(SECONDARY + "/"))
    self.assertEqual(refs[1], refs[0].split(":")[0] + ":latest")
    self.assertEqual(commands.count("hash"), 1)

  def test_loads_once_for_both_missing_registries(self):
    _, commands = self._push(PRIMARY, SECONDARY)
    refs = self._refs(commands, "image push ")
    self.assertEqual(len(self._refs(commands, "load ")), 1)
    self.assertEqual(commands.count("hash"), 1)
    self.assertEqual(len(refs), 4)
    self.assertEqual(
        refs[2:], [ref.replace(PRIMARY, SECONDARY, 1) for ref in refs[:2]]
    )
    self.assertEqual(
        self._refs(commands, "tag ")[-2:],
        [f"{refs[0]} {ref}" for ref in refs[2:]],
    )
    self.assertTrue(refs[1].endswith(":latest"))

  def test_builds_once_for_both_missing_registries(self):
    image = self.root / "images" / "plain"
    image.mkdir()
    (image / "Dockerfile").write_text("FROM scratch\n")

    _, commands = self._push(PRIMARY, SECONDARY, targets=("push-plain",))
    self.assertEqual(commands.count("hash"), 1)
    builds = self._refs(commands, "build ")
    self.assertEqual(len(builds), 1)
    refs = self._refs(commands, "image push ")
    self.assertEqual(len(refs), 4)
    self.assertIn(refs[0], shlex.split(builds[0]))
    self.assertEqual(
        refs[2:], [ref.replace(PRIMARY, SECONDARY, 1) for ref in refs[:2]]
    )

  def test_pushes_single_registry_without_latest(self):
    _, commands = self._push(PRIMARY, additional="", latest=False)
    refs = self._refs(commands, "image push ")
    self.assertEqual(len(refs), 1)
    self.assertTrue(refs[0].startswith(PRIMARY + "/"))
    self.assertFalse(refs[0].endswith(":latest"))

  def test_failed_push_fails_target(self):
    ref = f"{PRIMARY}/basic/alpine_x86_64:latest"
    result, commands = self._push(PRIMARY, SECONDARY, fail_push=ref)
    self.assertNotEqual(result.returncode, 0)
    refs = self._refs(commands, "image push ")
    self.assertEqual(len(refs), 2)
    self.assertEqual(refs[-1], ref)

  def test_keeps_publishing_after_secondary_push_fails(self):
    failed_ref = f"{SECONDARY}/basic/alpine_x86_64:latest"
    result, commands = self._push(
        PRIMARY,
        SECONDARY,
        fail_push=failed_ref,
        targets=("push-all-images",),
        options=("--keep-going", "BAZEL_IMAGES=basic_alpine basic_busybox"),
    )
    self.assertNotEqual(result.returncode, 0)
    refs = self._refs(commands, "image push ")
    self.assertIn(failed_ref, refs)
    self.assertIn(f"{PRIMARY}/basic/busybox_x86_64:latest", refs)


if __name__ == "__main__":
  unittest.main()
