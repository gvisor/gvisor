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

"""Build the Node test addons and archive the runtime test tree."""

import json
import os
from pathlib import Path
import posixpath
import shlex
import subprocess
import sys
import tarfile
import tempfile


_ENVIRONMENT = Path(".gvisor-build-environment.json")
_COMPILER_VARS = ("AR", "CC", "CXX", "LD", "RANLIB", "CFLAGS", "CPPFLAGS", "CXXFLAGS", "LDFLAGS")


def _normalize(member: tarfile.TarInfo) -> tarfile.TarInfo:
  member.uid = 0
  member.gid = 0
  member.uname = ""
  member.gname = ""
  member.mtime = 0
  return member


def _configure(args: list[str]) -> None:
  separator = args.index("--")
  libraries = [Path(lib) for lib in args[:separator]]
  env = {name: os.environ[name] for name in _COMPILER_VARS if name in os.environ}
  # Bazel's LLVM compiler flags leave the C++ runtime linkage to the Bazel
  # C++ rules. Node's Make targets instead link the same declared libraries
  # explicitly. The tests' shared addons use these libraries too.
  env["LDFLAGS"] = " ".join([env["LDFLAGS"], *(shlex.quote(str(lib)) for lib in libraries)])
  env["LD_LIBRARY_PATH"] = ":".join(sorted({str(lib.parent) for lib in libraries}))
  _ENVIRONMENT.write_text(json.dumps(env), encoding="utf-8")
  subprocess.run([sys.executable, *args[separator + 1:]], env=os.environ | env, check=True)


def _package(runtime_dir: str, jobs: int, archives: list[str]) -> None:
  output = Path(os.environ["INSTALLDIR"]) / "node_tests.tar"
  execroot = Path(os.environ["EXT_BUILD_ROOT"])
  compiler_env: dict[str, str] = json.loads(_ENVIRONMENT.read_text(encoding="utf-8"))
  env = os.environ | compiler_env
  _ENVIRONMENT.unlink()
  # GYP treats any nonempty V as verbose, including Node's default V=0.
  make = [os.environ["MAKE"], f"-j{jobs}", "V=", f"PYTHON={sys.executable}"]
  subprocess.run([*make, "all"], env=env, check=True)
  node = Path("out/Release/node").resolve()
  npm = Path("deps/npm/bin/npm-cli.js").resolve()
  with tempfile.TemporaryDirectory() as cache:
    env["npm_config_cache"] = cache
    # Host npm configuration can change which locked dependencies are
    # installed. Use separate config paths reserved for this build.
    env["npm_config_userconfig"] = str(Path(cache) / "user.npmrc")
    env["npm_config_globalconfig"] = str(Path(cache) / "global.npmrc")
    env["npm_config_offline"] = "true"
    env["npm_config_audit"] = "false"
    env["PATH"] = f"{node.parent}:{env['PATH']}"
    subprocess.run(
        [node, npm, "cache", "add", *(execroot / path for path in archives)],
        env=env,
        check=True,
    )
    subprocess.run(
        [*make, "test-build"],
        env=env,
        check=True,
    )

  # Keep the source tree, the test harness and fixtures, and the binaries
  # built by test-build. GYP's object directories contain build intermediates.
  with tarfile.open(output, "w", format=tarfile.PAX_FORMAT) as archive:
    _add_test_tree(archive, Path.cwd(), runtime_dir.lstrip("/"), Path())


def _add_test_tree(archive: tarfile.TarFile, source: Path, root: str, relative: Path) -> None:
  parts = relative.parts
  if parts:
    if parts in (("config.mk",), ("config.status",)):
      return
    if parts[:2] == ("out", "tools") or relative.name in {".deps", "__pycache__", "obj.host", "obj.target"}:
      return
    # The generated Make and addon configuration files contain absolute paths.
    if parts[0] == "out" or (parts[0] == "test" and len(parts) > 3 and parts[3] == "build"):
      if relative.name in {"Makefile", "config.gypi"} or relative.suffix == ".mk":
        return
    # Filter paths before tar can register their inodes. GYP hardlinks the
    # shipped binaries with object-directory entries omitted from the image.
    archive.add(source / relative, f"{root}/{relative}", recursive=False, filter=lambda member: _test_tree_member(member, root))
  directory = source / relative
  if directory.is_dir() and not directory.is_symlink():
    for child in sorted(directory.iterdir()):
      _add_test_tree(archive, source, root, relative / child.name)


def _test_tree_member(member: tarfile.TarInfo, root: str) -> tarfile.TarInfo:
  if member.issym():
    target = posixpath.normpath(posixpath.join(posixpath.dirname(member.name), member.linkname))
    if target != root and not target.startswith(root + "/"):
      raise ValueError(f"symlink leaves the Node test tree: {member.name} -> {member.linkname}")
  return _normalize(member)


if __name__ == "__main__":
  match sys.argv[1:]:
    case ["configure", *options]:
      _configure(options)
    case ["package", runtime_dir, jobs, *archives]:
      _package(runtime_dir, int(jobs), archives)
    case _:
      sys.exit("expected configure or package arguments")
