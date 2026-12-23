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

"""Tests for the gVisor sandbox Python binding."""

import glob
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from gvisor import sandbox
from python.runfiles import runfiles


def find_runsc() -> str:
  """Finds the runsc binary in the test environment."""
  if "RUNSC_PATH" in os.environ:
    return os.environ["RUNSC_PATH"]

  # Try to find via runfiles directory recursively.
  for env_var in ["RUNFILES_DIR", "PYTHON_RUNFILES"]:
    runfiles_dir = os.environ.get(env_var)
    if runfiles_dir:
      pattern = os.path.join(runfiles_dir, "**", "release/runsc")
      matches = glob.glob(pattern, recursive=True)
      matches = [m for m in matches if os.path.isfile(m)]
      if matches:
        return matches[0]

  # Fallback to PATH.
  path = shutil.which("runsc")
  if path:
    return path

  raise RuntimeError("runsc binary not found")


def find_sidecars() -> str:
  """Finds the sidecar binaries directory in the test environment."""
  for env_var in ["RUNFILES_DIR", "PYTHON_RUNFILES"]:
    runfiles_dir = os.environ.get(env_var)
    if runfiles_dir:
      pattern = os.path.join(runfiles_dir, "**", "release/gvisor-bin")
      matches = glob.glob(pattern, recursive=True)
      matches = [m for m in matches if os.path.isdir(m)]
      if matches:
        return matches[0]
  return ""


def busybox_dir() -> str:
  """Returns a directory that contains the BusyBox programs as regular files."""
  busybox = runfiles.Create().Rlocation("gvisor/test/busybox/bin")
  # In a runfiles tree, each program can be a symlink to an absolute path in
  # the Bazel output tree, which the sandbox cannot resolve. Return the
  # directory of the symlink targets.
  return os.path.dirname(os.path.realpath(os.path.join(busybox, "sh")))


def new_sandbox(mounts=(), **kwargs) -> sandbox.Sandbox:
  """Creates a sandbox that has BusyBox programs at /bin.

  The sandbox gets none of the host's binary and library directories, so that
  the commands in it do not come from the machine that runs the test.
  """
  return sandbox.Sandbox(
      mounts=[sandbox.Mount.bind(busybox_dir(), "/bin", readonly=True), *mounts],
      host_binary_mounts=False,
      **kwargs,
  )


def setUpModule():
  try:
    os.environ["RUNSC_PATH"] = find_runsc()
  except RuntimeError as e:
    raise unittest.SkipTest(str(e))
  if not os.environ.get("GVISOR_SIDECAR_BINARIES_DIR"):
    sidecars = find_sidecars()
    if sidecars:
      os.environ["GVISOR_SIDECAR_BINARIES_DIR"] = sidecars


class SandboxTest(unittest.TestCase):

  def test_exec_dmesg(self):
    # Create the background sandbox (default network="none" works for
    # non-root and root).
    with new_sandbox() as sb:
      # Execute dmesg in the gVisor sandbox.
      stdout, _ = sb.exec("dmesg")
      self.assertIn("Starting gVisor", stdout)

  def test_exec_timeout(self):
    with new_sandbox() as sb:
      with self.assertRaises(sandbox.Error) as ctx:
        sb.exec("sleep", "10", timeout=1)
      self.assertIn("exec timed out", str(ctx.exception))

  def test_exec_with_args(self):
    with new_sandbox() as sb:
      stdout, _ = sb.exec("echo", "hello", "sandbox")
      self.assertEqual(stdout.strip(), "hello sandbox")

  def test_exec_invalid_command_or_args(self):
    with new_sandbox() as sb:
      with self.assertRaises(sandbox.Error) as ctx:
        sb.exec("nonexistent_command_xyz123")
      self.assertIn("exec failed", str(ctx.exception))

      with self.assertRaises(sandbox.Error) as ctx:
        sb.exec("ls", "--invalid-flag-xyz123")
      self.assertIn("exec failed", str(ctx.exception))

  def test_sandbox_options(self):
    with tempfile.TemporaryDirectory() as runtime_dir:
      sandbox_id = "iwillbeasandbox"
      with new_sandbox(
          runtime_dir=runtime_dir,
          sandbox_id=sandbox_id,
          network=sandbox.NetworkMode.HOST,
      ) as sb:
        self.assertTrue(sb.bundle_dir.startswith(runtime_dir))
        self.assertEqual(sb.id, sandbox_id)

  def test_non_root_networking_error(self):
    if os.geteuid() == 0:
      self.skipTest("this test must be run as non-root")

    before_tmp = set(os.listdir(tempfile.gettempdir()))
    with self.assertRaises(sandbox.Error) as ctx:
      sandbox.Sandbox(network=sandbox.NetworkMode.SANDBOX)
    after_tmp = set(os.listdir(tempfile.gettempdir()))

    self.assertIn(
        "sandbox networking requires running as root", str(ctx.exception)
    )
    leaked = [
        f for f in after_tmp - before_tmp if f.startswith("gvisor-sandbox-")
    ]
    self.assertEqual(leaked, [])

  def test_create_bundle(self):
    # Test the internal _create_bundle method to verify config.json
    for net_mode in [
        sandbox.NetworkMode.NONE,
        sandbox.NetworkMode.HOST,
        sandbox.NetworkMode.SANDBOX,
    ]:
      with self.subTest(network=net_mode):
        sandbox_id = "test-sandbox"

        if net_mode == sandbox.NetworkMode.SANDBOX and os.geteuid() != 0:
          self.skipTest("network=sandbox needs root")

        with tempfile.TemporaryDirectory() as temp_dir:
          try:
            sb = new_sandbox(
                runtime_dir=temp_dir,
                sandbox_id=sandbox_id,
                network=net_mode,
            )
          except sandbox.Error as e:
            self.fail(f"Failed to create sandbox: {e}")

          try:
            bundle_dir = sb.bundle_dir
            expected_bundle_dir = os.path.join(temp_dir, sandbox_id)
            self.assertEqual(bundle_dir, expected_bundle_dir)

            config_path = os.path.join(bundle_dir, "config.json")
            self.assertTrue(os.path.exists(config_path))

            with open(config_path, "r") as f:
              spec = json.load(f)

            self.assertEqual(spec.get("ociVersion"), "1.0.0")
            self.assertEqual(spec.get("root", {}).get("path"), "rootfs")
            self.assertTrue(spec.get("root", {}).get("readonly"))

            namespaces = spec.get("linux", {}).get("namespaces", [])
            namespace_types = {ns.get("type") for ns in namespaces}

            expected_types = {"pid", "mount", "uts", "ipc"}
            if os.geteuid() != 0:
              expected_types.add("user")
            if net_mode == sandbox.NetworkMode.SANDBOX:
              expected_types.add("network")

            self.assertEqual(namespace_types, expected_types)
          finally:
            sb.close()

          self.assertFalse(os.path.exists(bundle_dir))

  def test_init_env_list_and_dict(self):
    with tempfile.TemporaryDirectory() as temp_dir:
      sb = new_sandbox(
          runtime_dir=temp_dir,
          env=["FOO=bar", "BAZ=123"],
      )
      config_path = os.path.join(sb.bundle_dir, "config.json")
      with open(config_path, "r") as f:
        spec = json.load(f)
      self.assertEqual(
          spec["process"]["env"],
          ["PATH=/bin:/usr/bin:/usr/local/bin", "FOO=bar", "BAZ=123"],
      )
      sb.close()

      sb_dict = new_sandbox(
          runtime_dir=temp_dir,
          env={"FOO": "bar", "BAZ": "123"},
      )
      config_path = os.path.join(sb_dict.bundle_dir, "config.json")
      with open(config_path, "r") as f:
        spec = json.load(f)
      self.assertEqual(
          spec["process"]["env"],
          ["PATH=/bin:/usr/bin:/usr/local/bin", "FOO=bar", "BAZ=123"],
      )
      sb_dict.close()

  def test_init_env_overrides_path(self):
    with tempfile.TemporaryDirectory() as temp_dir:
      sb = new_sandbox(
          runtime_dir=temp_dir,
          env={"PATH": "/bin:/usr/bin:/custom/path"},
      )
      config_path = os.path.join(sb.bundle_dir, "config.json")
      with open(config_path, "r") as f:
        spec = json.load(f)
      self.assertEqual(
          spec["process"]["env"], ["PATH=/bin:/usr/bin:/custom/path"]
      )
      sb.close()

  def test_init_env_malformed_raises_error(self):
    with self.assertRaises(ValueError) as ctx:
      sandbox.Sandbox(env=["NO_EQUALS"])
    self.assertIn("Invalid environment variable format", str(ctx.exception))

    with self.assertRaises(ValueError) as ctx:
      sandbox.Sandbox(env={"KEY=FOO": "val"})
    self.assertIn(
        "Environment variable key cannot contain '='", str(ctx.exception)
    )

    with self.assertRaises(TypeError) as ctx:
      sandbox.Sandbox(env=123)
    self.assertIn(
        "env must be a list of 'KEY=VALUE' strings or a dict",
        str(ctx.exception),
    )

  @mock.patch("subprocess.run")
  def test_exec_env_flags(self, mock_run):
    mock_run.return_value = mock.Mock(returncode=0)
    sb = sandbox.Sandbox()
    mock_run.reset_mock()
    sb.exec("/bin/sh", "-c", "echo hi", env={"LOCAL_VAR": "test"})
    args = mock_run.call_args_list[0][0][0]
    self.assertIn("--env", args)
    self.assertIn("LOCAL_VAR=test", args)

    mock_run.reset_mock()
    sb.exec("/bin/sh", "-c", "echo hi", env=["LOCAL_VAR=test"])
    args = mock_run.call_args_list[0][0][0]
    self.assertIn("--env", args)
    self.assertIn("LOCAL_VAR=test", args)

    with self.assertRaises(ValueError) as ctx:
      sb.exec("/bin/sh", "-c", "echo hi", env=["NO_EQUALS"])
    self.assertIn("Invalid environment variable format", str(ctx.exception))
    sb.close()

  def test_runtime_dir_ownership_and_cleanup(self):
    # Auto-created runtime directory should be deleted on close.
    sb = new_sandbox()
    auto_runtime_dir = sb._runtime_dir
    self.assertTrue(os.path.exists(auto_runtime_dir))
    sb.close()
    self.assertFalse(os.path.exists(auto_runtime_dir))

    # Custom runtime directory should not be deleted on close.
    with tempfile.TemporaryDirectory() as custom_dir:
      sb = new_sandbox(runtime_dir=custom_dir)
      sb.close()
      self.assertTrue(os.path.exists(custom_dir))

  def test_close_idempotent(self):
    sb = new_sandbox()
    sb.close()
    # Repeating close() should be a safe no-op.
    sb.close()

  @mock.patch("tempfile.mkdtemp")
  def test_runtime_dir_creation_error(self, mock_mkdtemp):
    mock_mkdtemp.side_effect = OSError("mock disk error")
    with self.assertRaises(sandbox.Error) as ctx:
      sandbox.Sandbox()
    self.assertIn("failed to create runtime directory", str(ctx.exception))

  @mock.patch("os.makedirs")
  def test_state_dir_creation_error(self, mock_makedirs):
    def side_effect(path, **_kwargs):
      if path.endswith("state"):
        raise OSError("mock permission denied")

    mock_makedirs.side_effect = side_effect
    with tempfile.TemporaryDirectory() as runtime_dir:
      with self.assertRaises(sandbox.Error) as ctx:
        sandbox.Sandbox(runtime_dir=runtime_dir)
      self.assertIn(
          "failed to create sandbox state directory", str(ctx.exception)
      )

  def test_create_bundle_makedirs_error(self):
    with tempfile.TemporaryDirectory() as temp_dir:
      # Bypass __init__ to test _create_bundle logic
      sb = sandbox.Sandbox.__new__(sandbox.Sandbox)
      sb._id = "test-bundle"
      sb._runtime_dir = temp_dir
      sb._network = "none"
      with mock.patch("os.makedirs") as mock_makedirs:
        mock_makedirs.side_effect = OSError("mock disk error")
        with self.assertRaises(sandbox.Error) as ctx:
          sb._create_bundle()
        self.assertIn("failed to create bundle directories", str(ctx.exception))

  @mock.patch("subprocess.run")
  def test_sandbox_subprocess_timeout(self, mock_run):
    def side_effect(*args, **_kwargs):
      if "run" in args[0]:
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=30)
      return mock.Mock(returncode=0)

    mock_run.side_effect = side_effect
    with self.assertRaises(sandbox.Error) as ctx:
      sandbox.Sandbox()
    self.assertIn("sandbox creation timed out", str(ctx.exception))

  @mock.patch("subprocess.run")
  def test_sandbox_subprocess_error(self, mock_run):
    def side_effect(*args, **_kwargs):
      if "run" in args[0]:
        raise subprocess.CalledProcessError(returncode=1, cmd=args[0])
      return mock.Mock(returncode=0)

    mock_run.side_effect = side_effect
    with self.assertRaises(sandbox.Error) as ctx:
      sandbox.Sandbox()
    self.assertIn("failed to create sandbox via subprocess", str(ctx.exception))

  def test_invalid_networking_mode(self):  # pylint: disable=unused-argument
    with self.assertRaises(ValueError) as ctx:
      sandbox.Sandbox(network="invalid-net")
    self.assertIn(
        "Invalid network mode 'invalid-net'. Valid options are 'none', 'host',"
        " 'sandbox'.",
        str(ctx.exception),
    )

  def test_invalid_networking_type(self):
    with self.assertRaises(TypeError) as ctx:
      sandbox.Sandbox(network=123)
    self.assertIn("network must be a NetworkMode or str", str(ctx.exception))

  @mock.patch("subprocess.run")
  def test_default_gofer_namespace(self, mock_run):
    with sandbox.Sandbox():
      args = mock_run.call_args.args[0]
      self.assertIn("--gofer-network-namespace=new", args)
      self.assertNotIn("--shared-root", args)

  @mock.patch("subprocess.run")
  def test_shared_root(self, mock_run):
    with tempfile.TemporaryDirectory() as shared_root:
      with sandbox.Sandbox(shared_root=os.path.relpath(shared_root)):
        args = mock_run.call_args.args[0]
        self.assertIn("--shared-root", args)
        self.assertEqual(args[args.index("--shared-root") + 1], shared_root)
        self.assertNotIn("--gofer-network-namespace=new", args)

  @mock.patch("subprocess.run")
  def test_empty_shared_root(self, mock_run):
    with self.assertRaisesRegex(ValueError, "shared_root must not be empty"):
      sandbox.Sandbox(shared_root="")
    mock_run.assert_not_called()

  @mock.patch("os.geteuid", return_value=0)
  @mock.patch("subprocess.run")
  def test_network_modes(self, mock_run, mock_geteuid):  # pylint: disable=unused-argument
    mock_run.return_value = mock.Mock(returncode=0)
    for net in ["none", "sandbox", "host", sandbox.NetworkMode.HOST]:
      mock_run.reset_mock()
      sb = sandbox.Sandbox(network=net)
      args = mock_run.call_args_list[0][0][0]
      net_val = net.value if isinstance(net, sandbox.NetworkMode) else net
      self.assertIn(f"--network={net_val}", args)
      sb.close()

  @mock.patch("os.geteuid", return_value=0)
  @mock.patch("subprocess.run")
  def test_network_mode_enum_bundle(
      self, mock_run, mock_geteuid
  ):  # pylint: disable=unused-argument
    mock_run.return_value = mock.Mock(returncode=0)
    sb = sandbox.Sandbox(network=sandbox.NetworkMode.NONE)
    args = mock_run.call_args_list[0][0][0]
    self.assertIn("--network=none", args)
    config_path = os.path.join(sb.bundle_dir, "config.json")
    with open(config_path, "r") as f:
      spec = json.load(f)
    namespaces = spec.get("linux", {}).get("namespaces", [])
    namespace_types = {ns.get("type") for ns in namespaces}
    self.assertNotIn("network", namespace_types)
    sb.close()

  @mock.patch("os.geteuid", return_value=1000)
  def test_network_sandbox_nonroot_raises_error(
      self, mock_geteuid
  ):  # pylint: disable=unused-argument
    with self.assertRaises(sandbox.Error) as ctx:
      sandbox.Sandbox(network="sandbox")
    self.assertIn(
        "sandbox networking requires running as root", str(ctx.exception)
    )

  def test_network_mode_none_real_sandbox(self):
    """Verifies starting a real sandbox with network='none' without mocks."""
    with new_sandbox(network="none") as sb:
      stdout, _ = sb.exec("echo", "hello network none")
      self.assertEqual(stdout.strip(), "hello network none")
      config_path = os.path.join(sb.bundle_dir, "config.json")
      with open(config_path, "r") as f:
        spec = json.load(f)
      namespaces = spec.get("linux", {}).get("namespaces", [])
      namespace_types = {ns.get("type") for ns in namespaces}
      self.assertNotIn("network", namespace_types)

  def test_network_mode_host_real_sandbox(self):
    """Verifies starting a real sandbox with network='host' without mocks."""
    with new_sandbox(network="host") as sb:
      stdout, _ = sb.exec("echo", "hello network host")
      self.assertEqual(stdout.strip(), "hello network host")
      config_path = os.path.join(sb.bundle_dir, "config.json")
      with open(config_path, "r") as f:
        spec = json.load(f)
      namespaces = spec.get("linux", {}).get("namespaces", [])
      namespace_types = {ns.get("type") for ns in namespaces}
      self.assertNotIn("network", namespace_types)

  def test_find_runsc_not_found(self):
    old_runsc_path = os.environ.get("RUNSC_PATH")
    try:
      if "RUNSC_PATH" in os.environ:
        del os.environ["RUNSC_PATH"]

      with mock.patch("shutil.which", return_value=None):
        with self.assertRaises(sandbox.Error) as ctx:
          sandbox.Sandbox()
        self.assertIn("runsc binary is not found", str(ctx.exception))
    finally:
      if old_runsc_path is not None:
        os.environ["RUNSC_PATH"] = old_runsc_path

  def test_custom_bind_mount_readonly(self):
    with tempfile.TemporaryDirectory() as temp_host_dir:
      witness_file = os.path.join(temp_host_dir, "witness.txt")
      with open(witness_file, "w") as f:
        f.write("hello-mount")

      with new_sandbox(
          mounts=[
              sandbox.Mount.bind(
                  source=temp_host_dir,
                  destination="/mnt/host_share",
                  readonly=True,
              ),
          ],
      ) as sb:
        stdout, _ = sb.exec("cat", "/mnt/host_share/witness.txt")
        self.assertEqual(stdout.strip(), "hello-mount")

        with self.assertRaises(sandbox.Error) as ctx:
          sb.exec("sh", "-c", "echo test > /mnt/host_share/test.txt")
        self.assertIn("exec failed", str(ctx.exception))

  def test_custom_bind_mount_readwrite(self):
    with tempfile.TemporaryDirectory() as temp_host_dir:
      with new_sandbox(
          mounts=[
              sandbox.Mount.bind(
                  source=temp_host_dir,
                  destination="/mnt/host_share",
                  readonly=False,
              ),
          ],
      ) as sb:
        sb.exec(
            "sh",
            "-c",
            "echo hello-write > /mnt/host_share/file.txt",
        )

      host_file = os.path.join(temp_host_dir, "file.txt")
      self.assertTrue(os.path.exists(host_file))
      with open(host_file, "r") as f:
        self.assertEqual(f.read().strip(), "hello-write")

  def test_custom_tmpfs_mount(self):
    with new_sandbox(
        mounts=[sandbox.Mount.tmpfs("/mnt/scratch")],
    ) as sb:
      sb.exec("sh", "-c", "echo hello-tmpfs > /mnt/scratch/tmp.txt")
      stdout, _ = sb.exec("cat", "/mnt/scratch/tmp.txt")
      self.assertEqual(stdout.strip(), "hello-tmpfs")

  def test_custom_proc_mount(self):
    with new_sandbox(
        mounts=[sandbox.Mount.proc("/custom_proc")],
    ) as sb:
      stdout, _ = sb.exec("cat", "/custom_proc/self/status")
      self.assertIn("Name:", stdout)

  def test_dict_mount_configuration(self):
    with tempfile.TemporaryDirectory() as temp_host_dir:
      witness_file = os.path.join(temp_host_dir, "witness.txt")
      with open(witness_file, "w") as f:
        f.write("hello-dict-mount")

      with new_sandbox(
          mounts=[
              {
                  "source": temp_host_dir,
                  "destination": "/mnt/dict_share",
                  "type": "bind",
                  "readonly": True,
              },
          ],
      ) as sb:
        stdout, _ = sb.exec("cat", "/mnt/dict_share/witness.txt")
        self.assertEqual(stdout.strip(), "hello-dict-mount")

  def test_mount_validation_errors(self):
    with self.assertRaises(ValueError) as ctx:
      sandbox.Sandbox(
          mounts=[sandbox.Mount(destination="")],
      )
    self.assertIn("Mount destination cannot be empty", str(ctx.exception))

    with self.assertRaises(ValueError) as ctx:
      sandbox.Sandbox(
          mounts=[sandbox.Mount.bind(source="", destination="/mnt")],
      )
    self.assertIn("Bind mount source cannot be empty", str(ctx.exception))

    with self.assertRaises(ValueError) as ctx:
      sandbox.Sandbox(
          mounts=[{"destination": "/mnt", "type": "invalid_type"}],
      )
    self.assertIn("Invalid mount type", str(ctx.exception))

    with self.assertRaises(ValueError) as ctx:
      sandbox.Sandbox(
          mounts=[{"destination": "/mnt", "extra_key": "val"}],
      )
    self.assertIn("Unrecognized keys in mount dict", str(ctx.exception))
    self.assertIn("extra_key", str(ctx.exception))

    with self.assertRaises(ValueError) as ctx:
      sandbox.Sandbox(
          mounts=[{"source": "/host/path"}],
      )
    self.assertIn("Mount dictionary missing 'destination'", str(ctx.exception))

    with self.assertRaises(TypeError) as ctx:
      sandbox.Sandbox(
          mounts="invalid_string_not_list",
      )
    self.assertIn("mounts must be a list or tuple", str(ctx.exception))

    with self.assertRaises(TypeError) as ctx:
      sandbox.Sandbox(
          mounts=[123],
      )
    self.assertIn(
        "Mount item must be a Mount instance or dict", str(ctx.exception)
    )

  def test_container_default_working_dir(self):
    with new_sandbox() as sb:
      stdout, _ = sb.exec("pwd")
      self.assertEqual(stdout.strip(), "/")

      config_path = os.path.join(sb.bundle_dir, "config.json")
      with open(config_path, "r") as f:
        spec = json.load(f)
      self.assertEqual(spec["process"]["cwd"], "/")

    with new_sandbox(working_dir=None) as sb:
      stdout, _ = sb.exec("pwd")
      self.assertEqual(stdout.strip(), "/")

      config_path = os.path.join(sb.bundle_dir, "config.json")
      with open(config_path, "r") as f:
        spec = json.load(f)
      self.assertEqual(spec["process"]["cwd"], "/")

  def test_container_working_dir(self):
    with new_sandbox(
        working_dir="/tmp",
    ) as sb:
      stdout, _ = sb.exec("pwd")
      self.assertEqual(stdout.strip(), "/tmp")

      config_path = os.path.join(sb.bundle_dir, "config.json")
      with open(config_path, "r") as f:
        spec = json.load(f)
      self.assertEqual(spec["process"]["cwd"], "/tmp")

  def test_container_working_dir_relative(self):
    with new_sandbox(
        working_dir="tmp/custom",
    ) as sb:
      stdout, _ = sb.exec("pwd")
      self.assertEqual(stdout.strip(), "/tmp/custom")

      config_path = os.path.join(sb.bundle_dir, "config.json")
      with open(config_path, "r") as f:
        spec = json.load(f)
      self.assertEqual(spec["process"]["cwd"], "/tmp/custom")

  def test_bad_working_dir(self):
    with self.assertRaises(ValueError) as ctx:
      sandbox.Sandbox(
          working_dir="",
      )
    self.assertIn("working directory cannot be empty", str(ctx.exception))

    with self.assertRaises(TypeError) as ctx:
      sandbox.Sandbox(
          working_dir=123,
      )
    self.assertIn("working_dir must be a str", str(ctx.exception))

  def test_exec_cwd_override(self):
    with new_sandbox(
        working_dir="/",
    ) as sb:
      stdout, _ = sb.exec("pwd")
      self.assertEqual(stdout.strip(), "/")

      stdout_custom, _ = sb.exec("pwd", cwd="/tmp")
      self.assertEqual(stdout_custom.strip(), "/tmp")

      stdout_rel, _ = sb.exec("pwd", cwd="bin")
      self.assertEqual(stdout_rel.strip(), "/bin")

  def test_exec_bad_cwd(self):
    with new_sandbox() as sb:
      with self.assertRaises(ValueError) as ctx:
        sb.exec("pwd", cwd="")
      self.assertIn("cwd cannot be empty", str(ctx.exception))

      with self.assertRaises(TypeError) as ctx:
        sb.exec("pwd", cwd=123)
      self.assertIn("cwd must be a str", str(ctx.exception))

  def test_without_host_binary_mounts(self):
    # The sandbox needs no program from the caller to start. BusyBox is at
    # /busybox, so the sandbox has no /bin.
    with sandbox.Sandbox(
        mounts=[sandbox.Mount.bind(busybox_dir(), "/busybox", readonly=True)],
        host_binary_mounts=False,
    ) as sb:
      for d in ["/bin", "/usr", "/lib", "/lib64", "/etc/alternatives"]:
        with self.assertRaises(sandbox.Error) as ctx:
          sb.exec("/busybox/ls", "-d", d)
        self.assertIn("No such file or directory", str(ctx.exception))

      # PID 1 is the init program of the binding.
      stdout, _ = sb.exec("/busybox/cat", "/proc/1/cmdline")
      self.assertEqual(stdout, "sandboxexec-init\x00")

      # Only the BusyBox programs are available.
      sb.exec("/busybox/sh", "-c", "PATH=/busybox; command -v cat")
      with self.assertRaises(sandbox.Error):
        sb.exec("/busybox/sh", "-c", "PATH=/busybox; command -v bash")

  @mock.patch("subprocess.run")
  def test_init_spec(self, mock_run):
    mock_run.return_value = mock.Mock(returncode=0)
    sb = sandbox.Sandbox(host_binary_mounts=False)
    try:
      with open(os.path.join(sb.bundle_dir, "config.json"), "r") as f:
        spec = json.load(f)
    finally:
      sb.close()
    self.assertEqual(spec["process"]["args"], ["sandboxexec-init"])
    # The init program is a file that runsc gets, not a mount.
    self.assertEqual(
        [m["destination"] for m in spec["mounts"]], ["/proc", "/dev"]
    )
    run_args = mock_run.call_args_list[0]
    (fd,) = run_args.kwargs["pass_fds"]
    self.assertIn(f"--exec-fd={fd}", run_args.args[0])

  def test_init_file_closed(self):
    # The sandbox keeps no descriptor open, whether it starts or not.
    fds = set(os.listdir("/proc/self/fd"))
    with new_sandbox():
      self.assertEqual(set(os.listdir("/proc/self/fd")), fds)
    # runsc fails to bind a source that does not exist.
    with tempfile.TemporaryDirectory() as temp_dir:
      missing = os.path.join(temp_dir, "missing")
      with self.assertRaises(sandbox.Error):
        new_sandbox(mounts=[sandbox.Mount.bind(missing, "/missing")])
    self.assertEqual(set(os.listdir("/proc/self/fd")), fds)

  def test_caller_root_unchanged(self):
    # The init program needs nothing in a root that the caller owns.
    with tempfile.TemporaryDirectory() as root:
      with sandbox.Sandbox(
          mounts=[sandbox.Mount.bind(root, "/", readonly=True)],
          host_binary_mounts=False,
      ):
        pass
      self.assertEqual(os.listdir(root), [])

  def test_existing_rootfs_mode(self):
    with tempfile.TemporaryDirectory() as runtime_dir:
      rootfs = os.path.join(runtime_dir, "existing-rootfs", "rootfs")
      os.makedirs(rootfs)
      os.chmod(rootfs, 0o700)
      with new_sandbox(
          runtime_dir=runtime_dir, sandbox_id="existing-rootfs"
      ) as sb:
        sb.exec("echo")
        self.assertEqual(os.stat(rootfs).st_mode & 0o777, 0o700)
      # A constructor that fails keeps the mode too.
      os.makedirs(rootfs)
      os.chmod(rootfs, 0o700)
      with self.assertRaises(ValueError):
        new_sandbox(
            runtime_dir=runtime_dir,
            sandbox_id="existing-rootfs",
            env=["NOT_KEY_VALUE"],
        )
      self.assertEqual(os.stat(rootfs).st_mode & 0o777, 0o700)

  def test_init_umask(self):
    # Any user of the sandbox can look up paths in a new root, whatever the
    # umask is.
    old_umask = os.umask(0o077)
    try:
      with tempfile.TemporaryDirectory() as runtime_dir:
        with new_sandbox(runtime_dir=runtime_dir, sandbox_id="umask") as sb:
          rootfs = os.path.join(runtime_dir, "umask", "rootfs")
          self.assertEqual(os.stat(rootfs).st_mode & 0o777, 0o755)
          self.assertEqual(sb.exec("echo", "alive"), ("alive\n", ""))
    finally:
      os.umask(old_umask)

  def test_rootfs_not_directory(self):
    with tempfile.TemporaryDirectory() as runtime_dir:
      os.mkdir(os.path.join(runtime_dir, "file-rootfs"))
      open(os.path.join(runtime_dir, "file-rootfs", "rootfs"), "w").close()
      with self.assertRaisesRegex(sandbox.Error, "File exists"):
        new_sandbox(runtime_dir=runtime_dir, sandbox_id="file-rootfs")

  def test_retry_same_id(self):
    # A constructor that fails does not prevent a retry with the same ID.
    with tempfile.TemporaryDirectory() as runtime_dir:
      with self.assertRaises(ValueError):
        new_sandbox(
            runtime_dir=runtime_dir, sandbox_id="retry", env=["NOT_KEY_VALUE"]
        )
      # runsc fails to bind a source that does not exist.
      missing = os.path.join(runtime_dir, "missing")
      with self.assertRaises(sandbox.Error):
        new_sandbox(
            mounts=[sandbox.Mount.bind(missing, "/missing")],
            runtime_dir=runtime_dir,
            sandbox_id="retry",
        )
      with new_sandbox(runtime_dir=runtime_dir, sandbox_id="retry") as sb:
        self.assertEqual(sb.exec("echo", "alive"), ("alive\n", ""))

  def test_closed_stdio(self):
    # The sandbox starts if descriptors 0 and 1 are closed.
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
      try:
        os.close(r)
        os.close(0)
        os.close(1)
        with new_sandbox() as sb:
          stdout, _ = sb.exec("echo", "alive")
        os.write(w, stdout.encode())
      except BaseException as e:  # pylint: disable=broad-exception-caught
        os.write(w, repr(e).encode())
      finally:
        os._exit(0)
    os.close(w)
    with os.fdopen(r) as f:
      got = f.read()
    os.waitpid(pid, 0)
    self.assertEqual(got, "alive\n")

  @mock.patch("subprocess.run")
  def test_host_binary_mounts_spec(self, mock_run):
    mock_run.return_value = mock.Mock(returncode=0)
    host_dirs = ["/bin", "/usr", "/lib", "/lib64", "/etc/alternatives"]
    for host_binary_mounts in [True, False]:
      with self.subTest(host_binary_mounts=host_binary_mounts):
        sb = sandbox.Sandbox(host_binary_mounts=host_binary_mounts)
        try:
          with open(os.path.join(sb.bundle_dir, "config.json"), "r") as f:
            spec = json.load(f)
        finally:
          sb.close()
        mounts = {m["destination"]: m for m in spec["mounts"]}
        for d in host_dirs:
          # Only the directories that exist on the host are mounted.
          want = host_binary_mounts and os.path.exists(d)
          self.assertEqual(d in mounts, want, d)
          if want:
            want_opts = ["rbind", "ro", "nosuid", "nodev"]
            if d == "/etc/alternatives":
              want_opts = ["rbind", "ro"]
            self.assertEqual(
                mounts[d],
                {
                    "destination": d,
                    "type": "bind",
                    "source": d,
                    "options": want_opts,
                },
            )

  def test_host_binary_mounts_type_error(self):
    with self.assertRaises(TypeError) as ctx:
      sandbox.Sandbox(host_binary_mounts="no")
    self.assertIn("host_binary_mounts must be a bool", str(ctx.exception))

  def test_mount_factory_methods(self):
    b = sandbox.Mount.bind("/host", "/dest", readonly=True)
    self.assertEqual(b.destination, "/dest")
    self.assertEqual(b.source, "/host")
    self.assertEqual(b.type, sandbox.MountType.BIND)
    self.assertTrue(b.readonly)

    t = sandbox.Mount.tmpfs("/tmpfs_dest")
    self.assertEqual(t.destination, "/tmpfs_dest")
    self.assertEqual(t.type, sandbox.MountType.TMPFS)

    p = sandbox.Mount.proc("/proc_dest")
    self.assertEqual(p.destination, "/proc_dest")
    self.assertEqual(p.type, sandbox.MountType.PROC)


if __name__ == "__main__":
  unittest.main()
