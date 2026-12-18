// Copyright 2018 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/base/macros.h"
#include "test/util/capability_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/posix_error.h"
#include "test/util/pty_util.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

// StealTTY tests whether privileged processes can steal controlling terminals.
// If the stealing process has CAP_SYS_ADMIN in the root user namespace, the
// test ensures that stealing works. If it has non-root CAP_SYS_ADMIN, it
// ensures stealing fails.
TEST(JobControlRootTest, StealTTY) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  bool true_root = true;
  if (!IsRunningOnGvisor()) {
    // If running in Linux, we may only have CAP_SYS_ADMIN in a non-root user
    // namespace (i.e. we are not truly root). We use init_module as a proxy for
    // whether we are true root, as it returns EPERM immediately.
    ASSERT_THAT(syscall(SYS_init_module, nullptr, 0, nullptr), SyscallFails());
    true_root = errno != EPERM;

    // Make this a session leader, which also drops the controlling terminal.
    // In the gVisor test environment, this test will be run as the session
    // leader already (as the sentry init process).
    ASSERT_THAT(setsid(), SyscallSucceeds());
  }

  FileDescriptor master =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/ptmx", O_RDWR | O_NONBLOCK));
  FileDescriptor replica = ASSERT_NO_ERRNO_AND_VALUE(OpenReplica(master));

  // Make replica the controlling terminal.
  ASSERT_THAT(ioctl(replica.get(), TIOCSCTTY, 0), SyscallSucceeds());

  // Fork, join a new session, and try to steal the parent's controlling
  // terminal, which should succeed when we have CAP_SYS_ADMIN and pass an arg
  // of 1.
  pid_t child = fork();
  if (!child) {
    ASSERT_THAT(setsid(), SyscallSucceeds());
    // We shouldn't be able to steal the terminal with the wrong arg value.
    TEST_PCHECK(ioctl(replica.get(), TIOCSCTTY, 0));
    // We should be able to steal it if we are true root.
    TEST_PCHECK(true_root == !ioctl(replica.get(), TIOCSCTTY, 1));
    _exit(0);
  }

  int wstatus;
  ASSERT_THAT(waitpid(child, &wstatus, 0), SyscallSucceedsWithValue(child));
  ASSERT_EQ(wstatus, 0);
}

// A session leader in a PID namespace other than the root one exits. A member
// of its session in a child PID namespace receives SIGHUP if it is in the
// foreground process group.
TEST(JobControlRootTest, LeaderExitSignalsForegroundGroupInChildPIDNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  FileDescriptor master =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/ptmx", O_RDWR | O_NONBLOCK));
  FileDescriptor replica = ASSERT_NO_ERRNO_AND_VALUE(OpenReplica(master));
  int result[2];
  ASSERT_THAT(pipe(result), SyscallSucceeds());

  pid_t child = fork();
  if (!child) {
    TEST_PCHECK(close(result[0]) == 0);
    TEST_PCHECK(unshare(CLONE_NEWPID) == 0);

    // The init process of the new PID namespace reaps the leader, and then
    // the member, which it adopts when the leader exits.
    pid_t init = fork();
    if (!init) {
      pid_t leader = fork();
      if (!leader) {
        TEST_PCHECK(setsid() >= 0);
        TEST_PCHECK(!ioctl(replica.get(), TIOCSCTTY, 0));
        TEST_PCHECK(unshare(CLONE_NEWPID) == 0);
        int ready[2];
        TEST_PCHECK(pipe(ready) == 0);

        // The member is process 1 of a PID namespace below the namespace of
        // the leader, and stays in the process group of the leader, which is
        // the foreground process group.
        pid_t member = fork();
        if (!member) {
          TEST_PCHECK(getpid() == 1);
          sigset_t set;
          sigemptyset(&set);
          sigaddset(&set, SIGHUP);
          TEST_PCHECK(sigprocmask(SIG_BLOCK, &set, nullptr) == 0);
          TEST_PCHECK(write(ready[1], "x", 1) == 1);
          struct timespec timeout = {};
          timeout.tv_sec = 10;
          char c = 'n';
          if (RetryEINTR(sigtimedwait)(&set, nullptr, &timeout) == SIGHUP) {
            c = 'h';
          }
          TEST_PCHECK(write(result[1], &c, 1) == 1);
          _exit(0);
        }
        TEST_PCHECK(member > 0);
        TEST_PCHECK(close(ready[1]) == 0);
        char c;
        TEST_PCHECK(read(ready[0], &c, 1) == 1);
        _exit(0);
      }
      TEST_PCHECK(leader > 0);
      int wstatus;
      TEST_PCHECK(waitpid(leader, &wstatus, 0) == leader);
      TEST_PCHECK(wstatus == 0);
      while (wait(nullptr) > 0) {
      }
      _exit(0);
    }
    TEST_PCHECK(init > 0);
    int wstatus;
    TEST_PCHECK(waitpid(init, &wstatus, 0) == init);
    TEST_PCHECK(wstatus == 0);
    _exit(0);
  }

  ASSERT_THAT(close(result[1]), SyscallSucceeds());
  int wstatus;
  ASSERT_THAT(waitpid(child, &wstatus, 0), SyscallSucceedsWithValue(child));
  ASSERT_EQ(wstatus, 0);
  char c = 0;
  ASSERT_THAT(ReadFd(result[0], &c, 1), SyscallSucceedsWithValue(1));
  EXPECT_EQ(c, 'h');
  ASSERT_THAT(close(result[0]), SyscallSucceeds());
}

// A session leader that already has a controlling terminal cannot steal
// another one, even with CAP_SYS_ADMIN.
TEST(JobControlRootTest, StealTTYWithOtherControllingTTY) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  FileDescriptor master =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/ptmx", O_RDWR | O_NONBLOCK));
  FileDescriptor replica = ASSERT_NO_ERRNO_AND_VALUE(OpenReplica(master));
  FileDescriptor master2 =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/ptmx", O_RDWR | O_NONBLOCK));
  FileDescriptor replica2 = ASSERT_NO_ERRNO_AND_VALUE(OpenReplica(master2));

  pid_t child = fork();
  if (!child) {
    // Make replica the controlling terminal of a new session.
    TEST_PCHECK(setsid() >= 0);
    TEST_PCHECK(!ioctl(replica.get(), TIOCSCTTY, 0));

    pid_t grandchild = fork();
    if (!grandchild) {
      TEST_PCHECK(setsid() >= 0);
      TEST_PCHECK(!ioctl(replica2.get(), TIOCSCTTY, 0));
      TEST_PCHECK(ioctl(replica.get(), TIOCSCTTY, 1) == -1 && errno == EPERM);
      _exit(0);
    }

    int wstatus;
    TEST_PCHECK(waitpid(grandchild, &wstatus, 0) == grandchild);
    TEST_PCHECK(wstatus == 0);

    // The refused steal did not change the controlling terminal.
    pid_t sid;
    TEST_PCHECK(!ioctl(replica.get(), TIOCGSID, &sid));
    TEST_PCHECK(sid == getpid());
    _exit(0);
  }

  int wstatus;
  ASSERT_THAT(waitpid(child, &wstatus, 0), SyscallSucceedsWithValue(child));
  ASSERT_EQ(wstatus, 0);
}

// TIOCGPGRP on the master returns the ID of the foreground process group as
// seen from the PID namespace of the caller. Here the session is in a child
// PID namespace and the caller is in the parent.
TEST(JobControlRootTest, MasterForegroundProcessGroupFromParentPIDNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  FileDescriptor master =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/ptmx", O_RDWR | O_NONBLOCK));
  FileDescriptor replica = ASSERT_NO_ERRNO_AND_VALUE(OpenReplica(master));

  pid_t child = fork();
  if (!child) {
    TEST_PCHECK(unshare(CLONE_NEWPID) == 0);
    int ready[2];
    TEST_PCHECK(pipe(ready) == 0);
    int done[2];
    TEST_PCHECK(pipe(done) == 0);

    // The leader is process 1 of the new PID namespace.
    pid_t leader = fork();
    if (!leader) {
      TEST_PCHECK(close(ready[0]) == 0);
      TEST_PCHECK(close(done[1]) == 0);
      TEST_PCHECK(setsid() >= 0);
      TEST_PCHECK(!ioctl(replica.get(), TIOCSCTTY, 0));
      TEST_PCHECK(write(ready[1], "x", 1) == 1);
      char c;
      TEST_PCHECK(read(done[0], &c, 1) == 0);
      _exit(0);
    }
    TEST_PCHECK(close(ready[1]) == 0);
    TEST_PCHECK(close(done[0]) == 0);
    char c;
    TEST_PCHECK(read(ready[0], &c, 1) == 1);

    pid_t pgid;
    TEST_PCHECK(!ioctl(master.get(), TIOCGPGRP, &pgid));
    TEST_PCHECK(pgid == leader);

    TEST_PCHECK(close(done[1]) == 0);
    int wstatus;
    TEST_PCHECK(waitpid(leader, &wstatus, 0) == leader);
    TEST_PCHECK(wstatus == 0);
    _exit(0);
  }

  int wstatus;
  ASSERT_THAT(waitpid(child, &wstatus, 0), SyscallSucceedsWithValue(child));
  ASSERT_EQ(wstatus, 0);
}

// The foreground process group of the terminal is in the parent PID namespace,
// so TIOCGPGRP on the master returns 0 to a caller in a child PID namespace.
TEST(JobControlRootTest, MasterForegroundProcessGroupFromChildPIDNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  FileDescriptor master =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/ptmx", O_RDWR | O_NONBLOCK));
  FileDescriptor replica = ASSERT_NO_ERRNO_AND_VALUE(OpenReplica(master));

  pid_t child = fork();
  if (!child) {
    TEST_PCHECK(setsid() >= 0);
    TEST_PCHECK(!ioctl(replica.get(), TIOCSCTTY, 0));
    TEST_PCHECK(unshare(CLONE_NEWPID) == 0);

    pid_t observer = fork();
    if (!observer) {
      pid_t pgid;
      TEST_PCHECK(!ioctl(master.get(), TIOCGPGRP, &pgid));
      TEST_PCHECK(pgid == 0);
      _exit(0);
    }
    int wstatus;
    TEST_PCHECK(waitpid(observer, &wstatus, 0) == observer);
    TEST_PCHECK(wstatus == 0);
    _exit(0);
  }

  int wstatus;
  ASSERT_THAT(waitpid(child, &wstatus, 0), SyscallSucceedsWithValue(child));
  ASSERT_EQ(wstatus, 0);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
