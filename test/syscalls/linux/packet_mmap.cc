// Copyright 2024 The gVisor Authors.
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

#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/strings/string_view.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/syscalls/linux/ip_socket_test_util.h"
#include "test/util/capability_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/logging.h"
#include "test/util/posix_error.h"
#include "test/util/socket_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {
namespace {

// Frame size used by most tests below. They put 32 frames in a block, and
// PACKET_RX_RING requires the block size to be a multiple of the page size, so
// 32 frames must be a multiple of the largest supported page size (64K).
constexpr uint32_t kLargeFrameSize = 65536 + 2048;

PosixErrorOr<void*> MakePacketMmapRing(int fd, const sockaddr* bind_addr,
                                       int bind_addr_size, tpacket_req* req,
                                       int version = TPACKET_V1) {
  RETURN_ERROR_IF_SYSCALL_FAIL(
      setsockopt(fd, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)));
  RETURN_ERROR_IF_SYSCALL_FAIL(
      setsockopt(fd, SOL_PACKET, PACKET_RX_RING, req, sizeof(*req)));
  RETURN_ERROR_IF_SYSCALL_FAIL(bind(fd, bind_addr, bind_addr_size));
  uint32_t sz = req->tp_block_size * req->tp_block_nr;
  return mmap(0, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
}

// Tests that setting the RX ring works and fails if constraints are not met.
TEST(PacketMmapTest, SetRXRingFailsBadRequests) {
  SKIP_IF(
      !ASSERT_NO_ERRNO_AND_VALUE(HavePacketSocketCapability(SOCK_DGRAM, 0)));
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  // tp_block_size must be a multiple of tp_frame_size.
  tpacket_req req = {
      .tp_block_size = 100,
      .tp_block_nr = 1,
      .tp_frame_size = 64,
      .tp_frame_nr = 1,
  };
  ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING, &req,
                         sizeof(req)),
              SyscallFailsWithErrno(EINVAL));
  // tp_frame_size mut be greater than TPACKET_HDR_LENGTH.
  req = {
      .tp_block_size = 100,
      .tp_block_nr = 1,
      .tp_frame_size = 10,
      .tp_frame_nr = 1,
  };
  ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING, &req,
                         sizeof(req)),
              SyscallFailsWithErrno(EINVAL));
  // tp_frame_size must be a multiple of TPACKET_ALIGNMENT.
  req = {
      .tp_block_size = 200,
      .tp_block_nr = 1,
      .tp_frame_size = 100,
      .tp_frame_nr = 1,
  };
  ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING, &req,
                         sizeof(req)),
              SyscallFailsWithErrno(EINVAL));
  // tp_frame_nr must be exactly frames_per_block / tp_block_nr.
  req = {
      .tp_block_size = 100,
      .tp_block_nr = 1,
      .tp_frame_size = 100,
      .tp_frame_nr = 2,
  };
  ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING, &req,
                         sizeof(req)),
              SyscallFailsWithErrno(EINVAL));
  // tp_block_nr must be at least 1.
  req = {
      .tp_block_size = 100,
      .tp_block_nr = 0,
      .tp_frame_size = 100,
      .tp_frame_nr = 1,
  };
  ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING, &req,
                         sizeof(req)),
              SyscallFailsWithErrno(EINVAL));
}

TEST(PacketMmapTest, Basic) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_IP),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  uint32_t tp_frame_size = kLargeFrameSize;
  uint32_t tp_block_size = tp_frame_size * 32;
  uint32_t tp_block_nr = 2;
  uint32_t tp_frame_nr = (tp_block_size * tp_block_nr) / tp_frame_size;
  tpacket_req req = {
      .tp_block_size = tp_block_size,
      .tp_block_nr = tp_block_nr,
      .tp_frame_size = tp_frame_size,
      .tp_frame_nr = tp_frame_nr,
  };
  void* ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req));
  auto ring_cleanup = Cleanup([ring, tp_block_size, tp_block_nr] {
    ASSERT_THAT(munmap(ring, tp_block_size * tp_block_nr), SyscallSucceeds());
  });

  std::string kMessage = "123abc";
  ASSERT_THAT(
      sendto(mmap_sock.get(), kMessage.c_str(), kMessage.size(), 0 /* flags */,
             reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)),
      SyscallSucceeds());

  tpacket_hdr* hdr = reinterpret_cast<tpacket_hdr*>(ring);
  struct pollfd pollset;
  pollset.fd = mmap_sock.get();
  pollset.revents = 0;
  pollset.events = POLLIN | POLLRDNORM | POLLERR;
  ASSERT_THAT(poll(&pollset, 1, -1), SyscallSucceeds());
  EXPECT_EQ(hdr->tp_status & TP_STATUS_USER, 1);
  EXPECT_EQ(hdr->tp_len, kMessage.size());
  EXPECT_EQ(hdr->tp_snaplen, kMessage.size());
  EXPECT_STREQ((char*)(hdr) + hdr->tp_net, kMessage.c_str());
}

TEST(PacketMmapTest, FillBlocks) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_IP),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  uint32_t tp_frame_size = kLargeFrameSize;
  uint32_t tp_block_size = tp_frame_size * 32;
  uint32_t tp_block_nr = 2;
  uint32_t tp_frame_nr = (tp_block_size * tp_block_nr) / tp_frame_size;
  tpacket_req req = {
      .tp_block_size = tp_block_size,
      .tp_block_nr = tp_block_nr,
      .tp_frame_size = tp_frame_size,
      .tp_frame_nr = tp_frame_nr,
  };
  void* ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req));
  auto ring_cleanup = Cleanup([ring, tp_block_size, tp_block_nr] {
    ASSERT_THAT(munmap(ring, tp_block_size * tp_block_nr), SyscallSucceeds());
  });

  std::string kMessage = "123abc";
  for (uint32_t i = 0; i < tp_frame_nr; i++) {
    ASSERT_THAT(
        sendto(mmap_sock.get(), kMessage.c_str(), kMessage.size(),
               0 /* flags */, reinterpret_cast<const sockaddr*>(&bind_addr),
               sizeof(bind_addr)),
        SyscallSucceeds());
  }

  // This send will wrap around to the first frame, but the ring buffer
  // should still be full.
  std::string kNewMessage = "HELLO!!!";
  ASSERT_THAT(
      sendto(mmap_sock.get(), kNewMessage.c_str(), kNewMessage.size(),
             0 /* flags */, reinterpret_cast<const sockaddr*>(&bind_addr),
             sizeof(bind_addr)),
      SyscallSucceeds());

  struct tpacket_hdr* hdr = reinterpret_cast<struct tpacket_hdr*>(ring);
  struct pollfd pollset;
  pollset.fd = mmap_sock.get();
  pollset.revents = 0;
  pollset.events = POLLIN | POLLRDNORM | POLLERR;
  ASSERT_THAT(poll(&pollset, 1, -1), SyscallSucceeds());
  EXPECT_EQ(hdr->tp_status & TP_STATUS_USER, 1);
  // We should not see the new message. It was dropped.
  EXPECT_STREQ((char*)(hdr) + hdr->tp_net, kMessage.c_str());

  // Wait until the last frame has been processed.
  hdr = reinterpret_cast<struct tpacket_hdr*>(
      reinterpret_cast<char*>(ring) + ((tp_frame_nr - 1) * tp_frame_size));
  while (!(hdr->tp_status & TP_STATUS_USER)) {
    absl::SleepFor(absl::Milliseconds(100));
  }

  // Mark all frames as kernel owned.
  for (uint32_t i = 0; i < tp_frame_nr; i++) {
    hdr = reinterpret_cast<tpacket_hdr*>(
        (reinterpret_cast<char*>(ring) + (i * tp_frame_size)));
    ASSERT_EQ(hdr->tp_status & TP_STATUS_USER, 1);
    hdr->tp_status = TP_STATUS_KERNEL;
  }

  ASSERT_THAT(
      sendto(mmap_sock.get(), kNewMessage.data(), kNewMessage.size(),
             0 /* flags */, reinterpret_cast<const sockaddr*>(&bind_addr),
             sizeof(bind_addr)),
      SyscallSucceeds());

  hdr = reinterpret_cast<struct tpacket_hdr*>(ring);
  pollset.fd = mmap_sock.get();
  pollset.revents = 0;
  pollset.events = POLLIN | POLLRDNORM | POLLERR;
  ASSERT_THAT(poll(&pollset, 1, -1), SyscallSucceeds());
  EXPECT_EQ(hdr->tp_status & TP_STATUS_USER, 1);
  // We should now see the new message.
  EXPECT_STREQ((char*)(hdr) + hdr->tp_net, kNewMessage.c_str());
}

TEST(PacketMmapTest, ZeroSizeRing) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_IP),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  tpacket_req req = {};
  ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req));

  std::string kMessage = "123abc";
  ASSERT_THAT(
      sendto(mmap_sock.get(), kMessage.c_str(), kMessage.size(), 0 /* flags */,
             reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)),
      SyscallSucceeds());
}

TEST(PacketMmapTest, ConcurrentReadWrite) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_IP),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  uint32_t tp_frame_size = kLargeFrameSize;
  uint32_t tp_block_size = tp_frame_size * 32;
  uint32_t tp_block_nr = 2;
  uint32_t tp_frame_nr = (tp_block_size * tp_block_nr) / tp_frame_size;
  tpacket_req req = {
      .tp_block_size = tp_block_size,
      .tp_block_nr = tp_block_nr,
      .tp_frame_size = tp_frame_size,
      .tp_frame_nr = tp_frame_nr,
  };
  void* ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req));
  auto ring_cleanup = Cleanup([ring, tp_block_size, tp_block_nr] {
    ASSERT_THAT(munmap(ring, tp_block_size * tp_block_nr), SyscallSucceeds());
  });

  const std::string kMessage = "123abc";

  ScopedThread sender([&] {
    for (uint32_t i = 0; i < tp_frame_nr; i++) {
      ASSERT_THAT(
          sendto(mmap_sock.get(), kMessage.c_str(), kMessage.size(),
                 0 /* flags */, reinterpret_cast<const sockaddr*>(&bind_addr),
                 sizeof(bind_addr)),
          SyscallSucceeds());
    }
  });
  ScopedThread receiver([&] {
    struct tpacket_hdr* hdr = reinterpret_cast<struct tpacket_hdr*>(ring);
    for (uint32_t i = 0; i < tp_frame_nr; i++) {
      struct pollfd pollset;
      pollset.fd = mmap_sock.get();
      pollset.revents = 0;
      pollset.events = POLLIN | POLLRDNORM | POLLERR;
      ASSERT_THAT(poll(&pollset, 1, -1), SyscallSucceeds());
      EXPECT_EQ(hdr->tp_status & TP_STATUS_USER, 1);
      EXPECT_STREQ((char*)(hdr) + hdr->tp_net, kMessage.data());
    }
  });
  sender.Join();
  receiver.Join();
}

TEST(PacketMmapTest, RawPacket) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_RAW, ETH_P_ALL)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_ALL),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)));

  uint32_t tp_frame_size = kLargeFrameSize;
  uint32_t tp_block_size = tp_frame_size * 32;
  uint32_t tp_block_nr = 2;
  uint32_t tp_frame_nr = (tp_block_size * tp_block_nr) / tp_frame_size;
  tpacket_req req = {
      .tp_block_size = tp_block_size,
      .tp_block_nr = tp_block_nr,
      .tp_frame_size = tp_frame_size,
      .tp_frame_nr = tp_frame_nr,
  };
  void* ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req));
  auto ring_cleanup = Cleanup([ring, tp_block_size, tp_block_nr] {
    ASSERT_THAT(munmap(ring, tp_block_size * tp_block_nr), SyscallSucceeds());
  });

  char buffer[1024];
  struct ethhdr* eth = (struct ethhdr*)buffer;
  char dest_mac[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  memcpy(eth->h_dest, dest_mac, ETH_ALEN);
  char src_mac[] = {0x11, 0x11, 0x11, 0x11, 0x11, 0x11};
  memcpy(eth->h_source, src_mac, ETH_ALEN);
  eth->h_proto = htons(ETH_P_IP);
  std::string kMessage = "123abc";
  memcpy(buffer + ETH_HLEN, kMessage.data(), kMessage.size());

  ASSERT_THAT(
      sendto(mmap_sock.get(), buffer, ETH_HLEN + kMessage.size(), 0 /* flags */,
             reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)),
      SyscallSucceeds());

  tpacket_hdr* hdr = reinterpret_cast<tpacket_hdr*>(ring);
  struct pollfd pollset;
  pollset.fd = mmap_sock.get();
  pollset.revents = 0;
  pollset.events = POLLIN | POLLRDNORM | POLLERR;
  ASSERT_THAT(poll(&pollset, 1, -1), SyscallSucceeds());
  EXPECT_EQ(hdr->tp_status & TP_STATUS_USER, 1);
  EXPECT_EQ(hdr->tp_len, ETH_HLEN + kMessage.size());
  EXPECT_EQ(hdr->tp_snaplen, ETH_HLEN + kMessage.size());
  EXPECT_EQ(memcmp((char*)(hdr) + hdr->tp_mac, buffer, ETH_HLEN), 0);
  EXPECT_STREQ((char*)(hdr) + hdr->tp_net, kMessage.c_str());
}

TEST(PacketMmapTest, SetRingAfterMmapFails) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_RAW, ETH_P_ALL)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_ALL),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)));

  uint32_t tp_frame_size = kLargeFrameSize;
  uint32_t tp_block_size = tp_frame_size * 32;
  uint32_t tp_block_nr = 2;
  uint32_t tp_frame_nr = (tp_block_size * tp_block_nr) / tp_frame_size;
  tpacket_req req = {
      .tp_block_size = tp_block_size,
      .tp_block_nr = tp_block_nr,
      .tp_frame_size = tp_frame_size,
      .tp_frame_nr = tp_frame_nr,
  };
  void* ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req));
  auto ring_cleanup = Cleanup([ring, tp_block_size, tp_block_nr] {
    ASSERT_THAT(munmap(ring, tp_block_size * tp_block_nr), SyscallSucceeds());
  });

  EXPECT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING, &req,
                         sizeof(req)),
              SyscallFailsWithErrno(EBUSY));
}

class PacketOptionFamilyTest : public ::testing::TestWithParam<int> {};

TEST_P(PacketOptionFamilyTest, RequiresPacketSocket) {
  const FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(GetParam(), SOCK_DGRAM, 0));
  constexpr int kCopyThresh = 1;
  EXPECT_THAT(setsockopt(sock.get(), SOL_PACKET, PACKET_COPY_THRESH,
                         &kCopyThresh, sizeof(kCopyThresh)),
              SyscallFailsWithErrno(ENOPROTOOPT));

  int version = TPACKET_V1;
  socklen_t len = sizeof(version);
  EXPECT_THAT(
      getsockopt(sock.get(), SOL_PACKET, PACKET_HDRLEN, &version, &len),
      SyscallFailsWithErrno(GetParam() == AF_INET ? EOPNOTSUPP : ENOPROTOOPT));
}

INSTANTIATE_TEST_SUITE_P(PacketMmapTest, PacketOptionFamilyTest,
                         ::testing::Values(AF_INET, AF_INET6));

// The parameter is the values that PACKET_COPY_THRESH is set to, in order.
class PacketMmapCopyTest : public ::testing::TestWithParam<std::vector<int>> {};

// Verifies that a packet that does not fit in a ring frame is truncated in the
// ring, and also queued for receive calls only if PACKET_COPY_THRESH is
// nonzero.
TEST_P(PacketMmapCopyTest, MmapCopy) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_RAW, ETH_P_ALL)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_ALL),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)));

  uint32_t tp_frame_size = 256;
  // The block size must be a multiple of the page size.
  uint32_t tp_block_size =
      std::max(tp_frame_size * 32, static_cast<uint32_t>(kPageSize));
  uint32_t tp_block_nr = 2;
  uint32_t tp_frame_nr = (tp_block_size * tp_block_nr) / tp_frame_size;
  tpacket_req req = {
      .tp_block_size = tp_block_size,
      .tp_block_nr = tp_block_nr,
      .tp_frame_size = tp_frame_size,
      .tp_frame_nr = tp_frame_nr,
  };
  void* ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req));
  auto ring_cleanup = Cleanup([ring, tp_block_size, tp_block_nr] {
    ASSERT_THAT(munmap(ring, tp_block_size * tp_block_nr), SyscallSucceeds());
  });

  for (const int copy_thresh : GetParam()) {
    ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_COPY_THRESH,
                           &copy_thresh, sizeof(copy_thresh)),
                SyscallSucceeds());
  }
  const bool copied = !GetParam().empty() && GetParam().back() != 0;

  std::string kMessage = "123abc" + std::string(1000, '*');
  ASSERT_THAT(
      sendto(mmap_sock.get(), kMessage.c_str(), kMessage.size(), 0 /* flags */,
             reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)),
      SyscallSucceeds());

  // Wait for the packet to become available.
  struct pollfd pfd = {};
  pfd.fd = mmap_sock.get();
  pfd.revents = 0;
  pfd.events = POLLIN | POLLRDNORM | POLLERR;
  ASSERT_THAT(poll(&pfd, 1, -1), SyscallSucceeds());

  tpacket_hdr* hdr = reinterpret_cast<tpacket_hdr*>(ring);
  // poll can return when the copy is queued, before the frame is ready.
  while (
      !(__atomic_load_n(&hdr->tp_status, __ATOMIC_ACQUIRE) & TP_STATUS_USER)) {
    sched_yield();
  }
  EXPECT_EQ(hdr->tp_status & (TP_STATUS_USER | TP_STATUS_COPY),
            copied ? TP_STATUS_USER | TP_STATUS_COPY : TP_STATUS_USER);
  EXPECT_EQ(hdr->tp_snaplen, tp_frame_size - hdr->tp_mac);

  // The copy is queued before the frame is ready, so there is nothing to wait
  // for.
  char buf[1024];
  const ssize_t received =
      recv(mmap_sock.get(), buf, sizeof(buf), MSG_DONTWAIT);
  if (!copied) {
    EXPECT_THAT(received, SyscallFailsWithErrno(EAGAIN));
    return;
  }
  ASSERT_THAT(received, SyscallSucceedsWithValue(kMessage.size()));
  EXPECT_EQ(absl::string_view(buf, received), kMessage);
}

INSTANTIATE_TEST_SUITE_P(PacketMmapTest, PacketMmapCopyTest,
                         ::testing::Values(std::vector<int>{},
                                           std::vector<int>{1},
                                           std::vector<int>{-1},
                                           std::vector<int>{1, 0}));

// Verifies that TP_STATUS_COPY is set exactly for the packets that are also
// queued for receive calls, when the receive buffer has no room for them all.
TEST(PacketMmapTest, CopyWithFullReceiveBuffer) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_RAW, ETH_P_ALL)));
  const sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_ALL),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  const FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)));

  constexpr uint32_t kFrameSize = 256;
  const uint32_t block_size = kPageSize;
  tpacket_req req = {
      .tp_block_size = block_size,
      .tp_block_nr = 1,
      .tp_frame_size = kFrameSize,
      .tp_frame_nr = block_size / kFrameSize,
  };
  void* const ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req));
  const auto ring_cleanup = Cleanup([ring, block_size] {
    ASSERT_THAT(munmap(ring, block_size), SyscallSucceeds());
  });

  constexpr int kCopyThresh = 1;
  ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_COPY_THRESH,
                         &kCopyThresh, sizeof(kCopyThresh)),
              SyscallSucceeds());
  // The kernel raises this to its minimum.
  int rcvbuf = 1;
  ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_SOCKET, SO_RCVBUF, &rcvbuf,
                         sizeof(rcvbuf)),
              SyscallSucceeds());
  socklen_t rcvbuf_len = sizeof(rcvbuf);
  ASSERT_THAT(
      getsockopt(mmap_sock.get(), SOL_SOCKET, SO_RCVBUF, &rcvbuf, &rcvbuf_len),
      SyscallSucceeds());

  // Each queued packet uses at least its own size of the receive buffer, so the
  // buffer is full before the last packet.
  std::vector<char> packet(1000);
  const int packets = rcvbuf / packet.size() + 2;
  std::vector<int> copied;
  for (int i = 0; i < packets; ++i) {
    memcpy(&packet[ETH_HLEN], &i, sizeof(i));
    ASSERT_THAT(
        sendto(mmap_sock.get(), packet.data(), packet.size(), /*flags=*/0,
               reinterpret_cast<const sockaddr*>(&bind_addr),
               sizeof(bind_addr)),
        SyscallSucceedsWithValue(packet.size()));

    char* const frame =
        static_cast<char*>(ring) + (i % req.tp_frame_nr) * kFrameSize;
    tpacket_hdr* const hdr = reinterpret_cast<tpacket_hdr*>(frame);
    // The queued packets make the socket readable, so poll cannot wait for the
    // frame.
    uint64_t status;
    while (!((status = __atomic_load_n(&hdr->tp_status, __ATOMIC_ACQUIRE)) &
             TP_STATUS_USER)) {
      sched_yield();
    }
    int number;
    memcpy(&number, frame + hdr->tp_mac + ETH_HLEN, sizeof(number));
    ASSERT_EQ(number, i);
    ASSERT_LT(hdr->tp_snaplen, hdr->tp_len);
    if (status & TP_STATUS_COPY) {
      copied.push_back(i);
    }
    __atomic_store_n(&hdr->tp_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);
  }

  std::vector<int> queued;
  ssize_t received;
  while ((received = recv(mmap_sock.get(), packet.data(), packet.size(),
                          MSG_DONTWAIT)) >= 0) {
    ASSERT_EQ(received, packet.size());
    int number;
    memcpy(&number, &packet[ETH_HLEN], sizeof(number));
    queued.push_back(number);
  }
  ASSERT_THAT(received, SyscallFailsWithErrno(EAGAIN));

  EXPECT_EQ(copied, queued);
  EXPECT_THAT(queued, ::testing::Contains(0));
  EXPECT_THAT(queued, ::testing::Not(::testing::Contains(packets - 1)));
}

// Verifies that no data is reported for a packet in a ring frame that ends
// before the offset of the data.
TEST(PacketMmapTest, FrameWithoutRoomForData) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  const sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_IP),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  const FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  // The smallest frame that has room for the headers.
  constexpr uint32_t kFrameSize = TPACKET_ALIGN(TPACKET_HDRLEN);
  const uint32_t block_size = kPageSize;
  tpacket_req req = {
      .tp_block_size = block_size,
      .tp_block_nr = 1,
      .tp_frame_size = kFrameSize,
      .tp_frame_nr = block_size / kFrameSize,
  };
  void* const ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req));
  const auto ring_cleanup = Cleanup([ring, block_size] {
    ASSERT_THAT(munmap(ring, block_size), SyscallSucceeds());
  });

  constexpr char kMessage[] = "123abc";
  ASSERT_THAT(
      sendto(mmap_sock.get(), kMessage, sizeof(kMessage), /*flags=*/0,
             reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)),
      SyscallSucceedsWithValue(sizeof(kMessage)));

  struct pollfd pfd = {.fd = mmap_sock.get(), .events = POLLIN};
  ASSERT_THAT(RetryEINTR(poll)(&pfd, /*nfds=*/1, /*timeout=*/-1),
              SyscallSucceedsWithValue(1));
  const tpacket_hdr* const hdr = reinterpret_cast<const tpacket_hdr*>(ring);
  EXPECT_GT(hdr->tp_mac, kFrameSize);
  EXPECT_EQ(hdr->tp_len, sizeof(kMessage));
  EXPECT_EQ(hdr->tp_snaplen, 0);
}

TEST(PacketMmapTest, GetCopyThresh) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_RAW, ETH_P_ALL)));
  const FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)));
  for (const int want : {5, -1, 0}) {
    ASSERT_THAT(setsockopt(sock.get(), SOL_PACKET, PACKET_COPY_THRESH, &want,
                           sizeof(want)),
                SyscallSucceeds());
    int got = 1;
    socklen_t len = sizeof(got);
    const int ret =
        getsockopt(sock.get(), SOL_PACKET, PACKET_COPY_THRESH, &got, &len);
    if (ret < 0 && errno == ENOPROTOOPT && !IsRunningOnGvisor()) {
      GTEST_SKIP() << "getsockopt(PACKET_COPY_THRESH) needs Linux 6.9";
    }
    ASSERT_THAT(ret, SyscallSucceeds());
    EXPECT_EQ(len, sizeof(got));
    EXPECT_EQ(got, want);
  }
}

TEST(PacketMmapTest, CopyThreshRequiresIntLength) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_RAW, ETH_P_ALL)));
  const FileDescriptor sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)));
  constexpr int64_t kCopyThresh = 1;
  for (const socklen_t len : {sizeof(int16_t), sizeof(int64_t)}) {
    EXPECT_THAT(setsockopt(sock.get(), SOL_PACKET, PACKET_COPY_THRESH,
                           &kCopyThresh, len),
                SyscallFailsWithErrno(EINVAL))
        << "length " << len;
  }
}

TEST(PacketMmapTest, SetVersion) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  int version = TPACKET_V2;
  EXPECT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_VERSION, &version,
                         sizeof(version)),
              SyscallSucceeds());
  version = TPACKET_V1;
  EXPECT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_VERSION, &version,
                         sizeof(version)),
              SyscallSucceeds());
  version = TPACKET_V3;
  // gVisor currently implements only TPACKET_V1 and TPACKET_V2.
  if (IsRunningOnGvisor()) {
    EXPECT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_VERSION,
                           &version, sizeof(version)),
                SyscallFailsWithErrno(EINVAL));
  } else {
    EXPECT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_VERSION,
                           &version, sizeof(version)),
                SyscallSucceeds());
  }
  version = TPACKET_V1 + 100;
  EXPECT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_VERSION, &version,
                         sizeof(version)),
              SyscallFailsWithErrno(EINVAL));
}

TEST(PacketMmapTest, BasicV2) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_IP),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  uint32_t tp_frame_size = kLargeFrameSize;
  uint32_t tp_block_size = tp_frame_size * 32;
  uint32_t tp_block_nr = 2;
  uint32_t tp_frame_nr = (tp_block_size * tp_block_nr) / tp_frame_size;
  tpacket_req req = {
      .tp_block_size = tp_block_size,
      .tp_block_nr = tp_block_nr,
      .tp_frame_size = tp_frame_size,
      .tp_frame_nr = tp_frame_nr,
  };
  void* ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req, TPACKET_V2));
  auto ring_cleanup = Cleanup([ring, tp_block_size, tp_block_nr] {
    ASSERT_THAT(munmap(ring, tp_block_size * tp_block_nr), SyscallSucceeds());
  });

  std::string kMessage = "123abc";
  ASSERT_THAT(
      sendto(mmap_sock.get(), kMessage.c_str(), kMessage.size(), 0 /* flags */,
             reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)),
      SyscallSucceeds());

  tpacket2_hdr* hdr = reinterpret_cast<tpacket2_hdr*>(ring);
  struct pollfd pollset;
  pollset.fd = mmap_sock.get();
  pollset.revents = 0;
  pollset.events = POLLIN | POLLRDNORM | POLLERR;
  ASSERT_THAT(poll(&pollset, 1, -1), SyscallSucceeds());
  EXPECT_EQ(hdr->tp_status & TP_STATUS_USER, 1);
  EXPECT_EQ(hdr->tp_len, kMessage.size());
  EXPECT_EQ(hdr->tp_snaplen, kMessage.size());
  EXPECT_STREQ((char*)(hdr) + hdr->tp_net, kMessage.c_str());
}

TEST(PacketMMmapTest, GetPacketHdrLen) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));

  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  int32_t val = TPACKET_V1;
  socklen_t val_len = sizeof(val);
  EXPECT_THAT(
      getsockopt(mmap_sock.get(), SOL_PACKET, PACKET_HDRLEN, &val, &val_len),
      SyscallSucceeds());
  EXPECT_EQ(val, sizeof(tpacket_hdr));

  val = TPACKET_V2;
  EXPECT_THAT(
      getsockopt(mmap_sock.get(), SOL_PACKET, PACKET_HDRLEN, &val, &val_len),
      SyscallSucceeds());
  EXPECT_EQ(val, sizeof(tpacket2_hdr));

  val = TPACKET_V3;
  // gVisor currently implements only TPACKET_V1 and TPACKET_V2.
  if (IsRunningOnGvisor()) {
    EXPECT_THAT(
        getsockopt(mmap_sock.get(), SOL_PACKET, PACKET_HDRLEN, &val, &val_len),
        SyscallFailsWithErrno(EINVAL));
  } else {
    ASSERT_THAT(
        getsockopt(mmap_sock.get(), SOL_PACKET, PACKET_HDRLEN, &val, &val_len),
        SyscallSucceeds());
    EXPECT_EQ(val, sizeof(tpacket3_hdr));
  }

  val = TPACKET_V1 + 100;
  EXPECT_THAT(
      getsockopt(mmap_sock.get(), SOL_PACKET, PACKET_HDRLEN, &val, &val_len),
      SyscallFailsWithErrno(EINVAL));
}

TEST(PacketMmapTest, PacketReserve) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_IP),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  uint32_t tp_frame_size = kLargeFrameSize;
  uint32_t tp_block_size = tp_frame_size * 32;
  uint32_t tp_block_nr = 2;
  uint32_t tp_frame_nr = (tp_block_size * tp_block_nr) / tp_frame_size;
  tpacket_req req = {
      .tp_block_size = tp_block_size,
      .tp_block_nr = tp_block_nr,
      .tp_frame_size = tp_frame_size,
      .tp_frame_nr = tp_frame_nr,
  };

  auto expect_reserve = [&](int expected) {
    int value = -1;
    socklen_t len = sizeof(value);
    ASSERT_THAT(
        getsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RESERVE, &value, &len),
        SyscallSucceeds());
    EXPECT_EQ(len, sizeof(value));
    EXPECT_EQ(value, expected);
  };
  expect_reserve(0);

  int reserve = 20;
  ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RESERVE, &reserve,
                         sizeof(reserve)),
              SyscallSucceeds());
  expect_reserve(reserve);
  void* ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req, TPACKET_V2));
  auto ring_cleanup = Cleanup([ring, tp_block_size, tp_block_nr] {
    ASSERT_THAT(munmap(ring, tp_block_size * tp_block_nr), SyscallSucceeds());
  });

  std::string kMessage = "123abc";
  ASSERT_THAT(
      sendto(mmap_sock.get(), kMessage.c_str(), kMessage.size(), 0 /* flags */,
             reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)),
      SyscallSucceeds());

  tpacket2_hdr* hdr = reinterpret_cast<tpacket2_hdr*>(ring);
  struct pollfd pollset;
  pollset.fd = mmap_sock.get();
  pollset.revents = 0;
  pollset.events = POLLIN | POLLRDNORM | POLLERR;
  ASSERT_THAT(poll(&pollset, 1, -1), SyscallSucceeds());
  EXPECT_EQ(hdr->tp_status & TP_STATUS_USER, 1);
  EXPECT_EQ(hdr->tp_len, kMessage.size());
  EXPECT_EQ(hdr->tp_snaplen, kMessage.size());
  EXPECT_STREQ((char*)(hdr) + hdr->tp_net, kMessage.c_str());
  // PACKET_MMAP always adds a min 16 bytes between the sockaddr_ll and the
  // packet data.
  EXPECT_EQ(
      hdr->tp_net,
      TPACKET_ALIGN(sizeof(tpacket2_hdr) + sizeof(sockaddr_ll) + 16) + reserve);
}

TEST(PacketMmapTest, PacketStatistics) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_IP),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));

  uint32_t tp_frame_size = kLargeFrameSize;
  uint32_t tp_block_size = tp_frame_size * 32;
  uint32_t tp_block_nr = 2;
  uint32_t tp_frame_nr = (tp_block_size * tp_block_nr) / tp_frame_size;
  tpacket_req req = {
      .tp_block_size = tp_block_size,
      .tp_block_nr = tp_block_nr,
      .tp_frame_size = tp_frame_size,
      .tp_frame_nr = tp_frame_nr,
  };
  void* ring = ASSERT_NO_ERRNO_AND_VALUE(MakePacketMmapRing(
      mmap_sock.get(), reinterpret_cast<const sockaddr*>(&bind_addr),
      sizeof(bind_addr), &req, TPACKET_V2));
  auto ring_cleanup = Cleanup([ring, tp_block_size, tp_block_nr] {
    ASSERT_THAT(munmap(ring, tp_block_size * tp_block_nr), SyscallSucceeds());
  });

  std::string kMessage = "123abc";
  for (uint32_t i = 0; i < tp_frame_nr; i++) {
    ASSERT_THAT(
        sendto(mmap_sock.get(), kMessage.c_str(), kMessage.size(),
               0 /* flags */, reinterpret_cast<const sockaddr*>(&bind_addr),
               sizeof(bind_addr)),
        SyscallSucceeds());
  }
  // After sending tp_frame_nr packets the buffer is full and all future sent
  // packets will be dropped.
  int expected_dropped = 20;
  for (int i = 0; i < expected_dropped; i++) {
    ASSERT_THAT(
        sendto(mmap_sock.get(), kMessage.c_str(), kMessage.size(),
               0 /* flags */, reinterpret_cast<const sockaddr*>(&bind_addr),
               sizeof(bind_addr)),
        SyscallSucceeds());
  }

  struct tpacket_stats stats;
  socklen_t stats_len = sizeof(stats);
  EXPECT_THAT(getsockopt(mmap_sock.get(), SOL_PACKET, PACKET_STATISTICS, &stats,
                         &stats_len),
              SyscallSucceeds());
  EXPECT_EQ(stats.tp_drops, expected_dropped);
  EXPECT_EQ(stats.tp_packets, tp_frame_nr + expected_dropped);
}

tpacket_req MakeRingReq(uint32_t blocks) {
  uint32_t block_size = kLargeFrameSize * 32;
  return {
      .tp_block_size = block_size,
      .tp_block_nr = blocks,
      .tp_frame_size = kLargeFrameSize,
      .tp_frame_nr = (block_size * blocks) / kLargeFrameSize,
  };
}

// RunWithBarrier runs fns in parallel after synchronizing their start.
void RunWithBarrier(const std::vector<std::function<void()>>& fns) {
  const int count = static_cast<int>(fns.size());
  std::atomic<int> ready{0};
  std::deque<ScopedThread> threads;
  for (const auto& fn : fns) {
    threads.emplace_back([&ready, count, &fn] {
      ready.fetch_add(1);
      while (ready.load() < count) {
        sched_yield();
      }
      fn();
    });
  }
  for (auto& t : threads) {
    t.Join();
  }
}

// ExpectUnmappedRingAttached verifies an attached, unmapped ring rejects
// reconfiguration and invalid teardown without disturbing the ring.
void ExpectUnmappedRingAttached(int fd, const tpacket_req& req) {
  auto set_opt = [&](int opt, const auto& val) {
    return setsockopt(fd, SOL_PACKET, opt, &val, sizeof(val));
  };
  tpacket_req bad_zero_req = {.tp_frame_nr = 1};
  int version = TPACKET_V2;
  int reserve = 4;

  EXPECT_THAT(set_opt(PACKET_RX_RING, req), SyscallFailsWithErrno(EBUSY));
  EXPECT_THAT(set_opt(PACKET_VERSION, version), SyscallFailsWithErrno(EBUSY));
  EXPECT_THAT(set_opt(PACKET_RESERVE, reserve), SyscallFailsWithErrno(EBUSY));
  EXPECT_THAT(set_opt(PACKET_RX_RING, bad_zero_req),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(set_opt(PACKET_VERSION, version), SyscallFailsWithErrno(EBUSY));
}

TEST(PacketMmapTest, SetRingTwiceAndResetBeforeMmap) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));
  auto set_opt = [&](int opt, const auto& val) {
    return setsockopt(mmap_sock.get(), SOL_PACKET, opt, &val, sizeof(val));
  };

  tpacket_req req = MakeRingReq(1 /* blocks */);
  tpacket_req zero_req = {};
  int version = TPACKET_V2;

  ASSERT_THAT(set_opt(PACKET_RX_RING, req), SyscallSucceeds());
  ExpectUnmappedRingAttached(mmap_sock.get(), req);

  // A zeroed request tears down the unmapped ring so it can be reconfigured.
  ASSERT_THAT(set_opt(PACKET_RX_RING, zero_req), SyscallSucceeds());
  ASSERT_THAT(set_opt(PACKET_VERSION, version), SyscallSucceeds());
  ASSERT_THAT(set_opt(PACKET_RX_RING, req), SyscallSucceeds());
}

TEST(PacketMmapTest, SetRingAfterMapAndUnmap) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));
  sockaddr_ll bind_addr = {
      .sll_family = AF_PACKET,
      .sll_protocol = htons(ETH_P_IP),
      .sll_ifindex = ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()),
      .sll_halen = ETH_ALEN,
  };
  FileDescriptor mmap_sock =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));
  auto set_opt = [&](int opt, const auto& val) {
    return setsockopt(mmap_sock.get(), SOL_PACKET, opt, &val, sizeof(val));
  };
  const std::string kMessage = "123abc";
  auto send_and_wait = [&] {
    ASSERT_THAT(sendto(mmap_sock.get(), kMessage.c_str(), kMessage.size(),
                       0 /* flags */, reinterpret_cast<sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
                SyscallSucceeds());
    pollfd pollset = {
        .fd = mmap_sock.get(),
        .events = POLLIN | POLLRDNORM | POLLERR,
    };
    ASSERT_THAT(poll(&pollset, 1 /* nfds */, 5000 /* timeout_ms */),
                SyscallSucceedsWithValue(1));
  };

  tpacket_req req = MakeRingReq(2 /* blocks */);
  tpacket_req zero_req = {};
  tpacket_req bad_zero_req = {.tp_frame_nr = 1};
  size_t ring_size = static_cast<size_t>(req.tp_block_size) * req.tp_block_nr;

  // Mapping a packet socket without a configured ring fails with EINVAL.
  EXPECT_EQ(mmap(nullptr, ring_size, PROT_READ | PROT_WRITE, MAP_SHARED,
                 mmap_sock.get(), 0 /* offset */),
            MAP_FAILED);
  EXPECT_EQ(errno, EINVAL);

  ASSERT_THAT(set_opt(PACKET_RX_RING, req), SyscallSucceeds());
  ASSERT_THAT(bind(mmap_sock.get(), reinterpret_cast<sockaddr*>(&bind_addr),
                   sizeof(bind_addr)),
              SyscallSucceeds());

  // Packet arriving before mmap must land in the ring, not the socket queue.
  send_and_wait();

  // Setup ring.
  void* ring = mmap(nullptr, ring_size, PROT_READ | PROT_WRITE, MAP_SHARED,
                    mmap_sock.get(), 0 /* offset */);
  ASSERT_NE(ring, MAP_FAILED) << "errno=" << errno;
  char* mapped_start = static_cast<char*>(ring);
  size_t mapped_len = ring_size;
  auto ring_cleanup = Cleanup([&] {
    if (mapped_len > 0) {
      ASSERT_THAT(munmap(mapped_start, mapped_len), SyscallSucceeds());
    }
  });
  tpacket_hdr* hdr = reinterpret_cast<tpacket_hdr*>(ring);
  EXPECT_EQ(hdr->tp_status & TP_STATUS_USER, TP_STATUS_USER);
  EXPECT_EQ(hdr->tp_len, kMessage.size());
  EXPECT_STREQ(reinterpret_cast<const char*>(hdr) + hdr->tp_net,
               kMessage.c_str());
  hdr->tp_status = TP_STATUS_KERNEL;

  // Mapped (and partially unmapped) rings reject requests with EBUSY.
  EXPECT_THAT(set_opt(PACKET_RX_RING, bad_zero_req),
              SyscallFailsWithErrno(EBUSY));
  EXPECT_THAT(set_opt(PACKET_RX_RING, zero_req), SyscallFailsWithErrno(EBUSY));
  char* next_start = mapped_start + req.tp_block_size;
  ASSERT_THAT(munmap(mapped_start, req.tp_block_size), SyscallSucceeds());
  mapped_start = next_start;
  mapped_len -= req.tp_block_size;
  EXPECT_THAT(set_opt(PACKET_RX_RING, bad_zero_req),
              SyscallFailsWithErrno(EBUSY));
  EXPECT_THAT(set_opt(PACKET_RX_RING, zero_req), SyscallFailsWithErrno(EBUSY));

  // Unmapping clears the mapped state; packets arriving now must not trigger
  // EAGAIN on subsequent PACKET_RX_RING requests.
  ASSERT_THAT(munmap(mapped_start, mapped_len), SyscallSucceeds());
  mapped_len = 0;
  send_and_wait();
  ExpectUnmappedRingAttached(mmap_sock.get(), req);

  // Teardown now succeeds and allows reconfiguring and remapping the ring.
  int version = TPACKET_V2;
  int reserve = 4;
  ASSERT_THAT(set_opt(PACKET_RX_RING, zero_req), SyscallSucceeds());
  ASSERT_THAT(set_opt(PACKET_VERSION, version), SyscallSucceeds());
  ASSERT_THAT(set_opt(PACKET_RESERVE, reserve), SyscallSucceeds());

  tpacket_req new_req = MakeRingReq(1 /* blocks */);
  ASSERT_THAT(set_opt(PACKET_RX_RING, new_req), SyscallSucceeds());
  size_t new_size =
      static_cast<size_t>(new_req.tp_block_size) * new_req.tp_block_nr;
  void* new_ring = mmap(nullptr, new_size, PROT_READ | PROT_WRITE, MAP_SHARED,
                        mmap_sock.get(), 0 /* offset */);
  ASSERT_NE(new_ring, MAP_FAILED) << "errno=" << errno;
  ASSERT_THAT(munmap(new_ring, new_size), SyscallSucceeds());
}

TEST(PacketMmapTest, ConcurrentSetRing) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));

  tpacket_req req = MakeRingReq(1 /* blocks */);
  tpacket_req zero_req = {};
  constexpr int kThreads = 4;
  for (int iter = 0; iter < 20; ++iter) {
    FileDescriptor mmap_sock =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));
    std::atomic<int> successes{0};
    std::atomic<int> busy_errors{0};
    auto set_ring = [&] {
      if (setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING, &req,
                     sizeof(req)) == 0) {
        successes.fetch_add(1);
      } else if (errno == EBUSY) {
        busy_errors.fetch_add(1);
      }
    };
    RunWithBarrier(std::vector<std::function<void()>>(kThreads, set_ring));
    EXPECT_EQ(successes.load(), 1);
    EXPECT_EQ(busy_errors.load(), kThreads - 1);
    ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING,
                           &zero_req, sizeof(zero_req)),
                SyscallSucceeds());
  }
}

TEST(PacketMmapTest, ConcurrentTeardownAndMmap) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(
      HavePacketSocketCapability(SOCK_DGRAM, ETH_P_IP)));

  tpacket_req req = MakeRingReq(1 /* blocks */);
  tpacket_req zero_req = {};
  size_t ring_size = static_cast<size_t>(req.tp_block_size) * req.tp_block_nr;

  for (int iter = 0; iter < 20; ++iter) {
    FileDescriptor mmap_sock =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_PACKET, SOCK_DGRAM, 0));
    ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING, &req,
                           sizeof(req)),
                SyscallSucceeds());
    bool mapped = false;
    bool torndown = false;
    RunWithBarrier({
        // Tear down the ring.
        [&] {
          if (setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING, &zero_req,
                         sizeof(zero_req)) == 0) {
            torndown = true;
          } else {
            EXPECT_EQ(errno, EBUSY);
          }
        },
        // Map and unmap the ring.
        [&] {
          void* addr = mmap(nullptr, ring_size, PROT_READ | PROT_WRITE,
                            MAP_SHARED, mmap_sock.get(), 0 /* offset */);
          if (addr != MAP_FAILED) {
            mapped = true;
            EXPECT_THAT(munmap(addr, ring_size), SyscallSucceeds());
          } else {
            EXPECT_EQ(errno, EINVAL);
          }
        },
        // Read packet ring stats.
        [&] {
          tpacket_stats stats = {};
          socklen_t len = sizeof(stats);
          EXPECT_THAT(getsockopt(mmap_sock.get(), SOL_PACKET, PACKET_STATISTICS,
                                 &stats, &len),
                      SyscallSucceeds());
        },
    });
    // At least one of teardown or mmap must succeed; both cannot fail.
    EXPECT_TRUE(torndown || mapped);
    // After all threads join, no mapping remains so teardown and option updates
    // must succeed.
    ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RX_RING,
                           &zero_req, sizeof(zero_req)),
                SyscallSucceeds());
    int version = TPACKET_V2;
    int reserve = 4;
    ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_VERSION,
                           &version, sizeof(version)),
                SyscallSucceeds());
    ASSERT_THAT(setsockopt(mmap_sock.get(), SOL_PACKET, PACKET_RESERVE,
                           &reserve, sizeof(reserve)),
                SyscallSucceeds());
  }
}

}  // namespace
}  // namespace testing
}  // namespace gvisor

int main(int argc, char** argv) {
  // Some tests depend on delivering a signal to the main thread. Block the
  // target signal so that any other threads created by TestInit will also have
  // the signal blocked.
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGALRM);
  TEST_PCHECK(sigprocmask(SIG_BLOCK, &set, nullptr) == 0);

  gvisor::testing::TestInit(&argc, &argv);
  return gvisor::testing::RunAllTests();
}
