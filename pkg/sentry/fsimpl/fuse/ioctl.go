// Copyright 2026 The gVisor Authors.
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

package fuse

import (
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/linux/errno"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/usermem"
)

// ioctlIOSequence builds an IOSequence covering the first limit bytes of iovs.
// If an entry wraps around, it returns the preceding valid ranges together with
// EFAULT so callers copy earlier segments before failing, matching Linux.
func ioctlIOSequence(uio usermem.IO, iovs []linux.FUSEIoctlIovec, limit uint64) (usermem.IOSequence, error) {
	ranges := make([]hostarch.AddrRange, 0, len(iovs))
	var err error
	for _, iov := range iovs {
		n := min(iov.Len, limit)
		if n == 0 {
			// Copying an empty range still validates its address; Linux skips
			// empty segments.
			continue
		}
		ar, ok := hostarch.Addr(iov.Base).ToRange(n)
		if !ok {
			err = linuxerr.EFAULT
			break
		}
		ranges = append(ranges, ar)
		limit -= n
	}
	return usermem.IOSequence{
		IO:    uio,
		Addrs: hostarch.AddrRangeSeqFromSlice(ranges),
	}, err
}

// fuseIoctl forwards an ioctl(2) syscall over conn via FUSE_IOCTL. When
// unrestricted is true, FUSE_IOCTL_UNRESTRICTED is set and FUSE_IOCTL_RETRY
// iovec transfers are supported within size and iovec-count bounds.
func fuseIoctl(ctx context.Context, conn *connection, nodeID, fh uint64, uio usermem.IO, cmd uint32, arg uint64, unrestricted bool) (uintptr, error) {
	var reqFlags uint32
	if unrestricted {
		reqFlags |= linux.FUSE_IOCTL_UNRESTRICTED
	}

	maxPayload := uint64(conn.maxPages) << hostarch.PageShift
	ioctlOutSize := uint64(linux.SizeOfFUSEIoctlOut)
	iovecSize := uint64(linux.SizeOfFUSEIoctlIovec)

	var inIovs, outIovs []linux.FUSEIoctlIovec
	var inSize, outSize uint64

	// In restricted mode, pre-populate iovecs from _IOC_DIR/_IOC_SIZE because
	// FUSE_IOCTL_RETRY is disallowed. In unrestricted mode (CUSE), the initial
	// request always sends in_size=0, out_size=0 so by-value _IOW commands
	// (e.g. TIOCSIG) are not dereferenced as pointers and the server drives all
	// buffer transfers via FUSE_IOCTL_RETRY.
	if !unrestricted {
		// Unlike Linux, FS_IOC_ENABLE_VERITY and FS_IOC_MEASURE_VERITY aren't
		// special-cased: fs-verity applies to regular files, and this helper is
		// only used for character devices.
		dir := linux.IOC_DIR(cmd)
		size := uint64(linux.IOC_SIZE(cmd))
		if dir != linux.IOC_NONE && size > 0 {
			if size > maxPayload {
				return 0, linuxerr.ENOMEM
			}
			if dir&linux.IOC_WRITE != 0 {
				inIovs = []linux.FUSEIoctlIovec{{Base: arg, Len: size}}
				inSize = size
			}
			if dir&linux.IOC_READ != 0 {
				outIovs = []linux.FUSEIoctlIovec{{Base: arg, Len: size}}
				outSize = size
			}
		}
	}

	creds := auth.CredentialsFromContext(ctx)
	pid := pidFromContext(ctx)

	for {
		var inBuf []byte
		if inSize > 0 {
			src, seqErr := ioctlIOSequence(uio, inIovs, inSize)
			inBuf = make([]byte, inSize)
			if _, err := src.CopyIn(ctx, inBuf); err != nil {
				return 0, err
			}
			if seqErr != nil {
				return 0, seqErr
			}
		}

		in := linux.FUSEIoctlPayloadIn{
			Header: linux.FUSEIoctlIn{
				Fh:      fh,
				Flags:   reqFlags,
				Cmd:     cmd,
				Arg:     arg,
				InSize:  uint32(inSize),
				OutSize: uint32(outSize),
			},
			Payload: inBuf,
		}
		req := conn.NewRequest(creds, pid, nodeID, linux.FUSE_IOCTL, &in)
		// Allow at least one page of trailing data so the server can return
		// FUSE_IOCTL_RETRY iovecs when outSize is smaller than a page.
		req.minReplyLen = linux.SizeOfFUSEHeaderOut + linux.SizeOfFUSEIoctlOut
		req.maxReplyLen = req.minReplyLen + uint32(max(uint64(hostarch.PageSize), outSize))
		res, err := conn.Call(ctx, req)
		if err != nil {
			return 0, err
		}
		if err := res.Error(); err != nil {
			if linuxerr.Equals(linuxerr.ENOSYS, err) {
				return 0, linuxerr.ENOTTY
			}
			return 0, err
		}
		hdrLen := uint64(res.hdr.SizeBytes())
		// Still reachable for header-only replies with hdr.Error > 0 (which
		// Response.Error treats as nil) and transports without minReplyLen.
		if uint64(len(res.data)) < hdrLen+ioctlOutSize {
			return 0, linuxerr.EIO
		}
		var out linux.FUSEIoctlOut
		out.UnmarshalUnsafe(res.data[hdrLen : hdrLen+ioctlOutSize])
		trailing := res.data[hdrLen+ioctlOutSize:]

		if out.Flags&linux.FUSE_IOCTL_RETRY != 0 {
			if !unrestricted {
				return 0, linuxerr.EIO
			}
			if out.InIovs > linux.FUSE_IOCTL_MAX_IOV ||
				out.OutIovs > linux.FUSE_IOCTL_MAX_IOV ||
				out.InIovs+out.OutIovs > linux.FUSE_IOCTL_MAX_IOV {
				return 0, linuxerr.ENOMEM
			}
			totalIovs := uint64(out.InIovs) + uint64(out.OutIovs)
			// Before FUSE 7.16, replies may carry 32-bit (8-byte) iovecs, which
			// can't describe 64-bit callers' buffers; reject them as Linux does.
			if conn.minor < 16 && uint64(len(trailing)) == totalIovs*8 {
				return 0, linuxerr.EINVAL
			}
			if uint64(len(trailing)) != totalIovs*iovecSize {
				return 0, linuxerr.EIO
			}
			newInIovs := make([]linux.FUSEIoctlIovec, out.InIovs)
			newOutIovs := make([]linux.FUSEIoctlIovec, out.OutIovs)
			pos := trailing
			var newInSize uint64
			for i := range newInIovs {
				pos = newInIovs[i].UnmarshalUnsafe(pos)
				if newInIovs[i].Len > maxPayload || newInSize > maxPayload-newInIovs[i].Len {
					return 0, linuxerr.ENOMEM
				}
				newInSize += newInIovs[i].Len
			}
			var newOutSize uint64
			for i := range newOutIovs {
				pos = newOutIovs[i].UnmarshalUnsafe(pos)
				if newOutIovs[i].Len > maxPayload || newOutSize > maxPayload-newOutIovs[i].Len {
					return 0, linuxerr.ENOMEM
				}
				newOutSize += newOutIovs[i].Len
			}
			inIovs = newInIovs
			outIovs = newOutIovs
			inSize = newInSize
			outSize = newOutSize
			continue
		}

		if uint64(len(trailing)) > outSize {
			return 0, linuxerr.EIO
		}
		if len(trailing) > 0 {
			dst, seqErr := ioctlIOSequence(uio, outIovs, uint64(len(trailing)))
			if _, err := dst.CopyOut(ctx, trailing); err != nil {
				return 0, err
			}
			if seqErr != nil {
				return 0, seqErr
			}
		}

		// Return known Linux errnos as errors (mapping ENOSYS and ENOIOCTLCMD
		// to ENOTTY). Return all other values raw, sign-extended to the return
		// register width, so userspace receives untranslatable values unchanged
		// without triggering syscall restart on ERESTART* codes.
		if out.Result < 0 {
			errNo := unix.Errno(-int64(out.Result))
			if errNo == unix.ENOSYS || errNo == errno.ENOIOCTLCMD {
				return 0, linuxerr.ENOTTY
			}
			if syserr.IsValid(errNo) {
				return 0, linuxerr.ErrorFromUnix(errNo)
			}
		}
		return uintptr(int64(out.Result)), nil
	}
}
