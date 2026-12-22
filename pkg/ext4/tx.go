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

package ext4

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// +checklocksread:img.mu
func (img *Image) readBlockRaw(blk uint64, buf []byte) error {
	if blk >= img.sb.BlocksCount {
		return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, img.sb.BlocksCount))
	}
	_, err := img.dev.ReadAt(buf[:img.sb.BlockSize], int64(blk)*int64(img.sb.BlockSize))
	return err
}

// +checklocks:img.mu
func (img *Image) writeBlockRaw(blk uint64, buf []byte) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	if blk >= img.sb.BlocksCount {
		return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, img.sb.BlocksCount))
	}
	_, err := img.dev.WriteAt(buf[:img.sb.BlockSize], int64(blk)*int64(img.sb.BlockSize))
	return err
}

// readMetaBlockLocked resolves a metadata block through:
// 1. activeTx (current op scratch)
// 2. runningTx (open compound tx)
// 3. committingTx (frozen tx currently writing to JBD2 ring)
// 4. journal.latestUncheckpted (committed JBD2 txs awaiting checkpoint)
// 5. bufCache (bounded clean metadata LRU)
// 6. raw BlockDevice read (populating bufCache)
//
// +checklocksread:img.mu
func (img *Image) readMetaBlockLocked(blk uint64, buf []byte) error {
	if blk >= img.sb.BlocksCount {
		return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, img.sb.BlocksCount))
	}
	if img.journal != nil {
		if staged, ok := img.journal.latestUncheckpted[blk]; ok {
			copy(buf[:img.sb.BlockSize], staged)
			return nil
		}
	}
	if img.bufCache.get(blk, buf) {
		return nil
	}
	if err := img.readBlockRaw(blk, buf); err != nil {
		return err
	}
	img.bufCache.put(blk, buf)
	return nil
}
