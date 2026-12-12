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
	"time"
)

// addOrphanLocked prepends an unlinked-but-still-open inode (LinksCount == 0)
// to the on-disk ext4 orphan list (s_last_orphan -> i_dtime chain).
//
// +checklocks:img.mu
func (img *Image) addOrphanLocked(di *DiskInode) error {
	// Guard against duplicate insertion and corrupt cycles.
	cur := img.sb.LastOrphan
	for steps := uint32(0); cur != 0; steps++ {
		if steps >= img.sb.InodesCount {
			return errCorrupt("cycle in orphan inode list")
		}
		if cur == di.Ino {
			return img.writeInodeLocked(di)
		}
		nextDI, err := img.readInodeLocked(cur)
		if err != nil {
			return err
		}
		cur = nextDI.Dtime
	}

	di.Dtime = img.sb.LastOrphan
	img.sb.LastOrphan = di.Ino
	if err := img.writeInodeLocked(di); err != nil {
		return err
	}
	return img.writeSuperBlockLocked()
}

// removeOrphanLocked removes ino from the on-disk orphan list if present.
//
// +checklocks:img.mu
func (img *Image) removeOrphanLocked(ino uint32) error {
	if img.sb.LastOrphan == 0 {
		return nil
	}
	if img.sb.LastOrphan == ino {
		di, err := img.readInodeLocked(ino)
		if err != nil {
			return err
		}
		img.sb.LastOrphan = di.Dtime
		return img.writeSuperBlockLocked()
	}

	prevIno := img.sb.LastOrphan
	for steps := uint32(0); prevIno != 0 && steps < img.sb.InodesCount; steps++ {
		prevDI, err := img.readInodeLocked(prevIno)
		if err != nil {
			return err
		}
		nextIno := prevDI.Dtime
		if nextIno == 0 {
			return nil
		}
		if nextIno == ino {
			targetDI, err := img.readInodeLocked(ino)
			if err != nil {
				return err
			}
			prevDI.Dtime = targetDI.Dtime
			return img.writeInodeLocked(prevDI)
		}
		prevIno = nextIno
	}
	return nil
}

// recoverOrphansLocked walks s_last_orphan on RW mount (after JBD2 replay):
// frees unlinked inodes (LinksCount == 0) and truncates live inodes
// (LinksCount > 0, e.g. interrupted truncate/DIO) to their recorded i_size.
//
// +checklocks:img.mu
func (img *Image) recoverOrphansLocked() (int, error) {
	recovered := 0
	seen := make(map[uint32]bool)
	now := time.Now()
	for img.sb.LastOrphan != 0 {
		ino := img.sb.LastOrphan
		if seen[ino] {
			return recovered, errCorrupt(fmt.Sprintf("cycle in orphan inode list at inode %d", ino))
		}
		seen[ino] = true

		tx, err := img.beginOpTxLocked()
		if err != nil {
			return recovered, fmt.Errorf("recovering orphan inode %d: %w", ino, err)
		}
		err = img.recoverOneOrphanLocked(ino, now)
		needCommit, err := img.finishOpTxLocked(tx, err)
		if err != nil {
			return recovered, fmt.Errorf("recovering orphan inode %d: %w", ino, err)
		}
		if needCommit {
			if err := img.commitRunningTxLocked(); err != nil {
				return recovered, fmt.Errorf("committing orphan recovery batch after inode %d: %w", ino, err)
			}
		}
		recovered++
	}
	// Ensure orphan recovery transactions are committed immediately.
	if recovered > 0 {
		if err := img.commitRunningTxLocked(); err != nil {
			return recovered, err
		}
	}
	return recovered, nil
}

// +checklocks:img.mu
func (img *Image) recoverOneOrphanLocked(ino uint32, now time.Time) error {
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return err
	}
	img.sb.LastOrphan = di.Dtime
	if err := img.writeSuperBlockLocked(); err != nil {
		return err
	}
	if di.LinksCount == 0 {
		return img.freeInodeLocked(di)
	}
	di.Dtime = 0
	return img.truncateLocked(di, di.Size, now)
}
