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

import "fmt"

// addOrphanLocked prepends an unlinked-but-still-open inode (LinksCount == 0)
// to the on-disk ext4 orphan list (s_last_orphan -> i_dtime chain).
//
// Must be called inside withTxLocked.
func (img *Image) addOrphanLocked(di *DiskInode) error {
	// Guard against duplicate insertion.
	for cur := img.sb.LastOrphan; cur != 0; {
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
	img.sbDirty = true
	if err := img.writeInodeLocked(di); err != nil {
		return err
	}
	return img.writeSuperBlockLocked()
}

// removeOrphanLocked removes ino from the on-disk orphan list if present.
//
// Must be called inside withTxLocked.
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
		img.sbDirty = true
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

// recoverOrphansLocked walks s_last_orphan on RW mount (after JBD2 replay) and
// frees every orphaned inode and its allocated blocks.
func (img *Image) recoverOrphansLocked() (int, error) {
	recovered := 0
	seen := make(map[uint32]bool)
	for img.sb.LastOrphan != 0 {
		ino := img.sb.LastOrphan
		if seen[ino] {
			return recovered, errCorrupt(fmt.Sprintf("cycle in orphan inode list at inode %d", ino))
		}
		seen[ino] = true

		err := img.withTxLocked(func() error {
			di, err := img.readInodeLocked(ino)
			if err != nil {
				return err
			}
			img.sb.LastOrphan = di.Dtime
			img.sbDirty = true
			if err := img.writeSuperBlockLocked(); err != nil {
				return err
			}
			return img.freeInodeLocked(di)
		})
		if err != nil {
			return recovered, fmt.Errorf("recovering orphan inode %d: %w", ino, err)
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
