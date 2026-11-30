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

package tmpfs

import (
	"archive/tar"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// paxLowerRedirectKey is a private PAX record key outside SCHILY.xattr.* used
// exclusively by filesystem checkpoints to preserve a metacopy file's
// lower-layer pathname (base64-encoded for arbitrary Unix path bytes).
const paxLowerRedirectKey = "GVISOR.fscheckpoint.lower_redirect"

// MemoryFileOf returns the pgalloc.MemoryFile used by the given tmpfs
// filesystem. If vfsfs is not a tmpfs filesystem, MemoryFileOf returns nil.
func MemoryFileOf(vfsfs *vfs.Filesystem) *pgalloc.MemoryFile {
	if fs, _ := vfsfs.Impl().(*filesystem); fs != nil {
		return fs.mf
	}
	return nil
}

// FSCheckpointWrite serializes the given tmpfs filesystem to dst. The contents
// of its regular files are not written to dst; instead, callers must
// separately save and restore the contents of the filesystem's MemoryFile. It
// returns true if any archived regular file carried a lowerRedirect. If vfsfs
// is not a tmpfs filesystem, FSCheckpointWrite returns an error.
//
// Preconditions: The Kernel must be paused and quiesced.
func FSCheckpointWrite(ctx context.Context, vfsfs *vfs.Filesystem, dst io.Writer) (bool, error) {
	fs, _ := vfsfs.Impl().(*filesystem)
	if fs == nil {
		return false, fmt.Errorf("non-tmpfs filesystem: %T", vfsfs.Impl())
	}
	cb := &fsckptTarWriterCallbacks{
		regularFiles: make(map[*regularFile]*fsckptRegularFile),
	}
	if err := fs.tarWrite(ctx, dst, cb); err != nil {
		return false, err
	}
	return cb.hasLowerRedirect, nil
}

// fsckptTarWriterCallbacks implements tarWriterCallbacks by storing MemoryFile
// offsets containing regular file data in the tar archive.
type fsckptTarWriterCallbacks struct {
	regularFiles     map[*regularFile]*fsckptRegularFile
	hasLowerRedirect bool
}

type fsckptRegularFile struct {
	size uint64
	data []fsckptRegularFileSegment
}

// fsckptRegularFileSegment is equivalent to fsutil.FileRangeFlatSegment, but
// is marshalable.
//
// +marshal slice:CheckpointRegularFileSegmentSlice
type fsckptRegularFileSegment struct {
	Start uint64
	End   uint64
	Value uint64
}

func (cb *fsckptTarWriterCallbacks) checkpointRegularFile(rf *regularFile) *fsckptRegularFile {
	crf := cb.regularFiles[rf]
	if crf == nil {
		rf.dataMu.RLock()
		defer rf.dataMu.RUnlock()
		crf = &fsckptRegularFile{
			size: rf.size.RacyLoad(),
		}
		for seg := rf.data.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
			crf.data = append(crf.data, fsckptRegularFileSegment{
				Start: seg.Start(),
				End:   seg.End(),
				Value: seg.Value(),
			})
		}
		cb.regularFiles[rf] = crf
	}
	return crf
}

// +checklocks:rf.inode.mu
func (cb *fsckptTarWriterCallbacks) writeRegularFile(ctx context.Context, rf *regularFile, hdr *tar.Header, tw *tar.Writer) error {
	if rf.lowerRedirect != "" {
		if hdr.PAXRecords == nil {
			hdr.PAXRecords = make(map[string]string, 1)
		}
		hdr.PAXRecords[paxLowerRedirectKey] = base64.RawStdEncoding.EncodeToString([]byte(rf.lowerRedirect))
		cb.hasLowerRedirect = true
	}
	crf := cb.checkpointRegularFile(rf)
	hdr.Size = 8 /* size */ + int64(len(crf.data))*int64((*fsckptRegularFileSegment)(nil).SizeBytes())
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], crf.size)
	if _, err := tw.Write(buf[:]); err != nil {
		return fmt.Errorf("failed to write file size to tar: %w", err)
	}
	if _, err := WriteCheckpointRegularFileSegmentSlice(tw, crf.data); err != nil {
		return fmt.Errorf("failed to write file segments to tar: %w", err)
	}
	return nil
}

// fsckptTarReaderCallbacks implements tarReaderCallbacks by storing MemoryFile
// offsets containing regular file data in the tar archive.
type fsckptTarReaderCallbacks struct {
	fs                 *filesystem
	allowLowerRedirect bool
}

func (cb *fsckptTarReaderCallbacks) regularFileRead(ctx context.Context, hdr *tar.Header, tr *tar.Reader, rf *regularFile) error {
	if hdr.Size < 8 {
		return fmt.Errorf("header size %d too small for regular file size", hdr.Size)
	}
	remSize := hdr.Size - 8
	segSize := int64((*fsckptRegularFileSegment)(nil).SizeBytes())
	if remSize%segSize != 0 {
		return fmt.Errorf("header size %d is not 8 + integer multiple of %d", hdr.Size, segSize)
	}
	var buf [8]byte
	if _, err := io.ReadFull(tr, buf[:]); err != nil {
		return fmt.Errorf("failed to read file size from tar: %w", err)
	}
	size := binary.LittleEndian.Uint64(buf[:])
	segs := make([]fsckptRegularFileSegment, remSize/segSize)
	if _, err := ReadCheckpointRegularFileSegmentSlice(tr, segs); err != nil {
		return fmt.Errorf("failed to read file segments from tar: %w", err)
	}
	var lowerRedirect string
	if enc, ok := hdr.PAXRecords[paxLowerRedirectKey]; ok {
		if !cb.allowLowerRedirect {
			return fmt.Errorf("archive entry %q requires metacopy=on", hdr.Name)
		}
		if size != 0 || len(segs) != 0 {
			return fmt.Errorf("metacopy archive entry %q must be empty (size=%d segs=%d)", hdr.Name, size, len(segs))
		}
		raw, err := base64.RawStdEncoding.DecodeString(enc)
		if err != nil || len(raw) == 0 {
			return fmt.Errorf("invalid lower redirect for archive entry %q: %v", hdr.Name, err)
		}
		lowerRedirect = string(raw)
	}
	rf.inode.mu.Lock()
	defer rf.inode.mu.Unlock()
	rf.dataMu.Lock()
	defer rf.dataMu.Unlock()
	n := uint64(0)
	for _, seg := range segs {
		n += (seg.End - seg.Start) >> hostarch.PageShift
	}
	if !cb.fs.accountPages(n) {
		return fmt.Errorf("restored filesystem would exceed size limit of %d pages", cb.fs.maxSizeInPages)
	}
	rf.size.Store(size)
	rf.lowerRedirect = lowerRedirect
	gap := rf.data.FirstGap()
	for _, seg := range segs {
		gap = rf.data.Insert(gap, memmap.MappableRange{seg.Start, seg.End}, seg.Value).NextGap()
	}
	return nil
}
