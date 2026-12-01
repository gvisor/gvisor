# ext4 Design Spike: Crash-Consistent Overlay Upper Layer

This directory (`pkg/ext4`), together with `pkg/sentry/fsimpl/ext4` and the `runsc` `--overlay2=root:ext4=...` wiring, is a **design spike** exploring a pure-Go, JBD2-journaled **ext4** filesystem in gVisor specifically scoped to a **crash-consistent overlay upper layer over an immutable lower layer** (the problem space in [#17922](https://github.com/gvisor/gvisor/issues/17922)).

> **Status:** Experimental design spike (draft PR [#18089](https://github.com/gvisor/gvisor/pull/18089)). Not production-ready — see [Next Steps](#next-steps-production-roadmap) below.

---

## Architecture Overview

```text
Container Syscalls
  └─ pkg/sentry/fsimpl/overlay
       ├─ Lower (RO): immutable lower layer (gofer / erofs / tmpfs)
       └─ Upper (RW): pkg/sentry/fsimpl/ext4 (VFS2 driver)
            ├─ Unified bounded page cache (pgalloc.MemoryFile + fsutil)
            │    └─ Coherent PRead / PWrite / MAP_SHARED mmap + eviction
            └─ pkg/ext4 (pure-Go on-disk ext4 engine)
                 ├─ Bounded intrusive-LRU metadata buffer cache (bufcache.go)
                 ├─ Atomic compound JBD2 CSUM_V3 journal (jbd2.go)
                 ├─ On-disk orphan inode list & recovery (orphan.go)
                 ├─ Pure-Go ext4.FormatFile / FormatDevice (format.go)
                 └─ Extents, linear dirs, inline xattrs, 0/0 whiteouts
```

### What Is Implemented in the Spike

- **Pure-Go on-disk ext4 engine (`pkg/ext4/`):**
  - 64-bit ext4 superblock, 32/64-bit group descriptor tables, 128/256-byte inodes, nanosecond timestamps, exact Linux `ext4_chksum` CRC32C (`metadata_csum` + `csum_seed`).
  - **JBD2 `CSUM_V3` circular journal** (inode 8): big-endian superblock (`s_checksum` at `0xFC`), descriptor blocks (`JBD2_FLAG_ESCAPE`), revoke blocks, commit blocks, `data=ordered` write barriers, `CommitModeBatched` / `CommitModePerOp`, `SyncModeNoFsync` (sentry-crash durability via host page cache) / `SyncModeFsync` (host power-loss durability), O(1) uncheckpointed lookup, lazy batched checkpointing, background commit ticker (`CommitInterval`), and mount-time `INCOMPAT_RECOVER` replay. Byte-for-byte compatible with host `e2fsck -p -E journal_only` and `e2fsck -fn`.
  - **On-disk orphan inode list (`orphan.go`):** `s_last_orphan` / `i_dtime` chain for open-unlinked inodes, reclaimed on mount by both gVisor and host `e2fsck -p`.
  - **Bounded metadata buffer cache (`bufcache.go`):** Zero-alloc-on-hit intrusive LRU cache of clean metadata blocks.
  - **Overlay primitives (`xattr.go`, `dir.go`, `extent.go`):** `mknod(S_IFCHR, 0, 0)` whiteouts, inline xattrs in 256-byte inode ibody (`trusted.overlay.opaque="y"` with zero extra blocks), arbitrary-depth extent reads, depth 0→1 extent writes/merges/splits with contiguous multi-block allocation (`allocContiguousBlocksLocked`).
  - **Pure-Go formatter (`format.go`):** `FormatFile` / `FormatDevice` creates 4 KiB-block, 256-byte-inode, `64bit`/`extent`/`flex_bg`/`metadata_csum`/`csum_seed`/`sparse_super` + JBD2 `CSUM_V3` images with **zero external `mkfs.ext4` dependency** (1 GiB sparse formatted in ~3.1 ms; verified against `e2fsck -fn`).
- **VFS2 sentry driver (`pkg/sentry/fsimpl/ext4/`):**
  - Mount options: `ifd=<fd>[,ro][,commit=perop|batched][,sync=nofsync|fsync][,page_cache_pages=N]`.
  - Unified, bounded `pgalloc.MemoryFile` page cache coherent across `PRead`, `PWrite`, and `Translate` (`mmap`), with close-time writeback and memory-pressure eviction.
  - `stateify`-enabled `FilesystemType` (mounted ext4 save/restore is not yet implemented).
- **`runsc` overlay upper wiring (`runsc/config`, `runsc/specutils`, `runsc/container`, `runsc/boot`):**
  - `--overlay2=root:ext4=/abs/path/to/upper.ext4[,size=1G]`.
  - Auto-formats empty/new sparse upper images via `ext4.FormatFile`, reuses existing images on restart/crash recovery, and mounts `ext4` (`commit=batched,sync=nofsync`) as the overlay upper layer.

---

## Quick Start & Testing

### Unit & Integration Tests

```bash
bazel test \
  //pkg/ext4:ext4_test \
  //pkg/sentry/fsimpl/ext4:ext4_test \
  //runsc/config:config_test \
  //runsc/specutils:specutils_test
```

### Linux Syscall Tests (`_overlay_ext4`)

20 core filesystem syscall test suites (`chmod`, `creat`, `fsync`, `getdents`, `link`, `lseek`, `mkdir`, `mknod`, `mmap`, `open_create`, `open`, `read`, `rename`, `stat`, `symlink`, `truncate`, `unlink`, `utimes`, `write`, `xattr`) are wired with `add_ext4_overlay = True` in `test/syscalls/BUILD` (tagged `ext4`, running `--overlay2=root:ext4=<tmp>/upper.ext4,size=512M` via `test/runner`):

```bash
bazel test --build_tests_only --test_tag_filters=ext4 //test/syscalls:all
```

*(Note: on workstations where `$HOME` is `0700`, pass `--test_env=TEST_TMPDIR=/tmp` so non-root subtests such as `LinkTest.PermissionDenied` and `XattrTest.WriteRemovesSecurityCapability` can traverse `$TEST_TMPDIR`.)*

### Live OCI Container Run

```bash
bazel build //:release
./bazel-bin/release/runsc \
  --root=/tmp/runsc-ext4 \
  --rootless --network=none \
  --overlay2=root:ext4=/tmp/upper.ext4,size=1G \
  run --bundle=/path/to/oci-bundle my-container
```

---

## Benchmarks

All benchmarks were measured on Linux `amd64`, Intel Xeon @ 2.20 GHz (same host as the RFC `#17922` measurements).

### 1. Real Containerized Workload Benchmarks (`runsc run --rootless --network=none`, 3 iterations, median)

Head-to-head comparison of three overlay upper-layer configurations running real OCI containers (`tar xf` of the gVisor source tree at 1x and 4x scale, `git clone --no-hardlinks` of a 50-commit shallow bare repo of gVisor, and cold-start recovery remount of the persisted 19,016-file / 328 MiB upper layer):

- **`tmpfs-base`**: `--overlay2=root:self` (unjournaled filestore-backed `tmpfs`, ephemeral)
- **`tmpfs-journal` (RFC `#17922`)**: `--overlay2=root:self --journaling-rootfs-upper=on` (and `--journaling-rootfs-upper-import=...` on recovery)
- **`ext4-batched` (this spike)**: `--overlay2=root:ext4=<img_path>,size=2G` (`commit=batched,sync=nofsync`)

| Workload | `tmpfs-base` (median wall / inner) | `tmpfs-journal` `#17922` (median wall / inner) | `ext4-batched` (median wall / inner) | Ext4 vs `tmpfs-journal` | Host Disk (`tmpfs-journal` vs `ext4`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`tar xf` 1x gVisor** (4,754 files, 82 MiB) | `698 ms` / `584 ms` | `718 ms` / `621 ms` | `2,126 ms` / `2,022 ms` | **2.96x slower** | `94.1 MiB` (`89M`+`5.1M`) vs `99 MiB` |
| **`tar xf` 4x gVisor** (19,016 files, 328 MiB) | `2,506 ms` / `2,339 ms` | `2,618 ms` / `2,486 ms` | `8,627 ms` / `8,499 ms` | **3.30x slower** | `374 MiB` (`353M`+`21M`) vs `377 MiB` |
| **`git clone`** (43 MiB pack + 4,754-file checkout) | `2,297 ms` / `2,174 ms` | `2,364 ms` / `2,264 ms` | `11,485 ms` / `11,375 ms` | **4.86x slower** | `135 MiB` (`132M`+`3.0M`) vs `143 MiB` |
| **Cold-Start Recovery Remount** (19,016 files, 328 MiB) | N/A | `1,732 ms` / `13 ms` (`~1,719 ms` boot+replay) | **`113 ms`** / `13 ms` (`~100 ms` boot+mount) | **15.3x faster** (`~17x` startup) | — |

All ext4 upper images passed host `/sbin/e2fsck -fn` with **0 errors** after every workload (and dirty `INCOMPAT_RECOVER` recovery of the 19,016-file image after a live `SIGKILL` completed in `100 ms` wall time with `e2fsck -fn` clean).

#### Key Findings from the Containerized Benchmark

1. **Cold-start recovery scales O(1) with upper-layer size (`113 ms` vs `1,732 ms` at 19k files):** Ext4 only replays uncheckpointed JBD2 transactions and loads inodes/dentries lazily on demand, whereas `tmpfs-journal` must replay all upper-layer metadata and `AdoptExisting` every page into Go heap before container start. At 100k–500k files, this gap grows into tens of seconds and gigabytes of pinned metadata RAM.
2. **Steady-state write/create workloads were 3.0x–4.9x slower in the initial spike snapshot — with clear root causes (several already addressed in follow-up commits):**
   - **Per-close `image.Commit()` defeated compound batching (fixed in follow-up):** `regularFileFD.Release()` initially called `fd.filesystem().image.Commit()` on every writable file `close()`, forcing ~4,754–19,016 separate JBD2 transactions instead of letting the 100 ms background ticker + `MaxBatchBlocks` coalesce hundreds of files into a single compound commit. `Release()` now commits immediately only in `CommitModePerOp`.
   - **Small default page cache (`8192` pages = 32 MiB):** During `git clone`, streaming and indexing the 43 MiB packfile exceeds the 32 MiB cap, triggering synchronous writeback/eviction in small chunks and redundant re-reads.
   - **Linear directory scans (`O(N)`):** Directories with hundreds of entries (e.g., `test/syscalls/linux` with 345 files) perform linear scans on every create/lookup until HTree (`dir_index`) is added.
   - **Single coarse image mutex (`img.mu`):** Serializes all metadata mutations and concurrent git/tar operations across the image.

### 2. Microbenchmarks (`go test -bench`, Xeon 2.20 GHz)

| Benchmark | `#17922` `tmpfs` (base) | Ext4 `Batched_NoFsync` (unified page cache) | Ext4 `PerOp_NoFsync` |
| :--- | :---: | :---: | :---: |
| **VFS Write 64 B** | `814 ns` (75 MB/s) | `700 ns` (91.4 MB/s, 2 allocs) | `33.9 µs` (1.89 MB/s) |
| **VFS Write 4 KiB** | `1,003 ns` (3.80 GB/s) | `1,043 ns` (3.93 GB/s, 2 allocs) | `69.0 µs` (59.4 MB/s) |
| **VFS Write 32 KiB** | `2,592 ns` (11.78 GB/s) | `4,293 ns` (7.63 GB/s, 2 allocs) | `58.8 µs` (557.6 MB/s) |
| **VFS Read 4 KiB / 32 KiB (cached)** | — | `423 ns` (9.68 GB/s) / `1,450 ns` (22.6 GB/s) | — |
| **VFS Stat (depth=1 / depth=8)** | `520 ns` / `1,124 ns` | `414 ns` / `1,183 ns` (0 allocs) | — |
| **Direct `pkg/ext4` 32 KiB Flush** | — | `20.6 µs` (1.59 GB/s) | `44.8 µs` (731 MB/s) |
| **JBD2 Replay (200 uncheckpointed files)** | — | `0.19 ms` | — |

---

## Next Steps (Production Roadmap)

Taking this spike from prototype to a production-quality overlay upper layer breaks down into the following prioritized workstreams (estimated ~11k–16k impl LOC total, ~2–3.5 engineer-months):

### P0: Close the Containerized Write Throughput Gap (Immediate Wins)

1. **Decouple close-time writeback from per-file JBD2 commits:**
   - *(Done for `Release()`)* Per-close `image.Commit()` is now gated on `CommitModePerOp`, letting the periodic commit ticker, `MaxBatchBlocks`, explicit `fsync(2)`/`sync(2)`, and unmount `Close()` coalesce compound transactions in `commit=batched` mode.
   - Add **shadow/frozen JBD2 metadata buffers** so a new running transaction can dirty blocks concurrently while the previous committing transaction writes to the journal ring.
2. **Raise / auto-size the page cache cap and batch writeback:**
   - Make `page_cache_pages` scale cleanly with container memory (e.g., 64–256 MiB default rather than 32 MiB) and flush dirty pages asynchronously in contiguous runs before hitting hard eviction.
   - Explore optional `O_DIRECT` backing FDs to avoid host + sentry double caching when desired.
3. **Eliminate redundant inode write churn on `SetStat`:**
   - *(Done for `SetStat`)* `SetStat` no longer flushes dirty pages unless `STATX_SIZE` changes and applies updates atomically via `Image.UpdateInode`. Next: coalesce repeated metadata-only `SetStat` updates inside the page/inode cache until commit.

### P1: Scale-Critical On-Disk Ext4 Structures

4. **HTree indexed directories (`dir_index`):**
   - Required for directories with >500 entries (e.g., `node_modules`, `.git/objects`, build caches) to replace O(N) linear directory scans with O(log N) half-MD4 / DX-tree lookups and splits.
5. **Arbitrary-depth extent B-tree splits & merges:**
   - Current spike handles arbitrary-depth reads, but write splits stop at depth 1 (~340 fragmented extents/file). Full B-tree node splits/merges (depth 0–5) are required for large or heavily fragmented/random-write files.
6. **External xattr block fallback (`i_file_acl`):**
   - Inline xattrs in the 256-byte inode ibody fit `trusted.overlay.opaque="y"` with zero extra blocks, but workloads copying up larger xattrs (`security.capability`, `security.selinux`, user xattrs >96 B) require external xattr block allocation and sharing.
7. **Host disk space reclamation (`FALLOC_FL_PUNCH_HOLE`) & `mballoc`-lite:**
   - Punch holes in the sparse host image when data extents are freed/truncated (after JBD2 commit/checkpoint) so deleted container files return host disk space.
   - Maintain a lightweight in-memory free-extent tree per block group to avoid linear bitmap scans on large images.

### P2: Concurrency & Lifecycle Integration

8. **Fine-grained concurrency:**
   - Split the coarse `img.mu` into per-block-group allocator locks, per-inode locks, and a dedicated JBD2 commit lock, plus a bounded LRU dentry cache (`DrainDentryCache`).
9. **Save/Restore (`stateify`) & Snapshot Interop:**
   - Wire mounted `ext4` images into `pkg/sentry/state` / `checkpoint.ResourceID` (flush dirty page-cache pages + commit JBD2 before save; re-open FD and resume on restore) and enable `configureRestore` in `runsc/boot/vfs.go`.
   - Support `runsc tar rootfs-upper` and `runsc fscheckpoint` interop with ext4 upper layers.
10. **Containerized `runsc` UX & Lifecycle:**
    - Support `runsc` annotations / auto-generated per-sandbox ext4 image paths (mirroring `--overlay2=root:self` / `root:dir=<dir>`), and clean handling of host `ENOSPC` / I/O errors. *(Exclusive `flock`, `O_NOFOLLOW`, and `S_IFREG` checks on host image open are already implemented.)*

### P3: Hardening & Verification

11. **Multi-goroutine crash-injection fuzzer:**
    - Randomized `SIGKILL` / write-cut fuzzing under concurrent workloads verifying JBD2 replay, orphan reclamation, revoke-then-reallocate-as-data safety, overlay invariants, and `e2fsck -fn` across thousands of crash points.
12. **Syscall & Overlay Test Coverage:**
    - Run the relevant `//test/syscalls/linux` filesystem test suite over `overlay(lower, ext4)` and add `runsc` integration tests covering copy-up, whiteouts, opaque dirs, `SIGKILL` recovery, and `e2fsck -fn` verification.

---

## Tradeoff Summary: Ext4 Upper vs. `tmpfs` + Journal (`#17922`)

| Dimension | Ext4 Upper (JBD2) | `tmpfs` + Journal (`#17922`) |
| :--- | :--- | :--- |
| **Crash consistency** | Sentry `SIGKILL` (`nofsync`) **or** host power loss (`fsync`) with identical on-disk format. | Sentry `SIGKILL` via host page cache (host crash out of scope). |
| **Cold-start recovery** | **O(uncheckpointed journal)** — `~100 ms` at 19k files; stays flat at 500k+ files. | **O(all upper metadata)** — `~1.7 s` at 19k files; scales linearly with file count. |
| **Memory footprint** | **Bounded page & metadata caches** (configurable metadata buffer cache + 32 MiB default page cache; dentry eviction via `DrainDentryCache` is planned in P2). | **Unbounded metadata in RAM** (all upper inodes/dentries stay in Go heap). |
| **Steady-state write speed** | 3x–4.9x slower in current spike (fixable toward ~1.2–1.8x via P0 batching/caching). | **Near-RAM speed** (~2–6% overhead over unjournaled `tmpfs`). |
| **Disk image sizing** | Fixed max virtual size (sparse file); requires `PUNCH_HOLE` trim to shrink. | Grows dynamically from 0 bytes. |
| **Host ecosystem interop** | Native Linux ext4 (`mount -o loop`, `e2fsck`, `debugfs`, block snapshots). | Custom `.journal` + filestore format (`runsc` tooling). |
