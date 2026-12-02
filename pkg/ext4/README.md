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
                 └─ Depth 0–5 extents, HTree dirs, inline+external xattrs, PUNCH_HOLE trim
```

### What Is Implemented in the Spike

- **Pure-Go on-disk ext4 engine (`pkg/ext4/`):**
  - 64-bit ext4 superblock, 32/64-bit group descriptor tables, 128/256-byte inodes, nanosecond timestamps, exact Linux `ext4_chksum` CRC32C (`metadata_csum` + `csum_seed`).
  - **JBD2 `CSUM_V3` circular journal** (inode 8): big-endian superblock (`s_checksum` at `0xFC`), descriptor blocks (`JBD2_FLAG_ESCAPE`), revoke blocks, commit blocks, `data=ordered` write barriers, `CommitModeBatched` / `CommitModePerOp`, `SyncModeNoFsync` (sentry-crash durability via host page cache) / `SyncModeFsync` (host power-loss durability), O(1) uncheckpointed lookup, **shadow/frozen JBD2 commit buffers** (journal and pre-commit checkpoint I/O execute under `commitMu` without holding `img.mu`), lazy batched checkpointing, background commit ticker + immediate batch-wakeup channel (`MaxBatchBlocks` default 256), and mount-time `INCOMPAT_RECOVER` replay. Byte-for-byte compatible with host `e2fsck -p -E journal_only` and `e2fsck -fn`.
  - **On-disk orphan inode list (`orphan.go`):** `s_last_orphan` / `i_dtime` chain for open-unlinked inodes, reclaimed on mount by both gVisor and host `e2fsck -p` (with `SkipOrphanRecovery` for checkpoint restore where open-unlinked inodes stay live).
  - **Concurrent read paths & bounded metadata buffer cache (`bufcache.go`, `fs.go`):** Lock hierarchy `commitMu -> mu (sync.RWMutex) -> bufCache.shards[i].mu` (16 LRU shards), allowing concurrent `ReadData`/`Lookup`/`ReadDir`/`ReadInode`/`Readlink`/`GetXattr`/`ListXattr` readers with pooled per-read scratch buffers (`blkPool`) and a thread-safe zero-alloc-on-hit intrusive LRU cache of clean metadata blocks.
  - **Overlay & scale primitives (`hash.go`, `htree.go`, `dir.go`, `extent.go`, `xattr.go`, `device.go`):**
    - `mknod(S_IFCHR, 0, 0)` whiteouts and inline ibody xattrs (`trusted.overlay.opaque="y"` with zero extra blocks) **plus external xattr blocks (`i_file_acl`)** with Linux `e_hash`/`h_hash`/`h_checksum`, CoW when `h_refcount > 1`, and reclamation on removal/inode free.
    - **HTree indexed directories (`dir_index`):** Linux `ext4fs_dirhash` (Half-MD4, TEA, Legacy, signed & unsigned), `dx_root`/`dx_node` (`indirect_levels` 0–1, up to ~25M entries), `dx_tail` CRC32C checksums, automatic linear→HTree promotion, leaf & interior splits, and collision-chain traversal.
    - **Arbitrary-depth extent B-trees (depth 0–5):** In-place O(depth) extent insertion, leaf/interior node splitting, root depth promotion, tree-wide truncation, and **unwritten (`fallocate`) extent conversion** with partial-edge zeroing.
    - **Sparse host disk reclamation & allocation hints:** Post-commit coalesced `FALLOC_FL_PUNCH_HOLE|FALLOC_FL_KEEP_SIZE` on `FileDevice` (executed after JBD2 commit while blocks remain pinned in `uncommittedFree`, no seccomp widening required) and per-group free-block/free-inode allocation hints.
  - **Pure-Go formatter (`format.go`):** `FormatFile` / `FormatDevice` creates 4 KiB-block, 256-byte-inode, `64bit`/`extent`/`flex_bg`/`dir_index`/`metadata_csum`/`csum_seed`/`sparse_super` + JBD2 `CSUM_V3` images with **zero external `mkfs.ext4` dependency** (1 GiB sparse formatted in ~3.1 ms; verified against `e2fsck -fn`).
- **VFS2 sentry driver (`pkg/sentry/fsimpl/ext4/`):**
  - Mount options: `ifd=<fd>[,ro][,commit=perop|batched][,sync=nofsync|fsync][,page_cache_pages=N][,dentry_cache_size=N]`.
  - Unified, bounded `pgalloc.MemoryFile` page cache (default `16384` pages = 64 MiB) coherent across `PRead`, `PWrite`, and `Translate` (`mmap`), with close-time writeback, coalesced inode timestamp/metadata updates, and memory-pressure eviction.
  - **Bounded LRU dentry cache & `DrainDentryCache`:** `ilist`-backed intrusive LRU dentry cache (default `4096` cached non-root dentries, configurable via `dentry_cache_size`) with constant-bounded eviction scans (`maxEvictScan = 32`) and an O(N) parent-frontier bottom-up `DrainDentryCache`, pinning open FDs, mounts, active inotify watches, and bound Unix domain sockets.
  - **Checkpoint Save/Restore (`save_restore.go`):** Full `stateify` support (`FilesystemImplSaveRestoreExtension`: `PrepareSave` drains the dentry cache, flushes dirty pages, checkpoints JBD2, drops clean unmapped page-cache pages, and sets `savedFrozen` so non-resume exit teardown preserves open-unlinked inodes on disk; `CompleteRestore` verifies the superblock UUID via `ExpectedUUID` before any journal replay or RW mutation and preserves open-unlinked inodes via `SkipOrphanRecovery`).
- **`runsc` overlay upper wiring (`runsc/config`, `runsc/specutils`, `runsc/container`, `runsc/boot`):**
  - `--overlay2=root:ext4=/abs/path/to/upper.ext4[,size=1G]` (explicit image path) and `--overlay2=root:ext4-dir=/abs/dir[,size=1G]` (per-container image `<dir>/.gvisor.ext4.<containerID>`; retained across restarts, crash recovery, and checkpoint/restore—callers should use unique container IDs and prune retired images).
  - Auto-formats empty/new sparse upper images via `ext4.FormatFile`, enforces `path.Clean` + `O_NOFOLLOW`/`Openat2` (`RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS`), `S_IFREG`, exclusive `flock`, post-lock `Fstat` (`Nlink == 1`, plus `Uid == euid` and `0600` mode checks for `ext4-dir`), reuses existing images on restart/crash recovery and checkpoint/restore (`configureRestore`), and mounts `ext4` (`commit=batched,sync=nofsync`) as the overlay upper layer.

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
| **`tar xf` 1x gVisor** (4,754 files, 82 MiB) | `778 ms` / `646 ms` | `769 ms` / `650 ms` | **`1,594 ms`** / `1,447 ms` *(was `2,126 ms`)* | **2.07x slower** | `94.1 MiB` (`89M`+`5.1M`) vs `99 MiB` |
| **`tar xf` 4x gVisor** (19,016 files, 328 MiB) | `2,658 ms` / `2,332 ms` | `2,614 ms` / `2,430 ms` | **`5,960 ms`** / `5,816 ms` *(was `8,627 ms`)* | **2.28x slower** | `375 MiB` (`354M`+`21M`) vs `378 MiB` |
| **`git clone`** (43 MiB pack + 4,754-file checkout) | `2,359 ms` / `2,236 ms` | `2,353 ms` / `2,242 ms` | **`3,131 ms`** / `3,014 ms` *(was `11,485 ms`)* | **1.33x slower** | `135 MiB` (`132M`+`3.0M`) vs `142 MiB` |
| **Cold-Start Recovery Remount** (19,016 files, 328 MiB) | N/A | `1,640 ms` / `13 ms` (`~1,627 ms` boot+replay) | **`110 ms`** / `14 ms` (`~96 ms` boot+mount) | **14.9x faster** (`~17x` startup) | — |

All ext4 upper images passed host `/sbin/e2fsck -fn` with **0 errors** after every workload (and dirty `INCOMPAT_RECOVER` recovery of the 19,016-file image after a live `SIGKILL` completed in `100 ms` wall time with `e2fsck -fn` clean).

#### Key Findings from the Containerized Benchmark

1. **Cold-start recovery scales O(1) with upper-layer size (`110 ms` vs `1,640 ms` at 19k files):** Ext4 only replays uncheckpointed JBD2 transactions and loads inodes/dentries lazily on demand, whereas `tmpfs-journal` must replay all upper-layer metadata and `AdoptExisting` every page into Go heap before container start. At 100k–500k files, this gap grows into tens of seconds and gigabytes of pinned metadata RAM.
2. **P0 + P1 closed most of the write gap vs. initial spike `9e08b2b58c` (`git clone`: `11.5 s` → `3.13 s`, 3.67x speedup, now 1.33x of `tmpfs-journal`; `tar xf` 4x: `8.63 s` → `5.96 s`, 31% faster):**
   - P0 gated per-close `image.Commit()` on `CommitModePerOp`, added shadow/frozen JBD2 commit buffers (`commitMu` decoupled from `img.mu` with async wakeup at `MaxBatchBlocks = 256` and pre-op backpressure at `2 * MaxBatchBlocks`), raised the default page cache to 64 MiB (`16384` pages), and returned authoritative parent `*DiskInode` metadata from directory mutators.
   - P1 added HTree (`dir_index`) directories, arbitrary-depth extent B-trees (depth 0–5), external xattr blocks, `FALLOC_FL_PUNCH_HOLE` host disk reclamation, and per-group free-block/free-inode allocation hints, eliminating linear directory and bitmap rescans.
   - Remaining gaps on heavy tree extraction (`tar xf` at 2.07x–2.28x) come primarily from coarse `img.mu` serialization and per-op metadata copies (addressed in P2).

### 2. Microbenchmarks (`go test -bench`, Xeon 2.20 GHz)

| Benchmark | `#17922` `tmpfs` (base) | Ext4 `Batched_NoFsync` (unified page cache) | Ext4 `PerOp_NoFsync` |
| :--- | :---: | :---: | :---: |
| **VFS Write 64 B** | `814 ns` (75 MB/s) | `700 ns` (91.4 MB/s, 2 allocs) | `33.9 µs` (1.89 MB/s) |
| **VFS Write 4 KiB** | `1,003 ns` (3.80 GB/s) | `1,043 ns` (3.93 GB/s, 2 allocs) | `69.0 µs` (59.4 MB/s) |
| **VFS Write 32 KiB** | `2,592 ns` (11.78 GB/s) | `4,293 ns` (7.63 GB/s, 2 allocs) | `58.8 µs` (557.6 MB/s) |
| **VFS Read 4 KiB / 32 KiB (cached)** | — | `423 ns` (9.68 GB/s) / `1,450 ns` (22.6 GB/s) | — |
| **VFS Stat (depth=1 / depth=8)** | `520 ns` / `1,124 ns` | `414 ns` / `1,183 ns` (0 allocs) | — |
| **Direct `pkg/ext4` 32 KiB Flush** | — | `20.6 µs` (1.59 GB/s) | `44.8 µs` (731 MB/s) |
| **Direct `pkg/ext4` Parallel `Lookup` + 4 KiB `ReadData` (1 / 4 CPUs)** | — | `7.76 µs` → `4.58 µs` (**1.69x** scaling) | — |
| **JBD2 Replay (200 uncheckpointed files)** | — | `0.19 ms` | — |

---

## Next Steps (Production Roadmap)

Taking this spike from prototype to a production-quality overlay upper layer breaks down into the following prioritized workstreams (estimated ~11k–16k impl LOC total, ~2–3.5 engineer-months):

### P0: Close the Containerized Write Throughput Gap *(Implemented)*

1. **Decoupled close-time writeback & shadow/frozen JBD2 commits:**
   - Per-close `image.Commit()` is gated on `CommitModePerOp`.
   - Shadow/frozen JBD2 commit buffers (`shadowCommitPlan`, `commitMu` -> `img.mu` lock order) execute JBD2 descriptor/payload/revoke/commit and pre-commit checkpoint I/O without holding `img.mu`, allowing concurrent metadata mutations into a fresh `runningTx`.
   - Full batches (`MaxBatchBlocks` default `256`) signal a buffered background wakeup channel off the syscall critical path, with synchronous backpressure only at `2 * MaxBatchBlocks` or pinned-free block reuse.
2. **Raised default page cache cap:**
   - Default `page_cache_pages` raised from `8192` (32 MiB) to `16384` (64 MiB), keeping typical `git clone` packfile indexing resident without premature eviction thrashing.
3. **Eliminated redundant inode read/write churn:**
   - `SetStat` skips `syncDirtyPages()` unless `STATX_SIZE` changes and applies updates atomically via `Image.UpdateInode`.
   - `syncDirtyPages()` tracks `dirtyAtime` and skips the redundant second `UpdateInode` when `WriteData`/`Truncate` already persisted the current timestamps.
   - Directory mutations (`CreateRegularFile`, `CreateDir`, `CreateNode`, `CreateSymlink`, `Link`, `Unlink`, `RemoveDir`) return authoritative updated parent `*DiskInode` metadata so the VFS layer refreshes `st_size`, `st_blocks`, `nlink`, and timestamps without an extra `ReadInode` + CRC32C pass.

### P1: Scale-Critical On-Disk Ext4 Structures *(Implemented)*

4. **HTree indexed directories (`dir_index`):**
   - Implemented in `pkg/ext4/hash.go` and `pkg/ext4/htree.go`: Linux `ext4fs_dirhash` (Half-MD4, TEA, Legacy; signed & unsigned), `dx_root`/`dx_node` (`indirect_levels` 0–1), `dx_tail` CRC32C checksums, automatic single-block linear→HTree promotion, byte-balanced leaf splits, interior `dx_node` splits, collision-chain probing, and `..` updates on cross-parent directory renames. Validated up to 2-level HTrees (`6,500+` entries) with host `e2fsck -fn`.
5. **Arbitrary-depth extent B-tree writes (depth 0–5) & unwritten extent conversion:**
   - Implemented in `pkg/ext4/extent.go`: O(depth) path traversal, in-place leaf/interior node splitting and root depth promotion up to `maxExtentDepth = 5`, tree-wide recursive truncation, and unwritten (`fallocate`) extent conversion with partial-edge zeroing. Validated on depth-2 trees (`1,500+` disjoint extents) and unwritten extent splits with host `e2fsck -fn`.
6. **External xattr block fallback (`i_file_acl`):**
   - Implemented in `pkg/ext4/xattr.go`: spills xattrs exceeding inline ibody space into external xattr blocks with Linux entry sorting, `e_hash`, `h_hash`, CRC32C `h_checksum`, CoW on `h_refcount > 1`, and block/sector reclamation on `RemoveXattr` and `FreeInode`.
7. **Host disk space reclamation (`FALLOC_FL_PUNCH_HOLE`) & per-group allocation hints:**
   - Implemented in `pkg/ext4/device.go`, `jbd2.go`, `alloc.go`: coalesced post-commit `FALLOC_FL_PUNCH_HOLE|FALLOC_FL_KEEP_SIZE` on `FileDevice` (executed after JBD2 commit while freed blocks remain pinned in `uncommittedFree`) and per-group next-free-block/inode scan hints (`groupBlockHint`/`groupInodeHint`).

### P2: Concurrency & Lifecycle Integration *(Implemented)*

8. **Finer-grained read concurrency & bounded dentry cache:**
   - Converted `Image.mu` to `sync.RWMutex` with a 16-shard `metaBufferCache` (`commitMu -> mu -> bufCache.shards[i].mu`) and pooled per-read block buffers (`blkPool`) so `ReadData`, `Lookup`, `ReadDir`, `ReadInode`, `Readlink`, `GetXattr`, `ListXattr`, and `Stats` run concurrently alongside shadow JBD2 commits (`1.69x` parallel scaling at 4 CPUs on `BenchmarkConcurrentReadDataAndLookup`).
   - Implemented an `ilist`-backed bounded LRU dentry cache (`dentry_cache_size`, default `4096`, `maxEvictScan = 32`) and an O(N) parent-frontier bottom-up `DrainDentryCache` in `pkg/sentry/fsimpl/ext4/`, preserving mounts, open FDs, inotify watches, and bound Unix domain sockets.
   - *(Future follow-up: per-block-group allocator locks and per-inode write locks for concurrent mutators.)*
9. **Save/Restore (`stateify`) & `runsc` Restore Wiring:**
   - Implemented `vfs.FilesystemImplSaveRestoreExtension` (`PrepareSave`, `BeforeResume`, `CompleteRestore`) and `stateify` serialization (including lossless `savedTime` timestamps and `savedFrozen` post-checkpoint exit teardown protection) for `filesystem`, `inode`, `dentry`, `regularFileFD`, and `directoryFD` in `pkg/sentry/fsimpl/ext4/save_restore.go`.
   - Wired distinct `ext4UpperResourceID` (`"ext4-upper:" + dst`) keys into `runsc/boot/vfs.go` mount and `configureRestore`, verifying ext4 superblock UUID via `ExpectedUUID` before any journal replay or RW mutation and preserving open-unlinked inodes via `SkipOrphanRecovery`.
   - *(Future follow-up: `runsc tar rootfs-upper` and `runsc fscheckpoint` interop.)*
10. **Containerized `runsc` UX & Lifecycle:**
    - Added `--overlay2=root:ext4-dir=/abs/dir[,size=1G]` storing per-container images at `<dir>/.gvisor.ext4.<containerID>` via `path.Clean` + `O_NOFOLLOW` + `Openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`), `S_IFREG`, exclusive `flock`, and post-lock `Fstat` (`Nlink == 1`, `Uid == euid`, `0600` mode). Images persist across crash/restart and checkpoint/restore (not unlinked on `runsc delete`; operators should use unique container IDs and garbage-collect retired images). Rejected in untrusted OCI annotations.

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
| **Memory footprint** | **Bounded page, metadata & dentry caches** (configurable metadata buffer cache, 64 MiB default page cache, and bounded LRU dentry cache with `DrainDentryCache`). | **Unbounded metadata in RAM** (all upper inodes/dentries stay in Go heap). |
| **Steady-state write speed** | `1.33x` (`git clone`) to `2.07x–2.28x` (`tar xf`) of `tmpfs-journal` after P0+P1; per-block-group/per-inode write locks remain a future optimization. | **Near-RAM speed** (~2–6% overhead over unjournaled `tmpfs`). |
| **Disk image sizing** | Fixed max virtual size (sparse file); automatically reclaims deleted host blocks via post-commit `FALLOC_FL_PUNCH_HOLE`. | Grows dynamically from 0 bytes. |
| **Host ecosystem interop** | Native Linux ext4 (`mount -o loop`, `e2fsck`, `debugfs`, block snapshots). | Custom `.journal` + filestore format (`runsc` tooling). |
