# Pure-Go ext4 Filesystem and Crash-Consistent Overlay Upper Layer

`pkg/abi/ext4`, `pkg/ext4`, `pkg/sentry/fsimpl/ext4`, and the `runsc` `--overlay2=root:ext4=...` / `ext4-dir=...` flags provide a pure-Go, JBD2-journaled ext4 filesystem in gVisor designed for crash-consistent container overlay upper layers over an immutable lower layer.

## Architecture

```text
Container Syscalls
  └─ pkg/sentry/fsimpl/overlay
       ├─ Lower (RO): immutable lower layer (gofer / erofs / tmpfs)
       └─ Upper (RW): pkg/sentry/fsimpl/ext4 (VFS2 driver)
            ├─ Unified bounded page cache (pgalloc.MemoryFile + fsutil)
            │    └─ Coherent PRead / PWrite / MAP_SHARED mmap + eviction
            └─ pkg/ext4 (pure-Go on-disk ext4 engine)
                 ├─ 16-shard intrusive-LRU metadata buffer cache (bufcache.go)
                 ├─ Atomic compound JBD2 CSUM_V3 journal (jbd2.go)
                 ├─ On-disk orphan inode list & recovery (orphan.go)
                 ├─ Pure-Go ext4.FormatFile / FormatDevice (format.go)
                 └─ Depth 0–5 extents, HTree dirs, inline+external xattrs, PUNCH_HOLE trim
```

## Components

### On-Disk ABI & Engine (`pkg/abi/ext4/`, `pkg/ext4/`)

- **On-disk ABI (`pkg/abi/ext4/`):** `+marshal` little-endian wire structures (`structs.HostLayout`) and constants for the ext4 superblock, 32/64-bit group descriptors, inodes, directory entries, extent trees, xattrs, HTree index blocks, and big-endian JBD2 journal constants.
- **Wire codecs & checksums (`superblock.go`, `inode_layout.go`, `extent_layout.go`, `jbd2_layout.go`, `checksum.go`, `device.go`):** 64-bit ext4 superblock, 32/64-bit group descriptor tables, 128/256-byte inodes with nanosecond timestamps, Castagnoli CRC32C (`metadata_csum` + `csum_seed`), and `BlockDevice` / `FileDevice` with sparse hole punching (`FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`).
- **Pure-Go formatter (`format.go`):** `FormatFile` / `FormatDevice` creates 4 KiB-block, 256-byte-inode, `64bit`/`extent`/`flex_bg`/`dir_index`/`metadata_csum`/`csum_seed`/`sparse_super` + JBD2 `CSUM_V3` images with no external `mkfs.ext4` dependency.
- **JBD2 `CSUM_V3` journal (`jbd2_replay.go`, `jbd2_commit.go`, `tx.go`):** Circular journal in inode 8 supporting descriptor blocks (`JBD2_FLAG_ESCAPE`), revoke blocks, commit blocks, `data=ordered` barriers, per-op and batched compound transactions (`CommitModePerOp`, `CommitModeBatched`), configurable host `fsync` barriers (`SyncModeNoFsync`, `SyncModeFsync`), shadow/frozen commit buffers decoupled from `Image.mu` under `commitMu`, lazy batched checkpointing, background commit ticker with batch-size wakeup and pre-op backpressure, and mount-time `INCOMPAT_RECOVER` replay. Images are compatible with Linux `e2fsck -p` and `e2fsck -fn`.
- **Orphan inode list (`orphan.go`):** On-disk `s_last_orphan` / `i_dtime` chain for open-unlinked inodes, reclaimed on RW mount (with `SkipOrphanRecovery` for checkpoint restore).
- **Concurrency & caching (`fs.go`, `bufcache.go`, `alloc.go`):** `sync.RWMutex` read concurrency (`commitMu -> mu -> bufCache.shards[i].mu`) with a 16-shard intrusive-LRU metadata buffer cache, pooled scratch block buffers (`blkPool`), per-group free-block/inode scan hints, and post-commit sparse block reclamation while freed blocks stay pinned in `uncommittedFree`.
- **Directories, extents, and xattrs (`dir.go`, `namespace.go`, `hash.go`, `htree.go`, `htree_write.go`, `extent_read.go`, `extent_write.go`, `extent_truncate.go`, `xattr.go`):**
  - Linear multi-block directories and automatic promotion to HTree (`dir_index`) directories (Half-MD4, TEA, Legacy hashes; `dx_root`/`dx_node` with `indirect_levels` 0–1; `dx_tail` CRC32C checksums; leaf and interior splits; collision-chain traversal).
  - Arbitrary-depth extent B-trees (depth 0–5) with leaf/interior node splitting, root depth promotion, tree-wide truncation, and unwritten extent conversion.
  - Inline ibody xattrs and external xattr blocks (`i_file_acl`) with Linux entry ordering, `e_hash`/`h_hash`/`h_checksum`, CoW when `h_refcount > 1`, and reclamation on removal or inode free.

### VFS2 Driver (`pkg/sentry/fsimpl/ext4/`)

- **Mount options (`ext4.go`):** `ifd=<fd>[,ro][,commit=perop|batched][,sync=nofsync|fsync][,page_cache_pages=N][,dentry_cache_size=N]`.
- **Unified page cache (`mappable.go`, `regular_file.go`):** Bounded `pgalloc.MemoryFile` page cache (default `16384` pages = 64 MiB) shared across `PRead`, `PWrite`, and `Translate` (`mmap`), with close-time writeback, coalesced inode metadata updates, and memory-pressure eviction.
- **Bounded dentry cache (`dentry.go`, `inode.go`, `filesystem.go`, `directory.go`):** Intrusive-LRU dentry cache (default `4096` non-root dentries) with constant-bounded eviction scans and bottom-up `DrainDentryCache`, pinning open FDs, mounts, active inotify watches, and bound Unix domain sockets.
- **Checkpoint Save/Restore (`save_restore.go`):** Implements `vfs.FilesystemImplSaveRestoreExtension` (`PrepareSave`, `BeforeResume`, `CompleteRestore`) and `stateify` serialization. `PrepareSave` drains the dentry cache, flushes dirty pages, checkpoints JBD2, drops clean unmapped page-cache pages, and freezes post-checkpoint teardown mutations; `CompleteRestore` verifies the superblock UUID (`ExpectedUUID`) before journal replay or writes and preserves open-unlinked inodes (`SkipOrphanRecovery`).

### `runsc` Overlay Integration (`runsc/config`, `runsc/specutils`, `runsc/container`, `runsc/boot`)

- **`--overlay2=root:ext4=/abs/path/to/upper.ext4[,size=1G]`:** Uses an explicit host image file as the rootfs overlay upper layer.
- **`--overlay2=root:ext4-dir=/abs/dir[,size=1G]`:** Stores a per-container image at `<dir>/.gvisor.ext4.<containerID>`. Images are retained across container restarts, crash recovery, and checkpoint/restore; callers should use unique container IDs and prune retired images.
- Empty/new sparse images are auto-formatted via `ext4.FormatFile`. Host image opening enforces `path.Clean`, `O_NOFOLLOW` / `Openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`), `S_IFREG`, exclusive `flock`, and post-lock `Fstat` checks (`Nlink == 1`, plus `Uid == euid` and `0600` mode checks for `ext4-dir`). Ext4 overlay mediums are rejected in untrusted OCI annotations.

## Testing

### Unit, Compatibility & Integration Tests

```bash
bazel test \
  //pkg/abi/ext4/... \
  //pkg/ext4/... \
  //pkg/sentry/fsimpl/ext4/... \
  //runsc/config:config_test \
  //runsc/specutils:specutils_test \
  //runsc/boot/sentryapi:sentryapi_test \
  //runsc/container:ext4_image_test
```

### Privileged Linux Kernel Interop & Crash-Extraction Tests

```bash
make ext4-interop-tests
```

Runs `//test/ext4:ext4_interop_test` against the host Linux ext4 + JBD2 driver (`losetup` + `dmsetup` `dm-error`), verifying Linux oracle self-checks, dirty JBD2 journal capture/replay, and `runsc --overlay2=root:ext4=...` `SIGKILL` crash extraction.

### Linux Syscall Tests (`_overlay_ext4`)

20 filesystem syscall suites (`chmod`, `creat`, `fsync`, `getdents`, `link`, `lseek`, `mkdir`, `mknod`, `mmap`, `open_create`, `open`, `read`, `rename`, `stat`, `symlink`, `truncate`, `unlink`, `utimes`, `write`, `xattr`) are configured with `add_ext4_overlay = True` in `test/syscalls/BUILD` (tagged `ext4`):

```bash
bazel test --build_tests_only --test_tag_filters=ext4 //test/syscalls:all
```

*(On hosts where `$HOME` is `0700`, pass `--test_env=TEST_TMPDIR=/tmp` so unprivileged subtests can traverse `$TEST_TMPDIR`.)*

### Running an OCI Container with an ext4 Overlay Upper

```bash
bazel build //:release
./bazel-bin/release/runsc \
  --root=/tmp/runsc-ext4 \
  --rootless --network=none \
  --overlay2=root:ext4=/tmp/upper.ext4,size=1G \
  run --bundle=/path/to/oci-bundle my-container
```
