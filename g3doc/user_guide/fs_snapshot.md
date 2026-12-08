# Filesystem Snapshots

[TOC]

gVisor has the ability to save changes made to root filesystems in a *filesystem
snapshot*, and subsequently restore those changes in new sandboxes.

Compared to [rootfs tar snapshots](rootfs_snapshot.md):

*   Filesystem snapshots include root filesystem changes in all containers in a
    sandbox, rather than a single container.

*   Filesystem snapshots comprise multiple files in a directory.

*   Save and restore throughput is higher for filesystem snapshots than for
    rootfs tar snapshots, subject to disk throughput limits.

*   Containers can begin execution while filesystem snapshot restore is in
    progress, but must wait for rootfs tar snapshot restore to complete.

*   Filesystem snapshots store sparse files more efficiently than rootfs tar
    snapshots.

## Prerequisites

*   Container root filesystems must be an overlay whose upper layer is
    disk-backed tmpfs. This behavior is enabled by default, via the default
    value of the `runsc -overlay2` flag. The requirement that the tmpfs is
    disk-backed may be removed in the future.

*   By default, filesystem snapshots include only root filesystem upper layers.
    Non-root tmpfs upper layers (created by the `-overlay2` flag with mount
    specifier `all`, by container-spec tmpfs mounts, or inferred from Kubernetes
    `emptyDir` volumes) can be included by passing `--path=all-tmpfs` to `runsc
    fscheckpoint`; see [Usage](#usage). This only includes tmpfs mounts that
    have a private (typically disk-backed) memory file. tmpfs mounts backed by
    the main (application) memory file, and tmpfs mounts created by sandboxed
    applications via `mount(2)`, are still excluded. Options to include these
    may be added in the future.

*   Filesystem snapshots can only be restored by the same runsc binary that
    produced the snapshot. This restriction may be removed in the future.

## Usage

To save a filesystem snapshot, use the `runsc fscheckpoint` command, passing the
directory that will contain the snapshot using the `--image-path` flag:

```bash
runsc fscheckpoint --image-path=<path> --path=/ <container ID>
```

By default, saving a filesystem snapshot causes the sandbox to exit. This
behavior can be disabled with the `--leave-running` flag.

By default (`--path=/`), only root filesystem upper layers are saved (across all
containers in the sandbox). The `--path` flag selects which tmpfs mounts to
save. It can be repeated to save multiple paths.

Format: `--path=[<container_id>:]<path>`

*   If `<container_id>` is omitted, the path is saved for all containers in the
    sandbox.

*   `--path=<dir>` saves the tmpfs mounted at `<dir>` (in every container). It
    must be a disk-backed tmpfs or overlayfs which has a disk-backed tmpfs as
    the upper layer.

*   `--path=all-tmpfs` saves all disk-backed tmpfs mounts in all containers.

*   `--path=container1:/data` saves the tmpfs mounted at `/data` in `container1`
    only.

To restore a filesystem snapshot, pass the directory containing the snapshot to
`runsc create` or `runsc run` using the `--fs-restore-image-path` flag:

```bash
runsc create --fs-restore-image-path=<path> <container ID>
```

## Application-Driven Filesystem Checkpoint

gVisor also lets the workload *inside* the sandbox trigger filesystem
checkpoints, without any external call to `runsc`.

This functionality is configured entirely through OCI runtime spec
**annotations** and is exposed to the workload through files under
`/proc/gvisor/`.

### Enabling

Application-driven filesystem checkpointing is enabled by setting the
`dev.gvisor.internal.fscheckpoint.path` annotation on the **root/first
container**. This annotation serves two purposes:

-   It points to the directory where the checkpoint files will be written (the
    equivalent of the `--image-path` flag).
-   It causes the `/proc/gvisor/fscheckpoint` file to be created in the sandbox.

By default `/proc/gvisor/fscheckpoint` is read-only (mode `0444`): a workload
can read it to *wait* for the next checkpoint. To allow a container to *trigger*
a checkpoint, set `dev.gvisor.internal.fscheckpoint.enable=true` on that
container. This is a per-container setting.

> Note: The `path` annotation must be set on the root container; it configures
> the snapshot destination for the whole sandbox. The `enable` annotation is
> evaluated per container.

### Checkpoint options

The options normally passed as flags to `runsc fscheckpoint` are instead
provided as annotations on the root/first container:

Annotation                                | Description                                                                                                 | Default
----------------------------------------- | ----------------------------------------------------------------------------------------------------------- | -------
`dev.gvisor.internal.fscheckpoint.path`   | Directory where filesystem checkpoint files are written. Required to enable.                                | (required)
`dev.gvisor.internal.fscheckpoint.enable` | Per-container; creates a writable `/proc/gvisor/fscheckpoint` so the workload can trigger an FS checkpoint. | `false`
`dev.gvisor.internal.fscheckpoint.resume` | Keep the sandbox running after the filesystem checkpoint (analogous to `--leave-running`).                  | `false`
`dev.gvisor.internal.fscheckpoint.direct` | Use `O_DIRECT` for filesystem checkpoint I/O.                                                               | `false`
`dev.gvisor.internal.fscheckpoint.paths`  | Comma-separated list of paths inside the containers to snapshot. Format: `[container_id:]path`.             | `/` (all containers)

### Triggering and waiting via `/proc/gvisor/fscheckpoint`

To trigger a filesystem checkpoint, write `1` to `/proc/gvisor/fscheckpoint`.
If the write succeeds, read the same open file to wait for completion. The read
returns `resume` on success or `error` on failure.

If another checkpoint or restore holds checkpoint admission, the write fails
immediately with `EBUSY`, preserves the configured output descriptors, and does
not publish a result to read. Retry the write on the same open file after the
other operation finishes. Each open file accepts at most one checkpoint;
further writes after acceptance fail with `EBUSY`.

Local output descriptors are consumed once all outputs are prepared. A checkpoint
Gofer socket is consumed when its one-shot client takes ownership. Earlier
preparation errors preserve the descriptors for another attempt; later failures
cannot reuse them. A request through a newly opened file without configured
descriptors is accepted but completes with `error`.

```bash
# Open FD 3, trigger a fs checkpoint, then read the outcome.
exec 3<>/proc/gvisor/fscheckpoint
if echo 1 >&3; then
  cat <&3   # wait only after an accepted write; prints "resume" on success
fi
```
