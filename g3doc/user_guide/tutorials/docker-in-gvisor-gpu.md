# Docker in gVisor with GPUs

This tutorial shows how to run a Docker daemon in a gVisor sandbox and give
NVIDIA GPUs to the containers that this daemon starts. It combines
[Docker in gVisor](/docs/tutorials/docker-in-gvisor/) with
[GPU support](/docs/user_guide/gpu/). Read these two pages first.

## How it works

-   `runsc --nvproxy` gives the sandbox the GPU device files (`/dev/nvidiactl`,
    `/dev/nvidia-uvm`, `/dev/nvidia0`, ...). The host container runtime puts the
    NVIDIA driver libraries and tools into the root filesystem of the sandbox.
-   In the sandbox, the
    [NVIDIA Container Toolkit](https://github.com/NVIDIA/nvidia-container-toolkit)
    generates a
    [Container Device Interface (CDI)](https://github.com/cncf-tags/container-device-interface)
    specification from these device files and libraries.
-   The Docker daemon in the sandbox uses this CDI specification to put the
    device files and the libraries into each container that requests a GPU.

All GPU access from these containers goes through `nvproxy`, the same as for a
GPU application that runs directly in the sandbox.

## Prerequisites

-   The host can run GPU containers in gVisor. See
    [GPU support](/docs/user_guide/gpu/).
-   The host Docker daemon has a `runsc` runtime with the flags for GPU support
    and the flags for
    [Docker in gVisor](/docs/tutorials/docker-in-gvisor/#configuration-reference):

    ```json
    {
        "runtimes": {
            "runsc-gpu-docker": {
                "path": "/usr/local/bin/runsc",
                "runtimeArgs": [
                    "--nvproxy",
                    "--net-raw",
                    "--allow-packet-socket-write"
                ]
            }
        }
    }
    ```

## Build the image

The image at
[images/gpu/docker](https://github.com/gvisor/gvisor/tree/master/images/gpu/docker)
contains Docker and the NVIDIA Container Toolkit:

```shell
$ docker build -t docker-in-gvisor-gpu -f images/gpu/docker/Dockerfile.x86_64 images/gpu/docker
```

## Start the sandbox

Start the sandbox with the options from
[Docker in gVisor](/docs/tutorials/docker-in-gvisor/#how-to-run-docker-in-a-gvisor-container),
and expose the GPUs to it with CDI. See [GPU support](/docs/user_guide/gpu/).
The host must have a CDI specification (`nvidia-ctk cdi generate
--output=/etc/cdi/nvidia.yaml`):

```shell
$ docker run --runtime runsc-gpu-docker -d --rm \
    --cap-add all --security-opt seccomp=unconfined \
    --device nvidia.com/gpu=all \
    -e DOCKER_TMPFS_SIZE=8G \
    --name docker-in-gvisor-gpu docker-in-gvisor-gpu
```

The Docker daemon in the sandbox keeps its images in a `tmpfs` mount at
`/var/lib/docker`. GPU images are frequently large. `DOCKER_TMPFS_SIZE` sets the
size of this mount. The contents of the mount use sandbox memory.

## Run GPU containers in the sandbox

Open a shell in the sandbox:

```shell
$ docker exec -it docker-in-gvisor-gpu bash
```

Request the GPUs with `--gpus`:

```shell
$ docker run --rm --gpus all nvcr.io/nvidia/k8s/cuda-sample:vectoradd-cuda12.5.0-ubuntu22.04
[Vector addition of 50000 elements]
Copy input data from the host memory to the CUDA device
CUDA kernel launch with 196 blocks of 256 threads
Copy output data from the CUDA device to the host memory
Test PASSED
Done
```

As an alternative, request a CDI device by name. `docker info` shows the
available names:

```shell
$ docker info | grep cdi:
  cdi: nvidia.com/gpu=0
  cdi: nvidia.com/gpu=GPU-eb6a5ae0-551d-6d38-f47a-e0280fece4cc
  cdi: nvidia.com/gpu=all
$ docker run --rm --device nvidia.com/gpu=0 ubuntu nvidia-smi -L
GPU 0: Tesla T4 (UUID: GPU-eb6a5ae0-551d-6d38-f47a-e0280fece4cc)
```

## Run a PyTorch workload

The PyTorch image uses approximately 9 GB of the `tmpfs` mount at
`/var/lib/docker`. Stop the sandbox and start it again with a larger
`DOCKER_TMPFS_SIZE`, for example `12G`.

In the sandbox, write a script that trains a small model on the GPU, and run it
in a PyTorch container:

```shell
$ cat > train.py <<'EOF'
import torch
from torch import nn

dev = torch.device("cuda")
print(torch.cuda.get_device_name(0))
torch.manual_seed(0)
x = torch.randn(4096, 64, device=dev)
y = x.sum(dim=1, keepdim=True)
model = nn.Sequential(nn.Linear(64, 128), nn.ReLU(), nn.Linear(128, 1)).to(dev)
opt = torch.optim.Adam(model.parameters(), lr=1e-2)
for step in range(301):
    loss = nn.functional.mse_loss(model(x), y)
    opt.zero_grad()
    loss.backward()
    opt.step()
    if step % 100 == 0:
        print(f"step {step} loss {loss.item():.4f}")
EOF
$ docker run --rm --gpus all -v "$PWD/train.py:/train.py:ro" \
    pytorch/pytorch:2.5.1-cuda12.4-cudnn9-runtime python /train.py
Tesla T4
step 0 loss 62.5204
step 100 loss 0.0180
step 200 loss 0.0055
step 300 loss 0.0023
```

## Use your own image

An image for the sandbox must obey these rules:

-   It uses glibc. The NVIDIA Container Toolkit packages and the NVIDIA driver
    libraries are for glibc-based distributions. The official `docker:dind`
    image is based on Alpine, which uses musl.
-   It contains the `nvidia-container-toolkit` package and Docker v29.2 or
    later. Earlier Docker versions do not use the CDI specification for
    `--gpus`. This tutorial was tested with Docker v29.9 and NVIDIA Container
    Toolkit v1.20.
-   It generates the CDI specification when the sandbox starts, before the
    Docker daemon starts. Do not generate it when you build the image, because
    its contents depend on the GPUs and on the driver version of the host:

    ```shell
    $ nvidia-ctk cdi generate --output=/var/run/cdi/nvidia.yaml
    ```

-   It starts the Docker daemon as described in
    [Docker in gVisor](/docs/tutorials/docker-in-gvisor/).

See
[images/gpu/docker/start-dockerd.sh](https://github.com/gvisor/gvisor/blob/master/images/gpu/docker/start-dockerd.sh)
for an example.

## Limitations

-   **The legacy mode of the NVIDIA Container Toolkit does not work in the
    sandbox.** This limitation is about the NVIDIA Container Toolkit that runs
    in the sandbox. If there is no CDI specification in the sandbox, `docker
    run --gpus` uses the legacy mode, and the container fails to start with
    this error:

    ```
    nvidia-container-cli: mount error: stat failed: /proc/driver/nvidia/gpus/0000:00:04.0: no such file or directory
    ```

-   **GPUs are not isolated between the containers in a sandbox.** gVisor does
    not enforce the rules of the `devices` cgroup controller. A container that
    has the `CAP_MKNOD` capability, which Docker gives by default, can create a
    GPU device file and use the GPU without a `--gpus` or `--device` option. To
    prevent this, start the container with `--cap-drop MKNOD`. This does not
    change the isolation between the sandbox and the host.
