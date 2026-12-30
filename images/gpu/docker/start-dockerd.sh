#!/bin/bash

# Copyright 2026 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -xe -o pipefail

# dockerd mounts an overlay filesystem under /var/lib/docker. gVisor only
# supports tmpfs as an upper layer, so mount a tmpfs if it isn't already
# present.
current_fs=$(stat -f -c %T /var/lib/docker 2>/dev/null || echo "none")
if [[ "${current_fs}" != "tmpfs" ]]; then
  mkdir -p /var/lib/docker
  mount -t tmpfs -o size="${DOCKER_TMPFS_SIZE:-2G}" tmpfs /var/lib/docker
fi

# Generate a CDI specification for the GPUs that are visible in this sandbox.
# dockerd uses it to inject the GPU devices and the driver libraries into
# containers started with `--gpus` or `--device nvidia.com/gpu=...`.
if [[ -e /dev/nvidiactl ]]; then
  mkdir -p /var/run/cdi
  nvidia-ctk cdi generate --output=/var/run/cdi/nvidia.yaml
else
  echo "No NVIDIA devices found. Containers cannot use GPUs." >&2
fi

dev=$(ip route show default | sed 's/.*\sdev\s\(\S*\)\s.*$/\1/')
addr=$(ip addr show dev "$dev"  | grep -w inet | sed 's/^\s*inet\s\(\S*\)\/.*$/\1/')

# Match the host MTU in nested dockerd, so that packets forwarded between the
# nested bridge and the host interface fit both without fragmentation.
mtu=$(ip -o link show dev "$dev" | sed -n 's/.*mtu \([0-9]*\).*/\1/p')

echo 1 > /proc/sys/net/ipv4/ip_forward
iptables-legacy -t nat -A POSTROUTING -o "$dev" -j SNAT --to-source "$addr" -p tcp
iptables-legacy -t nat -A POSTROUTING -o "$dev" -j SNAT --to-source "$addr" -p udp

# Arguments of this script are additional dockerd flags.
exec dockerd --iptables=false --ip6tables=false ${mtu:+--mtu="$mtu"} -D "$@"
