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

# Build a consumer of the checked-in sources with updated transitive modules.
set -euo pipefail

readonly root="$(cd "$(dirname "$0")/../.." && pwd)"
readonly tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
export GOWORK=off
export GOTOOLCHAIN="$(cd "${root}" && go env GOVERSION)"

cp "${root}/tools/go_sources/netstack/main.go" "${tmp}/main.go"
cd "${tmp}"
go mod init netstack.test
go mod edit -require=gvisor.dev/gvisor@v0.0.0 \
  -replace="gvisor.dev/gvisor=${root}"
go get -u ./...
for arch in amd64 arm64; do
  GOOS=linux GOARCH="${arch}" CGO_ENABLED=0 go build -o "${tmp}/netstack-${arch}" .
done
