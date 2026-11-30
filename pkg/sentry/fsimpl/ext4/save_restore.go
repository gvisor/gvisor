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

// Note: Save/restore (stateify) is intentionally deferred in this design spike
// (BUILD sets stateify = False). Production save/restore requires reassociating
// the backing image FD via checkpoint.ResourceID (matching fsimpl/erofs),
// flushing/checkpointing dirty MemoryFile pages, and persisting open-unlinked
// inode state.
