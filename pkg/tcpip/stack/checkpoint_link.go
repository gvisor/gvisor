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

package stack

// A checkpointLink owns transport endpoints that must be released before
// saving the stack. Reopen them without the stack lock held.
type checkpointLink interface {
	PauseLink()
	ResumeLink()
}

func linkForCheckpoint(ep NetworkLinkEndpoint) checkpointLink {
	for {
		if c, ok := ep.(checkpointLink); ok {
			return c
		}
		wrapper, ok := ep.(interface{ Child() LinkEndpoint })
		if !ok {
			return nil
		}
		ep = wrapper.Child()
	}
}

func (s *Stack) checkpointLinks() []checkpointLink {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var links []checkpointLink
	for _, nic := range s.preservedNICs {
		if link := linkForCheckpoint(nic.NetworkLinkEndpoint); link != nil {
			links = append(links, link)
		}
	}
	return links
}
