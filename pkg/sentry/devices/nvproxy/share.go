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

package nvproxy

import (
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
)

// The host driver lets a client use an object of another client only if a
// share policy of the object gives the access right. Some share policies
// compare the processes or the users of the two clients. For the host
// driver, all clients of a sandbox have the process and the user of the
// sentry, so these policies always pass. The types in this file keep a copy
// of the share policies of each object. nvproxy evaluates them with the
// processes and the users of the sandbox, and refuses a request that the
// host driver would refuse if each application process were a process of
// the host.
//
// The host driver also evaluates the share policies of each request that
// nvproxy does not refuse. nvproxy thus only has to be exact for the
// policies that compare processes or users.

// sharePolicy is an entry of a share policy list. It mirrors RS_SHARE_POLICY
// in src/common/sdk/nvidia/inc/rs_access.h.
//
// +stateify savable
type sharePolicy struct {
	// typ is one of the nvgpu.RS_SHARE_TYPE_* values.
	typ uint16
	// If require is true, the policy takes its rights from a client that
	// does not pass it. If not, it gives its rights to a client that does.
	require bool
	// rights is the first limb of the access mask of the policy.
	rights uint32
	// target and targetID are the handle and the rootClient.id of the
	// client that a policy of type nvgpu.RS_SHARE_TYPE_CLIENT shares with.
	// When the host driver frees the client, it removes such a policy if
	// the policy does not have the require flag. See
	// clientFreeAccessBackRefs_IMPL() in
	// src/nvidia/src/libraries/resserv/src/rs_client.c. nvproxy removes
	// the policy at the next change of the list. Until then it matches no
	// client, because no other client has the same id.
	target   nvgpu.Handle
	targetID uint64
	// If gone is true, the entry stands for all policies with the require
	// flag whose clients were freed, or that a restore removed. No client
	// passes it and no request changes it.
	gone bool
}

// shareList is the share policy list of an object. It mirrors the share
// policy list of RsResourceRef in the host driver, and the mark that the
// list is the object's own.
//
// +stateify savable
type shareList struct {
	// If modified is false, the object uses the list of its nearest
	// ancestor that has a modified list.
	modified bool
	policies []sharePolicy
}

// defaultSharePolicies is the list of an object that has no ancestor with a
// modified list. It mirrors RsServer::defaultInheritedSharePolicyList, which
// src/nvidia/src/kernel/rmapi/sharing.c:serverInitGlobalSharePolicies() fills.
var defaultSharePolicies = []sharePolicy{
	{typ: nvgpu.RS_SHARE_TYPE_PID, rights: 1 << nvgpu.RS_ACCESS_DUP_OBJECT},
}

// sharePolicyOf returns the sharePolicy for p. targetID is the rootClient.id
// of the client that p shares with, if p has the type
// nvgpu.RS_SHARE_TYPE_CLIENT.
func sharePolicyOf(p *nvgpu.RS_SHARE_POLICY, targetID uint64) sharePolicy {
	sp := sharePolicy{
		typ:     p.Type,
		require: p.Action&nvgpu.RS_SHARE_ACTION_FLAG_REQUIRE != 0,
		rights:  p.AccessMask.Limbs[0],
	}
	if p.Type == nvgpu.RS_SHARE_TYPE_CLIENT {
		sp.target = nvgpu.Handle{Val: p.Target}
		sp.targetID = targetID
	}
	return sp
}

// find returns the index of the entry of l that a change with the policy p
// applies to, or -1. It mirrors rsShareListLookup() in
// src/nvidia/src/libraries/resserv/src/rs_access_map.c.
func (l *shareList) find(p *sharePolicy) int {
	for i := range l.policies {
		q := &l.policies[i]
		if q.typ != p.typ || q.require != p.require || q.gone {
			continue
		}
		if p.typ == nvgpu.RS_SHARE_TYPE_CLIENT && q.target != p.target {
			continue
		}
		return i
	}
	return -1
}

// dropFreedTarget removes the entries of l without the require flag that
// share with a freed client that had the handle of the client that p shares
// with. The host driver removed them when it freed that client.
func (l *shareList) dropFreedTarget(p *sharePolicy) {
	if p.typ != nvgpu.RS_SHARE_TYPE_CLIENT {
		return
	}
	kept := l.policies[:0]
	for _, q := range l.policies {
		if q.typ == nvgpu.RS_SHARE_TYPE_CLIENT && !q.require && q.target == p.target && q.targetID != p.targetID {
			continue
		}
		kept = append(kept, q)
	}
	l.policies = kept
}

// dropFreedTargets removes the entries of l that share with a client that
// no longer exists. The host driver keeps such an entry if it has the
// require flag, and no client passes it, so one entry with gone set gets
// its rights. The list then has at most two entries for each client of the
// sandbox, two for each other type, and that one entry.
//
// Precondition: nvp.clientsMu must not be locked.
func (l *shareList) dropFreedTargets(nvp *nvproxy) {
	if nvp == nil {
		return
	}
	nvp.clientsMu.RLock()
	defer nvp.clientsMu.RUnlock()
	kept := l.policies[:0]
	gone := sharePolicy{typ: nvgpu.RS_SHARE_TYPE_CLIENT, require: true, gone: true}
	for _, q := range l.policies {
		if q.typ == nvgpu.RS_SHARE_TYPE_CLIENT {
			if target := nvp.clients[q.target]; q.gone || target == nil || target.id != q.targetID {
				if q.require {
					gone.rights |= q.rights
				}
				continue
			}
		}
		kept = append(kept, q)
	}
	if gone.rights != 0 {
		kept = append(kept, gone)
	}
	clear(l.policies[len(kept):])
	l.policies = kept
}

// dropHostPolicies removes the entries of l whose result is
// sharePolicyOfHost. A restore does not give the lists to the host driver
// again, so the host driver cannot decide for them. No client passes such
// an entry after a restore: one with the require flag gives its rights to
// an entry with gone set. The host driver would let some clients pass.
//
// TODO(klueska): Give the lists to the host driver again in a restore, and
// remove this function. After the objects are allocated again, the restore
// must send one NV_ESC_RM_SHARE request that replaces the list of each
// object that has its own list, and one more for each further entry. It
// must decide what to do for a list that nvproxy cannot tell, for an entry
// that requires a client that was freed, for an object that uses the list
// of its parent, and for a request that the host driver refuses.
func (l *shareList) dropHostPolicies() {
	kept := l.policies[:0]
	gone := sharePolicy{typ: nvgpu.RS_SHARE_TYPE_CLIENT, require: true, gone: true}
	for _, q := range l.policies {
		if q.typ == nvgpu.RS_SHARE_TYPE_SMC_PARTITION || q.typ == nvgpu.RS_SHARE_TYPE_GPU {
			if q.require {
				gone.rights |= q.rights
			}
			continue
		}
		kept = append(kept, q)
	}
	if gone.rights != 0 {
		kept = append(kept, gone)
	}
	clear(l.policies[len(kept):])
	l.policies = kept
}

// apply changes l as the host driver changes the list of an object for a
// request with the policy p and the given RS_SHARE_POLICY.Action. inherited
// is the list that the object used before the request. It mirrors
// src/nvidia/src/libraries/resserv/src/rs_client.c:clientShareResource_IMPL().
func (l *shareList) apply(p sharePolicy, action uint8, inherited []sharePolicy) {
	compose := action&nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE != 0
	if !l.modified {
		if compose {
			l.policies = append([]sharePolicy(nil), inherited...)
		}
		l.modified = true
	}
	if !compose {
		l.policies = nil
	}
	if action&nvgpu.RS_SHARE_ACTION_FLAG_REVOKE != 0 {
		// The entry is found by the handle only. The control command that
		// changes the list of a client does not look up the client of a
		// policy that it revokes.
		i := l.find(&p)
		if i < 0 {
			return
		}
		l.policies[i].rights &^= p.rights
		if l.policies[i].rights == 0 {
			l.policies = append(l.policies[:i], l.policies[i+1:]...)
		}
		return
	}
	l.dropFreedTarget(&p)
	i := l.find(&p)
	if i < 0 {
		l.policies = append(l.policies, p)
		return
	}
	// An entry with the require flag can be of a freed client that had
	// the handle. The host driver uses it for the client of p.
	l.policies[i].rights |= p.rights
	l.policies[i].targetID = p.targetID
}

// activeSharePolicies returns the share policy list that applies to the
// object with the handle h. If nvproxy does not know the object and has no
// list for it, the list of the client applies. If nvproxy cannot tell that
// the object uses the list of the client, activeSharePolicies returns false
// and no policy applies. It mirrors rsAccessGetActiveShareList() in
// src/nvidia/src/libraries/resserv/src/rs_access_map.c.
//
// Precondition: c.objsMu must be locked.
func (c *rootClient) activeSharePolicies(h nvgpu.Handle) ([]sharePolicy, bool) {
	o := c.resources[h]
	if o == nil {
		if l := c.unknownShares[h]; l != nil {
			return l.policies, true
		}
		if c.subtreeShareLists != 0 || c.hasUnknownShareLists() {
			// The object can have a list of its own, or be below an
			// object that has one.
			return nil, false
		}
		o = c.resources[c.handle]
	}
	for depth := 0; o != nil; depth++ {
		if depth >= maxObjectDepth {
			return nil, false
		}
		if o.share.modified {
			return o.share.policies, true
		}
		if o.handle == c.handle {
			break
		}
		parent := c.resources[o.parent]
		if parent == nil {
			if c.hasUnknownShareLists() {
				// The parent can have a list of its own, or be below
				// an object that has one.
				return nil, false
			}
			// nvproxy does not know the parent. All objects descend from
			// the client.
			parent = c.resources[c.handle]
		}
		o = parent
	}
	return defaultSharePolicies, true
}

// hasUnknownShareLists returns true if the host driver can have a share
// policy list for an object that is not in c.resources.
//
// Precondition: c.objsMu must be locked.
func (c *rootClient) hasUnknownShareLists() bool {
	return c.unknownSharesLost || len(c.unknownShares) != 0
}

// sharePolicyResult is the result of a share policy for a client or process.
type sharePolicyResult uint8

const (
	sharePolicyFails sharePolicyResult = iota
	sharePolicyPasses
	// sharePolicyOfHost is the result of a policy that compares neither
	// processes nor users. The host driver has the same result for it as
	// for a process of the host.
	sharePolicyOfHost
)

// result returns the result of p for an object of a client of owner. If dst
// is not nil, dst is the client that asks for access, and who is its owner.
// If dst is nil, the host driver asks for the process who. It mirrors
// cliresShareCallback_IMPL() in
// src/nvidia/src/kernel/rmapi/client_resource.c, rmresShareCallback_IMPL()
// in src/nvidia/src/kernel/rmapi/resource.c, and resShareCallback_IMPL() in
// src/nvidia/src/libraries/resserv/src/rs_resource.c.
func (p *sharePolicy) result(owner procIdentity, dst *rootClient, who procIdentity) sharePolicyResult {
	pass := false
	switch p.typ {
	case nvgpu.RS_SHARE_TYPE_ALL:
		pass = true
	case nvgpu.RS_SHARE_TYPE_CLIENT:
		pass = !p.gone && dst != nil && dst.handle == p.target && dst.id == p.targetID
	case nvgpu.RS_SHARE_TYPE_PID:
		pass = owner.sameProcess(who)
	case nvgpu.RS_SHARE_TYPE_OS_SECURITY_TOKEN:
		pass = owner.sameUser(who)
	case nvgpu.RS_SHARE_TYPE_SMC_PARTITION, nvgpu.RS_SHARE_TYPE_GPU:
		return sharePolicyOfHost
	default:
		// RS_SHARE_TYPE_FM_CLIENT passes only for a client that has the
		// fabric management capability. nvproxy gives that to no client.
	}
	if pass {
		return sharePolicyPasses
	}
	return sharePolicyFails
}

// sharesRight returns false if the host driver would refuse the access right
// with the index right on the object with the handle h, if each application
// process were a process of the host. dst and who are as for
// sharePolicy.result. dst is not c: a client needs no share policy for its
// own objects. It mirrors _rsAccessGetSharedRights() in
// src/nvidia/src/libraries/resserv/src/rs_access_map.c.
//
// Precondition: c.objsMu must be locked.
func (c *rootClient) sharesRight(h nvgpu.Handle, right uint, dst *rootClient, who procIdentity) bool {
	granted := false
	policies, _ := c.activeSharePolicies(h)
	for _, p := range policies {
		if p.rights&(1<<right) == 0 {
			continue
		}
		switch res := p.result(c.owner, dst, who); {
		case p.require && res == sharePolicyFails:
			return false
		case !p.require && res != sharePolicyFails:
			granted = true
		}
	}
	// The other list of the host driver,
	// RsServer::globalInternalSharePolicyList, has only policies that
	// result gives sharePolicyOfHost or sharePolicyFails for.
	return granted
}

// maxUnknownShares is the maximum length of rootClient.unknownShares.
const maxUnknownShares = 1024

// forgetUnknownShares removes all of c.unknownShares. The objects of the
// removed lists then have no policy.
//
// Precondition: c.objsMu must be locked.
func (c *rootClient) forgetUnknownShares() {
	if len(c.unknownShares) != 0 {
		clear(c.unknownShares)
		c.unknownSharesLost = true
	}
}

// shareObject records a successful request that changed the share policy
// list of the object with the handle h with the policy p. targetID is as
// for sharePolicyOf.
//
// Precondition: c.objsMu must be locked.
func (c *rootClient) shareObject(h nvgpu.Handle, p *nvgpu.RS_SHARE_POLICY, targetID uint64) {
	inherited, known := c.activeSharePolicies(h)
	if !known && p.Action&nvgpu.RS_SHARE_ACTION_FLAG_COMPOSE != 0 {
		// The host driver made the list of the object from a list that
		// nvproxy cannot tell. The object keeps no policy.
		c.unknownSharesLost = true
		return
	}
	var l *shareList
	if o := c.resources[h]; o != nil {
		l = &o.share
		if !l.modified && o != &c.object {
			c.subtreeShareLists++
		}
	} else if l = c.unknownShares[h]; l == nil {
		// The host driver can have objects that nvproxy does not know.
		if len(c.unknownShares) >= maxUnknownShares {
			noticeLog.Warningf("nvproxy: the client %v has too many share policy lists for unknown objects", c.handle)
			c.forgetUnknownShares()
		}
		if c.unknownShares == nil {
			c.unknownShares = make(map[nvgpu.Handle]*shareList)
		}
		l = &shareList{}
		c.unknownShares[h] = l
	}
	l.apply(sharePolicyOf(p, targetID), p.Action, inherited)
	l.dropFreedTargets(c.nvp)
}

// sharesDupRight is sharesRight for the right to duplicate the object. It
// also returns true if who is the process of c and nvproxy has no object
// for h, or cannot tell which list the object uses. The host driver then
// has the same result as for a process of the host.
//
// Precondition: c.objsMu must be locked.
func (c *rootClient) sharesDupRight(h nvgpu.Handle, dst *rootClient, who procIdentity) bool {
	if c.owner.sameProcess(who) {
		if _, known := c.activeSharePolicies(h); !known || c.resources[h] == nil {
			return true
		}
	}
	return c.sharesRight(h, nvgpu.RS_ACCESS_DUP_OBJECT, dst, who)
}

// sharesRightWithHost is sharesDupRight for a request for which the host
// driver duplicates the object that params name for itself, for the process
// who.
//
// Precondition: c.objsMu must be locked.
func (c *rootClient) sharesRightWithHost(params nvgpu.HasSharedObject, who procIdentity) bool {
	h, ofParent := params.SharedObject()
	if h.Val == nvgpu.NV01_NULL_OBJECT {
		return true
	}
	if ofParent {
		// For an object that nvproxy does not know, activeSharePolicies decides.
		if o := c.resources[h]; o != nil {
			h = o.parent
		}
	}
	return c.sharesDupRight(h, nil /* dst */, who)
}
