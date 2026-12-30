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

// Package netparity_test checks that applications see the same network behavior
// in each network mode of gVisor as on Linux. Syscall tests check netstack
// itself. It is an environment here to show whether a problem is in netgofer or passt.
//
// Each case is a small client and server. One of them runs in the environment under
// test, and the other one always on Linux, in another network namespace. Cases run both
// ways if the environment and the case allow that, with IPv4 and IPv6. The environments
// are:
//
//   - host: Linux, in the network namespace of the test
//   - netns: Linux, in a network namespace
//   - netstack: gVisor with --network=sandbox
//   - netgofer: the same with --netgofer=proxy
//   - passt: gVisor with --rootless, which uses passt for the network. This is skipped if
//     passt is not installed.
//   - hostnet: gVisor with --network=host, which uses the network stack of Linux
//
// The expected results are those of Linux, so the first two environments check the
// test itself. If gVisor does not pass a case yet, the case has the wrong result in
// known, and is reported as skipped. For a new wrong result, the log has the lines to
// add there. The end of the log lists the known failures by reason, and the
// setups in which each case failed: if it passes with netstack, the problem is in
// netgofer or passt.
//
// The counters of the network stacks show that the packets that a case is about, such
// as a reset, were really sent. They also show if the TCP connections of a client in
// gVisor really go via netgofer, see connectionsNotViaNetgofer.
//
// The test needs root and the commands ip and iptables:
//
//	make netparity-tests
//
// Both sides have eight NICs. Each pair is a network of its own:
//
//	tested side                   Linux
//	NIC 1 ------ network 1 ------ NIC 1
//	NIC 2 ------ network 2 ------ NIC 2
//	 ...                           ...
//	NIC 8 ------ network 8 ------ NIC 8
//
// Most cases only use the first one. A client does not choose a NIC, only an address of
// the server. Its routes then lead to a NIC.
package netparity_test

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/sandbox"
	"gvisor.dev/gvisor/runsc/specutils"
)

// environment is where the tested side runs.
type environment struct {
	name string
	// netns is false if it uses the network namespace of the test.
	netns bool
	// runscFlags is nil if it runs on Linux.
	runscFlags []string
	// noServer is true if clients cannot reach a server on the first NIC.
	noServer bool
	// passt is true if gVisor uses passt. Then runsc is started in the network namespace,
	// and the sandbox has one NIC, only IPv4, and no connections from outside.
	passt bool
}

// The command iptables needs --net-raw.
var environments = []environment{
	{name: "host"},
	{name: "netns", netns: true},
	{name: "netstack", netns: true, runscFlags: []string{"--network=sandbox", "--net-raw"}},
	{name: "netgofer", netns: true, runscFlags: []string{"--network=sandbox", "--net-raw", "--netgofer=proxy"}, noServer: true},
	{name: "passt", netns: true, runscFlags: []string{"--network=sandbox", "--net-raw", "--rootless"}, passt: true},
	{name: "hostnet", netns: true, runscFlags: []string{"--network=host", "--net-raw"}},
}

// result is what the suite checks in each run of a case.
type result struct {
	// server and client are the texts that both sides return.
	server, client string
	// notViaNetgofer does not come from the case. The suite counts the TCP connections
	// from gVisor that work, but do not go via netgofer, for example "1 of 2 connections".
	// It must be empty, and always is without netgofer.
	notViaNetgofer string
}

// knownFailure is a wrong result of a case that is allowed until gVisor behaves like
// Linux. Any other wrong result is a new problem.
type knownFailure struct {
	// inGVisor is the side that runs in gVisor. The other side is always on Linux. A
	// client in gVisor tests egress, a server tests ingress.
	inGVisor role
	// mode is how gVisor connects it to the network. If a case fails with netstack and
	// also in other modes, the problem is in netstack.
	mode mode
	// only is ipv4 or ipv6 if the other one has no wrong result, or another one.
	only string
	// tolerate is the wrong result that is tolerated for now. Its texts can also be
	// regular expressions. An empty one means that the text must be the same as on Linux.
	tolerate result
	// flaky is true if gVisor only sometimes has this wrong result, for example because
	// it depends on timing. The case may then also pass. Other entries must be removed
	// when it passes.
	flaky bool
	// reason says what in gVisor causes this. The end of the log lists the cases by
	// reason, so cases with the same cause must have the same text.
	reason string
}

type role string

const (
	client role = "client"
	server role = "server"
)

// mode is also the name of the environment.
type mode string

const (
	netstack mode = "netstack"
	netgofer mode = "netgofer"
	passt    mode = "passt"
	hostnet  mode = "hostnet"
)

// The IP versions.
const (
	ipv4 = "ipv4"
	ipv6 = "ipv6"
)

// matches returns true if text is what an entry expects, or matches it as a regular
// expression.
func matches(expected, text string) bool {
	return text == expected || regexp.MustCompile("^(?:"+expected+")$").MatchString(text)
}

// explains returns true if k is the reason for the results of c.
func (k *knownFailure) explains(c testCase, server, client, notViaNetgofer string) bool {
	return notViaNetgofer == k.tolerate.notViaNetgofer &&
		matches(cmp.Or(k.tolerate.server, c.assert.server), server) &&
		matches(cmp.Or(k.tolerate.client, c.assert.client), client)
}

// TestKnownFailures checks that the list does not hide other problems.
func TestKnownFailures(t *testing.T) {
	c := testCase{assert: result{server: "all 9 bytes, then EOF", client: "ok"}}
	lost := &knownFailure{tolerate: result{server: "data is missing"}, flaky: true}
	around := &knownFailure{tolerate: result{notViaNetgofer: "1 of 2 connections"}}
	serverStalls := &knownFailure{tolerate: result{server: stopped}, flaky: true}
	clientStalls := &knownFailure{tolerate: result{server: someBytes, client: "timeout"}, flaky: true}
	for _, tc := range []struct {
		known          *knownFailure
		server, client string
		notViaNetgofer string
		want           bool
	}{
		{lost, "data is missing", "ok", "", true},
		{lost, "data is missing", "timeout", "", false},
		{lost, "data is missing, then timeout", "ok", "", false},
		{lost, "wrong data at 3", "ok", "", false},
		{lost, "data is missing", "ok", "1 of 2 connections", false},
		{around, "all 9 bytes, then EOF", "ok", "1 of 2 connections", true},
		{around, "all 9 bytes, then EOF", "ok", "2 of 2 connections", false},
		{serverStalls, "5 bytes, then timeout", "ok", "", true},
		{clientStalls, "all 5 bytes, then EOF", "timeout", "", true},
		// This is lost data and not a stall.
		{serverStalls, "all 5 bytes, then EOF", "ok", "", false},
		{clientStalls, "all 5 bytes, then EOF", "ok", "", false},
		{clientStalls, "wrong data at 3", "timeout", "", false},
		{serverStalls, "error: accept tcp: i/o timeout", "ok", "", false},
	} {
		if got := tc.known.explains(c, tc.server, tc.client, tc.notViaNetgofer); got != tc.want {
			t.Errorf("%+v explains server %q, client %q, notViaNetgofer %q = %t, want %t", tc.known, tc.server, tc.client, tc.notViaNetgofer, got, tc.want)
		}
	}
	// Each entry must be for a setup that runs.
	for _, c := range testCases {
		for _, k := range c.known {
			if !slices.ContainsFunc(environments, func(e environment) bool {
				return mode(e.name) == k.mode && slices.ContainsFunc(addrs, func(ip network) bool {
					return (k.only == "" || k.only == ip.name) && e.runs(c, k.inGVisor, ip.name)
				})
			}) {
				t.Errorf("%s: the known failure with inGVisor: %s and mode: %s never runs", c.name, k.inGVisor, k.mode)
			}
		}
	}
}

// knownFailures returns the entries for one setup and IP version. There can be more
// than one if the result is not always the same.
func (c *testCase) knownFailures(inGVisor role, m mode, version string) []knownFailure {
	var found []knownFailure
	for _, k := range c.known {
		if k.inGVisor == inGVisor && k.mode == m && (k.only == "" || k.only == version) {
			found = append(found, k)
		}
	}
	return found
}

func TestConnectionsNotViaNetgofer(t *testing.T) {
	for _, tc := range []struct {
		name        string
		linux, host counters
		want        string
	}{
		{"all via netgofer", counters{Accepted: 2}, counters{Opened: 2}, ""},
		{"some not", counters{Accepted: 8}, counters{Opened: 1}, "7 of 8 connections"},
		{"none", counters{Accepted: 1}, counters{}, "1 of 1 connections"},
		{"failed one does not hide another", counters{Accepted: 1}, counters{Opened: 1, Failed: 1}, "1 of 1 connections"},
		{"given up before accept", counters{}, counters{Opened: 1}, ""},
	} {
		if got := connectionsNotViaNetgofer(tc.linux, tc.host); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// connectionsNotViaNetgofer checks that the TCP connections of a client in gVisor go via
// netgofer. For each of them, netgofer opens a connection on the host. So if Linux accepted
// more connections than the host opened, the others took another path. It returns how many,
// or an empty string if there are none.
func connectionsNotViaNetgofer(linux, host counters) string {
	// Linux did not accept the ones that failed.
	viaNetgofer := host.Opened - host.Failed
	if linux.Accepted <= viaNetgofer {
		return ""
	}
	return fmt.Sprintf("%d of %d connections", linux.Accepted-viaNetgofer, linux.Accepted)
}

// newKnownFailure returns the lines to add to a case for a wrong result.
func newKnownFailure(c testCase, inGVisor role, m mode, version, gotServer, gotClient, notViaNetgofer string) string {
	s := fmt.Sprintf("{\n\tinGVisor: %s,\n\tmode: %s,\n\tonly: %s, // Remove this line if it is the same with IPv4 and IPv6.\n", inGVisor, m, version)
	var texts []string
	if gotServer != c.assert.server {
		texts = append(texts, fmt.Sprintf("server: %q", gotServer))
	}
	if gotClient != c.assert.client {
		texts = append(texts, fmt.Sprintf("client: %q", gotClient))
	}
	if notViaNetgofer != "" {
		texts = append(texts, fmt.Sprintf("notViaNetgofer: %q", notViaNetgofer))
	}
	if texts != nil {
		s += fmt.Sprintf("\ttolerate: result{%s},\n", strings.Join(texts, ", "))
	}
	return s + "\treason: \"\", // What in gVisor causes this.\n},"
}

// nics is the number of NICs on both sides.
const nics = 8

// A network is one IP version of the topology.
type network struct {
	name string
	// tested and linux are the addresses on the first NIC of the tested side and of the
	// other side, which is always on Linux.
	tested, linux netip.Prefix
	// far and metric are addresses of the Linux side that are not in the networks of the
	// NICs. The tested side has one route to far, through the second NIC. It has two
	// routes to metric, through the first and the second NIC, and the second one has the
	// lower metric.
	far, metric netip.Prefix
}

var addrs = []network{
	{ipv4, netip.MustParsePrefix("192.0.2.1/28"), netip.MustParsePrefix("192.0.2.2/28"), netip.MustParsePrefix("198.51.100.1/24"), netip.MustParsePrefix("203.0.113.1/24")},
	{ipv6, netip.MustParsePrefix("2001:db8::1/64"), netip.MustParsePrefix("2001:db8::2/64"), netip.MustParsePrefix("2001:db8:100::1/64"), netip.MustParsePrefix("2001:db8:200::1/64")},
}

// networkOf returns the network that a belongs to.
func networkOf(a netip.Addr) network {
	if a.Is4() {
		return addrs[0]
	}
	return addrs[1]
}

// onNIC returns the address on the given NIC, from 1 to nics, of the side that has the
// address a on its first one.
func onNIC(a netip.Addr, nic int) netip.Addr {
	b := a.AsSlice()
	if a.Is4() {
		b[3] += byte(16 * (nic - 1))
	} else {
		b[5] += byte(nic - 1)
	}
	a, _ = netip.AddrFromSlice(b)
	return a
}

func TestNetParity(t *testing.T) {
	for _, c := range testCases {
		for _, k := range c.known {
			if k.inGVisor == "" || k.mode == "" || k.reason == "" {
				t.Errorf("%s: this known failure needs inGVisor, mode and reason: %+v", c.name, k)
			}
		}
	}

	// The behavior of Linux depends on its version.
	var uname unix.Utsname
	if err := unix.Uname(&uname); err != nil {
		t.Fatalf("uname: %v", err)
	}
	t.Logf("Linux %s", unix.ByteSliceToString(uname.Release[:]))

	if os.Geteuid() != 0 {
		t.Skip("this test needs root")
	}
	res := results{failed: make(map[string][]string), linux: make(map[string]string), known: make(map[string][]string)}
	for _, env := range environments {
		t.Run(env.name, func(t *testing.T) { testEnvironment(t, env, false, res) })
		t.Run(env.name+" one-shot", func(t *testing.T) { testEnvironment(t, env, true, res) })
	}
	if len(res.known) != 0 {
		list := "known failures:"
		for _, reason := range slices.Sorted(maps.Keys(res.known)) {
			list += "\n" + reason
			for _, name := range slices.Compact(slices.Sorted(slices.Values(res.known[reason]))) {
				list += "\n    " + name
			}
		}
		t.Log(list)
	}
	for _, name := range slices.Sorted(maps.Keys(res.failed)) {
		t.Logf("differs from Linux: %s: %s", name, strings.Join(res.failed[name], ", "))
	}
}

// agents are the agents of an environment.
type agents struct {
	tested, linux *agent
	// host is an agent on Linux in the network namespace of the sandbox. It only reads
	// the counters, which include the packets of netgofer. It is nil without a sandbox.
	host *agent
}

// startAgents starts an agent in env and one on Linux, with a network between them.
func startAgents(t *testing.T, env environment) agents {
	t.Helper()
	testedNS, linuxNS := setupNetwork(t, env.netns)
	a := agents{linux: startAgent(t, agentCmd(t, linuxNS))}
	if env.runscFlags == nil {
		a.tested = startAgent(t, agentCmd(t, testedNS))
	} else {
		a.tested = startAgent(t, runscCmd(t, testedNS, env))
		a.host = startAgent(t, agentCmd(t, testedNS))
	}
	return a
}

// counters returns the counters of a, or zeros if a is nil.
func (a *agent) counters(t *testing.T) counters {
	t.Helper()
	if a == nil {
		return counters{}
	}
	a.send(t, request{Counters: true})
	return a.receive(t).Counters
}

// runs returns true if the side r of c runs in e with the given IP version.
func (e environment) runs(c testCase, r role, version string) bool {
	if e.passt && (r == server || version == ipv6) {
		return false
	}
	if r == server {
		return !c.onlyClient && (!e.noServer || c.allNICs)
	}
	return !c.onlyServer
}

// results are collected from all environments.
type results struct {
	// failed has the setups in which each case failed.
	failed map[string][]string
	// known has the cases that failed for each known reason.
	known map[string][]string
	// linux has the packets of each case on Linux, by the name of the subtest.
	linux map[string]string
}

// testEnvironment runs the cases with the given value of testCase.oneShot. If it is
// true, each of them has its own sandbox.
func testEnvironment(t *testing.T, env environment, oneShot bool, res results) {
	if env.passt {
		if _, err := sandbox.CheckPasstVersion(config.DefaultPasstBinary); err != nil {
			t.Skipf("passt: %v", err)
		}
	}
	var all agents
	if !oneShot {
		all = startAgents(t, env)
	}
	if env.noServer {
		t.Log("only the client runs in gVisor, except with all NICs: clients cannot reach a server through netgofer")
	}
	if env.passt {
		t.Log("only the client runs in gVisor, and only with IPv4: runsc does not use passt for more")
	}

	// A new port for each run, so that a run does not see packets of another one.
	port := uint16(20000)
	for _, c := range testCases {
		if c.oneShot != oneShot {
			continue
		}
		for _, ip := range addrs {
			for _, role := range []role{server, client} {
				if !env.runs(c, role, ip.name) {
					continue
				}
				port++
				setup := fmt.Sprintf("%s in %s", role, env.name)
				if env.runscFlags != nil {
					setup = fmt.Sprintf("%s in gVisor with %s", role, env.name)
				}
				t.Run(fmt.Sprintf("%s/%s/%s", c.name, ip.name, setup), func(t *testing.T) {
					a := all
					if oneShot {
						a = startAgents(t, env)
					}
					server, client := a.tested, a.linux
					serverAddr, clientAddr := ip.tested.Addr(), ip.linux.Addr()
					if role == "client" {
						server, client = client, server
						serverAddr, clientAddr = clientAddr, serverAddr
					}
					passed := false
					defer func() {
						if !passed && !slices.Contains(res.failed[c.name], setup) {
							res.failed[c.name] = append(res.failed[c.name], setup)
						}
					}()
					addr := netip.AddrPortFrom(serverAddr, port)
					// With --network=host, the counters of the host are also those of gVisor.
					// It has no /proc/net/snmp6 there.
					testedCounters, hostCounters := a.tested, mode(env.name) == hostnet
					if hostCounters {
						testedCounters = a.host
					}
					testedBefore, hostBefore, linuxBefore := testedCounters.counters(t), a.host.counters(t), a.linux.counters(t)
					if c.server != nil {
						server.send(t, request{Case: c.name, Server: true, Addr: addr, Peer: clientAddr, Exit: c.oneShot && role == "server", NoCounters: hostCounters})
						if r := server.receive(t); !r.Ready {
							t.Fatalf("server: %s", r.Result)
						}
					}
					client.send(t, request{Case: c.name, Addr: addr, Peer: serverAddr, Exit: c.oneShot && role == "client", NoCounters: hostCounters})
					clientResponse := client.receive(t)
					var serverResponse response
					if c.server != nil {
						serverResponse = server.receive(t)
					}
					gotClient, gotServer := clientResponse.Result, serverResponse.Result

					// The tested side cannot be asked after it exited.
					testedAfter := clientResponse.Counters
					if !oneShot || hostCounters {
						testedAfter = testedCounters.counters(t)
					} else if role == "server" {
						testedAfter = serverResponse.Counters
					}
					testedCount := testedAfter.minus(testedBefore)
					hostCount, linuxCount := a.host.counters(t).minus(hostBefore), a.linux.counters(t).minus(linuxBefore)
					serverCount, clientCount := testedCount, linuxCount
					if role == "client" {
						serverCount, clientCount = linuxCount, testedCount
					}
					for _, side := range []struct {
						name  string
						want  packets
						count counters
					}{{"server", c.serverSends, serverCount}, {"client", c.clientSends, clientCount}} {
						// Before the exit, some packets of the tested side are not sent yet.
						if oneShot && side.name == string(role) {
							continue
						}
						if side.want.Resets && side.count.Resets == 0 {
							t.Errorf("the case is not valid: the %s sent no reset", side.name)
						}
						if side.want.ICMPErrors && side.count.ICMPErrors == 0 {
							t.Errorf("the case is not valid: the %s sent no ICMP error", side.name)
						}
					}
					count := fmt.Sprintf("server: %v; client: %v", serverCount, clientCount)
					if oneShot {
						count += fmt.Sprintf(" (%s: before it exited)", role)
					}
					subtest := fmt.Sprintf("%s/%s/%s", c.name, ip.name, role)
					if env.runscFlags == nil {
						res.linux[subtest] = count
					}

					// The case can pass although a connection took the wrong path.
					notViaNetgofer := ""
					if mode(env.name) == netgofer && role == "client" {
						notViaNetgofer = connectionsNotViaNetgofer(linuxCount, hostCount)
					}
					if mode(env.name) == netstack && hostCount.Opened != 0 {
						t.Errorf("the host opened %d connections, but netstack must open all of them itself", hostCount.Opened)
					}

					known := c.knownFailures(role, mode(env.name), ip.name)
					if gotServer == c.assert.server && gotClient == c.assert.client && notViaNetgofer == "" {
						passed = true
						if slices.ContainsFunc(known, func(k knownFailure) bool { return !k.flaky }) {
							t.Errorf("this passes now, remove the entry with inGVisor: %s and mode: %s from the known failures of this case", role, env.name)
						}
						return
					}
					diff := fmt.Sprintf("server: got %q, want %q; client: got %q, want %q", gotServer, c.assert.server, gotClient, c.assert.client)
					if notViaNetgofer != "" {
						diff += fmt.Sprintf("; %s not via netgofer", notViaNetgofer)
					}
					// This helps to find the reason, for example if packets got lost.
					diff += "\npackets: " + count
					if a.host != nil {
						diff += fmt.Sprintf("; host: %v", hostCount)
					}
					if l, ok := res.linux[subtest]; ok {
						diff += "\npackets on Linux: " + l
					}
					for _, k := range known {
						if k.explains(c, gotServer, gotClient, notViaNetgofer) {
							res.known[k.reason] = append(res.known[k.reason], fmt.Sprintf("%s: %s", c.name, setup))
							t.Skipf("known failure: %s: %s", k.reason, diff)
						}
					}
					if env.runscFlags != nil {
						diff += "\nIf gVisor cannot be fixed now, add this to the known failures of the case, and replace an entry that does not fit anymore:\n" +
							newKnownFailure(c, role, mode(env.name), ip.name, gotServer, gotClient, notViaNetgofer)
					}
					t.Error(diff)
				})
			}
		}
	}
}

// networks is the number of calls of setupNetwork.
var networks int

// setupNetwork connects two network namespaces with veth pairs and returns their
// names. If netns is false, the first one is the namespace of the test, and its
// name is empty.
func setupNetwork(t *testing.T, netns bool) (tested, linux string) {
	t.Helper()
	networks++
	id := fmt.Sprintf("np%d-%d", os.Getpid(), networks)
	linux = id + "-linux"
	ip(t, "", "netns add %s", linux)
	t.Cleanup(func() { ip(t, "", "netns del %s", linux) })
	if netns {
		tested = id + "-tested"
		ip(t, "", "netns add %s", tested)
		t.Cleanup(func() { ip(t, "", "netns del %s", tested) })
	}
	// Netgofer is used for eth0. The other NICs of a sandbox are always ones of netstack.
	var names []string
	for i := range nics {
		name := fmt.Sprintf("eth%d", i)
		if !netns {
			name = fmt.Sprintf("%s%c", id, 'a'+i)
		}
		names = append(names, name)
		ip(t, tested, "link add %s type veth peer name eth%d netns %s", name, i, linux)
		if !netns {
			// Do not wait until the kernel deletes the namespace of the other side.
			t.Cleanup(func() { ip(t, "", "link del %s", name) })
		}
		for _, a := range addrs {
			ip(t, tested, "addr add %s/%d dev %s nodad", onNIC(a.tested.Addr(), i+1), a.tested.Bits(), name)
			ip(t, linux, "addr add %s/%d dev eth%d nodad", onNIC(a.linux.Addr(), i+1), a.linux.Bits(), i)
		}
		ip(t, tested, "link set %s up", name)
		ip(t, linux, "link set eth%d up", i)
	}
	ip(t, linux, "link add far type dummy")
	ip(t, linux, "link set far up")
	for _, a := range addrs {
		first, second := a.linux.Addr(), onNIC(a.linux.Addr(), 2)
		ip(t, linux, "addr add %s dev far nodad", a.far)
		ip(t, linux, "addr add %s dev far nodad", a.metric)
		ip(t, tested, "route add %s via %s dev %s", a.far.Masked(), second, names[1])
		ip(t, tested, "route add %s via %s dev %s metric 200", a.metric.Masked(), first, names[0])
		ip(t, tested, "route add %s via %s dev %s metric 100", a.metric.Masked(), second, names[1])
	}
	if netns {
		ip(t, tested, "link set lo up")
	}
	for cmd, reject := range map[string]string{"iptables": "icmp-host-unreachable", "ip6tables": "icmp6-addr-unreachable"} {
		args := strings.Fields(fmt.Sprintf("netns exec %s %s -A INPUT -p tcp --dport %d -j REJECT --reject-with %s", linux, cmd, rejectedPort, reject))
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	return tested, linux
}

// ip runs the ip command in the network namespace netns.
func ip(t *testing.T, netns, format string, args ...any) {
	t.Helper()
	a := strings.Fields(fmt.Sprintf(format, args...))
	if netns != "" {
		a = append([]string{"-n", netns}, a...)
	}
	if out, err := exec.Command("ip", a...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s: %v\n%s", strings.Join(a, " "), err, out)
	}
}

// agentCmd returns a command that runs an agent on Linux.
func agentCmd(t *testing.T, netns string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(executable(t))
	if netns != "" {
		cmd = exec.Command("ip", "netns", "exec", netns, executable(t))
	}
	cmd.Env = append(os.Environ(), agentEnv+"=1")
	return cmd
}

// runscCmd returns a command that runs an agent in a sandbox.
func runscCmd(t *testing.T, netns string, env environment) *exec.Cmd {
	t.Helper()
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatalf("ConfigureExePath(): %v", err)
	}
	spec := testutil.NewSpecWithArgs(executable(t))
	spec.Process.Env = append(spec.Process.Env, agentEnv+"=1")
	// The agent needs no files. runsc leaves a mount in its root directory, which is in
	// the temporary directory, and then the next sandbox cannot mount that.
	// The command iptables has its lock file there.
	spec.Mounts = []specs.Mount{{Type: "tmpfs", Destination: "/run"}}
	network := specs.LinuxNamespace{Type: specs.NetworkNamespace, Path: "/var/run/netns/" + netns}
	if env.passt {
		network.Path = ""
	}
	spec.Linux = &specs.Linux{Namespaces: []specs.LinuxNamespace{
		{Type: specs.PIDNamespace},
		{Type: specs.MountNamespace},
		network,
	}}
	bundleDir, cleanup, err := testutil.SetupBundleDir(spec)
	if err != nil {
		t.Fatalf("SetupBundleDir(): %v", err)
	}
	t.Cleanup(cleanup)
	rootDir, cleanup, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("SetupRootDir(): %v", err)
	}
	t.Cleanup(cleanup)
	args := append([]string{specutils.ExePath, "--root=" + rootDir, "--ignore-cgroups"}, env.runscFlags...)
	args = append(args, "run", "--bundle="+bundleDir, testutil.RandomContainerID())
	if env.passt {
		args = append([]string{"ip", "netns", "exec", netns}, args...)
	}
	return exec.Command(args[0], args[1:]...)
}

func executable(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable(): %v", err)
	}
	return path
}
