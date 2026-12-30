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

package netparity_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// agentEnv makes the test binary run as an agent instead of the tests.
const agentEnv = "NETPARITY_AGENT"

// request asks an agent to run one side of a case.
type request struct {
	// ID is also in the responses, so that a late one is not taken for the response to
	// a later request.
	ID     int
	Case   string
	Server bool
	// Addr is the address of the server.
	Addr netip.AddrPort
	// Peer is the address of the other agent.
	Peer netip.Addr
	// Exit makes the agent exit after the response.
	Exit bool
	// NoCounters leaves out the counters in the response before the exit.
	NoCounters bool
	// Counters asks only for the counters in the response.
	Counters bool
}

// counters are from the network stack of an agent.
type counters struct {
	// These TCP connections were opened, with the ones that failed, or accepted.
	Opened, Failed, Accepted int
	// These packets were sent.
	Resets, ICMPErrors, Retransmits int
	// If a datagram got lost, these show where: it was sent, but not received.
	UDPSent, UDPReceived, UDPDropped int
}

func (c counters) minus(o counters) counters {
	return counters{
		Failed:      c.Failed - o.Failed,
		Opened:      c.Opened - o.Opened,
		Accepted:    c.Accepted - o.Accepted,
		Resets:      c.Resets - o.Resets,
		ICMPErrors:  c.ICMPErrors - o.ICMPErrors,
		Retransmits: c.Retransmits - o.Retransmits,
		UDPSent:     c.UDPSent - o.UDPSent,
		UDPReceived: c.UDPReceived - o.UDPReceived,
		UDPDropped:  c.UDPDropped - o.UDPDropped,
	}
}

func (c counters) String() string {
	return fmt.Sprintf("%d connections opened, %d failed, %d accepted, %d resets, %d ICMP errors, %d TCP segments again, UDP %d sent %d received %d dropped",
		c.Opened, c.Failed, c.Accepted, c.Resets, c.ICMPErrors, c.Retransmits, c.UDPSent, c.UDPReceived, c.UDPDropped)
}

func readCounters() (counters, error) {
	var c counters
	b, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		return c, err
	}
	// Each protocol has a line with names and a line with values.
	values := make(map[string]int)
	lines := strings.Split(string(b), "\n")
	for i := 0; i+1 < len(lines); i += 2 {
		names, nums := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		for j := 1; j < len(names) && j < len(nums); j++ {
			values[names[0]+names[j]], _ = strconv.Atoi(nums[j])
		}
	}
	b, err = os.ReadFile("/proc/net/snmp6")
	if err != nil {
		return c, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			values[f[0]], _ = strconv.Atoi(f[1])
		}
	}
	for _, name := range []string{
		"Tcp:ActiveOpens", "Tcp:AttemptFails", "Tcp:PassiveOpens", "Tcp:OutRsts", "Tcp:RetransSegs", "Icmp:OutDestUnreachs", "Icmp6OutDestUnreachs",
		"Udp:OutDatagrams", "Udp:InDatagrams", "Udp:InErrors", "Udp:NoPorts",
	} {
		if _, ok := values[name]; !ok {
			return c, fmt.Errorf("the kernel has no counter %s", name)
		}
	}
	c.Opened = values["Tcp:ActiveOpens"]
	c.Failed = values["Tcp:AttemptFails"]
	c.Accepted = values["Tcp:PassiveOpens"]
	c.Resets = values["Tcp:OutRsts"]
	c.Retransmits = values["Tcp:RetransSegs"]
	c.ICMPErrors = values["Icmp:OutDestUnreachs"] + values["Icmp6OutDestUnreachs"]
	// gVisor has no counters with Udp6, its other ones are for both IP versions.
	c.UDPSent = values["Udp:OutDatagrams"] + values["Udp6OutDatagrams"]
	c.UDPReceived = values["Udp:InDatagrams"] + values["Udp6InDatagrams"]
	c.UDPDropped = values["Udp:InErrors"] + values["Udp:NoPorts"] + values["Udp6InErrors"] + values["Udp6NoPorts"]
	return c, nil
}

// response is what an agent sends back.
type response struct {
	ID int
	// Ready is set when the server can accept clients. The result follows.
	Ready bool
	// Result is the text that the side reports.
	Result string
	// Counters is the answer to a request with Counters, and also comes with the result
	// if the agent exits.
	Counters counters
}

func TestMain(m *testing.M) {
	if os.Getenv(agentEnv) != "" {
		if err := runAgent(); err != nil {
			fmt.Fprintf(os.Stderr, "agent: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runAgent runs the requests from stdin until it is closed.
func runAgent() error {
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	for {
		var req request
		if err := in.Decode(&req); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		if req.Counters {
			c, err := readCounters()
			if err != nil {
				return err
			}
			if err := out.Encode(response{ID: req.ID, Counters: c}); err != nil {
				return err
			}
			continue
		}
		var c *testCase
		for i := range testCases {
			if testCases[i].name == req.Case {
				c = &testCases[i]
			}
		}
		if c == nil {
			return fmt.Errorf("unknown case %q", req.Case)
		}
		s := side{addr: req.Addr, peer: req.Peer, ready: func() { out.Encode(response{ID: req.ID, Ready: true}) }}
		run := c.client
		if req.Server {
			run = c.server
		}
		result, err := run(s)
		if err != nil {
			result = "error: " + err.Error()
		}
		r := response{ID: req.ID, Result: result}
		if req.Exit && !req.NoCounters {
			if r.Counters, err = readCounters(); err != nil {
				return err
			}
		}
		if err := out.Encode(r); err != nil {
			return err
		}
		if req.Exit {
			return nil
		}
	}
}

// agent is a running agent.
type agent struct {
	in  *json.Encoder
	out chan response
	// lastID is the ID of the last request.
	lastID int
}

// startAgent starts cmd, which must run this binary with agentEnv.
func startAgent(t *testing.T, cmd *exec.Cmd) *agent {
	t.Helper()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe(): %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe(): %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %q: %v", cmd.Args, err)
	}
	a := &agent{in: json.NewEncoder(stdin), out: make(chan response)}
	go func() {
		defer close(a.out)
		for dec := json.NewDecoder(stdout); ; {
			var r response
			if dec.Decode(&r) != nil {
				return
			}
			a.out <- r
		}
	}()
	t.Cleanup(func() {
		stdin.Close()
		kill := time.AfterFunc(10*time.Second, func() { cmd.Process.Kill() })
		defer kill.Stop()
		for range a.out {
		}
		if err := cmd.Wait(); err != nil {
			t.Errorf("%q: %v", cmd.Args, err)
		}
	})
	return a
}

func (a *agent) send(t *testing.T, req request) {
	t.Helper()
	a.lastID++
	req.ID = a.lastID
	if err := a.in.Encode(req); err != nil {
		t.Fatalf("sending a request to the agent: %v", err)
	}
}

func (a *agent) receive(t *testing.T) response {
	t.Helper()
	timeout := time.After(3 * caseTimeout)
	for {
		select {
		case r, ok := <-a.out:
			if !ok {
				t.Fatal("the agent exited")
			}
			if r.ID == a.lastID {
				return r
			}
		case <-timeout:
			t.Fatal("timeout waiting for the agent")
		}
	}
}
