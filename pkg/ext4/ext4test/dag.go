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

package ext4test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sync"
)

// OpNode is a single operation node in an OpDAG with explicit causal
// dependencies.
type OpNode struct {
	ID    string   `json:"id"`
	Op    Op       `json:"op"`
	After []string `json:"after,omitempty"`
}

// OpDAG describes a partial order of filesystem operations. Nodes without a
// causal path between them execute concurrently.
type OpDAG struct {
	Nodes []OpNode `json:"nodes"`
}

// RequiredCaps returns the union of RequiredCaps across all nodes in d.
func (d OpDAG) RequiredCaps() Capability {
	var need Capability
	for _, n := range d.Nodes {
		need |= n.Op.RequiredCaps()
	}
	return need
}

// DAGResult captures per-node errnos and the final TreeSnapshot after
// executing an OpDAG.
type DAGResult struct {
	Results  map[string]int `json:"results"`
	Snapshot *TreeSnapshot  `json:"snapshot,omitempty"`
}

// ValidateDAG verifies that all node IDs are non-empty and unique, all After
// references exist, and the graph contains no cycles.
func ValidateDAG(dag OpDAG) error {
	byID := make(map[string]int, len(dag.Nodes))
	for i, n := range dag.Nodes {
		if n.ID == "" {
			return fmt.Errorf("dag node %d has empty ID", i)
		}
		if _, dup := byID[n.ID]; dup {
			return fmt.Errorf("duplicate dag node ID %q", n.ID)
		}
		byID[n.ID] = i
	}
	indeg := make([]int, len(dag.Nodes))
	adj := make([][]int, len(dag.Nodes))
	for i, n := range dag.Nodes {
		for _, dep := range n.After {
			depIdx, ok := byID[dep]
			if !ok {
				return fmt.Errorf("dag node %q depends on unknown node %q", n.ID, dep)
			}
			adj[depIdx] = append(adj[depIdx], i)
			indeg[i]++
		}
	}
	queue := make([]int, 0, len(dag.Nodes))
	for i, d := range indeg {
		if d == 0 {
			queue = append(queue, i)
		}
	}
	visited := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		visited++
		for _, nxt := range adj[cur] {
			indeg[nxt]--
			if indeg[nxt] == 0 {
				queue = append(queue, nxt)
			}
		}
	}
	if visited != len(dag.Nodes) {
		return fmt.Errorf("dag contains a cycle (visited %d of %d nodes)", visited, len(dag.Nodes))
	}
	return nil
}

// OpExecutor executes a single Op and returns its POSIX errno (0 on success)
// or a fatal non-POSIX infrastructure error.
type OpExecutor interface {
	ExecOp(op Op) (errno int, fatal error)
}

type dagNodeWorker struct {
	node      OpNode
	waitChans []chan struct{}
	done      chan struct{}
	exec      OpExecutor
	mu        *sync.Mutex
	results   map[string]int
	firstErr  *error
	wg        *sync.WaitGroup
}

func (w *dagNodeWorker) run() {
	defer w.wg.Done()
	defer close(w.done)

	for _, ch := range w.waitChans {
		<-ch
	}
	errno, fatal := w.exec.ExecOp(w.node.Op)
	w.mu.Lock()
	w.results[w.node.ID] = errno
	if fatal != nil && *w.firstErr == nil {
		*w.firstErr = fmt.Errorf("dag node %q: %w", w.node.ID, fatal)
	}
	w.mu.Unlock()
}

// ExecDAG executes dag concurrently using exec, releasing each node as soon as
// all of its After dependencies have completed.
func ExecDAG(dag OpDAG, exec OpExecutor) (map[string]int, error) {
	if err := ValidateDAG(dag); err != nil {
		return nil, err
	}
	doneChans := make(map[string]chan struct{}, len(dag.Nodes))
	for _, n := range dag.Nodes {
		doneChans[n.ID] = make(chan struct{})
	}

	var mu sync.Mutex
	results := make(map[string]int, len(dag.Nodes))
	var firstErr error
	var wg sync.WaitGroup

	for _, n := range dag.Nodes {
		waits := make([]chan struct{}, len(n.After))
		for i, dep := range n.After {
			waits[i] = doneChans[dep]
		}
		wg.Add(1)
		worker := &dagNodeWorker{
			node:      n,
			waitChans: waits,
			done:      doneChans[n.ID],
			exec:      exec,
			mu:        &mu,
			results:   results,
			firstErr:  &firstErr,
			wg:        &wg,
		}
		go worker.run()
	}
	wg.Wait()
	return results, firstErr
}

type dirOpExecutor struct {
	rootDir string
	mu      sync.Mutex
	heldFDs []*os.File
}

func (e *dirOpExecutor) ExecOp(op Op) (int, error) {
	var localHeld []*os.File
	err, fatal := execSingleOpOnDir(e.rootDir, op, &localHeld)
	if len(localHeld) > 0 {
		e.mu.Lock()
		e.heldFDs = append(e.heldFDs, localHeld...)
		e.mu.Unlock()
	}
	if fatal != nil {
		return 0, fatal
	}
	return errToErrno(err), nil
}

func (e *dirOpExecutor) closeHeld() {
	e.mu.Lock()
	defer e.mu.Unlock()
	closeFiles(&e.heldFDs)
}

// ExecDAGOnDir executes dag concurrently inside mounted directory rootDir and
// captures the final TreeSnapshot after all nodes finish.
func ExecDAGOnDir(rootDir string, dag OpDAG) (DAGResult, error) {
	exec := &dirOpExecutor{rootDir: rootDir}
	defer exec.closeHeld()

	results, err := ExecDAG(dag, exec)
	if err != nil {
		return DAGResult{Results: results}, err
	}
	snap, err := SnapshotDir(rootDir)
	if err != nil {
		return DAGResult{Results: results}, fmt.Errorf("SnapshotDir: %w", err)
	}
	return DAGResult{
		Results:  results,
		Snapshot: snap,
	}, nil
}

// StatePredicate validates a TreeSnapshot against a set of acceptable
// serialization or recovery outcomes.
type StatePredicate interface {
	Check(snap *TreeSnapshot) error
}

type anyOfStatePred struct {
	preds []StatePredicate
}

// AnyOfPred succeeds if at least one predicate in preds succeeds.
func AnyOfPred(preds ...StatePredicate) StatePredicate {
	return &anyOfStatePred{preds: preds}
}

func (p *anyOfStatePred) Check(snap *TreeSnapshot) error {
	var errs []string
	for i, sub := range p.preds {
		err := sub.Check(snap)
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Sprintf("option[%d]: %v", i, err))
	}
	return fmt.Errorf("none of %d allowed outcomes matched:\n  %s", len(p.preds), strings.Join(errs, "\n  "))
}

type allOfStatePred struct {
	preds []StatePredicate
}

// AllOfPred succeeds only if every predicate in preds succeeds.
func AllOfPred(preds ...StatePredicate) StatePredicate {
	return &allOfStatePred{preds: preds}
}

func (p *allOfStatePred) Check(snap *TreeSnapshot) error {
	for _, sub := range p.preds {
		if err := sub.Check(snap); err != nil {
			return err
		}
	}
	return nil
}

type regFileHashPred struct {
	path   string
	hashes []string
}

// FileHashPred asserts path is a regular file whose SHA-256 matches one of
// wantHashes.
func FileHashPred(path string, wantHashes ...string) StatePredicate {
	return &regFileHashPred{path: path, hashes: wantHashes}
}

func (p *regFileHashPred) Check(snap *TreeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("nil snapshot")
	}
	entry, ok := snap.Entries[p.path]
	if !ok {
		return fmt.Errorf("expected %q to exist", p.path)
	}
	if entry.Type != "reg" {
		return fmt.Errorf("expected %q to be a regular file, got %q", p.path, entry.Type)
	}
	for _, want := range p.hashes {
		if entry.SHA256 == want {
			return nil
		}
	}
	return fmt.Errorf("%q sha256 = %s, want one of %v", p.path, entry.SHA256, p.hashes)
}

type pathAbsentPred struct {
	path string
}

// FileAbsentPred asserts path does not exist in snap.
func FileAbsentPred(path string) StatePredicate {
	return &pathAbsentPred{path: path}
}

func (p *pathAbsentPred) Check(snap *TreeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("nil snapshot")
	}
	if _, ok := snap.Entries[p.path]; ok {
		return fmt.Errorf("expected %q to be absent", p.path)
	}
	return nil
}

// GenerateRandomDAG builds a deterministic seeded parallel workload DAG with
// workers concurrent chains operating on shared directories/files, followed by
// a post-barrier durable anchor file and fsync nodes.
func GenerateRandomDAG(seed int64, workers, opsPerWorker int, caps Capability) (OpDAG, string) {
	rng := rand.New(rand.NewSource(seed))
	var nodes []OpNode
	var initIDs []string

	if caps&CapNamespace != 0 {
		for _, d := range []string{"pd0", "pd1"} {
			id := "init_" + d
			nodes = append(nodes, OpNode{
				ID: id,
				Op: Op{Kind: OpMkdir, Path: d, Mode: 0o755},
			})
			initIDs = append(initIDs, id)
		}
	}

	paths := []string{"pf0", "pf1", "pf2", "pd0/a", "pd0/b", "pd1/x", "pd1/y"}
	workerTails := make([]string, 0, workers)

	for w := 0; w < workers; w++ {
		prev := append([]string(nil), initIDs...)
		for step := 0; step < opsPerWorker; step++ {
			id := fmt.Sprintf("w%d_op%d", w, step)
			p := paths[rng.Intn(len(paths))]
			p2 := paths[rng.Intn(len(paths))]
			choice := rng.Intn(100)

			var op Op
			switch {
			case choice < 35:
				op = Op{
					Kind:   OpWriteFile,
					Path:   p,
					Offset: int64(rng.Intn(4)) * 4096,
					Data:   deterministicPayload(rng, 64+rng.Intn(4096)),
					Create: true,
					Mode:   0o644,
				}
			case choice < 48:
				op = Op{Kind: OpReadFile, Path: p, Offset: 0, Length: 4096}
			case choice < 58 && caps&OpTruncate.RequiredCaps() == OpTruncate.RequiredCaps():
				op = Op{Kind: OpTruncate, Path: p, Length: int64(rng.Intn(8192))}
			case choice < 72 && caps&OpRename.RequiredCaps() == OpRename.RequiredCaps():
				var flags uint32
				if rng.Intn(3) == 0 {
					flags = unix.RENAME_NOREPLACE
				}
				op = Op{Kind: OpRename, Path: p, NewPath: p2, Flags: flags}
			case choice < 80 && caps&OpLink.RequiredCaps() == OpLink.RequiredCaps():
				op = Op{Kind: OpLink, Path: p, NewPath: p2}
			case choice < 88 && caps&OpUnlink.RequiredCaps() == OpUnlink.RequiredCaps():
				op = Op{Kind: OpUnlink, Path: p}
			case choice < 94 && caps&OpSetXattr.RequiredCaps() == OpSetXattr.RequiredCaps():
				op = Op{
					Kind: OpSetXattr,
					Path: p,
					Name: fmt.Sprintf("user.k%d", rng.Intn(3)),
					Data: deterministicPayload(rng, 16+rng.Intn(64)),
				}
			default:
				if caps&OpFsync.RequiredCaps() == OpFsync.RequiredCaps() {
					op = Op{Kind: OpFsync, Path: ""}
				} else {
					op = Op{Kind: OpReadFile, Path: p, Offset: 0, Length: 4096}
				}
			}

			nodes = append(nodes, OpNode{ID: id, Op: op, After: prev})
			prev = []string{id}
		}
		if len(prev) > 0 {
			workerTails = append(workerTails, prev[0])
		}
	}

	anchorData := []byte(fmt.Sprintf("parallel-dag-anchor-seed-%d", seed))
	sum := sha256.Sum256(anchorData)
	anchorHash := hex.EncodeToString(sum[:])

	nodes = append(nodes, OpNode{
		ID:    "anchor_write",
		Op:    Op{Kind: OpWriteFile, Path: "dag_anchor.txt", Data: anchorData, Create: true, Trunc: true},
		After: workerTails,
	})
	if caps&CapJBD2Commit != 0 {
		nodes = append(nodes,
			OpNode{ID: "anchor_fsync", Op: Op{Kind: OpFsync, Path: "dag_anchor.txt"}, After: []string{"anchor_write"}},
			OpNode{ID: "root_fsync", Op: Op{Kind: OpFsync, Path: ""}, After: []string{"anchor_fsync"}},
		)
	}
	return OpDAG{Nodes: nodes}, anchorHash
}
