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

package control

import (
	"bytes"
	"errors"
	"maps"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	tpu_pb "gvisor.dev/gvisor/pkg/sentry/control/tpu_control_proto_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/state"
)

func TestExtractTPUTaskInfo(t *testing.T) {
	tests := []struct {
		hexFd     string
		wantReqFd int32
		wantRspFd int32
		wantErr   bool
	}{
		{hexFd: "00030004", wantReqFd: 3, wantRspFd: 4},
		{hexFd: "001a002b", wantReqFd: 0x1a, wantRspFd: 0x2b},
		{hexFd: "BAD", wantErr: true},
		{hexFd: "ZZZZ0004", wantErr: true},
		{hexFd: "0003ZZZZ", wantErr: true},
	}

	for _, tc := range tests {
		info, err := extractTPUTaskInfo(nil /* task */, tc.hexFd)
		if (err != nil) != tc.wantErr {
			t.Errorf("extractTPUTaskInfo(%q) err = %v, wantErr = %v", tc.hexFd, err, tc.wantErr)
			continue
		}
		if tc.wantErr {
			continue
		}
		if info.reqWriteFd != tc.wantReqFd || info.rspReadFd != tc.wantRspFd {
			t.Errorf("extractTPUTaskInfo(%q) = (%d, %d), want (%d, %d)", tc.hexFd, info.reqWriteFd, info.rspReadFd, tc.wantReqFd, tc.wantRspFd)
		}
	}
}

func TestParseVFIOGroupPath(t *testing.T) {
	tests := []struct {
		path      string
		wantGroup uint32
		wantOK    bool
	}{
		{path: "/dev/vfio/0", wantGroup: 0, wantOK: true},
		{path: "/dev/vfio/12", wantGroup: 12, wantOK: true},
		{path: "/dev/vfio/vfio", wantOK: false},
		{path: "/dev/vfio/", wantOK: false},
		{path: "/dev/accel0", wantOK: false},
		{path: "/dev/vfio/-1", wantOK: false},
	}
	for _, tc := range tests {
		got, ok := parseVFIOGroupPath(tc.path)
		if ok != tc.wantOK || (ok && got != tc.wantGroup) {
			t.Errorf("parseVFIOGroupPath(%q) = (%d, %v), want (%d, %v)", tc.path, got, ok, tc.wantGroup, tc.wantOK)
		}
	}
}

func makeOpaqueIDResp(m map[string]string) *tpu_pb.ControlResponse {
	return tpu_pb.ControlResponse_builder{
		VfioDevPathToOpaqueId: m,
	}.Build()
}

func TestCollectTPUDeviceIdentities(t *testing.T) {
	tests := []struct {
		name    string
		resps   []*tpu_pb.ControlResponse
		want    map[string]uint32
		wantErr bool
	}{
		{
			name: "merges_multiple_responses",
			resps: []*tpu_pb.ControlResponse{
				makeOpaqueIDResp(map[string]string{"/dev/vfio/0": "dev-3"}),
				makeOpaqueIDResp(map[string]string{"/dev/vfio/1": "dev-0", "/dev/vfio/2": "dev-1"}),
			},
			want: map[string]uint32{"dev-3": 0, "dev-0": 1, "dev-1": 2},
		},
		{
			name:    "empty_opaque_id",
			resps:   []*tpu_pb.ControlResponse{makeOpaqueIDResp(map[string]string{"/dev/vfio/0": ""})},
			wantErr: true,
		},
		{
			name:    "invalid_path",
			resps:   []*tpu_pb.ControlResponse{makeOpaqueIDResp(map[string]string{"/dev/accel0": "dev-0"})},
			wantErr: true,
		},
		{
			name: "duplicate_opaque_id",
			resps: []*tpu_pb.ControlResponse{
				makeOpaqueIDResp(map[string]string{"/dev/vfio/0": "dev-2"}),
				makeOpaqueIDResp(map[string]string{"/dev/vfio/1": "dev-2"}),
			},
			wantErr: true,
		},
		{
			name: "conflicting_group",
			resps: []*tpu_pb.ControlResponse{
				makeOpaqueIDResp(map[string]string{"/dev/vfio/0": "dev-2"}),
				makeOpaqueIDResp(map[string]string{"/dev/vfio/0": "dev-3"}),
			},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := collectTPUDeviceIdentities(tc.resps)
			if (err != nil) != tc.wantErr {
				t.Fatalf("collectTPUDeviceIdentities() err = %v, wantErr = %v", err, tc.wantErr)
			}
			if !tc.wantErr && !maps.Equal(got, tc.want) {
				t.Errorf("collectTPUDeviceIdentities() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSaveLoadTPUDeviceIdentitiesMap(t *testing.T) {
	ctx := context.Background()
	want := map[string]uint32{"dev-0": 2, "dev-1": 1, "dev-2": 3, "dev-3": 0}
	saved := map[any]any{tpuDeviceIdentitiesStateKey: want}
	var buf bytes.Buffer
	if _, err := state.Save(ctx, &buf, &saved); err != nil {
		t.Fatalf("state.Save failed: %v", err)
	}
	var loaded map[any]any
	if _, err := state.Load(ctx, bytes.NewReader(buf.Bytes()), &loaded); err != nil {
		t.Fatalf("state.Load failed: %v", err)
	}
	got, ok := loaded[tpuDeviceIdentitiesStateKey].(map[string]uint32)
	if !ok || !maps.Equal(got, want) {
		t.Fatalf("loaded[%q] = (%v, %T), want %v", tpuDeviceIdentitiesStateKey, loaded[tpuDeviceIdentitiesStateKey], loaded[tpuDeviceIdentitiesStateKey], want)
	}
}

func TestComputeTPUIdentityRemapping(t *testing.T) {
	defaultSaved := map[string]uint32{"dev-3": 0, "dev-1": 1, "dev-0": 2, "dev-2": 3}
	tests := []struct {
		name        string
		saved       map[string]uint32
		observed    map[string]uint32
		hostByGuest map[uint32]uint32
		ownerKeys   map[uint32]string
		wantNew     map[uint32]uint32
		wantOld     map[uint32]uint32
		wantChanged bool
		wantErr     bool
	}{
		{
			name:        "permuted_same_groups",
			saved:       defaultSaved,
			observed:    map[string]uint32{"dev-0": 0, "dev-1": 1, "dev-3": 2, "dev-2": 3},
			hostByGuest: map[uint32]uint32{0: 0, 1: 1, 2: 2, 3: 3},
			wantNew:     map[uint32]uint32{0: 2, 1: 1, 2: 0, 3: 3},
			wantOld:     map[uint32]uint32{2: 0, 1: 1, 0: 2, 3: 3},
			wantChanged: true,
		},
		{
			name:        "disjoint_and_permuted",
			saved:       defaultSaved,
			observed:    map[string]uint32{"dev-0": 0, "dev-1": 1, "dev-3": 2, "dev-2": 3},
			hostByGuest: map[uint32]uint32{0: 4, 1: 5, 2: 6, 3: 7},
			wantNew:     map[uint32]uint32{0: 6, 1: 5, 2: 4, 3: 7},
			wantOld:     map[uint32]uint32{6: 0, 5: 1, 4: 2, 7: 3},
			wantChanged: true,
		},
		{
			name:        "already_aligned",
			saved:       defaultSaved,
			observed:    map[string]uint32{"dev-3": 0, "dev-1": 1, "dev-0": 2, "dev-2": 3},
			hostByGuest: map[uint32]uint32{0: 4, 1: 5, 2: 6, 3: 7},
			wantNew:     map[uint32]uint32{0: 4, 1: 5, 2: 6, 3: 7},
			wantOld:     map[uint32]uint32{4: 0, 5: 1, 6: 2, 7: 3},
			wantChanged: false,
		},
		{
			name:        "preserves_idle_groups",
			saved:       map[string]uint32{"dev-0": 0, "dev-1": 1},
			observed:    map[string]uint32{"dev-1": 0, "dev-0": 1},
			hostByGuest: map[uint32]uint32{0: 4, 1: 5, 2: 6},
			ownerKeys:   map[uint32]string{0: "a", 1: "a", 2: "b"},
			wantNew:     map[uint32]uint32{0: 5, 1: 4, 2: 6},
			wantOld:     map[uint32]uint32{5: 0, 4: 1, 6: 2},
			wantChanged: true,
		},
		{
			name:        "rejects_collision_with_idle_group",
			saved:       map[string]uint32{"dev-0": 0},
			observed:    map[string]uint32{"dev-0": 2},
			hostByGuest: map[uint32]uint32{0: 4, 1: 5, 2: 6},
			wantErr:     true,
		},
		{
			name:        "rejects_cross_owner_set_swap",
			saved:       map[string]uint32{"dev-0": 0, "dev-1": 1},
			observed:    map[string]uint32{"dev-1": 0, "dev-0": 1},
			hostByGuest: map[uint32]uint32{0: 4, 1: 5},
			ownerKeys:   map[uint32]string{0: "a", 1: "a\x00b"},
			wantErr:     true,
		},
		{
			name:        "missing_saved_identity",
			saved:       defaultSaved,
			observed:    map[string]uint32{"dev-0": 0},
			hostByGuest: map[uint32]uint32{0: 0},
			wantErr:     true,
		},
		{
			name:        "unregistered_saved_group",
			saved:       map[string]uint32{"dev-0": 9},
			observed:    map[string]uint32{"dev-0": 0},
			hostByGuest: map[uint32]uint32{0: 4},
			wantErr:     true,
		},
		{
			name:        "unregistered_guest_group",
			saved:       defaultSaved,
			observed:    map[string]uint32{"dev-3": 999, "dev-1": 1, "dev-0": 2, "dev-2": 3},
			hostByGuest: map[uint32]uint32{0: 4, 1: 5, 2: 6, 3: 7},
			wantErr:     true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dr, changed, err := computeTPUIdentityRemapping(tc.saved, tc.observed, tc.hostByGuest, tc.ownerKeys)
			if (err != nil) != tc.wantErr {
				t.Fatalf("computeTPUIdentityRemapping() err = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if changed != tc.wantChanged {
				t.Errorf("changed = %v, want %v", changed, tc.wantChanged)
			}
			if !maps.Equal(dr.NewGroupByOldGroup, tc.wantNew) {
				t.Errorf("NewGroupByOldGroup = %v, want %v", dr.NewGroupByOldGroup, tc.wantNew)
			}
			if !maps.Equal(dr.OldGroupByNewGroup, tc.wantOld) {
				t.Errorf("OldGroupByNewGroup = %v, want %v", dr.OldGroupByNewGroup, tc.wantOld)
			}
		})
	}
}

func TestIsUnsupportedActionError(t *testing.T) {
	successTrue, successFalse := true, false
	unknownErr := "Unknown action"
	notSupportedErr := "Reattach not supported"
	mismatchErr := "VFIO mismatch"

	tests := []struct {
		name  string
		resps []*tpu_pb.ControlResponse
		want  bool
	}{
		{
			name:  "empty",
			resps: nil,
			want:  false,
		},
		{
			name: "all_succeeded",
			resps: []*tpu_pb.ControlResponse{
				tpu_pb.ControlResponse_builder{Success: &successTrue}.Build(),
			},
			want: false,
		},
		{
			name: "single_unknown_action",
			resps: []*tpu_pb.ControlResponse{
				tpu_pb.ControlResponse_builder{Success: &successFalse, ErrorMessage: &unknownErr}.Build(),
			},
			want: true,
		},
		{
			name: "reattach_not_supported",
			resps: []*tpu_pb.ControlResponse{
				tpu_pb.ControlResponse_builder{Success: &successFalse, ErrorMessage: &notSupportedErr}.Build(),
			},
			want: true,
		},
		{
			name: "success_and_unknown_action",
			resps: []*tpu_pb.ControlResponse{
				tpu_pb.ControlResponse_builder{Success: &successTrue}.Build(),
				tpu_pb.ControlResponse_builder{Success: &successFalse, ErrorMessage: &unknownErr}.Build(),
			},
			want: true,
		},
		{
			name: "unknown_action_and_mismatch",
			resps: []*tpu_pb.ControlResponse{
				tpu_pb.ControlResponse_builder{Success: &successFalse, ErrorMessage: &unknownErr}.Build(),
				tpu_pb.ControlResponse_builder{Success: &successFalse, ErrorMessage: &mismatchErr}.Build(),
			},
			want: false,
		},
		{
			name: "unknown_action_and_nil_response",
			resps: []*tpu_pb.ControlResponse{
				tpu_pb.ControlResponse_builder{Success: &successFalse, ErrorMessage: &unknownErr}.Build(),
				nil,
			},
			want: false,
		},
		{
			name: "success_and_mismatch",
			resps: []*tpu_pb.ControlResponse{
				tpu_pb.ControlResponse_builder{Success: &successTrue}.Build(),
				tpu_pb.ControlResponse_builder{Success: &successFalse, ErrorMessage: &mismatchErr}.Build(),
			},
			want: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isUnsupportedActionError(tc.resps); got != tc.want {
				t.Errorf("isUnsupportedActionError() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPreSaveTPUTasksIdentityValidation(t *testing.T) {
	tasks := []*tpuTaskInfo{{}, {}}

	t.Run("old_libtpu_empty_identities", func(t *testing.T) {
		k := &kernel.Kernel{}
		var actions []tpu_pb.ControlAction
		err := preSaveTPUTasks(k, tasks, func(_ *kernel.Kernel, action tpu_pb.ControlAction, _ []*tpuTaskInfo) ([]*tpu_pb.ControlResponse, error) {
			actions = append(actions, action)
			return []*tpu_pb.ControlResponse{makeOpaqueIDResp(nil), makeOpaqueIDResp(nil)}, nil
		})
		if err != nil {
			t.Fatalf("preSaveTPUTasks() failed for old libtpu: %v", err)
		}
		if len(actions) != 1 || actions[0] != tpu_pb.ControlAction_ACTION_CHECKPOINT {
			t.Fatalf("actions = %v, want [ACTION_CHECKPOINT]", actions)
		}
		if got := k.PopCheckpointState(tpuTasksStateKey); got == nil {
			t.Error("expected tpuTasksStateKey to be saved")
		}
		if got := k.PopCheckpointState(tpuDeviceIdentitiesStateKey); got != nil {
			t.Errorf("expected no tpuDeviceIdentitiesStateKey for old libtpu, got %v", got)
		}
	})

	t.Run("conflicting_identities_returns_error_without_followup_rpc", func(t *testing.T) {
		k := &kernel.Kernel{}
		var actions []tpu_pb.ControlAction
		err := preSaveTPUTasks(k, tasks, func(_ *kernel.Kernel, action tpu_pb.ControlAction, _ []*tpuTaskInfo) ([]*tpu_pb.ControlResponse, error) {
			actions = append(actions, action)
			return []*tpu_pb.ControlResponse{
				makeOpaqueIDResp(map[string]string{"/dev/vfio/0": "dev-1"}),
				makeOpaqueIDResp(map[string]string{"/dev/vfio/1": "dev-1"}),
			}, nil
		})
		if err == nil {
			t.Fatal("preSaveTPUTasks() succeeded on conflicting identities, want error")
		}
		if !strings.Contains(err.Error(), "duplicate opaque_id") {
			t.Fatalf("preSaveTPUTasks() err = %v, want duplicate opaque_id error", err)
		}
		if len(actions) != 1 || actions[0] != tpu_pb.ControlAction_ACTION_CHECKPOINT {
			t.Fatalf("actions = %v, want [ACTION_CHECKPOINT] only", actions)
		}
		if got := k.PopCheckpointState(tpuTasksStateKey); got != nil {
			t.Errorf("expected no tpuTasksStateKey on failure, got %v", got)
		}
		if got := k.PopCheckpointState(tpuDeviceIdentitiesStateKey); got != nil {
			t.Errorf("expected no tpuDeviceIdentitiesStateKey on failure, got %v", got)
		}
	})
}

func TestReattachTPUDevicesWithSender(t *testing.T) {
	tasks := []*tpuTaskInfo{{}, {}}
	saved := map[string]uint32{"dev-0": 0, "dev-1": 1}

	t.Run("missing_reply_aborts_without_detach", func(t *testing.T) {
		timeoutErr := errors.New("timed out reading response from task 2")
		successFalse := false
		mismatchMsg := "VFIO mismatch"
		var actions []tpu_pb.ControlAction
		err := reattachTPUDevicesWithSender(nil, tasks, saved, nil, func(_ *kernel.Kernel, action tpu_pb.ControlAction, _ []*tpuTaskInfo) ([]*tpu_pb.ControlResponse, error) {
			actions = append(actions, action)
			return []*tpu_pb.ControlResponse{
				tpu_pb.ControlResponse_builder{
					Success:               &successFalse,
					ErrorMessage:          &mismatchMsg,
					VfioDevPathToOpaqueId: map[string]string{"/dev/vfio/0": "dev-1", "/dev/vfio/1": "dev-0"},
				}.Build(),
				nil,
			}, timeoutErr
		})
		if !errors.Is(err, timeoutErr) {
			t.Fatalf("reattachTPUDevicesWithSender() err = %v, want %v", err, timeoutErr)
		}
		if len(actions) != 1 || actions[0] != tpu_pb.ControlAction_ACTION_REATTACH {
			t.Fatalf("actions = %v, want only [ACTION_REATTACH] (must not send ACTION_DETACH after missing reply)", actions)
		}
	})

	t.Run("unsupported_action_falls_back_cleanly", func(t *testing.T) {
		successFalse := false
		unknownMsg := "Unknown action"
		var actions []tpu_pb.ControlAction
		err := reattachTPUDevicesWithSender(nil, tasks, saved, nil, func(_ *kernel.Kernel, action tpu_pb.ControlAction, _ []*tpuTaskInfo) ([]*tpu_pb.ControlResponse, error) {
			actions = append(actions, action)
			resp := tpu_pb.ControlResponse_builder{
				Success:      &successFalse,
				ErrorMessage: &unknownMsg,
			}.Build()
			return []*tpu_pb.ControlResponse{resp, resp}, errors.New("Unknown action")
		})
		if err != nil {
			t.Fatalf("reattachTPUDevicesWithSender() err = %v, want nil fallback", err)
		}
		if len(actions) != 1 || actions[0] != tpu_pb.ControlAction_ACTION_REATTACH {
			t.Fatalf("actions = %v, want only [ACTION_REATTACH]", actions)
		}
	})
}
