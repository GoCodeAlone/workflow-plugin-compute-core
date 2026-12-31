package protocol_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

// These are wire-first tests. They deliberately use only already exported
// Task, Lease and client entrypoints so the existing exclusive-only contract
// compiles and fails the new positive cases. No provider, server or GPU is
// claimed qualified by decoding the proposed shared-native wire.
const sharedGPURequestJSON = `{"count":1,"max_buffer_bytes":12288,"max_dispatches":2}`

func sharedGPUExecutorFixture() protocol.ExecutorRef {
	return protocol.ExecutorRef{
		Provider: "native-compute-fixture", Version: "v1.0.0",
		ExecutionSecurityTier: protocol.ExecutionTrustedNative, ProofTier: protocol.ProofArtifactHash,
	}
}

func sharedGPUWireTask(t *testing.T) protocol.Task {
	t.Helper()
	task := validTask(t)
	task.ProductID = ""
	task.Labels = nil
	task.Workload = protocol.WorkloadSpec{
		Kind: protocol.WorkloadProvider,
		Provider: &protocol.ProviderWorkload{
			ProviderConfig: protocol.ProviderConfig{
				PluginID: "native-compute-fixture", ProviderID: "kernel",
				ContractID: "native-compute.fixture.v1", Version: "v1.0.0",
				ConfigRef: "config://fixtures/native-compute", ConfigDigest: "sha256:" + strings.Repeat("c", 64),
			},
			Operation: "bounded_calculation", ComponentRef: "provider://native-compute-fixture/kernel",
			ComponentDigest: "sha256:" + strings.Repeat("d", 64), ABI: "native-operation-v1",
			Input: json.RawMessage(`{"elements":2048}`),
		},
	}
	executor := sharedGPUExecutorFixture()
	task.Requirements = protocol.PlacementRequirements{
		ExecutorProvider: executor.Provider, ExecutionSecurityTier: executor.ExecutionSecurityTier, ProofTier: executor.ProofTier,
	}
	task.InputHash = protocol.CanonicalHash(task.Workload)
	task.AccessPolicy = protocol.AccessPolicy{
		ProviderUsageVisibility: protocol.AccessVisibilityPrivate,
		WorkloadVisibility:      protocol.AccessVisibilityPrivate, ArtifactVisibility: protocol.AccessVisibilityPrivate,
	}
	task.NetworkPolicy = protocol.NetworkPolicy{Mode: protocol.NetworkModeOffline}
	task.ResourceLimits = protocol.ResourceLimits{
		CPUPercent: 100, MemoryBytes: 1 << 20, WorkspaceBytes: 64 << 10, RuntimeSeconds: 5, OutputBytes: 4096,
	}
	task.TimeoutSeconds = 5
	task.ProofPolicy = protocol.ProofPolicy{}
	task.ResiduePolicy = protocol.ResiduePolicy{}
	task.P2PSessionPolicy = nil
	return task
}

func sharedGPUWireLease(t *testing.T, task protocol.Task) protocol.Lease {
	t.Helper()
	lease := validLease(t)
	lease.TaskID = task.ID
	lease.PoolID = task.PoolID
	lease.Executor = sharedGPUExecutorFixture()
	lease.LeaseAttemptID = strings.Repeat("a", 64)
	lease.CapabilitySnapshot.MachineID = "machine-1"
	lease.CapabilitySnapshot.ExecutorProviders = []string{lease.Executor.Provider}
	lease.CapabilitySnapshot.Executors = []protocol.ExecutorRef{lease.Executor}
	lease.CapabilitySnapshot.CapabilityTags = []string{protocol.CapabilityTagLeaseAttemptBindingV1, "gpu-shared-assignment-v1"}
	lease.NetworkPolicy = task.NetworkPolicy
	lease.ResiduePolicy = protocol.ResiduePolicy{}
	lease.P2PSessionPolicy = nil
	return lease
}

func sharedGPUObject(t *testing.T, value any) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func sharedGPUEncoded(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sharedGPUTaskBytes(t *testing.T, task protocol.Task, requirement string, extra bool) []byte {
	t.Helper()
	fields := sharedGPUObject(t, task)
	requirements := sharedGPUObject(t, task.Requirements)
	requirements["shared_gpu"] = json.RawMessage(requirement)
	if extra {
		requirements["gpu"] = json.RawMessage(`{"count":1,"exclusive":true}`)
	}
	fields["requirements"] = sharedGPUEncoded(t, requirements)
	return sharedGPUEncoded(t, fields)
}

func sharedGPUAssignmentFixture(task protocol.Task, lease protocol.Lease) map[string]any {
	return map[string]any{
		"version": "v1", "org_id": task.OrgID, "pool_id": task.PoolID,
		"worker_id": lease.WorkerID, "machine_id": lease.CapabilitySnapshot.MachineID,
		"device_id": "device-1", "device_epoch": "epoch-1", "executor": lease.Executor,
		"qualification_sha256": "sha256:" + strings.Repeat("b", 64),
		"executable_sha256":    "sha256:" + strings.Repeat("e", 64),
		"workload_sha256":      task.InputHash,
		"lease_attempt_id":     lease.LeaseAttemptID, "max_buffer_bytes": 12288, "max_dispatches": 2,
	}
}

func sharedGPULeaseBytes(t *testing.T, lease protocol.Lease, assignment any) []byte {
	t.Helper()
	fields := sharedGPUObject(t, lease)
	if assignment != nil {
		fields["shared_gpu_assignment"] = sharedGPUEncoded(t, assignment)
	}
	return sharedGPUEncoded(t, fields)
}

func TestSharedNativeGPURequestWire(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"shared_positive", `{"executor_provider":"native-compute-fixture","execution_security_tier":"trusted-native","proof_tier":"artifact-hash","shared_gpu":` + sharedGPURequestJSON + `}`, true},
		{"omitted", `{}`, true},
		{"null", `{"shared_gpu":null}`, false},
		{"empty", `{"shared_gpu":{}}`, false},
		{"outer_alias", `{"Shared_GPU":` + sharedGPURequestJSON + `}`, false},
		{"outer_duplicate", `{"shared_gpu":` + sharedGPURequestJSON + `,"shared_gpu":` + sharedGPURequestJSON + `}`, false},
		{"inner_alias", `{"shared_gpu":{"Count":1,"max_buffer_bytes":12288,"max_dispatches":2}}`, false},
		{"duplicate_decoded_key", `{"shared_gpu":{"count":1,"max_buffer_bytes":12288,"max_dispatches":2,"max_\u0064ispatches":3}}`, false},
		{"zero_count", `{"shared_gpu":{"count":0,"max_buffer_bytes":12288,"max_dispatches":2}}`, false},
		{"multi_device", `{"shared_gpu":{"count":2,"max_buffer_bytes":12288,"max_dispatches":2}}`, false},
		{"unknown_capacity", `{"shared_gpu":{"count":1,"max_buffer_bytes":0,"max_dispatches":2}}`, false},
		{"negative_buffer", `{"shared_gpu":{"count":1,"max_buffer_bytes":-1,"max_dispatches":2}}`, false},
		{"missing_dispatches", `{"shared_gpu":{"count":1,"max_buffer_bytes":12288}}`, false},
		{"zero_dispatches", `{"shared_gpu":{"count":1,"max_buffer_bytes":12288,"max_dispatches":0}}`, false},
		{"overflow", `{"shared_gpu":{"count":1,"max_buffer_bytes":9223372036854775808,"max_dispatches":2}}`, false},
		{"selector", `{"shared_gpu":{"count":1,"max_buffer_bytes":12288,"max_dispatches":2,"device_id":"device-1"}}`, false},
		{"dedicated", `{"shared_gpu":{"count":1,"max_buffer_bytes":12288,"max_dispatches":2,"min_dedicated_bytes":1}}`, false},
		{"legacy_exclusive", `{"gpu":{"count":1,"exclusive":true}}`, true},
		{"legacy_shared", `{"gpu":{"count":1,"exclusive":false}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got protocol.PlacementRequirements
			err := protocol.DecodeStrict(strings.NewReader(tc.body), &got)
			if (err == nil) != tc.valid {
				t.Fatalf("decode validity = %v, want %v; %v", err == nil, tc.valid, err)
			}
			if tc.name == "shared_positive" {
				raw := sharedGPUEncoded(t, got)
				if !bytes.Contains(raw, []byte(`"shared_gpu":`+sharedGPURequestJSON)) {
					t.Fatal("shared requirement omitted from canonical wire")
				}
			}
		})
	}
}

func TestSharedNativeGPUPrivateTask(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*protocol.Task)
		mixed  bool
		valid  bool
	}{
		{"exact_private_typed_operation", func(*protocol.Task) {}, false, true},
		{"mixed_exclusive", func(*protocol.Task) {}, true, false},
		{"missing_provider", func(t *protocol.Task) { t.Requirements.ExecutorProvider = "" }, false, false},
		{"container", func(t *protocol.Task) { t.Requirements.ExecutionSecurityTier = protocol.ExecutionSandboxedContainer }, false, false},
		{"receipt_only", func(t *protocol.Task) { t.Requirements.ProofTier = protocol.ProofReceiptOnly }, false, false},
		{"raw_command", func(t *protocol.Task) {
			t.Workload = protocol.WorkloadSpec{Kind: protocol.WorkloadCommand, Command: &protocol.CommandWorkload{Args: []string{"fixture"}}}
		}, false, false},
		{"image_instead_of_native_component", func(t *protocol.Task) {
			p := t.Workload.Provider
			p.ComponentRef, p.ComponentDigest, p.ABI = "", "", ""
			p.ImageRef = "registry.example.invalid/kernel@sha256:" + strings.Repeat("d", 64)
		}, false, false},
		{"missing_component_pin", func(t *protocol.Task) { t.Workload.Provider.ComponentDigest = "" }, false, false},
		{"public_artifact", func(t *protocol.Task) { t.AccessPolicy.ArtifactVisibility = protocol.AccessVisibilityPublic }, false, false},
		{"implicit_product", func(t *protocol.Task) { t.ProductID = "public-product" }, false, false},
		{"not_offline", func(t *protocol.Task) { t.NetworkPolicy.Mode = protocol.NetworkModeDirect }, false, false},
		{"unknown_memory", func(t *protocol.Task) { t.ResourceLimits.MemoryBytes = 0 }, false, false},
		{"buffer_exceeds_memory", func(t *protocol.Task) { t.ResourceLimits.MemoryBytes = 12287 }, false, false},
		{"unknown_workspace", func(t *protocol.Task) { t.ResourceLimits.WorkspaceBytes = 0 }, false, false},
		{"unknown_output", func(t *protocol.Task) { t.ResourceLimits.OutputBytes = 0 }, false, false},
		{"unknown_runtime", func(t *protocol.Task) { t.ResourceLimits.RuntimeSeconds = 0 }, false, false},
		{"unknown_cpu", func(t *protocol.Task) { t.ResourceLimits.CPUPercent = 0 }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := sharedGPUWireTask(t)
			tc.mutate(&task)
			task.InputHash = protocol.CanonicalHash(task.Workload)
			var got protocol.Task
			err := protocol.DecodeStrict(bytes.NewReader(sharedGPUTaskBytes(t, task, sharedGPURequestJSON, tc.mixed)), &got)
			if err == nil {
				err = got.Validate()
			}
			if (err == nil) != tc.valid {
				t.Fatalf("task validity = %v, want %v; %v", err == nil, tc.valid, err)
			}
			if tc.valid && protocol.CanonicalHash(got) == protocol.CanonicalHash(task) {
				t.Fatal("shared requirement absent from canonical signed task")
			}
		})
	}
}

// Each mutation here is otherwise valid on the old ordinary Task contract.
// These controls distinguish explicit shared-native restrictions from merely
// tripping a preexisting malformed-input check.
func TestSharedNativeGPURejectsUnqualifiedOrdinaryCapabilities(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*protocol.Task)
	}{
		{"offline_destination", func(task *protocol.Task) {
			task.NetworkPolicy.AllowedDestinations = []protocol.NetworkDestination{{Protocol: "https", Host: "example.invalid", Port: 443}}
		}},
		{"offline_ingress", func(task *protocol.Task) {
			task.NetworkPolicy.AllowIngress = true
			task.NetworkPolicy.IngressHostnames = []string{"example.invalid"}
		}},
		{"offline_egress_budget", func(task *protocol.Task) { task.ResourceLimits.NetworkEgressBytes = 1 }},
		{"p2p_session", func(task *protocol.Task) {
			now := task.RequestedAt
			policy := &protocol.P2PSessionPolicy{
				ProtocolVersion: protocol.Version, SessionID: "session-fixture", ProductID: "product-fixture", OrgID: task.OrgID,
				NetworkID: "network-fixture", OperatorID: "owner-fixture", PolicyVersion: "v1", IssuedAt: now,
				NotBefore: now, ExpiresAt: now.Add(time.Minute), SessionGeneration: 1, EventID: "event-fixture", Nonce: "nonce-fixture",
				Mode: protocol.P2PSessionModeRelay, Peers: []protocol.P2PSessionPeer{{ID: "peer-fixture", Role: "participant"}},
				AllowedProtocols: []string{"relay"}, Limits: protocol.P2PSessionLimits{MaxPeers: 1}, RevocationFeedID: "revocation-fixture",
				RevocationFreshUntil: now.Add(time.Minute), Signature: task.Signature,
			}
			policy.PolicyHash = protocol.CanonicalHash(policy.SigningPayload())
			task.P2PSessionPolicy = policy
		}},
		{"reusable_residue", func(task *protocol.Task) {
			task.ResiduePolicy = protocol.ResiduePolicy{Mode: protocol.ResidueModeProviderBound, PolicyHash: "sha256:" + strings.Repeat("a", 64), MaxReuseCount: 1}
		}},
		{"reusable_residue_allowed", func(task *protocol.Task) {
			task.ResiduePolicy = protocol.ResiduePolicy{Mode: protocol.ResidueModeIsolated, AllowedModes: []protocol.ResidueMode{protocol.ResidueModeIsolated, protocol.ResidueModeProviderBound}}
		}},
		{"missing_abi", func(task *protocol.Task) { task.Workload.Provider.ABI = "" }},
		{"missing_config_pin", func(task *protocol.Task) { task.Workload.Provider.ProviderConfig.ConfigDigest = "" }},
		{"artifact_input", func(task *protocol.Task) { task.Workload.Provider.ArtifactRefs = []string{"artifact://fixture/input"} }},
		{"content_input", func(task *protocol.Task) {
			task.Workload.Provider.ContentInputs = []protocol.ContentInputRef{{Name: "source", Ref: "content://fixture/input", TargetPath: "inputs/source.bin", ContentType: "application/octet-stream", ProviderID: "fixture-provider"}}
		}},
		{"stream_input", func(task *protocol.Task) {
			task.Workload.Provider.StreamInputs = []protocol.StreamInputRef{{Name: "live", Handle: protocol.StreamHandle{URL: "rtmp://stream.example/live/session-1", Protocol: "rtmp", AuthTokenRef: "secret://stream/session-1/read-token", Codecs: []string{"h264", "aac"}, ExpiresAt: "2026-06-30T08:00:00Z"}, ProviderID: "fixture-provider"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := sharedGPUWireTask(t)
			tc.mutate(&task)
			task.InputHash = protocol.CanonicalHash(task.Workload)
			if err := task.Validate(); err != nil {
				t.Fatalf("ordinary shape control invalid: %v", err)
			}
			var got protocol.Task
			err := protocol.DecodeStrict(bytes.NewReader(sharedGPUTaskBytes(t, task, sharedGPURequestJSON, false)), &got)
			if err == nil {
				err = got.Validate()
			}
			if err == nil {
				t.Fatal("unqualified ordinary capability accepted in shared native profile")
			}
		})
	}
}

func TestSharedNativeGPUAttemptBinding(t *testing.T) {
	base := sharedGPUWireTask(t)
	var task protocol.Task
	if err := protocol.DecodeStrict(bytes.NewReader(sharedGPUTaskBytes(t, base, sharedGPURequestJSON, false)), &task); err != nil {
		t.Fatalf("shared task wire: %v", err)
	}
	if err := task.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*protocol.Lease, map[string]any)
		absent bool
		valid  bool
	}{
		{"current_exact", func(*protocol.Lease, map[string]any) {}, false, true},
		{"missing_assignment", func(*protocol.Lease, map[string]any) {}, true, false},
		{"old_attempt", func(l *protocol.Lease, _ map[string]any) { l.LeaseAttemptID = strings.Repeat("f", 64) }, false, false},
		{"wrong_machine", func(_ *protocol.Lease, a map[string]any) { a["machine_id"] = "other" }, false, false},
		{"wrong_org", func(_ *protocol.Lease, a map[string]any) { a["org_id"] = "other" }, false, false},
		{"wrong_pool", func(_ *protocol.Lease, a map[string]any) { a["pool_id"] = "other" }, false, false},
		{"wrong_worker", func(_ *protocol.Lease, a map[string]any) { a["worker_id"] = "other" }, false, false},
		{"missing_epoch", func(_ *protocol.Lease, a map[string]any) { a["device_epoch"] = "" }, false, false},
		// A different well-formed opaque epoch is structural only. Only the
		// independently loaded canonical owner assignment can prove staleness.
		{"alternate_epoch_structural_only", func(_ *protocol.Lease, a map[string]any) { a["device_epoch"] = "epoch-2" }, false, true},
		{"bad_epoch_path", func(_ *protocol.Lease, a map[string]any) { a["device_epoch"] = "../epoch" }, false, false},
		{"selector", func(_ *protocol.Lease, a map[string]any) { a["device_id"] = "device=all" }, false, false},
		{"missing_qualification", func(_ *protocol.Lease, a map[string]any) {
			a["qualification_sha256"] = "sha256:" + strings.Repeat("0", 64)
		}, false, false},
		{"missing_executable", func(_ *protocol.Lease, a map[string]any) { a["executable_sha256"] = "" }, false, false},
		{"changed_workload", func(_ *protocol.Lease, a map[string]any) { a["workload_sha256"] = "sha256:" + strings.Repeat("0", 64) }, false, false},
		{"changed_buffer", func(_ *protocol.Lease, a map[string]any) { a["max_buffer_bytes"] = 12289 }, false, false},
		{"changed_dispatches", func(_ *protocol.Lease, a map[string]any) { a["max_dispatches"] = 3 }, false, false},
		{"unknown_version", func(_ *protocol.Lease, a map[string]any) { a["version"] = "v2" }, false, false},
		{"missing_capability", func(l *protocol.Lease, _ map[string]any) {
			l.CapabilitySnapshot.CapabilityTags = []string{protocol.CapabilityTagLeaseAttemptBindingV1}
		}, false, false},
		{"wrong_executor", func(l *protocol.Lease, _ map[string]any) { l.Executor.Version = "v2.0.0" }, false, false},
		{"foreign_task", func(l *protocol.Lease, _ map[string]any) { l.TaskID = "other" }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lease := sharedGPUWireLease(t, task)
			a := sharedGPUAssignmentFixture(task, lease)
			tc.mutate(&lease, a)
			var assigned any = a
			if tc.absent {
				assigned = nil
			}
			var got protocol.Lease
			err := protocol.DecodeStrict(bytes.NewReader(sharedGPULeaseBytes(t, lease, assigned)), &got)
			if err == nil {
				err = got.Validate()
			}
			if err == nil {
				err = protocol.ValidateGPUAssignmentForTask(task, got)
			}
			if (err == nil) != tc.valid {
				t.Fatalf("lease validity = %v, want %v; %v", err == nil, tc.valid, err)
			}
			if tc.valid && protocol.ValidateGPUAssignmentForTask(base, got) == nil {
				t.Fatal("unsolicited shared assignment admitted for a CPU task")
			}
		})
	}
}

func TestSharedNativeGPUClientHoldsUnnegotiatedSubmission(t *testing.T) {
	base := sharedGPUWireTask(t)
	var task protocol.Task
	if err := protocol.DecodeStrict(bytes.NewReader(sharedGPUTaskBytes(t, base, sharedGPURequestJSON, false)), &task); err != nil {
		t.Fatalf("shared task wire: %v", err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(protocol.TaskResponse{Task: base})
	}))
	defer server.Close()
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.SubmitTask(t.Context(), task); err == nil || got.ID != "" || calls.Load() != 0 {
		t.Fatal("shared native request reached an unnegotiated endpoint")
	}
}

// A legacy CPU response may not silently inject a shared-native assignment
// request. The same endpoint first returns the ordinary task successfully.
func TestSharedNativeGPUClientRejectsUnsolicitedSharedResponse(t *testing.T) {
	task := sharedGPUWireTask(t)
	shared := sharedGPUTaskBytes(t, task, sharedGPURequestJSON, false)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		if calls.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(protocol.TaskResponse{Task: task})
			return
		}
		_, _ = w.Write(append(append([]byte(`{"task":`), shared...), '}'))
	}))
	defer server.Close()
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.SubmitTask(t.Context(), task); err != nil || got.ID != task.ID || calls.Load() != 1 {
		t.Fatalf("ordinary matched response changed: %v", err)
	}
	if got, err := client.SubmitTask(t.Context(), task); err == nil || got.ID != "" || calls.Load() != 2 {
		t.Fatal("unsolicited shared requirement accepted for ordinary submission")
	}
}

func TestSharedNativeGPUAssignmentStrictWire(t *testing.T) {
	task := sharedGPUWireTask(t)
	lease := sharedGPUWireLease(t, task)
	a := sharedGPUAssignmentFixture(task, lease)
	positive := sharedGPULeaseBytes(t, lease, a)
	var matched protocol.Lease
	if err := protocol.DecodeStrict(bytes.NewReader(positive), &matched); err != nil || matched.Validate() != nil {
		t.Fatalf("exact shared assignment wire refused: %v", err)
	}
	fields := sharedGPUObject(t, lease)
	fields["shared_gpu_assignment"] = json.RawMessage("null")
	nullWire := sharedGPUEncoded(t, fields)
	fields["shared_gpu_assignment"] = json.RawMessage("{}")
	emptyWire := sharedGPUEncoded(t, fields)
	fields["shared_gpu_assignment"] = sharedGPUEncoded(t, a)
	fields["gpu_assignment"] = sharedGPUEncoded(t, gpuContractLease(t, gpuContractTask(t)).GPUAssignment)
	mixedWire := sharedGPUEncoded(t, fields)
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"null", nullWire}, {"empty", emptyWire}, {"mixed", mixedWire},
		{"outer_alias", bytes.Replace(positive, []byte(`"shared_gpu_assignment":`), []byte(`"Shared_GPU_Assignment":`), 1)},
		{"outer_duplicate", bytes.Replace(positive, []byte(`"shared_gpu_assignment":{`), []byte(`"shared_gpu_assignment":{},"shared_gpu_assignment":{`), 1)},
		{"inner_alias", bytes.Replace(positive, []byte(`"device_id":`), []byte(`"DEVICE_ID":`), 1)},
		{"inner_duplicate_decoded", bytes.Replace(positive, []byte(`"device_id":`), []byte(`"device_\u0069d":"foreign","device_id":`), 1)},
		{"unknown_selector", bytes.Replace(positive, []byte(`"shared_gpu_assignment":{`), []byte(`"shared_gpu_assignment":{"selector":"all",`), 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if bytes.Equal(tc.body, positive) {
				t.Fatal("fixture mutation did not apply")
			}
			var got protocol.Lease
			err := protocol.DecodeStrict(bytes.NewReader(tc.body), &got)
			if err == nil {
				err = got.Validate()
			}
			if err == nil {
				t.Fatal("ambiguous or mixed shared assignment accepted")
			}
		})
	}
}

// A structurally valid signature envelope is not enough: shared native
// assignment must bind the canonical actual provider workload bytes.
func TestSharedNativeGPUWrongWorkloadHash(t *testing.T) {
	task := sharedGPUWireTask(t)
	task.InputHash = "sha256:" + strings.Repeat("f", 64)
	var got protocol.Task
	err := protocol.DecodeStrict(bytes.NewReader(sharedGPUTaskBytes(t, task, sharedGPURequestJSON, false)), &got)
	if err == nil {
		err = got.Validate()
	}
	if err == nil {
		t.Fatal("changed workload hash accepted for shared native operation")
	}
}
