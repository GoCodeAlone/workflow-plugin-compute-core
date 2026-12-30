package protocol_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func gpuContractExecutor() protocol.ExecutorRef {
	return protocol.ExecutorRef{
		Provider: "sandboxed-command", Version: "v1.0.0",
		ExecutionSecurityTier: protocol.ExecutionSandboxedContainer, ProofTier: protocol.ProofArtifactHash,
		ImageDigest: "sha256:" + strings.Repeat("c", 64), RootFSDigest: "sha256:" + strings.Repeat("d", 64),
	}
}

func gpuContractTask(t *testing.T) protocol.Task {
	t.Helper()
	task := validTask(t)
	task.Workload = protocol.WorkloadSpec{Kind: protocol.WorkloadCommand, Command: &protocol.CommandWorkload{Args: []string{"fixture"}}}
	task.InputHash = protocol.CanonicalHash(task.Workload)
	executor := gpuContractExecutor()
	task.Requirements.ExecutorProvider = executor.Provider
	task.Requirements.ExecutionSecurityTier = executor.ExecutionSecurityTier
	task.Requirements.ProofTier = executor.ProofTier
	task.Requirements.GPU = protocol.GPURequest{Count: 1, Exclusive: true, MinDedicatedBytes: 4096}
	return task
}

func gpuContractLease(t *testing.T, task protocol.Task) protocol.Lease {
	t.Helper()
	lease := validLease(t)
	lease.TaskID = task.ID
	lease.PoolID = task.PoolID
	lease.Executor = gpuContractExecutor()
	lease.LeaseAttemptID = strings.Repeat("a", 64)
	lease.CapabilitySnapshot.MachineID = "machine-1"
	lease.CapabilitySnapshot.OS = "linux"
	lease.CapabilitySnapshot.Arch = "amd64"
	lease.CapabilitySnapshot.CapabilityTags = []string{protocol.CapabilityTagLeaseAttemptBindingV1, protocol.CapabilityTagGPUExclusiveAssignmentV1}
	lease.GPUAssignment = protocol.GPUAssignment{
		OrgID: task.OrgID, PoolID: task.PoolID, WorkerID: lease.WorkerID, MachineID: lease.CapabilitySnapshot.MachineID,
		DeviceID: "device-1", DeviceEpoch: "epoch-1", Executor: lease.Executor,
		QualificationSHA256: "sha256:" + strings.Repeat("b", 64),
		LeaseAttemptID:      lease.LeaseAttemptID, DedicatedBytes: 4096,
	}
	return lease
}

func TestGPUPlacementContractLegacyAndStrictWire(t *testing.T) {
	legacy := protocol.PlacementRequirements{ExecutorProvider: "sandboxed-command"}
	raw, err := json.Marshal(legacy)
	if err != nil || string(raw) != `{"executor_provider":"sandboxed-command"}` {
		t.Fatalf("legacy placement wire changed: %v", err)
	}
	for _, tc := range []struct {
		name, raw string
		valid     bool
	}{
		{"omitted", `{}`, true},
		{"qualified_shape", `{"executor_provider":"sandboxed-command","execution_security_tier":"sandboxed-container","gpu":{"count":1,"exclusive":true,"min_dedicated_bytes":4096}}`, true},
		{"null", `{"gpu":null}`, false},
		{"empty", `{"gpu":{}}`, false},
		{"outer_case", `{"GPU":{"count":1,"exclusive":true}}`, false},
		{"outer_duplicate", `{"gpu":{"count":1,"exclusive":true},"gpu":{"count":1,"exclusive":true}}`, false},
		{"outer_case_duplicate", `{"gpu":{"count":1,"exclusive":true},"GPU":{"count":1,"exclusive":true}}`, false},
		{"inner_alias", `{"gpu":{"Count":1,"exclusive":true}}`, false},
		{"inner_duplicate", `{"gpu":{"count":1,"exclusive":false,"\u0065xclusive":true}}`, false},
		{"multi", `{"gpu":{"count":2,"exclusive":true}}`, false},
		{"shared", `{"gpu":{"count":1,"exclusive":false}}`, false},
		{"selector", `{"gpu":{"count":1,"exclusive":true,"device_id":"device-1"}}`, false},
		{"explicit_zero_min", `{"gpu":{"count":1,"exclusive":true,"min_dedicated_bytes":0}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got protocol.PlacementRequirements
			err := protocol.DecodeStrict(strings.NewReader(tc.raw), &got)
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected placement decode: %v", err)
			}
			if tc.name == "qualified_shape" && got.GPU != (protocol.GPURequest{Count: 1, Exclusive: true, MinDedicatedBytes: 4096}) {
				t.Fatal("the canonical placement request changed")
			}
			if tc.name == "omitted" && got.GPU != (protocol.GPURequest{}) {
				t.Fatal("omission created GPU demand")
			}
		})
	}
	task := gpuContractTask(t)
	if err := task.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*protocol.PlacementRequirements)
	}{
		{"provider_missing", func(r *protocol.PlacementRequirements) { r.ExecutorProvider = "" }},
		{"tier_missing", func(r *protocol.PlacementRequirements) { r.ExecutionSecurityTier = "" }},
		{"native", func(r *protocol.PlacementRequirements) { r.ExecutionSecurityTier = protocol.ExecutionTrustedNative }},
		{"confidential", func(r *protocol.PlacementRequirements) { r.ExecutionSecurityTier = protocol.ExecutionConfidentialGPU }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refused := task
			tc.mutate(&refused.Requirements)
			if !errors.Is(refused.Validate(), protocol.ErrUnsupportedGPURequest) {
				t.Fatal("GPU request admitted without explicit sandboxed executor")
			}
		})
	}
	cpu := task
	cpu.Requirements.GPU = protocol.GPURequest{}
	if err := cpu.Validate(); err != nil || protocol.CanonicalHash(cpu) == protocol.CanonicalHash(task) {
		t.Fatal("GPU request absent from canonical task custody")
	}
	raw, err = json.Marshal(cpu)
	if err != nil || bytes.Contains(raw, []byte(`"gpu":`)) {
		t.Fatal("CPU-only task emitted a GPU request")
	}
	unsupported := validTask(t)
	unsupported.Requirements = task.Requirements
	if !errors.Is(unsupported.Validate(), protocol.ErrUnsupportedGPURequest) {
		t.Fatal("unqualified workload kind accepted GPU request")
	}
	product := protocol.NetworkProduct{SecurityFloor: task.Requirements}
	if !errors.Is(product.Validate(), protocol.ErrUnsupportedGPURequest) {
		t.Fatal("unqualified product floor can silently inject GPU demand")
	}
}

func TestGPUPlacementRequiresQualifiedDedicatedCapacity(t *testing.T) {
	executor := gpuContractExecutor()
	req := protocol.PlacementRequirements{
		ExecutorProvider: executor.Provider, ExecutionSecurityTier: executor.ExecutionSecurityTier, ProofTier: executor.ProofTier,
		GPU: protocol.GPURequest{Count: 1, Exclusive: true, MinDedicatedBytes: 4096},
	}
	tags := []string{protocol.CapabilityTagLeaseAttemptBindingV1, protocol.CapabilityTagGPUExclusiveAssignmentV1}
	for _, tc := range []struct {
		name     string
		capacity int64
		tags     []string
		valid    bool
	}{
		{"qualified", 4096, tags, true},
		{"unknown", 0, tags, false},
		{"insufficient", 4095, tags, false},
		{"missing_tags", 4096, nil, false},
		{"gpu_only", 4096, tags[1:], false},
		{"attempt_only", 4096, tags[:1], false},
		{"claimed_label", 0, append([]string{"gpu"}, tags...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caps := protocol.PlacementRequirementCapabilities{
				CapabilityTags: tc.tags, QualifiedGPUDedicatedBytes: tc.capacity, QualifiedGPUExecutor: executor,
				ExecutorProviders: []string{executor.Provider}, ExecutionTiers: []protocol.ExecutionSecurityTier{executor.ExecutionSecurityTier},
				ProofTiers: []protocol.ProofTier{executor.ProofTier}, Executors: []protocol.ExecutorRef{executor},
			}
			err := protocol.ValidatePlacementRequirementsAgainstCapabilities(req, caps)
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected capacity match: %v", err)
			}
		})
	}
	caps := protocol.PlacementRequirementCapabilities{
		CapabilityTags: tags, QualifiedGPUDedicatedBytes: 4096, QualifiedGPUExecutor: executor,
		ExecutorProviders: []string{executor.Provider, "other"},
		ExecutionTiers:    []protocol.ExecutionSecurityTier{executor.ExecutionSecurityTier},
		ProofTiers:        []protocol.ProofTier{executor.ProofTier},
		Executors:         []protocol.ExecutorRef{executor},
	}
	for _, tc := range []struct {
		name   string
		mutate func(*protocol.PlacementRequirements, *protocol.PlacementRequirementCapabilities)
	}{
		{"provider_missing", func(r *protocol.PlacementRequirements, _ *protocol.PlacementRequirementCapabilities) {
			r.ExecutorProvider = ""
		}},
		{"tier_missing", func(r *protocol.PlacementRequirements, _ *protocol.PlacementRequirementCapabilities) {
			r.ExecutionSecurityTier = ""
		}},
		{"native", func(r *protocol.PlacementRequirements, _ *protocol.PlacementRequirementCapabilities) {
			r.ExecutionSecurityTier = protocol.ExecutionTrustedNative
		}},
		{"confidential", func(r *protocol.PlacementRequirements, _ *protocol.PlacementRequirementCapabilities) {
			r.ExecutionSecurityTier = protocol.ExecutionConfidentialGPU
		}},
		{"wrong_qualified_provider", func(_ *protocol.PlacementRequirements, c *protocol.PlacementRequirementCapabilities) {
			c.QualifiedGPUExecutor.Provider = "other"
		}},
		{"wrong_exact_executor_version", func(_ *protocol.PlacementRequirements, c *protocol.PlacementRequirementCapabilities) {
			c.QualifiedGPUExecutor.Version = "v2.0.0"
		}},
		{"other_requested_provider", func(r *protocol.PlacementRequirements, _ *protocol.PlacementRequirementCapabilities) {
			r.ExecutorProvider = "other"
		}},
		{"missing_qualified_executor", func(_ *protocol.PlacementRequirements, c *protocol.PlacementRequirementCapabilities) {
			c.QualifiedGPUExecutor = protocol.ExecutorRef{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, candidate := req, caps
			tc.mutate(&request, &candidate)
			if protocol.ValidatePlacementRequirementsAgainstCapabilities(request, candidate) == nil {
				t.Fatal("GPU capacity bypassed exact sandboxed executor placement")
			}
		})
	}
}

func TestGPUAssignmentCurrentAttemptAndScope(t *testing.T) {
	task := gpuContractTask(t)
	lease := gpuContractLease(t, task)
	if err := lease.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := protocol.ValidateGPUAssignmentForTask(task, lease); err != nil {
		t.Fatal(err)
	}
	foreign := lease
	foreign.GPUAssignment.WorkerID = "other"
	if !errors.Is(foreign.Validate(), protocol.ErrGPUAssignmentMismatch) {
		t.Fatal("Lease.Validate accepted a foreign GPU assignment")
	}
	stale := lease
	stale.LeaseAttemptID = strings.Repeat("c", 64)
	if !errors.Is(stale.Validate(), protocol.ErrGPUAssignmentMismatch) {
		t.Fatal("Lease.Validate accepted an assignment for an old lease generation")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*protocol.Lease)
	}{
		{"absent", func(l *protocol.Lease) { l.GPUAssignment = protocol.GPUAssignment{} }},
		{"wrong_org", func(l *protocol.Lease) { l.GPUAssignment.OrgID = "other" }},
		{"wrong_pool", func(l *protocol.Lease) { l.GPUAssignment.PoolID = "other" }},
		{"wrong_worker", func(l *protocol.Lease) { l.GPUAssignment.WorkerID = "other" }},
		{"wrong_machine", func(l *protocol.Lease) { l.GPUAssignment.MachineID = "other" }},
		{"old_attempt", func(l *protocol.Lease) { l.LeaseAttemptID = strings.Repeat("c", 64) }},
		{"missing_attempt", func(l *protocol.Lease) { l.LeaseAttemptID = "" }},
		{"missing_gpu_capability", func(l *protocol.Lease) {
			l.CapabilitySnapshot.CapabilityTags = []string{protocol.CapabilityTagLeaseAttemptBindingV1}
		}},
		{"missing_attempt_capability", func(l *protocol.Lease) {
			l.CapabilitySnapshot.CapabilityTags = []string{protocol.CapabilityTagGPUExclusiveAssignmentV1}
		}},
		{"missing_device_epoch", func(l *protocol.Lease) { l.GPUAssignment.DeviceEpoch = "" }},
		{"unknown_capacity", func(l *protocol.Lease) { l.GPUAssignment.DedicatedBytes = 0 }},
		{"below_minimum", func(l *protocol.Lease) { l.GPUAssignment.DedicatedBytes-- }},
		{"zero_qualification_digest", func(l *protocol.Lease) { l.GPUAssignment.QualificationSHA256 = "sha256:" + strings.Repeat("0", 64) }},
		{"selector", func(l *protocol.Lease) { l.GPUAssignment.DeviceID = "nvidia.com/gpu=all" }},
		{"foreign_task", func(l *protocol.Lease) { l.TaskID = "other" }},
		{"missing_selected_provider", func(l *protocol.Lease) { l.Executor.Provider = "" }},
		{"missing_selected_tier", func(l *protocol.Lease) { l.Executor.ExecutionSecurityTier = "" }},
		{"selected_version", func(l *protocol.Lease) { l.Executor.Version = "v2.0.0" }},
		{"selected_image", func(l *protocol.Lease) { l.Executor.ImageDigest = "sha256:" + strings.Repeat("e", 64) }},
		{"missing_assignment_executor", func(l *protocol.Lease) { l.GPUAssignment.Executor = protocol.ExecutorRef{} }},
		{"matched_wrong_provider", func(l *protocol.Lease) {
			l.Executor.Provider = "other"
			l.GPUAssignment.Executor = l.Executor
		}},
		{"matched_native", func(l *protocol.Lease) {
			l.Executor.ExecutionSecurityTier = protocol.ExecutionTrustedNative
			l.GPUAssignment.Executor = l.Executor
		}},
		{"matched_confidential", func(l *protocol.Lease) {
			l.Executor.ExecutionSecurityTier = protocol.ExecutionConfidentialGPU
			l.GPUAssignment.Executor = l.Executor
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := lease
			tc.mutate(&got)
			if protocol.ValidateGPUAssignmentForTask(task, got) == nil {
				t.Fatal("invalid GPU assignment admitted")
			}
		})
	}
	cpu := task
	cpu.Requirements.GPU = protocol.GPURequest{}
	if protocol.ValidateGPUAssignmentForTask(cpu, lease) == nil {
		t.Fatal("unsolicited GPU assignment accepted for CPU task")
	}
	if err := protocol.ValidateGPUAssignmentBinding(lease.GPUAssignment, lease.GPUAssignment); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*protocol.GPUAssignment){
		func(a *protocol.GPUAssignment) { a.DeviceID = "device-2" },
		func(a *protocol.GPUAssignment) { a.DeviceEpoch = "epoch-2" },
		func(a *protocol.GPUAssignment) { a.Executor.Version = "v2.0.0" },
		func(a *protocol.GPUAssignment) { a.DedicatedBytes++ },
		func(a *protocol.GPUAssignment) { a.QualificationSHA256 = "sha256:" + strings.Repeat("c", 64) },
		func(a *protocol.GPUAssignment) { a.LeaseAttemptID = strings.Repeat("c", 64) },
	} {
		submitted := lease.GPUAssignment
		mutate(&submitted)
		if !errors.Is(protocol.ValidateGPUAssignmentBinding(lease.GPUAssignment, submitted), protocol.ErrGPUAssignmentMismatch) {
			t.Fatal("changed qualified assignment accepted")
		}
	}
	if protocol.ValidateGPUAssignmentBinding(protocol.GPUAssignment{}, protocol.GPUAssignment{}) == nil {
		t.Fatal("missing assignment established authority")
	}
}

func TestGPUAssignmentStrictLeaseWire(t *testing.T) {
	task := gpuContractTask(t)
	lease := gpuContractLease(t, task)
	raw, err := json.Marshal(lease)
	if err != nil {
		t.Fatal(err)
	}
	var got protocol.Lease
	if err := protocol.DecodeStrict(bytes.NewReader(raw), &got); err != nil || got.GPUAssignment != lease.GPUAssignment || got.Validate() != nil {
		t.Fatalf("qualified lease roundtrip failed: %v", err)
	}
	for _, body := range []string{
		`{"gpu_assignment":null}`,
		`{"gpu_assignment":{}}`,
		strings.Replace(string(raw), `"gpu_assignment":`, `"GPU_ASSIGNMENT":`, 1),
		strings.Replace(string(raw), `"gpu_assignment":{`, `"gpu_assignment":{"device_id":"foreign",`, 1),
		strings.Replace(string(raw), `"gpu_assignment":{`, `"gpu_assignment":{"selector":"synthetic",`, 1),
		strings.Replace(string(raw), `"gpu_assignment":{`, `"gpu_assignment":{"DEVICE_ID":"foreign",`, 1),
		strings.Replace(string(raw), `"executor":{"provider":`, `"executor":{"unknown":"synthetic","provider":`, 1),
	} {
		var refused protocol.Lease
		if protocol.DecodeStrict(strings.NewReader(body), &refused) == nil {
			t.Fatal("ambiguous or unqualified assignment wire accepted")
		}
	}
	legacy := validLease(t)
	raw, err = json.Marshal(legacy)
	if err != nil || bytes.Contains(raw, []byte(`"gpu_assignment"`)) || protocol.ValidateGPUAssignmentForTask(validTask(t), legacy) != nil {
		t.Fatal("legacy lease changed or unexpectedly reserved GPU")
	}
}

func TestGPUClientSubmissionHeldBeforeNegotiation(t *testing.T) {
	task := gpuContractTask(t)
	cpu := task
	cpu.Requirements.GPU = protocol.GPURequest{}
	// Model an older permissive endpoint that would discard an unknown GPU
	// field while accepting an ordinary task. No GPU POST is allowed to reach it.
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(protocol.TaskResponse{Task: cpu})
	}))
	defer server.Close()
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.SubmitTask(t.Context(), task); !errors.Is(err, protocol.ErrUnsupportedGPURequest) || got.ID != "" || calls.Load() != 0 {
		t.Fatal("GPU request reached an unnegotiated endpoint")
	}
	if got, err := client.SubmitTask(t.Context(), cpu); err != nil || got.ID != cpu.ID || calls.Load() != 1 {
		t.Fatalf("legacy CPU submission changed: %v", err)
	}
	invalid := task
	invalid.Requirements.ExecutorProvider = ""
	if got, err := client.SubmitTask(t.Context(), invalid); err == nil || got.ID != "" || calls.Load() != 1 {
		t.Fatal("invalid GPU request reached endpoint")
	}
}

func TestGPUClientRejectsUnsolicitedGPUReceiptForCPU(t *testing.T) {
	task := gpuContractTask(t)
	cpu := task
	cpu.Requirements.GPU = protocol.GPURequest{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(protocol.TaskResponse{Task: task})
	}))
	defer server.Close()
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.SubmitTask(t.Context(), cpu); err == nil || got.ID != "" {
		t.Fatal("unsolicited GPU receipt accepted")
	}
}
