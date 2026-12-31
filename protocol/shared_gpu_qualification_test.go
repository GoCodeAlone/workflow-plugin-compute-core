package protocol_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func TestSharedNativeGPUQualifiedCapacity(t *testing.T) {
	executor := sharedGPUExecutorFixture()
	req := protocol.PlacementRequirements{
		ExecutorProvider: executor.Provider, ExecutionSecurityTier: executor.ExecutionSecurityTier, ProofTier: executor.ProofTier,
		SharedGPU: protocol.SharedGPURequest{Count: 1, MaxBufferBytes: 12288, MaxDispatches: 2},
	}
	capacity := protocol.SharedGPUCapacity{
		MachineID: "machine-1", DeviceID: "device-1", DeviceEpoch: "epoch-1", Executor: executor,
		QualificationSHA256: "sha256:" + strings.Repeat("a", 64), ExecutableSHA256: "sha256:" + strings.Repeat("b", 64),
		AvailableBufferBytes: 12288, MaxDispatches: 2,
	}
	caps := protocol.PlacementRequirementCapabilities{
		CapabilityTags:    []string{protocol.CapabilityTagLeaseAttemptBindingV1, protocol.CapabilityTagGPUSharedAssignmentV1},
		ExecutorProviders: []string{executor.Provider}, ExecutionTiers: []protocol.ExecutionSecurityTier{executor.ExecutionSecurityTier},
		ProofTiers: []protocol.ProofTier{executor.ProofTier}, Executors: []protocol.ExecutorRef{executor},
		QualifiedSharedGPU: capacity,
	}
	for _, tc := range []struct {
		name   string
		mutate func(*protocol.PlacementRequirementCapabilities)
		valid  bool
	}{
		{"independently_qualified", func(*protocol.PlacementRequirementCapabilities) {}, true},
		{"tag_only", func(c *protocol.PlacementRequirementCapabilities) {
			c.QualifiedSharedGPU = protocol.SharedGPUCapacity{}
		}, false},
		{"dedicated_only", func(c *protocol.PlacementRequirementCapabilities) {
			c.QualifiedSharedGPU = protocol.SharedGPUCapacity{}
			c.QualifiedGPUDedicatedBytes = 1 << 30
		}, false},
		{"insufficient_buffers", func(c *protocol.PlacementRequirementCapabilities) { c.QualifiedSharedGPU.AvailableBufferBytes-- }, false},
		{"insufficient_dispatches", func(c *protocol.PlacementRequirementCapabilities) { c.QualifiedSharedGPU.MaxDispatches-- }, false},
		{"unknown_machine", func(c *protocol.PlacementRequirementCapabilities) { c.QualifiedSharedGPU.MachineID = "" }, false},
		{"unknown_epoch", func(c *protocol.PlacementRequirementCapabilities) { c.QualifiedSharedGPU.DeviceEpoch = "" }, false},
		{"missing_qualification", func(c *protocol.PlacementRequirementCapabilities) { c.QualifiedSharedGPU.QualificationSHA256 = "" }, false},
		{"missing_executable", func(c *protocol.PlacementRequirementCapabilities) { c.QualifiedSharedGPU.ExecutableSHA256 = "" }, false},
		{"wrong_exact_executor", func(c *protocol.PlacementRequirementCapabilities) { c.QualifiedSharedGPU.Executor.Version = "v2.0.0" }, false},
		{"no_registered_executor", func(c *protocol.PlacementRequirementCapabilities) { c.Executors = nil }, false},
		{"missing_shared_tag", func(c *protocol.PlacementRequirementCapabilities) {
			c.CapabilityTags = []string{protocol.CapabilityTagLeaseAttemptBindingV1}
		}, false},
		{"missing_attempt_tag", func(c *protocol.PlacementRequirementCapabilities) {
			c.CapabilityTags = []string{protocol.CapabilityTagGPUSharedAssignmentV1}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := caps
			tc.mutate(&candidate)
			err := protocol.ValidatePlacementRequirementsAgainstCapabilities(req, candidate)
			if (err == nil) != tc.valid {
				t.Fatalf("qualified capacity validity = %v, want %v; %v", err == nil, tc.valid, err)
			}
		})
	}
	wire := sharedGPUEncoded(t, caps)
	if bytes.Contains(wire, []byte(capacity.QualificationSHA256)) || bytes.Contains(wire, []byte(capacity.DeviceEpoch)) {
		t.Fatal("independent qualified capacity serialized as advertisement")
	}
	bad := req.SharedGPU
	bad.MaxBufferBytes, bad.MaxDispatches = 1<<62, 4
	if bad.Validate() == nil {
		t.Fatal("aggregate buffer-dispatch accounting overflow accepted")
	}
}

func TestSharedNativeGPUCanonicalAssignmentComparison(t *testing.T) {
	task := sharedGPUWireTask(t)
	var scoped protocol.Task
	if err := protocol.DecodeStrict(bytes.NewReader(sharedGPUTaskBytes(t, task, sharedGPURequestJSON, false)), &scoped); err != nil {
		t.Fatal(err)
	}
	lease := sharedGPUWireLease(t, scoped)
	var current protocol.Lease
	if err := protocol.DecodeStrict(bytes.NewReader(sharedGPULeaseBytes(t, lease, sharedGPUAssignmentFixture(scoped, lease))), &current); err != nil {
		t.Fatal(err)
	}
	expected := current.SharedGPUAssignment
	if err := protocol.ValidateSharedGPUAssignmentBinding(expected, expected); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*protocol.SharedGPUAssignment)
	}{
		{"device", func(a *protocol.SharedGPUAssignment) { a.DeviceID = "device-2" }},
		{"epoch", func(a *protocol.SharedGPUAssignment) { a.DeviceEpoch = "epoch-2" }},
		{"qualification", func(a *protocol.SharedGPUAssignment) { a.QualificationSHA256 = "sha256:" + strings.Repeat("f", 64) }},
		{"executable", func(a *protocol.SharedGPUAssignment) { a.ExecutableSHA256 = "sha256:" + strings.Repeat("f", 64) }},
		{"workload", func(a *protocol.SharedGPUAssignment) { a.WorkloadSHA256 = "sha256:" + strings.Repeat("f", 64) }},
		{"attempt", func(a *protocol.SharedGPUAssignment) { a.LeaseAttemptID = strings.Repeat("f", 64) }},
		{"buffer", func(a *protocol.SharedGPUAssignment) { a.MaxBufferBytes++ }},
		{"dispatches", func(a *protocol.SharedGPUAssignment) { a.MaxDispatches++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := expected
			tc.mutate(&got)
			if got.Validate() != nil {
				t.Fatal("comparison negative must remain structurally valid")
			}
			if protocol.ValidateSharedGPUAssignmentBinding(expected, got) == nil {
				t.Fatal("changed independently qualified canonical assignment accepted")
			}
		})
	}
	if protocol.ValidateSharedGPUAssignmentBinding(protocol.SharedGPUAssignment{}, protocol.SharedGPUAssignment{}) == nil {
		t.Fatal("empty assignment established canonical authority")
	}
}
