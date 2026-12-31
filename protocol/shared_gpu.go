package protocol

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strings"
)

const CapabilityTagGPUSharedAssignmentV1 = "gpu-shared-assignment-v1"

// SharedGPURequest is the bounded, single-device shared-native profile.
// Buffer bytes are a host-backed allocation upper bound, not dedicated VRAM.
// Dispatches bound future admissions, not the duration of an in-flight kernel.
type SharedGPURequest struct {
	Count          int64 `json:"count"`
	MaxBufferBytes int64 `json:"max_buffer_bytes"`
	MaxDispatches  int64 `json:"max_dispatches"`
}

func (r SharedGPURequest) Validate() error {
	if r.Count <= 0 || r.MaxBufferBytes <= 0 || r.MaxDispatches <= 0 ||
		r.MaxBufferBytes > math.MaxInt64/r.MaxDispatches {
		return ErrInvalidGPURequest
	}
	if r.Count != 1 {
		return ErrUnsupportedGPURequest
	}
	return nil
}

func (r *SharedGPURequest) UnmarshalJSON(raw []byte) error {
	if len(raw) > 64<<10 {
		return ErrInvalidGPURequest
	}
	var fields map[string]json.RawMessage
	if DecodeStrict(bytes.NewReader(raw), &fields) != nil || len(fields) != 3 {
		return ErrInvalidGPURequest
	}
	for key := range fields {
		switch key {
		case "count", "max_buffer_bytes", "max_dispatches":
		default:
			return ErrInvalidGPURequest
		}
	}
	type wire SharedGPURequest
	var parsed wire
	if DecodeStrict(bytes.NewReader(raw), &parsed) != nil || SharedGPURequest(parsed).Validate() != nil {
		return ErrInvalidGPURequest
	}
	*r = SharedGPURequest(parsed)
	return nil
}

func validateSharedGPUPlacement(req PlacementRequirements) error {
	if req.SharedGPU == (SharedGPURequest{}) {
		return nil
	}
	if req.GPU != (GPURequest{}) {
		return ErrUnsupportedGPURequest
	}
	if err := req.SharedGPU.Validate(); err != nil {
		return err
	}
	if !validGPUAssignmentID(req.ExecutorProvider) ||
		req.ExecutionSecurityTier != ExecutionTrustedNative || req.ProofTier != ProofArtifactHash {
		return ErrUnsupportedGPURequest
	}
	return nil
}

func sharedGPUOffline(p NetworkPolicy) bool {
	return p.Mode == NetworkModeOffline && !p.AllowIngress &&
		len(p.AllowedDestinations) == 0 && len(p.IngressHostnames) == 0
}

func sharedGPUIsolatedResidue(p ResiduePolicy) bool {
	if (p.Mode != "" && p.Mode != ResidueModeIsolated) || p.SessionKey != "" ||
		p.MaxAgeSeconds != 0 || p.MaxReuseCount != 0 || p.ExplicitWorkerBound {
		return false
	}
	for _, mode := range p.AllowedModes {
		if mode != ResidueModeIsolated {
			return false
		}
	}
	return true
}

// validateSharedGPUTask bounds the first private, inline typed operation.
// It does not authorize an owner, promote a component, or reserve a device.
func validateSharedGPUTask(t Task) error {
	if t.Requirements.SharedGPU == (SharedGPURequest{}) {
		return nil
	}
	if err := validateSharedGPUPlacement(t.Requirements); err != nil {
		return err
	}
	p := t.Workload.Provider
	r := t.Requirements.SharedGPU
	if t.Workload.Kind != WorkloadProvider || p == nil || p.Validate() != nil ||
		p.ImageRef != "" || p.ComponentRef == "" || !validGPUQualifiedDigest(p.ComponentDigest) ||
		p.ABI == "" || !validGPUQualifiedDigest(p.ProviderConfig.ConfigDigest) ||
		len(p.ArtifactRefs) != 0 || len(p.ContentInputs) != 0 || len(p.StreamInputs) != 0 ||
		t.InputHash != CanonicalHash(t.Workload) || t.ProductID != "" ||
		t.AccessPolicy.ProviderUsageVisibility != AccessVisibilityPrivate ||
		t.AccessPolicy.WorkloadVisibility != AccessVisibilityPrivate ||
		t.AccessPolicy.ArtifactVisibility != AccessVisibilityPrivate ||
		!sharedGPUOffline(t.NetworkPolicy) || t.P2PSessionPolicy != nil ||
		!sharedGPUIsolatedResidue(t.ResiduePolicy) ||
		t.ResourceLimits.CPUPercent <= 0 || t.ResourceLimits.MemoryBytes < r.MaxBufferBytes ||
		t.ResourceLimits.WorkspaceBytes <= 0 || t.ResourceLimits.RuntimeSeconds <= 0 ||
		t.ResourceLimits.OutputBytes <= 0 || t.ResourceLimits.NetworkEgressBytes != 0 ||
		t.TimeoutSeconds <= 0 {
		return ErrUnsupportedGPURequest
	}
	return nil
}

func validSharedGPUExecutorRef(e ExecutorRef) bool {
	return validGPUAssignmentID(e.Provider) && e.Version != "" && len(e.Version) <= 128 &&
		!strings.ContainsAny(e.Version, " \t\r\n\x00") &&
		e.ExecutionSecurityTier == ExecutionTrustedNative && e.ProofTier == ProofArtifactHash &&
		e.ImageDigest == "" && e.RootFSDigest == "" && e.ValidateForProof() == nil
}

// SharedGPUCapacity is independently qualified, caller-observed available
// shared headroom and dispatch budget for one current device generation.
// It is never serialized as advertised capacity and is not a reservation.
type SharedGPUCapacity struct {
	MachineID            string
	DeviceID             string
	DeviceEpoch          string
	Executor             ExecutorRef
	QualificationSHA256  string
	ExecutableSHA256     string
	AvailableBufferBytes int64
	MaxDispatches        int64
}

func (c SharedGPUCapacity) valid() bool {
	return validGPUAssignmentID(c.MachineID) && validGPUAssignmentID(c.DeviceID) &&
		validGPUAssignmentID(c.DeviceEpoch) && validSharedGPUExecutorRef(c.Executor) &&
		validGPUQualifiedDigest(c.QualificationSHA256) && validGPUQualifiedDigest(c.ExecutableSHA256) &&
		c.AvailableBufferBytes > 0 && c.MaxDispatches > 0
}

func validateSharedGPUPlacementAgainstCapabilities(req PlacementRequirements, caps PlacementRequirementCapabilities) error {
	if req.SharedGPU == (SharedGPURequest{}) {
		return nil
	}
	if err := validateSharedGPUPlacement(req); err != nil {
		return err
	}
	c := caps.QualifiedSharedGPU
	if !c.valid() || !ExecutorMatchesPlacementRequirements(c.Executor, req) ||
		!slices.Contains(caps.Executors, c.Executor) ||
		!containsCapabilityTag(caps.CapabilityTags, CapabilityTagLeaseAttemptBindingV1) ||
		!containsCapabilityTag(caps.CapabilityTags, CapabilityTagGPUSharedAssignmentV1) ||
		req.SharedGPU.MaxBufferBytes > c.AvailableBufferBytes || req.SharedGPU.MaxDispatches > c.MaxDispatches {
		return ErrUnsupportedGPURequest
	}
	return nil
}

// SharedGPUAssignment binds the canonical current attempt to an exact
// private-native device generation, workload and verified executable. The
// structure cannot grant physical access, prove hardware use, or replace
// the canonical reservation and independently checked local supervisor fence.
type SharedGPUAssignment struct {
	Version             string      `json:"version"`
	OrgID               string      `json:"org_id"`
	PoolID              string      `json:"pool_id"`
	WorkerID            string      `json:"worker_id"`
	MachineID           string      `json:"machine_id"`
	DeviceID            string      `json:"device_id"`
	DeviceEpoch         string      `json:"device_epoch"`
	Executor            ExecutorRef `json:"executor"`
	QualificationSHA256 string      `json:"qualification_sha256"`
	ExecutableSHA256    string      `json:"executable_sha256"`
	WorkloadSHA256      string      `json:"workload_sha256"`
	LeaseAttemptID      string      `json:"lease_attempt_id"`
	MaxBufferBytes      int64       `json:"max_buffer_bytes"`
	MaxDispatches       int64       `json:"max_dispatches"`
}

func (a SharedGPUAssignment) Validate() error {
	if a.Version != "v1" {
		return ErrInvalidGPUAssignment
	}
	for _, id := range []string{a.OrgID, a.PoolID, a.WorkerID, a.MachineID, a.DeviceID, a.DeviceEpoch} {
		if !validGPUAssignmentID(id) {
			return ErrInvalidGPUAssignment
		}
	}
	if !validSharedGPUExecutorRef(a.Executor) || !validGPUQualifiedDigest(a.QualificationSHA256) ||
		!validGPUQualifiedDigest(a.ExecutableSHA256) || !validGPUQualifiedDigest(a.WorkloadSHA256) ||
		ValidateLeaseAttemptID(a.LeaseAttemptID) != nil ||
		(SharedGPURequest{Count: 1, MaxBufferBytes: a.MaxBufferBytes, MaxDispatches: a.MaxDispatches}).Validate() != nil {
		return ErrInvalidGPUAssignment
	}
	return nil
}

func (a *SharedGPUAssignment) UnmarshalJSON(raw []byte) error {
	if len(raw) > 64<<10 {
		return ErrInvalidGPUAssignment
	}
	var fields map[string]json.RawMessage
	if DecodeStrict(bytes.NewReader(raw), &fields) != nil || len(fields) != 14 {
		return ErrInvalidGPUAssignment
	}
	for key := range fields {
		switch key {
		case "version", "org_id", "pool_id", "worker_id", "machine_id", "device_id", "device_epoch",
			"executor", "qualification_sha256", "executable_sha256", "workload_sha256", "lease_attempt_id",
			"max_buffer_bytes", "max_dispatches":
		default:
			return ErrInvalidGPUAssignment
		}
	}
	type wire SharedGPUAssignment
	var parsed wire
	if DecodeStrict(bytes.NewReader(raw), &parsed) != nil || SharedGPUAssignment(parsed).Validate() != nil {
		return ErrInvalidGPUAssignment
	}
	*a = SharedGPUAssignment(parsed)
	return nil
}

func (a SharedGPUAssignment) validateForLease(l Lease) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if l.GPUAssignment != (GPUAssignment{}) || a.PoolID != l.PoolID || a.WorkerID != l.WorkerID ||
		a.MachineID != l.CapabilitySnapshot.MachineID || a.Executor != l.Executor ||
		!slices.Contains(l.CapabilitySnapshot.Executors, a.Executor) ||
		!slices.Contains(l.CapabilitySnapshot.ExecutorProviders, a.Executor.Provider) ||
		ValidateLeaseAttemptBinding(l.LeaseAttemptID, a.LeaseAttemptID) != nil ||
		!containsCapabilityTag(l.CapabilitySnapshot.CapabilityTags, CapabilityTagLeaseAttemptBindingV1) ||
		!containsCapabilityTag(l.CapabilitySnapshot.CapabilityTags, CapabilityTagGPUSharedAssignmentV1) ||
		!sharedGPUOffline(l.NetworkPolicy) || l.P2PSessionPolicy != nil || !sharedGPUIsolatedResidue(l.ResiduePolicy) {
		return ErrGPUAssignmentMismatch
	}
	return nil
}

// ValidateSharedGPUAssignmentBinding compares the independently loaded
// canonical assignment and the submitted assignment. No self-asserted
// device epoch or executable digest may substitute for the current owner.
func ValidateSharedGPUAssignmentBinding(expected, submitted SharedGPUAssignment) error {
	if expected.Validate() != nil || submitted.Validate() != nil || expected != submitted {
		return ErrGPUAssignmentMismatch
	}
	return nil
}

func validateSharedGPUAssignmentForTask(t Task, l Lease) error {
	if err := validateSharedGPUTask(t); err != nil {
		return err
	}
	a := l.SharedGPUAssignment
	if t.ID == "" || t.ID != l.TaskID || t.PoolID == "" || t.PoolID != l.PoolID ||
		t.OrgID == "" || t.OrgID != a.OrgID || a.WorkloadSHA256 != t.InputHash ||
		!ExecutorMatchesPlacementRequirements(l.Executor, t.Requirements) ||
		a.MaxBufferBytes != t.Requirements.SharedGPU.MaxBufferBytes ||
		a.MaxDispatches != t.Requirements.SharedGPU.MaxDispatches {
		return ErrGPUAssignmentMismatch
	}
	return a.validateForLease(l)
}
