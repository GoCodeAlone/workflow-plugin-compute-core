package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

const CapabilityTagGPUExclusiveAssignmentV1 = "gpu-exclusive-assignment-v1"

var (
	ErrInvalidGPUAssignment  = errors.New("invalid GPU assignment")
	ErrGPUAssignmentMismatch = errors.New("GPU assignment does not match current authority")
)

// GPUAssignment describes one exclusively reserved physical device. The
// host's canonical writer issues it, and the device qualification digest is
// independently established by the owner. Neither the descriptor nor its
// validation creates authority, acquires a device, or proves hardware use.
// The zero value denotes omission on a non-GPU lease.
type GPUAssignment struct {
	OrgID               string      `json:"org_id"`
	PoolID              string      `json:"pool_id"`
	WorkerID            string      `json:"worker_id"`
	MachineID           string      `json:"machine_id"`
	DeviceID            string      `json:"device_id"`
	DeviceEpoch         string      `json:"device_epoch"`
	Executor            ExecutorRef `json:"executor"`
	QualificationSHA256 string      `json:"qualification_sha256"`
	LeaseAttemptID      string      `json:"lease_attempt_id"`
	DedicatedBytes      int64       `json:"dedicated_bytes"`
}

func (a GPUAssignment) Validate() error {
	for _, id := range []string{a.OrgID, a.PoolID, a.WorkerID, a.MachineID, a.DeviceID, a.DeviceEpoch} {
		if !validGPUAssignmentID(id) {
			return ErrInvalidGPUAssignment
		}
	}
	if !validGPUQualifiedDigest(a.QualificationSHA256) || !validGPUExecutorRef(a.Executor) ||
		ValidateLeaseAttemptID(a.LeaseAttemptID) != nil || a.DedicatedBytes <= 0 {
		return ErrInvalidGPUAssignment
	}
	return nil
}

func validGPUQualifiedDigest(digest string) bool {
	return validSHA256Digest(digest) && digest != "sha256:"+strings.Repeat("0", 64)
}

// The independently qualified executor reference must be the first supported
// sandboxed-container profile, not a native/confidential or implicit tier.
func validGPUExecutorRef(e ExecutorRef) bool {
	return validGPUAssignmentID(e.Provider) && e.ExecutionSecurityTier == ExecutionSandboxedContainer &&
		e.ValidateForProof() == nil && validProofTier(e.ProofTier) &&
		validGPUQualifiedDigest(e.ImageDigest) && validGPUQualifiedDigest(e.RootFSDigest)
}

// Device and generation identifiers are opaque, bounded identifiers, never
// command-line options, paths or backend-specific selectors.
func validGPUAssignmentID(s string) bool {
	if len(s) == 0 || len(s) > 128 || !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z' || s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}

func (a *GPUAssignment) UnmarshalJSON(raw []byte) error {
	if len(raw) > 64<<10 {
		return ErrInvalidGPUAssignment
	}
	var fields map[string]json.RawMessage
	if DecodeStrict(bytes.NewReader(raw), &fields) != nil || len(fields) != 10 {
		return ErrInvalidGPUAssignment
	}
	for key := range fields {
		switch key {
		case "org_id", "pool_id", "worker_id", "machine_id", "device_id", "device_epoch", "executor", "qualification_sha256", "lease_attempt_id", "dedicated_bytes":
		default:
			return ErrInvalidGPUAssignment
		}
	}
	type wire GPUAssignment
	var parsed wire
	if DecodeStrict(bytes.NewReader(raw), &parsed) != nil || GPUAssignment(parsed).Validate() != nil {
		return ErrInvalidGPUAssignment
	}
	*a = GPUAssignment(parsed)
	return nil
}

func (a GPUAssignment) validateForLease(l Lease) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if a.PoolID != l.PoolID || a.WorkerID != l.WorkerID || a.MachineID != l.CapabilitySnapshot.MachineID ||
		a.Executor != l.Executor ||
		ValidateLeaseAttemptBinding(l.LeaseAttemptID, a.LeaseAttemptID) != nil ||
		!containsCapabilityTag(l.CapabilitySnapshot.CapabilityTags, CapabilityTagLeaseAttemptBindingV1) ||
		!containsCapabilityTag(l.CapabilitySnapshot.CapabilityTags, CapabilityTagGPUExclusiveAssignmentV1) {
		return ErrGPUAssignmentMismatch
	}
	return nil
}

// ValidateGPUAssignmentBinding compares a submitted assignment with the
// independently loaded current canonical assignment. Missing/invalid values
// cannot select a legacy path. This check does not replace the ownership,
// credential, lease expiry, device qualification or physical fence checks.
func ValidateGPUAssignmentBinding(expected, submitted GPUAssignment) error {
	if expected.Validate() != nil || submitted.Validate() != nil || expected != submitted {
		return ErrGPUAssignmentMismatch
	}
	return nil
}

// ValidateGPUAssignmentForTask checks the matching task/lease GPU contract.
// Call with an independently verified current task and lease. This is a
// structural/capacity check, not a scheduler, reservation or authority check.
func ValidateGPUAssignmentForTask(t Task, l Lease) error {
	if t.Requirements.SharedGPU != (SharedGPURequest{}) {
		return validateSharedGPUAssignmentForTask(t, l)
	}
	if l.SharedGPUAssignment != (SharedGPUAssignment{}) {
		return ErrGPUAssignmentMismatch
	}
	if t.Requirements.GPU == (GPURequest{}) {
		if l.GPUAssignment != (GPUAssignment{}) {
			return ErrGPUAssignmentMismatch
		}
		return nil
	}
	if err := validateCPUOrGPUPlacement(t.Workload.Kind, t.Requirements); err != nil {
		return err
	}
	if t.ID == "" || t.ID != l.TaskID || t.PoolID == "" || t.PoolID != l.PoolID ||
		t.OrgID == "" || t.OrgID != l.GPUAssignment.OrgID ||
		!ExecutorMatchesPlacementRequirements(l.Executor, t.Requirements) {
		return ErrGPUAssignmentMismatch
	}
	if err := l.GPUAssignment.validateForLease(l); err != nil {
		return err
	}
	return t.Requirements.GPU.ValidateCapacity(l.GPUAssignment.DedicatedBytes)
}
