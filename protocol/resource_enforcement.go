package protocol

// ExecutorResourceEnforcementV1 identifies the optional, separately negotiated
// resource coverage contract. It does not change ExecutorRef or ResourceLimits.
const ExecutorResourceEnforcementV1 = "compute.executor-resource-enforcement.v1"

// ResourceEnforcementKind names an enforceable bound, not a reservation,
// measurement, capability tag, provider assertion, or evidence of enforcement.
type ResourceEnforcementKind string

const (
	ResourceEnforcementUnsupported     ResourceEnforcementKind = ""
	ResourceEnforcementCPUHardCap      ResourceEnforcementKind = "scheduler-cpu-hard-cap"
	ResourceEnforcementMemoryCommit    ResourceEnforcementKind = "aggregate-committed-memory"
	ResourceEnforcementMemoryResident  ResourceEnforcementKind = "aggregate-resident-memory"
	ResourceEnforcementWorkspaceQuota  ResourceEnforcementKind = "workspace-byte-quota"
	ResourceEnforcementRuntimeDeadline ResourceEnforcementKind = "wall-clock-hard-deadline"
	ResourceEnforcementEgressQuota     ResourceEnforcementKind = "complete-egress-byte-quota"
	ResourceEnforcementOutputQuota     ResourceEnforcementKind = "complete-output-byte-quota"
)

// ResourceEnforcement describes hard-limit semantics covering the entire
// selected attempt, including its relevant descendants. Empty is unsupported.
// CPUPercent is a scheduler hard cap in ResourceLimits units, not guaranteed
// throughput or affinity. MemoryBytes distinguishes committed and resident
// bytes. WorkspaceBytes, NetworkEgressBytes and OutputBytes require complete
// accounting and enforcement, not one observed path or truncated output.
// RuntimeSeconds requires a physical bounded execution lifetime, not merely
// a stopped observer or an eventual cleanup request.
type ResourceEnforcement struct {
	CPUPercent         ResourceEnforcementKind `json:"cpu_percent,omitempty"`
	MemoryBytes        ResourceEnforcementKind `json:"memory_bytes,omitempty"`
	WorkspaceBytes     ResourceEnforcementKind `json:"workspace_bytes,omitempty"`
	RuntimeSeconds     ResourceEnforcementKind `json:"runtime_seconds,omitempty"`
	NetworkEgressBytes ResourceEnforcementKind `json:"network_egress_bytes,omitempty"`
	OutputBytes        ResourceEnforcementKind `json:"output_bytes,omitempty"`
}

// ExecutorResourceEnforcement is an adjacent capability descriptor, not a
// credential, signed proof, or extension to ExecutorRef. The owning caller
// must authenticate its provenance and bind it to the exact selected worker,
// generation, factory and executor before using Covers. Never construct it
// from a worker-wide capability tag or a different provider's declaration.
type ExecutorResourceEnforcement struct {
	Schema      string              `json:"schema"`
	Executor    ExecutorRef         `json:"executor"`
	Enforcement ResourceEnforcement `json:"enforcement"`
}

// HardResourceRequirements holds the explicit effective hard requirements,
// separate from admission reservations. The caller must retain all task and
// local hard-policy constraints. MemoryKind is required if MemoryBytes is
// positive; a committed-byte limit must not satisfy resident-byte semantics.
type HardResourceRequirements struct {
	Limits     ResourceLimits          `json:"limits"`
	MemoryKind ResourceEnforcementKind `json:"memory_kind,omitempty"`
}

// Covers checks exact identity and known, per-dimension hard-limit semantics.
// It checks neither physical capacity nor a running process and grants no
// authority. A positive demand must still be independently configured and
// verified by the selected backend before any work may start. The ordinary
// tier-based resource matcher and legacy wire types remain unchanged.
func (e ExecutorResourceEnforcement) Covers(selected ExecutorRef, hard HardResourceRequirements) bool {
	if e.Schema != ExecutorResourceEnforcementV1 ||
		e.Executor != selected || selected.ValidateForProof() != nil ||
		!validExecutionSecurityTier(selected.ExecutionSecurityTier) || !validProofTier(selected.ProofTier) ||
		!validResourceEnforcement(e.Enforcement) || hard.Limits.Validate() != nil {
		return false
	}
	l, c := hard.Limits, e.Enforcement
	if l.MemoryBytes > 0 {
		if !resourceMemoryEnforcement(hard.MemoryKind) || hard.MemoryKind != c.MemoryBytes {
			return false
		}
	} else if hard.MemoryKind != ResourceEnforcementUnsupported {
		return false
	}
	return (l.CPUPercent == 0 || c.CPUPercent == ResourceEnforcementCPUHardCap) &&
		(l.WorkspaceBytes == 0 || c.WorkspaceBytes == ResourceEnforcementWorkspaceQuota) &&
		(l.RuntimeSeconds == 0 || c.RuntimeSeconds == ResourceEnforcementRuntimeDeadline) &&
		(l.NetworkEgressBytes == 0 || c.NetworkEgressBytes == ResourceEnforcementEgressQuota) &&
		(l.OutputBytes == 0 || c.OutputBytes == ResourceEnforcementOutputQuota)
}

func resourceMemoryEnforcement(kind ResourceEnforcementKind) bool {
	return kind == ResourceEnforcementMemoryCommit || kind == ResourceEnforcementMemoryResident
}

func validResourceEnforcement(c ResourceEnforcement) bool {
	return (c.CPUPercent == ResourceEnforcementUnsupported || c.CPUPercent == ResourceEnforcementCPUHardCap) &&
		(c.MemoryBytes == ResourceEnforcementUnsupported || resourceMemoryEnforcement(c.MemoryBytes)) &&
		(c.WorkspaceBytes == ResourceEnforcementUnsupported || c.WorkspaceBytes == ResourceEnforcementWorkspaceQuota) &&
		(c.RuntimeSeconds == ResourceEnforcementUnsupported || c.RuntimeSeconds == ResourceEnforcementRuntimeDeadline) &&
		(c.NetworkEgressBytes == ResourceEnforcementUnsupported || c.NetworkEgressBytes == ResourceEnforcementEgressQuota) &&
		(c.OutputBytes == ResourceEnforcementUnsupported || c.OutputBytes == ResourceEnforcementOutputQuota)
}
