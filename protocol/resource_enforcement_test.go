package protocol

import (
	"encoding/json"
	"testing"
)

func TestExecutorResourceEnforcementExactCoverage(t *testing.T) {
	selected := ExecutorRef{Provider: "owner", Version: "1.2.3", ExecutionSecurityTier: ExecutionTrustedNative, ProofTier: ProofReceiptOnly}
	partial := ResourceEnforcement{CPUPercent: ResourceEnforcementCPUHardCap, MemoryBytes: ResourceEnforcementMemoryCommit}
	e := ExecutorResourceEnforcement{Schema: ExecutorResourceEnforcementV1, Executor: selected, Enforcement: partial}

	for _, tc := range []struct {
		name string
		hard HardResourceRequirements
		want bool
	}{
		{"cpu-and-commit", HardResourceRequirements{Limits: ResourceLimits{CPUPercent: 100, MemoryBytes: 256 << 20}, MemoryKind: ResourceEnforcementMemoryCommit}, true},
		{"cpu-only", HardResourceRequirements{Limits: ResourceLimits{CPUPercent: 100}}, true},
		{"commit-only", HardResourceRequirements{Limits: ResourceLimits{MemoryBytes: 256 << 20}, MemoryKind: ResourceEnforcementMemoryCommit}, true},
		{"resident-not-commit", HardResourceRequirements{Limits: ResourceLimits{MemoryBytes: 256 << 20}, MemoryKind: ResourceEnforcementMemoryResident}, false},
		{"memory-semantics-absent", HardResourceRequirements{Limits: ResourceLimits{MemoryBytes: 1}}, false},
		{"memory-semantics-without-demand", HardResourceRequirements{MemoryKind: ResourceEnforcementMemoryCommit}, false},
		{"unknown-memory-kind", HardResourceRequirements{Limits: ResourceLimits{MemoryBytes: 1}, MemoryKind: "unknown"}, false},
		{"workspace", HardResourceRequirements{Limits: ResourceLimits{CPUPercent: 100, WorkspaceBytes: 1}}, false},
		{"runtime", HardResourceRequirements{Limits: ResourceLimits{RuntimeSeconds: 1}}, false},
		{"egress", HardResourceRequirements{Limits: ResourceLimits{NetworkEgressBytes: 1}}, false},
		{"output", HardResourceRequirements{Limits: ResourceLimits{OutputBytes: 1}}, false},
		{"negative-cpu", HardResourceRequirements{Limits: ResourceLimits{CPUPercent: -1}}, false},
		{"negative-memory", HardResourceRequirements{Limits: ResourceLimits{MemoryBytes: -1}}, false},
		{"negative-workspace", HardResourceRequirements{Limits: ResourceLimits{WorkspaceBytes: -1}}, false},
		{"negative-runtime", HardResourceRequirements{Limits: ResourceLimits{RuntimeSeconds: -1}}, false},
		{"negative-egress", HardResourceRequirements{Limits: ResourceLimits{NetworkEgressBytes: -1}}, false},
		{"negative-output", HardResourceRequirements{Limits: ResourceLimits{OutputBytes: -1}}, false},
		{"no-hard-demand", HardResourceRequirements{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := e.Covers(selected, tc.hard); got != tc.want {
				t.Fatalf("coverage = %v, want %v", got, tc.want)
			}
		})
	}

	full := e
	full.Enforcement = ResourceEnforcement{
		CPUPercent:         ResourceEnforcementCPUHardCap,
		MemoryBytes:        ResourceEnforcementMemoryResident,
		WorkspaceBytes:     ResourceEnforcementWorkspaceQuota,
		RuntimeSeconds:     ResourceEnforcementRuntimeDeadline,
		NetworkEgressBytes: ResourceEnforcementEgressQuota,
		OutputBytes:        ResourceEnforcementOutputQuota,
	}
	hard := HardResourceRequirements{Limits: ResourceLimits{
		CPUPercent: 100, MemoryBytes: 1, WorkspaceBytes: 1, RuntimeSeconds: 1, NetworkEgressBytes: 1, OutputBytes: 1,
	}, MemoryKind: ResourceEnforcementMemoryResident}
	// Pure contract coverage only: this fixture does not claim any backend
	// provides all six physical controls.
	if !full.Covers(selected, hard) || e.Covers(selected, hard) {
		t.Fatal("all requested dimensions must have matching support")
	}
}

func TestExecutorResourceEnforcementRefusesIdentityAndUnknownKinds(t *testing.T) {
	selected := ExecutorRef{Provider: "owner", Version: "1.2.3", ExecutionSecurityTier: ExecutionTrustedNative, ProofTier: ProofReceiptOnly}
	e := ExecutorResourceEnforcement{Schema: ExecutorResourceEnforcementV1, Executor: selected, Enforcement: ResourceEnforcement{CPUPercent: ResourceEnforcementCPUHardCap}}
	hard := HardResourceRequirements{Limits: ResourceLimits{CPUPercent: 1}}

	for _, tc := range []struct {
		name   string
		change func(*ExecutorRef)
	}{
		{"provider", func(r *ExecutorRef) { r.Provider = "sibling" }},
		{"version", func(r *ExecutorRef) { r.Version = "1.2.4" }},
		{"tier", func(r *ExecutorRef) { r.ExecutionSecurityTier = ExecutionSandboxedContainer }},
		{"proof", func(r *ExecutorRef) { r.ProofTier = ProofArtifactHash }},
		{"image", func(r *ExecutorRef) { r.ImageDigest = "other" }},
		{"rootfs", func(r *ExecutorRef) { r.RootFSDigest = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := selected
			tc.change(&other)
			if e.Covers(other, hard) {
				t.Fatal("coverage borrowed from different executor")
			}
		})
	}

	for _, tc := range []struct {
		name   string
		change func(*ExecutorResourceEnforcement)
	}{
		{"unknown-schema", func(c *ExecutorResourceEnforcement) { c.Schema = "future" }},
		{"missing-schema", func(c *ExecutorResourceEnforcement) { c.Schema = "" }},
		{"unknown-cpu", func(c *ExecutorResourceEnforcement) { c.Enforcement.CPUPercent = "unknown" }},
		{"unknown-unused-memory", func(c *ExecutorResourceEnforcement) { c.Enforcement.MemoryBytes = "unknown" }},
		{"unknown-unused-workspace", func(c *ExecutorResourceEnforcement) { c.Enforcement.WorkspaceBytes = "unknown" }},
		{"unknown-unused-runtime", func(c *ExecutorResourceEnforcement) { c.Enforcement.RuntimeSeconds = "unknown" }},
		{"unknown-unused-egress", func(c *ExecutorResourceEnforcement) { c.Enforcement.NetworkEgressBytes = "unknown" }},
		{"unknown-unused-output", func(c *ExecutorResourceEnforcement) { c.Enforcement.OutputBytes = "unknown" }},
		{"wrong-dimension-kind", func(c *ExecutorResourceEnforcement) { c.Enforcement.WorkspaceBytes = ResourceEnforcementCPUHardCap }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := e
			tc.change(&bad)
			if bad.Covers(selected, hard) {
				t.Fatal("unknown schema or kind admitted")
			}
		})
	}

	for _, bad := range []ExecutorRef{{}, {Provider: "owner", Version: "1.2.3", ExecutionSecurityTier: "unknown", ProofTier: ProofReceiptOnly}, {Provider: "owner", Version: "1.2.3", ExecutionSecurityTier: ExecutionTrustedNative, ProofTier: "unknown"}} {
		badCapability := e
		badCapability.Executor = bad
		if badCapability.Covers(bad, hard) {
			t.Fatal("even identity-matched invalid executor must refuse")
		}
	}
	if (ExecutorResourceEnforcement{}).Covers(selected, hard) {
		t.Fatal("absent coverage admitted")
	}
	none := ExecutorResourceEnforcement{Schema: ExecutorResourceEnforcementV1, Executor: selected}
	if none.Covers(selected, hard) || !none.Covers(selected, HardResourceRequirements{}) {
		t.Fatal("unsupported coverage must refuse positive hard demand")
	}
}

func TestExecutorResourceEnforcementLegacyIdentityUnchanged(t *testing.T) {
	selected := ExecutorRef{Provider: "owner", Version: "1.2.3", ExecutionSecurityTier: ExecutionTrustedNative, ProofTier: ProofReceiptOnly}
	copyOfSelected := selected
	// Existing exact identity equality and canonical signing bytes must not
	// implicitly include the new adjacent descriptor.
	identities := map[ExecutorRef]bool{selected: true}
	if selected != copyOfSelected || !identities[copyOfSelected] {
		t.Fatal("legacy comparable executor identity changed")
	}
	raw, err := json.Marshal(selected)
	const expected = `{"provider":"owner","version":"1.2.3","execution_security_tier":"trusted-native","proof_tier":"receipt-only"}`
	if err != nil || string(raw) != expected || CanonicalHash(selected) != "sha256:6ce6bbe248bc6bdd5b7c6c6a2ff876077e7efc0edc995b73cf6a3bbab008146d" {
		t.Fatal("legacy executor wire or signing identity changed")
	}
	limits, err := json.Marshal(ResourceLimits{})
	if err != nil || string(limits) != "{}" {
		t.Fatal("legacy zero limits changed")
	}
	req := PlacementRequirements{ExecutorProvider: selected.Provider, ExecutionSecurityTier: selected.ExecutionSecurityTier, ProofTier: selected.ProofTier}
	if ExecutorCapabilitiesHaveResourceConstrainedMatch(req, ExecutorCapabilities{Executors: []ExecutorRef{selected}}) {
		t.Fatal("ordinary trusted-native tier implicitly gained hard-limit admission")
	}
}
