package protocol

import (
	"errors"
	"strings"
)

// RuntimeProfileOwnerTrustedNative is deliberately NOT a generic OCI/WASM
// runtime profile. Generic ProviderContract.Validate,
// ProviderRuntimeProfile.Validate and NetworkProduct.Validate continue to
// refuse this trust tier. The explicit private owner route uses the validator
// below; the runtime profile is not a network product or sandbox claim.
const RuntimeProfileOwnerTrustedNative RuntimeProfile = "owner-trusted-native-v1"

// OwnerTrustedNativeProviderScope is supplied by the independently
// authenticated private owner-admission path, not by provider contract JSON.
// Matching this shape is not authentication or authorization; the caller
// must prove repository/ref, owner, worker, assignment and native package
// custody before any real workload effect.
type OwnerTrustedNativeProviderScope struct {
	OrgID, PoolID, ExecutorProvider, OperationID string
}

// ValidateOwnerTrustedNativeProviderContract explicitly validates a private
// single-operation batch contract using the existing provider contract
// representation. No generic admission, public product, artifact proof,
// container invocation or caller-selected workspace is introduced.
func ValidateOwnerTrustedNativeProviderContract(c ProviderContract, scope OwnerTrustedNativeProviderScope) error {
	if !validOwnerTrustedNativeScopeID(scope.OrgID) || !validOwnerTrustedNativeScopeID(scope.PoolID) ||
		!validOwnerTrustedNativeScopeID(scope.ExecutorProvider) || !validOwnerTrustedNativeScopeID(scope.OperationID) ||
		c.OrgID != scope.OrgID || c.PoolID != scope.PoolID ||
		c.AccessPolicy.ProviderUsageVisibility != AccessVisibilityPrivate || c.AccessPolicy.WorkloadVisibility != AccessVisibilityPrivate ||
		c.AccessPolicy.ArtifactVisibility != AccessVisibilityPrivate ||
		len(c.OperatingModes) != 1 || c.OperatingModes[0] != NetworkModeBatch ||
		len(c.WorkloadKinds) != 1 || c.WorkloadKinds[0] != string(WorkloadProvider) ||
		len(c.ExecutorProviders) != 1 || c.ExecutorProviders[0] != scope.ExecutorProvider ||
		len(c.ExecutionSecurityTiers) != 1 || c.ExecutionSecurityTiers[0] != ExecutionTrustedNative ||
		len(c.ProofTiers) != 1 || c.ProofTiers[0] != ProofReceiptOnly ||
		len(c.NetworkModes) != 1 || c.NetworkModes[0] != NetworkModeDirect ||
		len(c.Operations) != 1 || c.Operations[0].ID != scope.OperationID ||
		len(c.Operations[0].Artifacts) != 0 || len(c.Operations[0].ArtifactSpecs) != 0 ||
		len(c.RuntimeContract.Profiles) != 1 || c.RuntimeContract.Profiles[0].ExecutorProvider != scope.ExecutorProvider {
		return errors.New("owner-trusted native provider contract does not match private owner scope")
	}
	return c.validateProviderContract(true)
}

func validOwnerTrustedNativeScopeID(value string) bool {
	if validateIdentifier("owner_scope", value) != nil || len(value) > 256 {
		return false
	}
	for _, c := range value {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func validateOwnerTrustedNativeRuntimeContract(c ProviderRuntimeContract) error {
	if len(c.Profiles) != 1 {
		return errors.New("owner-trusted native runtime requires exactly one profile")
	}
	p := c.Profiles[0]
	if validateIdentifier("id", p.ID) != nil || validateIdentifier("executor_provider", p.ExecutorProvider) != nil ||
		p.RuntimeProfile != RuntimeProfileOwnerTrustedNative || p.ExecutionSecurityTier != ExecutionTrustedNative || p.ProofTier != ProofReceiptOnly ||
		p.ImageDigestRequired || p.RootFSDigestRequired || len(p.AllowedRuntimeTools) != 0 || len(p.AllowedMountRefs) != 0 ||
		len(p.WritablePaths) != 0 || len(p.AllowedCapabilities) != 0 || p.HostWorkspaceSupported || !p.ResiduePolicy.IsZero() ||
		p.WritableRootFS != "" || p.Privileged != "" || p.HostNamespaces != "" || p.HostSocket != "" ||
		p.SeccompDisable != "" || p.NoNewPrivilegesDisable != "" ||
		p.WASM.ABI != "" || p.WASM.ComponentRef != "" || p.WASM.ComponentDigest != "" || len(p.WASM.Features) != 0 ||
		p.WASM.MaxMemoryBytes != 0 || p.WASM.MaxRuntimeSeconds != 0 || p.WASM.Filesystem != "" ||
		p.WASM.Network != "" || p.WASM.NativeHostUpdates != "" || p.WASM.BrowserWorker {
		return errors.New("owner-trusted native runtime must not declare container, wasm or reusable workspace controls")
	}
	// Native execution does not enforce OCI controls. Their zero values above
	// indicate not applicable, not an assertion of protected host access.
	// Conformance labels are declarations; the server still verifies evidence.
	switch p.UpstreamClientConformance {
	case UpstreamClientConformanceShapeOnly:
		if len(p.ConformanceProfiles) != 1 || p.ConformanceProfiles[0] != string(RuntimeProfileOwnerTrustedNative) ||
			p.UpstreamClientEvidenceRef != "" || p.UpstreamClientEvidenceDigest != "" {
			return errors.New("owner-trusted native shape conformance is invalid")
		}
	case UpstreamClientConformanceRealClient:
		if len(p.ConformanceProfiles) != 2 || p.ConformanceProfiles[0] != string(RuntimeProfileOwnerTrustedNative) ||
			p.ConformanceProfiles[1] != "upstream-client-v1" ||
			validateScopedRef("upstream_client_evidence_ref", p.UpstreamClientEvidenceRef, "artifact://") != nil ||
			strings.ContainsAny(p.UpstreamClientEvidenceRef, " \t\r\n\x00") || !validSHA256Ref(p.UpstreamClientEvidenceDigest) {
			return errors.New("owner-trusted native real-client conformance requires exact evidence")
		}
	default:
		return errors.New("owner-trusted native upstream conformance is invalid")
	}
	return nil
}
