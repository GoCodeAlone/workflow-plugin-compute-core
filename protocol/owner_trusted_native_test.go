package protocol_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func ownerNativeContractFixture() (protocol.ProviderContract, protocol.OwnerTrustedNativeProviderScope) {
	c := validBatchProviderContract()
	scope := protocol.OwnerTrustedNativeProviderScope{OrgID: "owner-org", PoolID: "owner-pool", ExecutorProvider: "owner-native-darwin", OperationID: "run"}
	c.PluginID, c.ProviderID, c.ContractID = "workflow-plugin-github", "github-runner", "github.runner_provider.owner_native.v1"
	c.OrgID, c.PoolID = scope.OrgID, scope.PoolID
	c.AccessPolicy = protocol.AccessPolicy{ProviderUsageVisibility: protocol.AccessVisibilityPrivate, WorkloadVisibility: protocol.AccessVisibilityPrivate, ArtifactVisibility: protocol.AccessVisibilityPrivate}
	c.WorkloadKinds = []string{string(protocol.WorkloadProvider)}
	c.ExecutorProviders = []string{scope.ExecutorProvider}
	c.ExecutionSecurityTiers = []protocol.ExecutionSecurityTier{protocol.ExecutionTrustedNative}
	c.ProofTiers = []protocol.ProofTier{protocol.ProofReceiptOnly}
	c.NetworkModes = []protocol.NetworkMode{protocol.NetworkModeDirect}
	c.Operations = []protocol.ProviderOperation{{ID: scope.OperationID, InputSchemaRef: "schema://owner/input", OutputSchemaRef: "schema://owner/output",
		InputSchemaDigest: "sha256:" + strings.Repeat("a", 64), OutputSchemaDigest: "sha256:" + strings.Repeat("b", 64)}}
	c.RuntimeContract = protocol.ProviderRuntimeContract{Profiles: []protocol.ProviderRuntimeProfile{{ID: "owner-native-runtime", RuntimeProfile: protocol.RuntimeProfileOwnerTrustedNative,
		ExecutorProvider: scope.ExecutorProvider, ExecutionSecurityTier: protocol.ExecutionTrustedNative, ProofTier: protocol.ProofReceiptOnly,
		ConformanceProfiles: []string{string(protocol.RuntimeProfileOwnerTrustedNative)}, UpstreamClientConformance: protocol.UpstreamClientConformanceShapeOnly}}}
	return c, scope
}

func TestOwnerTrustedNativeProviderContractExplicitOnly(t *testing.T) {
	c, scope := ownerNativeContractFixture()
	before, err := json.Marshal(c)
	if err != nil || protocol.ValidateOwnerTrustedNativeProviderContract(c, scope) != nil {
		t.Fatal("explicit private owner-native contract refused")
	}
	after, err := json.Marshal(c)
	if err != nil || string(before) != string(after) {
		t.Fatal("explicit validator mutated contract")
	}
	if c.Validate() == nil || c.RuntimeContract.Validate() == nil || c.RuntimeContract.Profiles[0].Validate() == nil {
		t.Fatal("generic contract/runtime admission accepted owner-native profile")
	}
	ordinary := validBatchProviderContract()
	if ordinary.Validate() != nil || ordinary.RuntimeContract.Validate() != nil || protocol.ValidateOwnerTrustedNativeProviderContract(ordinary, scope) == nil {
		t.Fatal("ordinary protected OCI contract changed or entered owner-native path")
	}
	product := validBatchNetworkProduct()
	if product.Validate() != nil {
		t.Fatal("ordinary network product fixture invalid")
	}
	product.SecurityFloor.ExecutorProvider = scope.ExecutorProvider
	product.SecurityFloor.ExecutionSecurityTier, product.SecurityFloor.ProofTier = protocol.ExecutionTrustedNative, protocol.ProofReceiptOnly
	err = product.Validate()
	if err == nil || !strings.Contains(err.Error(), "trusted-native is not allowed for network products") ||
		!strings.Contains(err.Error(), "receipt-only is not allowed for network products") {
		t.Fatal("generic network product owner-trust guard changed")
	}
	t.Run("different_owner_only_provider", func(t *testing.T) {
		c, scope := ownerNativeContractFixture()
		c.PluginID, c.ProviderID, c.ContractID = "workflow-plugin-example-native", "example-native", "example.owner-native.v1"
		scope.ExecutorProvider = "example-owner-native-windows"
		c.ExecutorProviders[0], c.RuntimeContract.Profiles[0].ExecutorProvider = scope.ExecutorProvider, scope.ExecutorProvider
		if protocol.ValidateOwnerTrustedNativeProviderContract(c, scope) != nil || c.Validate() == nil {
			t.Fatal("owner-native schema hardcoded one provider or enabled generic admission")
		}
	})
	t.Run("real_client_evidence_shape", func(t *testing.T) {
		c, scope := ownerNativeContractFixture()
		p := &c.RuntimeContract.Profiles[0]
		p.UpstreamClientConformance = protocol.UpstreamClientConformanceRealClient
		p.ConformanceProfiles = append(p.ConformanceProfiles, "upstream-client-v1")
		p.UpstreamClientEvidenceRef = "artifact://owner/qualification"
		p.UpstreamClientEvidenceDigest = "sha256:" + strings.Repeat("c", 64)
		// Schema validation only; this synthetic digest is not actual evidence.
		if protocol.ValidateOwnerTrustedNativeProviderContract(c, scope) != nil {
			t.Fatal("explicit real-client evidence shape refused")
		}
	})
}

func TestOwnerTrustedNativeProviderContractRefusals(t *testing.T) {
	for _, mode := range []string{"empty_scope", "invalid_scope_nul", "wrong_org", "wrong_pool", "wrong_executor", "wrong_operation",
		"public_provider", "network_workload", "public_artifact", "unscoped_contract", "warm_service", "mixed_workloads", "mixed_executors",
		"protected_tier", "artifact_proof", "mixed_tiers", "mixed_proofs", "relay_network", "multiple_operations", "legacy_artifact", "artifact_spec",
		"multiple_profiles", "profile_executor", "profile_oci", "profile_protected_tier", "profile_artifact_proof", "container_tool", "image_digest",
		"rootfs_digest", "mount", "writable_path", "allowed_capability", "generic_workspace", "reuse", "oci_permission", "wasm",
		"missing_conformance", "other_conformance", "missing_upstream_conformance", "shape_evidence", "real_missing_evidence", "real_wrong_digest", "real_evidence_nul"} {
		t.Run(mode, func(t *testing.T) {
			c, scope := ownerNativeContractFixture()
			p := &c.RuntimeContract.Profiles[0]
			switch mode {
			case "empty_scope":
				scope.OrgID = ""
			case "invalid_scope_nul":
				scope.OrgID, c.OrgID = "owner\x00org", "owner\x00org"
			case "wrong_org":
				scope.OrgID = "other-org"
			case "wrong_pool":
				scope.PoolID = "other-pool"
			case "wrong_executor":
				scope.ExecutorProvider = "other-executor"
			case "wrong_operation":
				scope.OperationID = "other"
			case "public_provider":
				c.AccessPolicy.ProviderUsageVisibility = protocol.AccessVisibilityPublic
			case "network_workload":
				c.AccessPolicy.WorkloadVisibility = protocol.AccessVisibilityNetwork
			case "public_artifact":
				c.AccessPolicy.ArtifactVisibility = protocol.AccessVisibilityPublic
			case "unscoped_contract":
				c.OrgID, c.PoolID = "", ""
			case "warm_service":
				c.OperatingModes[0] = protocol.NetworkModeWarmService
			case "mixed_workloads":
				c.WorkloadKinds = append(c.WorkloadKinds, string(protocol.WorkloadCommand))
			case "mixed_executors":
				c.ExecutorProviders = append(c.ExecutorProviders, "other")
			case "protected_tier":
				c.ExecutionSecurityTiers[0] = protocol.ExecutionSandboxedContainer
			case "artifact_proof":
				c.ProofTiers[0] = protocol.ProofArtifactHash
			case "mixed_tiers":
				c.ExecutionSecurityTiers = append(c.ExecutionSecurityTiers, protocol.ExecutionSandboxedContainer)
			case "mixed_proofs":
				c.ProofTiers = append(c.ProofTiers, protocol.ProofArtifactHash)
			case "relay_network":
				c.NetworkModes[0] = protocol.NetworkModeRelay
			case "multiple_operations":
				o := c.Operations[0]
				o.ID = "other"
				c.Operations = append(c.Operations, o)
			case "legacy_artifact":
				c.Operations[0].Artifacts = []string{"result_json"}
			case "artifact_spec":
				c.Operations[0].ArtifactSpecs = []protocol.ProviderArtifactSpec{{Name: "result_json"}}
			case "multiple_profiles":
				other := *p
				other.ID = "other"
				c.RuntimeContract.Profiles = append(c.RuntimeContract.Profiles, other)
			case "profile_executor":
				p.ExecutorProvider = "other"
			case "profile_oci":
				p.RuntimeProfile = protocol.RuntimeProfileSandboxedOCI
			case "profile_protected_tier":
				p.ExecutionSecurityTier = protocol.ExecutionSandboxedContainer
			case "profile_artifact_proof":
				p.ProofTier = protocol.ProofArtifactHash
			case "container_tool":
				p.AllowedRuntimeTools = []protocol.ContainerRuntimeTool{protocol.ContainerRuntimePodman}
			case "image_digest":
				p.ImageDigestRequired = true
			case "rootfs_digest":
				p.RootFSDigestRequired = true
			case "mount":
				p.AllowedMountRefs = []string{"workspace"}
			case "writable_path":
				p.WritablePaths = []string{"/tmp"}
			case "allowed_capability":
				p.AllowedCapabilities = []string{"CHOWN"}
			case "generic_workspace":
				p.HostWorkspaceSupported = true
			case "reuse":
				p.ResiduePolicy.Mode = protocol.ResidueModeWorkerBound
			case "oci_permission":
				p.Privileged = protocol.RuntimePermissionForbidden
			case "wasm":
				p.WASM.ABI = "wasm"
			case "missing_conformance":
				p.ConformanceProfiles = nil
			case "other_conformance":
				p.ConformanceProfiles[0] = "sandboxed-oci-v1"
			case "missing_upstream_conformance":
				p.UpstreamClientConformance = ""
			case "shape_evidence":
				p.UpstreamClientEvidenceRef = "artifact://owner/qualification"
			case "real_missing_evidence", "real_wrong_digest", "real_evidence_nul":
				p.UpstreamClientConformance = protocol.UpstreamClientConformanceRealClient
				p.ConformanceProfiles = append(p.ConformanceProfiles, "upstream-client-v1")
				switch mode {
				case "real_wrong_digest":
					p.UpstreamClientEvidenceRef = "artifact://owner/qualification"
					p.UpstreamClientEvidenceDigest = "invalid"
				case "real_evidence_nul":
					p.UpstreamClientEvidenceRef = "artifact://owner/\x00qualification"
					p.UpstreamClientEvidenceDigest = "sha256:" + strings.Repeat("c", 64)
				}
			}
			if protocol.ValidateOwnerTrustedNativeProviderContract(c, scope) == nil {
				t.Fatal("invalid or unbound owner-native contract accepted")
			}
		})
	}
}
