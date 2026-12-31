package protocol

import "time"

// These are client-visible control-plane wire records. They do not contain
// server persistence, credential creation, scheduling, reward calculation,
// package installation, or network audit projection authority.

type CompatibilityRange struct {
	MinVersion string `json:"min_version,omitempty"`
	MaxVersion string `json:"max_version,omitempty"`
}

type ClientCompatibility struct {
	ClientVersion               string             `json:"client_version,omitempty"`
	SupportedProtocolVersions   []string           `json:"supported_protocol_versions,omitempty"`
	SupportedServerVersionRange CompatibilityRange `json:"supported_server_version_range,omitzero"`
}

type AgentEnrollRequest struct {
	ProtocolVersion     string                  `json:"protocol_version"`
	ClientCompatibility ClientCompatibility     `json:"client_compatibility,omitzero"`
	ID                  string                  `json:"id"`
	OrgID               string                  `json:"org_id"`
	PoolID              string                  `json:"pool_id"`
	Capabilities        Capabilities            `json:"capabilities"`
	Networks            []AgentNetworkProfile   `json:"networks,omitempty"`
	Labels              map[string]string       `json:"labels,omitempty"`
	ComponentVersions   []AgentComponentVersion `json:"component_versions,omitempty"`
}

type AgentEnrollResponse struct {
	Agent Agent `json:"agent"`
}

// Agent onboarding is a public-facing request/response, not permission to
// create credentials, choose a network, or prescribe server placement.
type AgentOnboardingRequest struct {
	AgentID            string                        `json:"agent_id"`
	OrgID              string                        `json:"org_id"`
	PoolID             string                        `json:"pool_id"`
	AccountID          string                        `json:"account_id"`
	AccountDisplayName string                        `json:"account_display_name,omitempty"`
	TeamID             string                        `json:"team_id,omitempty"`
	TeamDisplayName    string                        `json:"team_display_name,omitempty"`
	ProductIDs         []string                      `json:"product_ids,omitempty"`
	UpstreamIdentities []UpstreamIdentity            `json:"upstream_identities,omitempty"`
	TTLSeconds         int64                         `json:"ttl_seconds,omitempty"`
	ResourceBudget     AgentOnboardingResourceBudget `json:"resource_budget,omitzero"`
}

type UpstreamIdentity struct {
	ProductID     string `json:"product_id,omitempty"`
	ProviderID    string `json:"provider_id"`
	Username      string `json:"username"`
	TeamID        string `json:"team_id,omitempty"`
	PasskeyRef    string `json:"passkey_ref,omitempty"`
	AccountRef    string `json:"account_ref,omitempty"`
	PreferredTeam bool   `json:"preferred_team,omitempty"`
}

type AgentOnboardingResourceBudget struct {
	MaxSlots                  int   `json:"max_slots,omitempty"`
	HostCPUPercent            int   `json:"host_cpu_percent,omitempty"`
	HostMemoryBytes           int64 `json:"host_memory_bytes,omitempty"`
	HostDiskBytes             int64 `json:"host_disk_bytes,omitempty"`
	HostNetworkEgressBytes    int64 `json:"host_network_egress_bytes,omitempty"`
	HostOutputBytes           int64 `json:"host_output_bytes,omitempty"`
	AttemptCPUPercent         int   `json:"attempt_cpu_percent,omitempty"`
	AttemptMemoryBytes        int64 `json:"attempt_memory_bytes,omitempty"`
	AttemptDiskBytes          int64 `json:"attempt_disk_bytes,omitempty"`
	AttemptRuntimeSeconds     int   `json:"attempt_runtime_seconds,omitempty"`
	AttemptNetworkEgressBytes int64 `json:"attempt_network_egress_bytes,omitempty"`
	AttemptOutputBytes        int64 `json:"attempt_output_bytes,omitempty"`
}

type AgentComponent string

const (
	AgentComponentCore     AgentComponent = "agent-core"
	AgentComponentPlugin   AgentComponent = "plugin"
	AgentComponentProvider AgentComponent = "provider"
)

type PackageArtifactFormat string

const (
	PackageArtifactBinary           PackageArtifactFormat = "binary"
	PackageArtifactArchive          PackageArtifactFormat = "archive"
	PackageArtifactOSPackage        PackageArtifactFormat = "os-package"
	PackageArtifactOCIImage         PackageArtifactFormat = "oci-image"
	PackageArtifactRegistryImageRef PackageArtifactFormat = "registry-image-ref"
)

// PackageArtifact describes an advertised artifact. It is not proof of
// package contents or authorization to install; use the existing public
// signature verification contract and the owning installer.
type PackageArtifact struct {
	OS            string                     `json:"os,omitempty"`
	Arch          string                     `json:"arch,omitempty"`
	Format        PackageArtifactFormat      `json:"format,omitempty"`
	URL           string                     `json:"url"`
	SHA256        string                     `json:"sha256"`
	SizeBytes     int64                      `json:"size_bytes,omitempty"`
	Executable    bool                       `json:"executable,omitempty"`
	ProbeArgs     []string                   `json:"probe_args,omitempty"`
	Signature     SignatureEnvelope          `json:"signature"`
	NativePackage *NativePackageVerification `json:"native_package,omitempty"`
}

type NativePackageVerification struct {
	PackageType        string `json:"package_type"`
	SignatureType      string `json:"signature_type"`
	SigningKeyID       string `json:"signing_key_id"`
	SignatureURL       string `json:"signature_url,omitempty"`
	Notarization       string `json:"notarization,omitempty"`
	NotarizationSHA256 string `json:"notarization_sha256,omitempty"`
}

type AgentSetupPackagePin struct {
	PackageID      string                `json:"package_id"`
	Component      AgentComponent        `json:"component"`
	PackageVersion string                `json:"package_version"`
	ArtifactURL    string                `json:"artifact_url"`
	OS             string                `json:"os"`
	Arch           string                `json:"arch"`
	Format         PackageArtifactFormat `json:"format"`
	SizeBytes      int64                 `json:"size_bytes"`
	SHA256         string                `json:"sha256"`
	SignatureKeyID string                `json:"signature_key_id"`
}

// Invitation requests may contain redemption credentials. They belong only
// in the request body of their exact invite endpoints, never in diagnostics.
type AgentSetupInvitePreviewRequest struct {
	PackagePin *AgentSetupPackagePin `json:"package_pin,omitempty"`
	InviteID   string                `json:"invite_id,omitempty"`
	RedeemCode string                `json:"redeem_code,omitempty"`
	InviteURL  string                `json:"invite_url,omitempty"`
	OS         string                `json:"os,omitempty"`
	Arch       string                `json:"arch,omitempty"`
	Format     PackageArtifactFormat `json:"format,omitempty"`
}

type AgentSetupInviteClaimRequest struct {
	PackagePin       *AgentSetupPackagePin  `json:"package_pin,omitempty"`
	InviteID         string                 `json:"invite_id,omitempty"`
	RedeemCode       string                 `json:"redeem_code,omitempty"`
	InviteURL        string                 `json:"invite_url,omitempty"`
	InstallSessionID string                 `json:"install_session_id"`
	ServerURL        string                 `json:"server_url"`
	OS               string                 `json:"os,omitempty"`
	Arch             string                 `json:"arch,omitempty"`
	Format           PackageArtifactFormat  `json:"format,omitempty"`
	Policy           AgentOnboardingRequest `json:"policy,omitzero"`
	ShowToken        bool                   `json:"show_token,omitempty"`
}

type AgentSetupInviteFinalizeRequest struct {
	InviteID         string `json:"invite_id"`
	InstallSessionID string `json:"install_session_id"`
	WorkerID         string `json:"worker_id"`
	Verified         bool   `json:"verified,omitempty"`
}

type AgentSetupInvite struct {
	PackagePin     *AgentSetupPackagePin  `json:"package_pin,omitempty"`
	ID             string                 `json:"id"`
	Policy         AgentOnboardingRequest `json:"policy"`
	PackageChannel string                 `json:"package_channel,omitempty"`
	CreatedAt      time.Time              `json:"created_at,omitempty"`
	ExpiresAt      time.Time              `json:"expires_at,omitempty"`
	RevokedAt      time.Time              `json:"revoked_at,omitempty"`
	MaxRedemptions int                    `json:"max_redemptions,omitempty"`
	RedeemedCount  int                    `json:"redeemed_count,omitempty"`
	FinalizedCount int                    `json:"finalized_count,omitempty"`
}

type AgentSetupInstallSession struct {
	PackagePin   *AgentSetupPackagePin `json:"package_pin,omitempty"`
	ID           string                `json:"id"`
	InviteID     string                `json:"invite_id"`
	WorkerID     string                `json:"worker_id"`
	OrgID        string                `json:"org_id"`
	PoolID       string                `json:"pool_id"`
	CredentialID string                `json:"credential_id,omitempty"`
	CreatedAt    time.Time             `json:"created_at,omitempty"`
	ClaimedAt    time.Time             `json:"claimed_at,omitempty"`
	FinalizedAt  time.Time             `json:"finalized_at,omitempty"`
}

type AgentSetupInstallTrustRoots struct {
	StateKeys     []string `json:"state_keys,omitempty"`
	DirectiveKeys []string `json:"directive_keys,omitempty"`
	ArtifactKeys  []string `json:"artifact_keys,omitempty"`
}

type AgentSetupPackageCandidate struct {
	PackageID      string          `json:"package_id,omitempty"`
	PackageVersion string          `json:"package_version,omitempty"`
	Component      AgentComponent  `json:"component"`
	Artifact       PackageArtifact `json:"artifact"`
}

type AgentSetupInvitePreviewResponse struct {
	Invite            AgentSetupInvite             `json:"invite"`
	Networks          []AgentNetworkProfile        `json:"networks,omitempty"`
	PackageCandidates []AgentSetupPackageCandidate `json:"package_candidates,omitempty"`
	InstallTrustRoots AgentSetupInstallTrustRoots  `json:"install_trust_roots,omitzero"`
}

// OneTimeToken is returned only according to the server's invite policy.
// Callers must not print or persist it outside their authorized secret sink.
type AgentSetupInviteClaimResponse struct {
	Invite            AgentSetupInvite             `json:"invite"`
	Session           AgentSetupInstallSession     `json:"session"`
	Onboarding        AgentOnboardingRequest       `json:"onboarding"`
	Networks          []AgentNetworkProfile        `json:"networks,omitempty"`
	PackageCandidates []AgentSetupPackageCandidate `json:"package_candidates,omitempty"`
	InstallTrustRoots AgentSetupInstallTrustRoots  `json:"install_trust_roots,omitzero"`
	OneTimeToken      string                       `json:"one_time_token,omitempty"`
	CredentialRef     string                       `json:"credential_ref,omitempty"`
	TokenPresent      bool                         `json:"token_present,omitempty"`
	TokenEnv          string                       `json:"token_env,omitempty"`
}

// Read-only contribution and reward records; no calculation or settlement
// behavior is defined here.
type ContributionUnits struct {
	CPUMillis      int64 `json:"cpu_millis,omitempty"`
	GPUMillis      int64 `json:"gpu_millis,omitempty"`
	MaxMemoryBytes int64 `json:"max_memory_bytes,omitempty"`
	NetworkRxBytes int64 `json:"network_rx_bytes,omitempty"`
	NetworkTxBytes int64 `json:"network_tx_bytes,omitempty"`
	WorkspaceBytes int64 `json:"workspace_bytes,omitempty"`
	OutputBytes    int64 `json:"output_bytes,omitempty"`
}

type ContributionEventType string

const (
	ContributionRecorded   ContributionEventType = "recorded"
	ContributionCorrection ContributionEventType = "correction"
)

type ContributionEvent struct {
	ID                string                `json:"id"`
	Type              ContributionEventType `json:"type"`
	OrgID             string                `json:"org_id"`
	AccountID         string                `json:"account_id"`
	TaskID            string                `json:"task_id"`
	ProofID           string                `json:"proof_id"`
	Corrects          string                `json:"corrects,omitempty"`
	Units             ContributionUnits     `json:"units"`
	RewardState       string                `json:"reward_state,omitempty"`
	RewardTier        string                `json:"reward_tier,omitempty"`
	RewardGraduatedAt time.Time             `json:"reward_graduated_at,omitzero"`
	RecordedAt        time.Time             `json:"recorded_at"`
}

type ContributionList struct {
	Events []ContributionEvent `json:"events"`
	Total  ContributionUnits   `json:"total"`
}

type RewardMoney struct {
	Currency string `json:"currency"`
	Cents    int64  `json:"cents"`
}

type AccountReward struct {
	OrgID     string            `json:"org_id"`
	AccountID string            `json:"account_id"`
	Units     ContributionUnits `json:"units"`
	Policy    string            `json:"policy"`
	Points    int64             `json:"points"`
	Amount    RewardMoney       `json:"amount,omitzero"`
	// extensionJSON is canonical, immutable policy-specific object data.
	// Keeping it as string preserves AccountReward comparability.
	extensionJSON string
}

type RewardListSummary struct {
	Total        int   `json:"total"`
	PointBearing int   `json:"point_bearing"`
	ZeroPoint    int   `json:"zero_point"`
	TotalPoints  int64 `json:"total_points"`
}

type RewardList struct {
	Rewards []AccountReward   `json:"rewards"`
	Summary RewardListSummary `json:"summary"`
}

const (
	NetworkAuditClientCompatHeader     = "X-Workflow-Compute-Client-Compat"
	NetworkAuditListSchemaHeader       = "X-Workflow-Compute-Network-Audit-Schema"
	NetworkAuditListSchemaProjectionV1 = "projection.v1"
)

type NetworkAuditDecision string

const (
	NetworkAuditDecisionAllowed NetworkAuditDecision = "allowed"
	NetworkAuditDecisionBlocked NetworkAuditDecision = "blocked"
)

// The projected network audit wire is distinct from raw host audit rows.
// Labels and diagnostic fields may contain sensitive data; callers must
// redact them before display. No projection/authorization logic is here.
type NetworkAuditRecordProjection struct {
	RecordRef      string               `json:"record_ref"`
	RefKeyEpoch    string               `json:"ref_key_epoch"`
	Kind           string               `json:"kind"`
	KindClass      string               `json:"kind_class"`
	AuthorityClass string               `json:"authority_class"`
	Decision       NetworkAuditDecision `json:"decision"`
	Mode           NetworkMode          `json:"mode"`
	ResourceUsage  ResourceUsage        `json:"resource_usage,omitempty"`
	RecordedAt     time.Time            `json:"recorded_at"`
	Labels         map[string]string    `json:"labels,omitempty"`
}

type NetworkAuditListSummary struct {
	Total   int `json:"total"`
	Allowed int `json:"allowed"`
	Blocked int `json:"blocked"`
}

type NetworkAuditProjectionSummary struct {
	Projected int `json:"projected"`
	Unsafe    int `json:"unsafe,omitempty"`
}

type NetworkAuditList struct {
	Projections       []NetworkAuditRecordProjection `json:"projections,omitempty"`
	Summary           NetworkAuditListSummary        `json:"summary"`
	ProjectionSummary NetworkAuditProjectionSummary  `json:"projection_summary,omitempty"`
}

// NetworkAuditDryRunRequest is an existing scoped operator API request. Raw
// credentials, opaque handles, and target tokens must never be logged.
type NetworkAuditDryRunRequest struct {
	Action              string   `json:"action"`
	ExpectedRefKeyEpoch string   `json:"expected_ref_key_epoch"`
	Handle              string   `json:"handle,omitempty"`
	OrgID               string   `json:"org_id,omitempty"`
	PoolID              string   `json:"pool_id,omitempty"`
	Scopes              []string `json:"scopes,omitempty"`
	TargetBearerToken   string   `json:"target_bearer_token,omitempty"`
	RawCredential       string   `json:"raw_credential,omitempty"`
	TargetSubject       string   `json:"target_subject,omitempty"`
}

type NetworkAuditDryRunFinding struct {
	Code      string `json:"code"`
	RecordRef string `json:"record_ref,omitempty"`
	Reason    string `json:"reason"`
}

type NetworkAuditDryRunResponse struct {
	ProjectionReady bool                           `json:"projection_ready"`
	RefKeyEpoch     string                         `json:"ref_key_epoch,omitempty"`
	Handle          string                         `json:"handle,omitempty"`
	HandleRef       string                         `json:"handle_ref,omitempty"`
	ExpiresAt       time.Time                      `json:"expires_at,omitempty"`
	Summary         NetworkAuditListSummary        `json:"summary,omitempty"`
	Findings        []NetworkAuditDryRunFinding    `json:"findings,omitempty"`
	Error           string                         `json:"error,omitempty"`
	Projections     []NetworkAuditRecordProjection `json:"projections,omitempty"`
}
