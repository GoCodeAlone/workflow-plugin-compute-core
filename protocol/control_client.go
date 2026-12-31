package protocol

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// EnrollAgent uses the existing scoped enrollment endpoint. It does not
// create credentials, infer account ownership, or request creation replay.
func (c *Client) EnrollAgent(ctx context.Context, req AgentEnrollRequest) (Agent, error) {
	if strings.TrimSpace(req.ID) == "" || strings.TrimSpace(req.OrgID) == "" || strings.TrimSpace(req.PoolID) == "" {
		return Agent{}, errors.New("agent id, org and pool are required")
	}
	if req.ProtocolVersion == "" {
		req.ProtocolVersion = Version
	}
	var out AgentEnrollResponse
	if err := c.doJSONWithOptions(ctx, http.MethodPost, "/v1/agents/enroll", req, &out, controlJSONOptions{statuses: []int{http.StatusCreated}, sendToken: true, closedDiagnostics: true}); err != nil {
		return Agent{}, err
	}
	if out.Agent.ID != req.ID || out.Agent.OrgID != req.OrgID || out.Agent.PoolID != req.PoolID || out.Agent.Status != AgentOnline {
		return Agent{}, errors.New("enrollment response identity or status does not match request")
	}
	return out.Agent, nil
}

// Contributions returns existing account-scoped read-only contribution data.
// The server, not this client, authorizes access and computes accounting.
func (c *Client) Contributions(ctx context.Context, accountID string) (ContributionList, error) {
	if accountID == "" || accountID == "." || accountID == ".." || strings.TrimSpace(accountID) != accountID || len(accountID) > 512 || strings.ContainsAny(accountID, "\x00\r\n\t") {
		return ContributionList{}, errors.New("invalid contribution account id")
	}
	path := escapedPath("v1", "accounts", accountID, "contributions")
	var out ContributionList
	if err := c.doJSONWithOptions(ctx, http.MethodGet, path, nil, &out, controlJSONOptions{statuses: []int{http.StatusOK}, sendToken: true, closedDiagnostics: true}); err != nil {
		return ContributionList{}, err
	}
	for _, event := range out.Events {
		if event.AccountID != accountID {
			return ContributionList{}, errors.New("contribution response account does not match request")
		}
	}
	return out, nil
}

func (c *Client) ListRewards(ctx context.Context) (RewardList, error) {
	var out RewardList
	if err := c.doJSONWithOptions(ctx, http.MethodGet, "/v1/rewards", nil, &out, controlJSONOptions{statuses: []int{http.StatusOK}, sendToken: true, closedDiagnostics: true}); err != nil {
		return RewardList{}, err
	}
	return out, nil
}

// Setup invite endpoints intentionally use invitation/session custody only.
// An unrelated ClientConfig.Token or cookie jar never accompanies these
// requests. The server remains the sole invitation/credential authority.
func (c *Client) AgentSetupPreview(ctx context.Context, req AgentSetupInvitePreviewRequest) (AgentSetupInvitePreviewResponse, error) {
	var out AgentSetupInvitePreviewResponse
	if err := c.doJSONWithOptions(ctx, http.MethodPost, "/v1/onboarding/setup-invites/preview", req, &out, controlJSONOptions{statuses: []int{http.StatusOK}, requireSecureTransport: true, closedDiagnostics: true}); err != nil {
		return AgentSetupInvitePreviewResponse{}, err
	}
	if strings.TrimSpace(out.Invite.ID) == "" || req.InviteID != "" && out.Invite.ID != req.InviteID {
		return AgentSetupInvitePreviewResponse{}, errors.New("setup invite preview response identity does not match request")
	}
	return out, nil
}

func (c *Client) AgentSetupClaim(ctx context.Context, req AgentSetupInviteClaimRequest) (AgentSetupInviteClaimResponse, error) {
	if strings.TrimSpace(req.InstallSessionID) == "" {
		return AgentSetupInviteClaimResponse{}, errors.New("setup install session id is required")
	}
	var out AgentSetupInviteClaimResponse
	if err := c.doJSONWithOptions(ctx, http.MethodPost, "/v1/onboarding/setup-invites/claim", req, &out, controlJSONOptions{statuses: []int{http.StatusOK}, requireSecureTransport: true, closedDiagnostics: true}); err != nil {
		return AgentSetupInviteClaimResponse{}, err
	}
	if strings.TrimSpace(out.Session.WorkerID) == "" {
		return AgentSetupInviteClaimResponse{}, errors.New("setup invite claim returned missing worker_id")
	}
	if out.Invite.ID == "" || out.Session.ID != req.InstallSessionID || out.Session.InviteID != out.Invite.ID || req.InviteID != "" && out.Invite.ID != req.InviteID ||
		out.Onboarding.AgentID != "" && out.Onboarding.AgentID != out.Session.WorkerID ||
		out.Onboarding.OrgID != "" && out.Onboarding.OrgID != out.Session.OrgID ||
		out.Onboarding.PoolID != "" && out.Onboarding.PoolID != out.Session.PoolID {
		return AgentSetupInviteClaimResponse{}, errors.New("setup invite claim response identity does not match request")
	}
	return out, nil
}

// Finalize requires the exact current install-session credential, supplied
// explicitly. It never falls back to the client's unrelated bearer.
func (c *Client) AgentSetupFinalize(ctx context.Context, req AgentSetupInviteFinalizeRequest, sessionToken string) (AgentSetupInviteClaimResponse, error) {
	if strings.TrimSpace(req.InviteID) == "" || strings.TrimSpace(req.InstallSessionID) == "" || strings.TrimSpace(req.WorkerID) == "" {
		return AgentSetupInviteClaimResponse{}, errors.New("setup invite, install session and worker ids are required")
	}
	if sessionToken == "" || strings.TrimSpace(sessionToken) != sessionToken || strings.ContainsAny(sessionToken, "\x00\r\n\t") {
		return AgentSetupInviteClaimResponse{}, errors.New("exact setup install session credential is required")
	}
	var out AgentSetupInviteClaimResponse
	if err := c.doJSONWithOptions(ctx, http.MethodPost, "/v1/onboarding/setup-invites/finalize", req, &out, controlJSONOptions{statuses: []int{http.StatusOK}, bearerOverride: sessionToken, requireSecureTransport: true, closedDiagnostics: true}); err != nil {
		return AgentSetupInviteClaimResponse{}, err
	}
	if out.Invite.ID != req.InviteID || out.Session.ID != req.InstallSessionID || out.Session.InviteID != req.InviteID || out.Session.WorkerID != req.WorkerID {
		return AgentSetupInviteClaimResponse{}, errors.New("setup invite finalize response identity does not match request")
	}
	return out, nil
}

// NetworkAuditQuery selects a projected list. Compatibility is the calling
// client's explicit wire identifier, not authorization or provider identity.
type NetworkAuditQuery struct {
	Projection          string
	Schema              string
	Decision            string
	ClientCompatibility string
}

func validControlSelector(value string) bool {
	return len(value) <= 256 && !strings.ContainsAny(value, "\x00\r\n\t")
}

func (c *Client) ListNetworkAudits(ctx context.Context, query NetworkAuditQuery) (NetworkAuditList, error) {
	schema := strings.TrimSpace(query.Schema)
	if schema == "" {
		schema = NetworkAuditListSchemaProjectionV1
	}
	compat := strings.TrimSpace(query.ClientCompatibility)
	if compat == "" || !validControlSelector(compat) || !validControlSelector(schema) || !validControlSelector(query.Projection) || !validControlSelector(query.Decision) {
		return NetworkAuditList{}, errors.New("invalid projected network audit query")
	}
	values := url.Values{"schema": []string{schema}}
	if strings.TrimSpace(query.Projection) != "" {
		values.Set("projection", strings.TrimSpace(query.Projection))
	}
	if strings.TrimSpace(query.Decision) != "" {
		values.Set("decision", strings.TrimSpace(query.Decision))
	}
	path := "/v1/network-audits?" + values.Encode()
	var out NetworkAuditList
	if err := c.doJSONWithOptions(ctx, http.MethodGet, path, nil, &out, controlJSONOptions{
		statuses: []int{http.StatusOK}, sendToken: true, closedDiagnostics: true,
		headers: map[string]string{NetworkAuditClientCompatHeader: compat, NetworkAuditListSchemaHeader: schema},
	}); err != nil {
		return NetworkAuditList{}, err
	}
	return out, nil
}

// NetworkAuditRawCompatDryRun calls the existing scoped operator API, not a
// raw audit retrieval or local projection implementation. It has no retry.
func (c *Client) NetworkAuditRawCompatDryRun(ctx context.Context, req NetworkAuditDryRunRequest, clientCompatibility string) (NetworkAuditDryRunResponse, error) {
	compat := strings.TrimSpace(clientCompatibility)
	if compat == "" || !validControlSelector(compat) {
		return NetworkAuditDryRunResponse{}, errors.New("invalid network audit client compatibility")
	}
	var out NetworkAuditDryRunResponse
	if err := c.doJSONWithOptions(ctx, http.MethodPost, "/v1/network-audits/raw-compat-dry-run", req, &out, controlJSONOptions{
		statuses: []int{http.StatusOK, http.StatusCreated}, sendToken: true, requireSecureTransport: true, closedDiagnostics: true,
		headers: map[string]string{NetworkAuditClientCompatHeader: compat},
	}); err != nil {
		return NetworkAuditDryRunResponse{}, err
	}
	return out, nil
}
