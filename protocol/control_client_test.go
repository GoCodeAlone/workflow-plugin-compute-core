package protocol_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func requireControlWireJSON(t *testing.T, r *http.Request, want string) {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error("read fixture request")
		return
	}
	var gotValue, wantValue any
	if json.Unmarshal(raw, &gotValue) != nil || json.Unmarshal([]byte(want), &wantValue) != nil || !reflect.DeepEqual(gotValue, wantValue) {
		t.Error("request did not match independent wire vector")
	}
	if r.Header.Get("Content-Type") != "application/json" {
		t.Error("missing JSON request content type")
	}
}

func TestControlClientEnrollmentContributionsRewardsWire(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer fixture-control-token" {
			t.Error("wrong scoped bearer")
		}
		switch r.Method + " " + r.URL.EscapedPath() {
		case "POST /prefix/v1/agents/enroll":
			requireControlWireJSON(t, r, `{"protocol_version":"compute.v1alpha1","id":"agent-1","org_id":"org-1","pool_id":"pool-1","capabilities":{"cpu_count":4,"concurrent_stream_sessions":2}}`)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"agent":{"id":"agent-1","org_id":"org-1","pool_id":"pool-1","status":"online","capabilities":{"cpu_count":4,"concurrent_stream_sessions":2},"created_at":"2026-06-01T00:00:00Z"}}`)
		case "GET /prefix/v1/agents":
			_, _ = io.WriteString(w, `{"agents":[{"id":"agent-1","org_id":"org-1","pool_id":"pool-1","status":"online","capabilities":{"cpu_count":4,"concurrent_stream_sessions":2}}],"summary":{"total":1,"active":1,"stale":0,"offline":0,"registered":1,"historical":0}}`)
		case "GET /prefix/v1/accounts/account-1/contributions":
			_, _ = io.WriteString(w, `{"events":[{"id":"event-1","type":"recorded","org_id":"org-1","account_id":"account-1","task_id":"task-1","proof_id":"proof-1","units":{"cpu_millis":7},"reward_state":"settled","reward_tier":"sample","reward_graduated_at":"2026-06-01T00:00:00Z","recorded_at":"2026-06-01T00:00:00Z"}],"total":{"cpu_millis":7}}`)
		case "GET /prefix/v1/rewards":
			_, _ = io.WriteString(w, `{"rewards":[{"org_id":"org-1","account_id":"account-1","units":{"cpu_millis":7},"policy":"sample","points":2,"amount":{"currency":"USD","cents":3}}],"summary":{"total":1,"point_bearing":1,"zero_point":0,"total_points":2}}`)
		default:
			t.Error("unexpected control-plane request")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL + "/prefix", Token: "fixture-control-token"})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := client.EnrollAgent(t.Context(), protocol.AgentEnrollRequest{ID: "agent-1", OrgID: "org-1", PoolID: "pool-1", Capabilities: protocol.Capabilities{CPUCount: 4, ConcurrentStreamSessions: 2}})
	if err != nil || agent.Status != protocol.AgentOnline || agent.Capabilities.CPUCount != 4 || agent.Capabilities.ConcurrentStreamSessions != 2 || agent.CreatedAt.IsZero() {
		t.Fatal("enrollment public wire mismatch")
	}
	agents, err := client.ListAgents(t.Context())
	if err != nil || len(agents) != 1 || agents[0].Capabilities.ConcurrentStreamSessions != 2 {
		t.Fatal("current agent stream capability wire mismatch")
	}
	contributions, err := client.Contributions(t.Context(), "account-1")
	if err != nil || len(contributions.Events) != 1 || contributions.Total.CPUMillis != 7 || contributions.Events[0].RewardGraduatedAt.IsZero() {
		t.Fatal("contribution public wire mismatch")
	}
	rewards, err := client.ListRewards(t.Context())
	if err != nil || len(rewards.Rewards) != 1 || rewards.Rewards[0].Amount.Cents != 3 || rewards.Summary.TotalPoints != 2 || calls.Load() != 4 {
		t.Fatal("reward public wire mismatch")
	}
}

func TestControlClientInviteWireAndCredentialSeparation(t *testing.T) {
	var calls atomic.Int32
	previewWire := `{"invite":{"id":"invite-1","package_pin":{"package_id":"package-1","component":"agent-core","package_version":"v1.0.0","artifact_url":"https://example.invalid/asset","os":"darwin","arch":"arm64","format":"binary","size_bytes":8,"sha256":"sha256:fixture","signature_key_id":"key-1"},"policy":{"agent_id":"agent-1","org_id":"org-1","pool_id":"pool-1","account_id":"account-1"}},"networks":[{"org_id":"org-1","pool_id":"pool-1"}],"package_candidates":[{"package_id":"package-1","package_version":"v1.0.0","component":"agent-core","artifact":{"os":"darwin","arch":"arm64","format":"binary","url":"https://example.invalid/asset","sha256":"sha256:fixture","size_bytes":8,"executable":true,"signature":{"algorithm":"ed25519","key_id":"key-1","value":"fixture"},"native_package":{"package_type":"pkg","signature_type":"fixture","signing_key_id":"key-1"}}}],"install_trust_roots":{"artifact_keys":["fixture-public-key"]}}`
	claimWire := `{"invite":{"id":"invite-1","policy":{"agent_id":"agent-1","org_id":"org-1","pool_id":"pool-1","account_id":"account-1"}},"session":{"id":"session-1","invite_id":"invite-1","worker_id":"agent-1","org_id":"org-1","pool_id":"pool-1","credential_id":"credential-1"},"onboarding":{"agent_id":"agent-1","org_id":"org-1","pool_id":"pool-1","account_id":"account-1"},"one_time_token":"fixture-session-token","token_present":true,"token_env":"FIXTURE_AGENT_TOKEN"}`
	finalizeWire := `{"invite":{"id":"invite-1","policy":{"agent_id":"agent-1","org_id":"org-1","pool_id":"pool-1","account_id":"account-1"}},"session":{"id":"session-1","invite_id":"invite-1","worker_id":"agent-1","org_id":"org-1","pool_id":"pool-1","credential_id":"credential-1","finalized_at":"2026-06-01T00:00:00Z"},"onboarding":{"agent_id":"agent-1","org_id":"org-1","pool_id":"pool-1","account_id":"account-1"},"install_trust_roots":{"state_keys":["fixture-public-key"]}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Cookie") != "" || r.URL.RawQuery != "" {
			t.Error("invite transport crossed auth or query boundary")
		}
		switch r.URL.Path {
		case "/v1/onboarding/setup-invites/preview":
			if r.Header.Get("Authorization") != "" {
				t.Error("preview inherited bearer")
			}
			requireControlWireJSON(t, r, `{"invite_id":"invite-1","redeem_code":"fixture-code","os":"darwin","arch":"arm64","format":"binary"}`)
			_, _ = io.WriteString(w, previewWire)
		case "/v1/onboarding/setup-invites/claim":
			if r.Header.Get("Authorization") != "" {
				t.Error("claim inherited bearer")
			}
			requireControlWireJSON(t, r, `{"invite_id":"invite-1","redeem_code":"fixture-code","install_session_id":"session-1","server_url":"https://example.invalid","show_token":true}`)
			_, _ = io.WriteString(w, claimWire)
		case "/v1/onboarding/setup-invites/finalize":
			if r.Header.Get("Authorization") != "Bearer fixture-session-token" {
				t.Error("finalize did not use explicit session credential")
			}
			requireControlWireJSON(t, r, `{"invite_id":"invite-1","install_session_id":"session-1","worker_id":"agent-1","verified":true}`)
			_, _ = io.WriteString(w, finalizeWire)
		default:
			t.Error("unexpected invite endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(origin, []*http.Cookie{{Name: "ambient", Value: "fixture-cookie", Path: "/"}})
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL + "?ambient=fixture-query", Token: "fixture-operator-token", HTTPClient: &http.Client{Jar: jar}})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := client.AgentSetupPreview(t.Context(), protocol.AgentSetupInvitePreviewRequest{InviteID: "invite-1", RedeemCode: "fixture-code", OS: "darwin", Arch: "arm64", Format: protocol.PackageArtifactBinary})
	if err != nil || len(preview.PackageCandidates) != 1 || preview.PackageCandidates[0].PackageVersion != "v1.0.0" || preview.PackageCandidates[0].Artifact.NativePackage == nil || preview.Invite.PackagePin == nil || preview.Invite.PackagePin.PackageID != "package-1" || len(preview.InstallTrustRoots.ArtifactKeys) != 1 {
		t.Fatal("preview public package/trust wire mismatch")
	}
	claim, err := client.AgentSetupClaim(t.Context(), protocol.AgentSetupInviteClaimRequest{InviteID: "invite-1", RedeemCode: "fixture-code", InstallSessionID: "session-1", ServerURL: "https://example.invalid", ShowToken: true})
	if err != nil || !claim.TokenPresent || claim.OneTimeToken != "fixture-session-token" || claim.Session.WorkerID != "agent-1" {
		t.Fatal("claim public wire mismatch")
	}
	req := protocol.AgentSetupInviteFinalizeRequest{InviteID: "invite-1", InstallSessionID: "session-1", WorkerID: "agent-1", Verified: true}
	if _, err := client.AgentSetupFinalize(t.Context(), req, ""); err == nil || calls.Load() != 2 {
		t.Fatal("missing explicit finalize token contacted server")
	}
	finalized, err := client.AgentSetupFinalize(t.Context(), req, claim.OneTimeToken)
	if err != nil || finalized.Session.FinalizedAt.IsZero() || finalized.OneTimeToken != "" || calls.Load() != 3 {
		t.Fatal("finalize public wire mismatch")
	}
}

func TestControlClientNetworkAuditProjectedWire(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Header.Get(protocol.NetworkAuditClientCompatHeader) != "fixture-public-client" || r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("network audit compatibility or bearer mismatch")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/network-audits":
			if r.Header.Get(protocol.NetworkAuditListSchemaHeader) != "projection.experimental" || r.URL.RawQuery != "decision=blocked&projection=release-a&schema=projection.experimental" {
				t.Error("network audit list query/header mismatch")
			}
			_, _ = io.WriteString(w, `{"projections":[{"record_ref":"network-audit-ref-v1:stable:fixture","ref_key_epoch":"network-audit-ref-v1","kind":"endpoint","kind_class":"endpoint","authority_class":"scoped","decision":"blocked","mode":"offline","recorded_at":"2026-06-01T00:00:00Z"}],"summary":{"total":1,"allowed":0,"blocked":1},"projection_summary":{"projected":1}}`)
		case "POST /v1/network-audits/raw-compat-dry-run":
			requireControlWireJSON(t, r, `{"action":"mint","expected_ref_key_epoch":"network-audit-ref-v1","org_id":"org-1","pool_id":"pool-1"}`)
			if n == 2 {
				w.WriteHeader(http.StatusCreated)
			}
			_, _ = io.WriteString(w, `{"projection_ready":true,"ref_key_epoch":"network-audit-ref-v1","handle":"fixture-handle","handle_ref":"fixture-ref","findings":[{"code":"sample","reason":"fixture-diagnostic"}]}`)
		default:
			t.Error("unexpected network audit endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL, Token: "fixture-token"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := client.ListNetworkAudits(t.Context(), protocol.NetworkAuditQuery{Projection: "release-a", Schema: "projection.experimental", Decision: "blocked", ClientCompatibility: "fixture-public-client"})
	if err != nil || len(out.Projections) != 1 || out.Projections[0].Decision != protocol.NetworkAuditDecisionBlocked || out.ProjectionSummary.Projected != 1 {
		t.Fatal("projected list wire mismatch")
	}
	req := protocol.NetworkAuditDryRunRequest{Action: "mint", ExpectedRefKeyEpoch: protocol.NetworkAuditRefKeyEpoch, OrgID: "org-1", PoolID: "pool-1"}
	for range 2 {
		resp, err := client.NetworkAuditRawCompatDryRun(t.Context(), req, "fixture-public-client")
		if err != nil || !resp.ProjectionReady || resp.HandleRef != "fixture-ref" {
			t.Fatal("network audit dry-run status/wire mismatch")
		}
	}
	if calls.Load() != 3 {
		t.Fatal("unexpected network audit call count")
	}
}

func TestControlClientNewMutationNoRedirectOrReplay(t *testing.T) {
	type run func(context.Context, *protocol.Client) error
	cases := map[string]run{
		"enroll": func(ctx context.Context, c *protocol.Client) error {
			_, err := c.EnrollAgent(ctx, protocol.AgentEnrollRequest{ID: "a", OrgID: "o", PoolID: "p"})
			return err
		},
		"preview": func(ctx context.Context, c *protocol.Client) error {
			_, err := c.AgentSetupPreview(ctx, protocol.AgentSetupInvitePreviewRequest{InviteID: "i", RedeemCode: "fixture-secret"})
			return err
		},
		"claim": func(ctx context.Context, c *protocol.Client) error {
			_, err := c.AgentSetupClaim(ctx, protocol.AgentSetupInviteClaimRequest{InviteID: "i", InstallSessionID: "s", RedeemCode: "fixture-secret"})
			return err
		},
		"finalize": func(ctx context.Context, c *protocol.Client) error {
			_, err := c.AgentSetupFinalize(ctx, protocol.AgentSetupInviteFinalizeRequest{InviteID: "i", InstallSessionID: "s", WorkerID: "w"}, "fixture-session")
			return err
		},
		"audit": func(ctx context.Context, c *protocol.Client) error {
			_, err := c.NetworkAuditRawCompatDryRun(ctx, protocol.NetworkAuditDryRunRequest{Action: "mint"}, "fixture-client")
			return err
		},
	}
	for name, call := range cases {
		for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(name+http.StatusText(status), func(t *testing.T) {
				var first, second atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/second" {
						second.Add(1)
						w.WriteHeader(http.StatusOK)
						return
					}
					first.Add(1)
					w.Header().Set("Location", "/second")
					w.WriteHeader(status)
					_, _ = io.WriteString(w, "fixture-secret")
				}))
				defer server.Close()
				client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL, Token: "fixture-control"})
				if err != nil {
					t.Fatal(err)
				}
				err = call(t.Context(), client)
				var statusErr protocol.StatusError
				if !errors.As(err, &statusErr) || statusErr.StatusCode != status || first.Load() != 1 || second.Load() != 0 || strings.Contains(err.Error(), "fixture-secret") {
					t.Fatal("redirect replayed or response custody was lost")
				}
			})
		}
	}
}

func TestControlClientStrictClosedDiagnosticsAndIdentity(t *testing.T) {
	for name, body := range map[string]string{
		"unknown":        `{"invite":{"id":"i","policy":{}},"fixture-secret":"bad"}`,
		"duplicate":      `{"invite":{"id":"i","id":"fixture-secret","policy":{}}}`,
		"alias":          `{"invite":{"id":"i","ID":"fixture-secret","policy":{}}}`,
		"trailing":       `{"invite":{"id":"i","policy":{}}}{"fixture-secret":0}`,
		"wrong_identity": `{"invite":{"id":"fixture-secret","policy":{}}}`,
		"oversized":      `{"invite":{"id":"i","policy":{}},"extra":"` + strings.Repeat("x", 512) + `fixture-secret"}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
			defer server.Close()
			client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL, MaxJSONResponseBytes: 256})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.AgentSetupPreview(t.Context(), protocol.AgentSetupInvitePreviewRequest{InviteID: "i"})
			if err == nil || resp.Invite.ID != "" || strings.Contains(err.Error(), "fixture-secret") {
				t.Fatal("malformed/foreign invite accepted or leaked")
			}
		})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/accounts/account-1/contributions":
			_, _ = io.WriteString(w, `{"events":[{"account_id":"foreign-account"}],"total":{}}`)
		case "/v1/agents/enroll":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"agent":{"id":"foreign","org_id":"o","pool_id":"p","status":"online","capabilities":{}}}`)
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "fixture-secret")
		}
	}))
	defer server.Close()
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.Contributions(t.Context(), "account-1"); err == nil || len(got.Events) != 0 {
		t.Fatal("foreign contribution escaped closed response")
	}
	if got, err := client.EnrollAgent(t.Context(), protocol.AgentEnrollRequest{ID: "a", OrgID: "o", PoolID: "p"}); err == nil || got.ID != "" {
		t.Fatal("foreign agent escaped closed response")
	}
	if _, err := client.ListNetworkAudits(t.Context(), protocol.NetworkAuditQuery{Schema: "fixture-secret", ClientCompatibility: "fixture-client"}); err == nil || strings.Contains(err.Error(), "fixture-secret") {
		t.Fatal("network audit diagnostic leaked query or body")
	}
}

func TestControlClientInviteClaimAndFinalizeRejectForeignReceipts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"invite":{"id":"i","policy":{}},"session":{"id":"foreign-session","invite_id":"i","worker_id":"w","org_id":"o","pool_id":"p"},"onboarding":{},"one_time_token":"fixture-secret"}`)
	}))
	defer server.Close()
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := client.AgentSetupClaim(t.Context(), protocol.AgentSetupInviteClaimRequest{InviteID: "i", InstallSessionID: "s"})
	if err == nil || claim.OneTimeToken != "" || strings.Contains(err.Error(), "fixture-secret") {
		t.Fatal("foreign claim exposed credential or accepted session")
	}
	final, err := client.AgentSetupFinalize(t.Context(), protocol.AgentSetupInviteFinalizeRequest{InviteID: "i", InstallSessionID: "s", WorkerID: "w"}, "fixture-session-token")
	if err == nil || final.OneTimeToken != "" || strings.Contains(err.Error(), "fixture-secret") {
		t.Fatal("foreign finalize exposed credential or accepted session")
	}
}

type controlNoNetworkTransport struct{ calls atomic.Int32 }

func (t *controlNoNetworkTransport) RoundTrip(*http.Request) (*http.Response, error) {
	t.calls.Add(1)
	return nil, fmt.Errorf("unexpected network request")
}

func TestControlClientCredentialBearingRequestsRefuseRemoteCleartext(t *testing.T) {
	transport := &controlNoNetworkTransport{}
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: "http://example.invalid", HTTPClient: &http.Client{Transport: transport}})
	if err != nil {
		t.Fatal(err)
	}
	_, previewErr := client.AgentSetupPreview(t.Context(), protocol.AgentSetupInvitePreviewRequest{InviteID: "i", RedeemCode: "fixture-secret"})
	_, claimErr := client.AgentSetupClaim(t.Context(), protocol.AgentSetupInviteClaimRequest{InviteID: "i", InstallSessionID: "s", RedeemCode: "fixture-secret"})
	_, finalizeErr := client.AgentSetupFinalize(t.Context(), protocol.AgentSetupInviteFinalizeRequest{InviteID: "i", InstallSessionID: "s", WorkerID: "w"}, "fixture-secret")
	_, auditErr := client.NetworkAuditRawCompatDryRun(t.Context(), protocol.NetworkAuditDryRunRequest{RawCredential: "fixture-secret"}, "fixture-client")
	for _, err := range []error{previewErr, claimErr, finalizeErr, auditErr} {
		if err == nil || !strings.Contains(err.Error(), "requires HTTPS") || strings.Contains(err.Error(), "fixture-secret") {
			t.Fatal("credential-bearing cleartext request not refused safely")
		}
	}
	if transport.calls.Load() != 0 {
		t.Fatal("cleartext refusal reached transport")
	}
}
