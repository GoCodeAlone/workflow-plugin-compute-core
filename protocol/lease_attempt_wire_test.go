package protocol_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func TestLeaseAttemptWireNegotiation(t *testing.T) {
	l := validLease(t)
	id := strings.Repeat("a", 64)
	l.CapabilitySnapshot.CapabilityTags = []string{protocol.CapabilityTagLeaseAttemptBindingV1}
	// Old server may echo the capability snapshot but never issues the field.
	if err := l.Validate(); err != nil {
		t.Fatalf("legacy lease refused: %v", err)
	}
	wire, _ := json.Marshal(l)
	if strings.Contains(string(wire), "lease_attempt_id") {
		t.Fatal("legacy lease emitted a generation")
	}
	l.LeaseAttemptID = id
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	wire, _ = json.Marshal(l)
	var got protocol.Lease
	if err := protocol.DecodeStrict(strings.NewReader(string(wire)), &got); err != nil || got.LeaseAttemptID != id {
		t.Fatalf("strict attempt decode: %v", err)
	}
	l.CapabilitySnapshot.CapabilityTags = nil
	if l.Validate() == nil {
		t.Fatal("fenced lease accepted without advertised capability")
	}
	l.CapabilitySnapshot.CapabilityTags = []string{protocol.CapabilityTagLeaseAttemptBindingV1}
	l.LeaseAttemptID = "invalid"
	if l.Validate() == nil {
		t.Fatal("malformed generation accepted")
	}
}

func TestLeaseAttemptSDKNegotiatesStrictReadSurfaces(t *testing.T) {
	l := validLease(t)
	id := strings.Repeat("a", 64)
	l.CapabilitySnapshot.CapabilityTags = []string{protocol.CapabilityTagLeaseAttemptBindingV1}
	l.LeaseAttemptID = id
	for _, modern := range []bool{false, true} {
		t.Run(fmt.Sprintf("modern=%t", modern), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Values(protocol.LeaseAttemptBindingHeader); len(got) != 1 || got[0] != protocol.LeaseAttemptBindingVersionV1 {
					t.Errorf("strict read negotiation header = %v", got)
				}
				switch r.URL.Path {
				case "/v1/leases":
					value := l
					if !modern {
						value.LeaseAttemptID = ""
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"leases": []protocol.Lease{value}})
				case "/v1/proofs":
					p := protocol.ProofReceipt{ID: "proof", TaskID: l.TaskID}
					if modern {
						p.LeaseAttemptID = id
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"proofs": []protocol.ProofReceipt{p}})
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			c, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			leases, err := c.ListLeases(t.Context())
			want := ""
			if modern {
				want = id
			}
			if err != nil || len(leases) != 1 || leases[0].LeaseAttemptID != want {
				t.Fatalf("lease read: %+v %v", leases, err)
			}
			proofs, err := c.ListProofs(t.Context())
			if err != nil || len(proofs) != 1 || proofs[0].LeaseAttemptID != want {
				t.Fatalf("proof read: %+v %v", proofs, err)
			}
		})
	}
}

// Exact legacy field set from Core before lease_attempt_id was introduced.
// Using a dedicated old struct (not current ProofReceipt) detects strict SDK
// incompatibilities; omitting the field from a signed proof is not a remedy.
type legacyProofReceipt struct {
	ID                    string                  `json:"id"`
	OrgID                 string                  `json:"org_id"`
	TaskID                string                  `json:"task_id"`
	TaskHash              string                  `json:"task_hash"`
	InputHash             string                  `json:"input_hash"`
	DependencyClosureHash string                  `json:"dependency_closure_hash"`
	Executor              protocol.ExecutorRef    `json:"executor"`
	WorkerID              string                  `json:"worker_id"`
	PoolID                string                  `json:"pool_id"`
	PolicyID              string                  `json:"policy_id"`
	StartedAt             time.Time               `json:"started_at"`
	FinishedAt            time.Time               `json:"finished_at"`
	ExitCode              int                     `json:"exit_code,omitempty"`
	ResourceUsage         protocol.ResourceUsage  `json:"resource_usage"`
	ArtifactHash          string                  `json:"artifact_hash"`
	ResultPreview         map[string]any          `json:"result_preview,omitempty"`
	Verifier              protocol.VerifierResult `json:"verifier"`
	AgentSignature        string                  `json:"agent_signature"`
}

func TestLeaseAttemptLegacyStrictDecoderRefusesFencedRecord(t *testing.T) {
	p := protocol.ProofReceipt{ID: "proof"}
	raw, _ := json.Marshal(p)
	var legacy legacyProofReceipt
	if err := protocol.DecodeStrict(strings.NewReader(string(raw)), &legacy); err != nil {
		t.Fatal(err)
	}
	p.LeaseAttemptID = strings.Repeat("a", 64)
	raw, _ = json.Marshal(p)
	if err := protocol.DecodeStrict(strings.NewReader(string(raw)), &legacy); err == nil || !strings.Contains(err.Error(), "lease_attempt_id") {
		t.Fatalf("old strict decoder error=%v", err)
	}
}

func TestLeaseAttemptSDKRefusesMalformedNonemptyProofGeneration(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"proofs": []protocol.ProofReceipt{{ID: "legacy"}, {ID: "fenced", LeaseAttemptID: "malformed"}}})
	}))
	defer server.Close()
	c, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if proofs, err := c.ListProofs(t.Context()); err == nil || proofs != nil {
		t.Fatalf("malformed result accepted: %+v %v", proofs, err)
	}
}
