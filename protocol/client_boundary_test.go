package protocol_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GoCodeAlone/workflow-plugin-compute-core/protocol"
)

func TestClientBoundaryRejectsRedirect(t *testing.T) {
	var reached atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		_, _ = w.Write([]byte(`{"tasks":[]}`))
	}))
	defer sink.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	supplied := origin.Client()
	var callback atomic.Int32
	supplied.CheckRedirect = func(*http.Request, []*http.Request) error { callback.Add(1); return nil }
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: origin.URL, Token: "synthetic-token", HTTPClient: supplied})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListTasks(t.Context()); err == nil {
		t.Error("redirected API response accepted")
	}
	if _, err := client.DownloadTaskArtifact(t.Context(), "artifact://pool/tasks/task/proofs/proof/data", 128); err == nil {
		t.Error("redirected artifact response accepted")
	}
	if got := reached.Load(); got != 0 {
		t.Errorf("redirect sink reached %d times", got)
	}
	if got := callback.Load(); got != 0 {
		t.Errorf("injected permissive redirect callback called %d times", got)
	}
	_ = supplied.CheckRedirect(nil, nil)
	if callback.Load() != 1 {
		t.Error("caller HTTP client mutated")
	}
}

func TestClientBoundarySubmissionReceiptIntegrity(t *testing.T) {
	want := validTask(t)
	raw, err := json.Marshal(protocol.TaskResponse{Task: want})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		body    []byte
		request protocol.Task
		good    bool
	}{
		{"legitimate", raw, want, true},
		{"wrong id", bytes.Replace(raw, []byte(`"id":"`+want.ID+`"`), []byte(`"id":"different"`), 1), want, false},
		{"wrong org", bytes.Replace(raw, []byte(`"org_id":"`+want.OrgID+`"`), []byte(`"org_id":"different"`), 1), want, false},
		{"wrong pool", bytes.Replace(raw, []byte(`"pool_id":"`+want.PoolID+`"`), []byte(`"pool_id":"different"`), 1), want, false},
		{"wrong policy", bytes.Replace(raw, []byte(`"policy_id":"`+want.PolicyID+`"`), []byte(`"policy_id":"different"`), 1), want, false},
		{"wrong product", bytes.Replace(raw, []byte(`"product_id":"`+want.ProductID+`"`), []byte(`"product_id":"different"`), 1), want, false},
		{"invalid shape", []byte(`{"task":{}}`), want, false},
		// Unknown additive top-level fields were already rejected by the public
		// strict wire contract. Version negotiation remains a separate policy.
		{"unnegotiated additive response field", append([]byte(`{"future_extension":true,`), raw[1:]...), want, false},
		{"missing status", bytes.Replace(raw, []byte(`"status":"queued"`), []byte(`"status":""`), 1), want, false},
		{"duplicate envelope", append([]byte(`{"task":{},`), raw[1:]...), want, false},
		{"case alias envelope", append([]byte(`{"TASK":{},`), raw[1:]...), want, false},
		{"nested duplicate", bytes.Replace(raw, []byte(`"id":"`+want.ID+`"`), []byte(`"id":"different","id":"`+want.ID+`"`), 1), want, false},
		{"escaped key alias", bytes.Replace(raw, []byte(`"id":"`+want.ID+`"`), []byte(`"\u0069d":"different","id":"`+want.ID+`"`), 1), want, false},
		{"trailing document", append(append([]byte{}, raw...), []byte(`{}`)...), want, false},
		{"server assigned id", raw, func() protocol.Task { x := want; x.ID = ""; return x }(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write(tc.body)
			}))
			defer server.Close()
			client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.SubmitTask(t.Context(), tc.request)
			if (err == nil) != tc.good {
				t.Fatalf("unexpected receipt result: err=%v ID=%q", err, got.ID)
			}
			if !tc.good && got.ID != "" {
				t.Fatal("rejected receipt returned a task")
			}
		})
	}
}

func TestClientBoundaryStrictDecodeRejectsAmbiguity(t *testing.T) {
	for _, body := range []string{`{"task":{},"task":{}}`, `{"TASK":{},"task":{}}`, `{"task":{"id":"x","ID":"y"}}`, `{"task":{"id":"x","\u0069d":"y"}}`} {
		var got protocol.TaskResponse
		if err := protocol.DecodeStrict(strings.NewReader(body), &got); err == nil {
			t.Errorf("ambiguous JSON accepted: %s", body)
		}
	}
	var labels map[string]string
	if err := protocol.DecodeStrict(strings.NewReader(`{"A":"x","a":"y"}`), &labels); err != nil || len(labels) != 2 {
		t.Fatalf("distinct map keys rejected: %v", err)
	}
	var policy protocol.RunLogLeasePolicy
	if err := protocol.DecodeStrict(strings.NewReader(`{"version":"v1","VERSION":"other"}`), &policy); err == nil {
		t.Error("custom policy alias accepted")
	}
}

func TestClientBoundaryJSONResponseLimit(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		t.Run(map[bool]string{false: "content_length", true: "chunked"}[chunked], func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if chunked {
					w.(http.Flusher).Flush()
				}
				_, _ = w.Write([]byte(`{"tasks":[]}` + strings.Repeat(" ", 128)))
			}))
			defer server.Close()
			client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL, MaxJSONResponseBytes: 32})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ListTasks(t.Context()); err == nil {
				t.Fatal("oversized JSON response accepted")
			}
			client, err = protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL, MaxJSONResponseBytes: 256})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ListTasks(t.Context()); err != nil {
				t.Fatalf("legitimate configured response rejected: %v", err)
			}
		})
	}
	if _, err := protocol.NewClient(protocol.ClientConfig{ServerURL: "https://example.test", MaxJSONResponseBytes: -1}); err == nil {
		t.Fatal("negative bound accepted")
	}
}

func TestClientBoundaryRejectsSameOriginRedirect(t *testing.T) {
	var reached atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			reached.Store(true)
			_, _ = w.Write([]byte(`{"tasks":[]}`))
			return
		}
		http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: server.URL, Token: "synthetic-token"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListTasks(t.Context()); err == nil || reached.Load() {
		t.Fatalf("same-origin redirect followed: err=%v reached=%t", err, reached.Load())
	}
}

type clientBoundaryRoundTripper func(*http.Request) (*http.Response, error)

func (f clientBoundaryRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientBoundaryInjectedTimeout(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		caller, configured, want time.Duration
	}{
		{"default finite", 0, 0, 30 * time.Second},
		{"configured bound", 0, 2 * time.Second, 2 * time.Second},
		{"preserve shorter supplied", time.Second, 2 * time.Second, time.Second},
		{"cap supplied", 3 * time.Second, time.Second, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			supplied := &http.Client{Timeout: tc.caller, Transport: clientBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
				deadline, ok := r.Context().Deadline()
				if !ok || time.Until(deadline) > tc.want || time.Until(deadline) < tc.want-500*time.Millisecond {
					t.Errorf("request deadline=%v want finite ~%s", deadline, tc.want)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"tasks":[]}`))}, nil
			})}
			client, err := protocol.NewClient(protocol.ClientConfig{ServerURL: "https://example.test", HTTPClient: supplied, Timeout: tc.configured})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ListTasks(t.Context()); err != nil {
				t.Fatal(err)
			}
			if supplied.Timeout != tc.caller || supplied.CheckRedirect != nil {
				t.Fatal("injected HTTP client mutated")
			}
		})
	}
}
