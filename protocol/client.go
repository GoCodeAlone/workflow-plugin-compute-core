package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultClientTimeout = 30 * time.Second
const defaultMaxJSONResponseBytes int64 = 32 << 20

type ClientConfig struct {
	ServerURL  string
	Token      string
	HTTPClient *http.Client
	Timeout    time.Duration
	// MaxJSONResponseBytes bounds decoded control-plane response bodies. Zero
	// uses the default; artifact downloads keep their own explicit bound.
	MaxJSONResponseBytes int64
}

type Client struct {
	baseURL              *url.URL
	token                string
	http                 *http.Client
	maxJSONResponseBytes int64
}

type TaskResponse struct {
	Task Task `json:"task"`
}

type TaskList struct {
	Tasks  []Task      `json:"tasks"`
	Stalls []TaskStall `json:"stalls,omitempty"`
}

type TaskListWithSummary struct {
	Tasks   []Task          `json:"tasks"`
	Stalls  []TaskStall     `json:"stalls,omitempty"`
	Summary TaskListSummary `json:"summary"`
}

type TaskListSummary struct {
	Total     int `json:"total"`
	Open      int `json:"open"`
	Queued    int `json:"queued"`
	Stalled   int `json:"stalled"`
	Succeeded int `json:"succeeded"`
}

type TaskStall struct {
	TaskID  string `json:"task_id,omitempty"`
	LeaseID string `json:"lease_id,omitempty"`
	AgentID string `json:"agent_id,omitempty"`
	Reason  string `json:"reason"`
	AgeMS   int64  `json:"age_ms"`
}

type ProofList struct {
	Proofs []ProofReceipt `json:"proofs"`
}

type ProofListWithSummary struct {
	Proofs  []ProofReceipt   `json:"proofs"`
	Summary ProofListSummary `json:"summary"`
}

type ProofListSummary struct {
	Total      int `json:"total"`
	Accepted   int `json:"accepted"`
	Pending    int `json:"pending"`
	Rejected   int `json:"rejected"`
	Conflicted int `json:"conflicted"`
}

type agentListResponse struct {
	Agents  []Agent          `json:"agents"`
	Summary agentListSummary `json:"summary"`
}

type agentListSummary struct {
	Total      int `json:"total"`
	Active     int `json:"active"`
	Stale      int `json:"stale"`
	Offline    int `json:"offline"`
	Registered int `json:"registered"`
	Historical int `json:"historical"`
}

type leaseListResponse struct {
	Leases []Lease `json:"leases"`
}

type taskArtifactListResponse struct {
	Artifacts []TaskArtifact `json:"artifacts"`
}

type StatusError struct {
	Method     string
	Path       string
	StatusCode int
}

func (e StatusError) Error() string {
	return fmt.Sprintf("%s %s: got status %d", e.Method, e.Path, e.StatusCode)
}

func NewClient(config ClientConfig) (*Client, error) {
	parsed, err := url.ParseRequestURI(config.ServerURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return nil, errors.New("server_url must be absolute http(s) URL")
	}
	if config.Token != "" && parsed.Scheme != "https" && !isLoopbackHost(parsed.Hostname()) {
		return nil, errors.New("server_url must use https when auth token is set")
	}
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}
	maxJSONBytes := config.MaxJSONResponseBytes
	if maxJSONBytes == 0 {
		maxJSONBytes = defaultMaxJSONResponseBytes
	}
	if maxJSONBytes < 0 {
		return nil, errors.New("max JSON response bytes must be positive")
	}
	// Own the HTTP policy without mutating a client supplied by the caller.
	// No redirect (including same origin, scheme downgrade or a different port)
	// may replay a credential, request body, or substitute the response origin.
	httpClient := CloneHTTPClientWithoutRedirects(config.HTTPClient)
	if httpClient.Timeout <= 0 || config.Timeout > 0 && timeout < httpClient.Timeout {
		httpClient.Timeout = timeout
	}
	return &Client{
		baseURL:              parsed,
		token:                config.Token,
		http:                 httpClient,
		maxJSONResponseBytes: maxJSONBytes,
	}, nil
}

func (c *Client) SubmitTask(ctx context.Context, task Task) (Task, error) {
	if err := validateCPUOrGPUPlacement(task.Workload.Kind, task.Requirements); err != nil {
		return Task{}, err
	}
	// No current server-capability negotiation admits GPU submissions. Do
	// not send a GPU task to a legacy server that may strip the requirement.
	// Enable only with an independently qualified negotiated host contract.
	if task.Requirements.GPU != (GPURequest{}) || task.Requirements.SharedGPU != (SharedGPURequest{}) {
		return Task{}, ErrUnsupportedGPURequest
	}
	var out TaskResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/tasks", task, http.StatusCreated, &out); err != nil {
		return Task{}, err
	}
	if err := out.Task.Validate(); err != nil || out.Task.Status == "" {
		// The returned data is untrusted and may contain private values; do
		// not include those values in a response-custody diagnostic.
		return Task{}, errors.New("submit task response is invalid")
	}
	for _, field := range []struct{ name, request, response string }{
		{"id", task.ID, out.Task.ID},
		{"org_id", task.OrgID, out.Task.OrgID},
		{"pool_id", task.PoolID, out.Task.PoolID},
		{"policy_id", task.PolicyID, out.Task.PolicyID},
		{"product_id", task.ProductID, out.Task.ProductID},
	} {
		if field.request != "" && field.request != field.response {
			return Task{}, fmt.Errorf("submit task response %s does not match request", field.name)
		}
	}
	if out.Task.Requirements.GPU != task.Requirements.GPU || out.Task.Requirements.SharedGPU != task.Requirements.SharedGPU {
		return Task{}, errors.New("submit task response GPU placement does not match request")
	}
	return out.Task, nil
}

func (c *Client) ListTasks(ctx context.Context) (TaskList, error) {
	out, err := c.ListTasksWithSummary(ctx)
	if err != nil {
		return TaskList{}, err
	}
	return TaskList{Tasks: out.Tasks, Stalls: out.Stalls}, nil
}

func (c *Client) ListTasksWithSummary(ctx context.Context) (TaskListWithSummary, error) {
	var out TaskListWithSummary
	if err := c.doJSON(ctx, http.MethodGet, "/v1/tasks", nil, http.StatusOK, &out); err != nil {
		return TaskListWithSummary{}, err
	}
	return out, nil
}

func (c *Client) ListAgents(ctx context.Context) ([]Agent, error) {
	var out agentListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/agents", nil, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return out.Agents, nil
}

func (c *Client) ListLeases(ctx context.Context) ([]Lease, error) {
	var out leaseListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/leases", nil, http.StatusOK, &out); err != nil {
		return nil, err
	}
	for i, lease := range out.Leases {
		if err := lease.Validate(); err != nil {
			return nil, fmt.Errorf("leases[%d]: %w", i, err)
		}
	}
	return out.Leases, nil
}

func (c *Client) ListTaskArtifacts(ctx context.Context, taskID string) ([]TaskArtifact, error) {
	if taskID == "" || taskID == "." || taskID == ".." {
		return nil, errors.New(`taskID must not be empty, ".", or ".."`)
	}
	path := escapedPath("v1", "tasks", taskID, "artifacts")
	var out taskArtifactListResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return out.Artifacts, nil
}

func (c *Client) DownloadTaskArtifact(ctx context.Context, ref string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("maxBytes must be positive")
	}
	_, taskID, proofID, name, err := taskArtifactRefParts(ref)
	if err != nil {
		return nil, err
	}
	segments := []string{"v1", "tasks", taskID, "proofs", proofID, "artifacts"}
	segments = append(segments, strings.Split(name, "/")...)
	path := escapedPath(segments...)
	endpoint := c.baseURL.JoinPath(path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", http.MethodGet, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, StatusError{Method: http.MethodGet, Path: path, StatusCode: resp.StatusCode}
	}
	readLimit := maxBytes
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, readLimit))
	if err != nil {
		return nil, fmt.Errorf("read artifact: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("artifact exceeds maxBytes %d", maxBytes)
	}
	return data, nil
}

func (c *Client) TaskSnapshot(ctx context.Context, id string) (Task, bool, []TaskStall, error) {
	list, err := c.ListTasks(ctx)
	if err != nil {
		return Task{}, false, nil, err
	}
	matchingStalls := make([]TaskStall, 0)
	for _, stall := range list.Stalls {
		if stall.TaskID == id {
			matchingStalls = append(matchingStalls, stall)
		}
	}
	for _, task := range list.Tasks {
		if task.ID == id {
			return task, true, matchingStalls, nil
		}
	}
	return Task{}, false, matchingStalls, nil
}

func (c *Client) ListProofs(ctx context.Context) ([]ProofReceipt, error) {
	out, err := c.ListProofsWithSummary(ctx)
	if err != nil {
		return nil, err
	}
	return out.Proofs, nil
}

func (c *Client) ListProofsWithSummary(ctx context.Context) (ProofListWithSummary, error) {
	var out ProofListWithSummary
	if err := c.doJSON(ctx, http.MethodGet, "/v1/proofs", nil, http.StatusOK, &out); err != nil {
		return ProofListWithSummary{}, err
	}
	for i, proof := range out.Proofs {
		if proof.LeaseAttemptID != "" {
			if err := ValidateLeaseAttemptID(proof.LeaseAttemptID); err != nil {
				return ProofListWithSummary{}, fmt.Errorf("proofs[%d]: %w", i, err)
			}
		}
	}
	return out, nil
}

func (c *Client) FindProof(ctx context.Context, taskID string) (ProofReceipt, bool, error) {
	proofs, err := c.ListProofs(ctx)
	if err != nil {
		return ProofReceipt{}, false, err
	}
	for _, proof := range proofs {
		if proof.TaskID == taskID {
			return proof, true, nil
		}
	}
	return ProofReceipt{}, false, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, want int, out any) error {
	return c.doJSONWithOptions(ctx, method, path, body, out, controlJSONOptions{statuses: []int{want}, sendToken: true})
}

// Internal options are chosen by typed endpoint methods, not by caller input.
type controlJSONOptions struct {
	statuses               []int
	headers                map[string]string
	sendToken              bool
	bearerOverride         string
	requireSecureTransport bool
	closedDiagnostics      bool
}

func (c *Client) doJSONWithOptions(ctx context.Context, method, path string, body, out any, opts controlJSONOptions) error {
	if (opts.requireSecureTransport || opts.bearerOverride != "") && c.baseURL.Scheme != "https" && !isLoopbackHost(c.baseURL.Hostname()) {
		return errors.New("credential-bearing control-plane request requires HTTPS")
	}
	pathOnly, query, hasQuery := strings.Cut(path, "?")
	diagnosticPath := path
	if opts.closedDiagnostics {
		diagnosticPath = pathOnly
	}
	var requestBody io.Reader = http.NoBody
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			if opts.closedDiagnostics {
				return errors.New("invalid control-plane request")
			}
			return fmt.Errorf("marshal request: %w", err)
		}
		requestBody = bytes.NewReader(data)
	}
	endpoint := c.baseURL.JoinPath(pathOnly)
	if hasQuery || opts.closedDiagnostics {
		endpoint.RawQuery = query
	}
	if opts.closedDiagnostics {
		endpoint.Fragment = ""
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), requestBody)
	if err != nil {
		if opts.closedDiagnostics {
			return errors.New("invalid control-plane request")
		}
		return fmt.Errorf("create request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodGet && (path == "/v1/leases" || path == "/v1/proofs") {
		req.Header.Set(LeaseAttemptBindingHeader, LeaseAttemptBindingVersionV1)
	}
	for key, value := range opts.headers {
		req.Header.Set(key, value)
	}
	if opts.bearerOverride != "" {
		req.Header.Set("Authorization", "Bearer "+opts.bearerOverride)
	} else if opts.sendToken && c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	client := c.http
	if !opts.sendToken {
		// Invite endpoints are authorized by invitation/session custody,
		// never by an ambient bearer or a caller-supplied cookie jar.
		withoutCookies := *client
		withoutCookies.Jar = nil
		client = &withoutCookies
	}
	resp, err := client.Do(req)
	if err != nil {
		if opts.closedDiagnostics {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%s %s: request failed", method, diagnosticPath)
		}
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	wanted := false
	for _, status := range opts.statuses {
		if resp.StatusCode == status {
			wanted = true
			break
		}
	}
	if !wanted {
		return StatusError{Method: method, Path: diagnosticPath, StatusCode: resp.StatusCode}
	}
	if out == nil {
		return nil
	}
	limit := c.maxJSONResponseBytes
	if resp.ContentLength > limit {
		return errors.New("JSON response exceeds configured byte limit")
	}
	readLimit := limit
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, readLimit))
	if err != nil {
		if opts.closedDiagnostics {
			return errors.New("control-plane response read failed")
		}
		return fmt.Errorf("read JSON response: %w", err)
	}
	if int64(len(data)) > limit {
		return errors.New("JSON response exceeds configured byte limit")
	}
	err = DecodeStrict(bytes.NewReader(data), out)
	if err != nil && opts.closedDiagnostics {
		return errors.New("invalid control-plane response")
	}
	return err
}

// DecodeStrict preserves the established Go JSON field/value semantics while
// rejecting unknown members, duplicate names (including aliases of the same
// struct field), malformed UTF-8, and trailing documents. Distinct names in
// string-keyed maps remain distinct. Callers own the input byte limit.
func DecodeStrict(r io.Reader, v any) error {
	return jsonv2.UnmarshalRead(r, v, json.DefaultOptionsV1(),
		jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false),
		jsonv2.RejectUnknownMembers(true))
}

func escapedPath(segments ...string) string {
	escaped := make([]string, len(segments))
	for i, segment := range segments {
		escaped[i] = url.PathEscape(segment)
	}
	return "/" + strings.Join(escaped, "/")
}

func taskArtifactRefParts(ref string) (poolID, taskID, proofID, name string, err error) {
	if !strings.HasPrefix(ref, "artifact://") {
		return "", "", "", "", errors.New("artifact ref must use artifact://")
	}
	parts := strings.Split(strings.TrimPrefix(ref, "artifact://"), "/")
	if len(parts) < 6 || parts[1] != "tasks" || parts[3] != "proofs" {
		return "", "", "", "", errors.New("artifact ref must use artifact://<pool>/tasks/<task>/proofs/<proof>/<name>")
	}
	dataSegments := append([]string{parts[0], parts[2], parts[4]}, parts[5:]...)
	for _, segment := range dataSegments {
		if segment == "" || segment == "." || segment == ".." || strings.ContainsAny(segment, "\\\x00\r\n\t ?#") {
			return "", "", "", "", errors.New("artifact ref contains unsafe segment")
		}
	}
	return parts[0], parts[2], parts[4], strings.Join(parts[5:], "/"), nil
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
