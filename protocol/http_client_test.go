package protocol

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"
)

type redirectTestTransport struct {
	roundTrip func(*http.Request) (*http.Response, error)
}

func (t *redirectTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.roundTrip(r)
}

func TestCloneHTTPClientWithoutRedirectsNil(t *testing.T) {
	a, b := CloneHTTPClientWithoutRedirects(nil), CloneHTTPClientWithoutRedirects(nil)
	if a == nil || b == nil || a == b || a == http.DefaultClient || b == http.DefaultClient {
		t.Fatal("nil base did not produce independently owned client")
	}
	if a.Transport != nil || a.Jar != nil || a.Timeout != 0 {
		t.Fatal("nil base did not preserve zero-value client policy")
	}
	if a.CheckRedirect == nil || a.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("nil base did not refuse redirects")
	}
}

func TestCloneHTTPClientWithoutRedirectsPreservesPolicy(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, location := range []string{"https://source.invalid/next", "http://redirect.invalid/next"} {
			t.Run(fmt.Sprintf("%d/%s", status, location), func(t *testing.T) {
				jar, err := cookiejar.New(nil)
				if err != nil {
					t.Fatal(err)
				}
				source, err := url.Parse("https://source.invalid/submit")
				if err != nil {
					t.Fatal(err)
				}
				jar.SetCookies(source, []*http.Cookie{{Name: "fixture", Value: "synthetic-jar", Path: "/"}})
				calls, callbacks := 0, 0
				const requestBody = "synthetic-payload"
				const responseBody = "origin redirect response"
				transport := &redirectTestTransport{roundTrip: func(r *http.Request) (*http.Response, error) {
					calls++
					if calls != 1 {
						return nil, fmt.Errorf("unexpected redirect request")
					}
					body, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					if err := r.Body.Close(); err != nil {
						return nil, err
					}
					if r.Method != http.MethodPost || r.URL.String() != source.String() || string(body) != requestBody {
						t.Fatal("first request changed")
					}
					if r.Header.Get("Authorization") != "Bearer synthetic-token" || r.Header.Get("X-Private") != "synthetic-private" || !strings.Contains(r.Header.Get("Cookie"), "fixture=synthetic-jar") {
						t.Fatal("first request authorization or cookie policy changed")
					}
					return &http.Response{StatusCode: status, Header: http.Header{"Location": {location}}, Body: io.NopCloser(strings.NewReader(responseBody))}, nil
				}}
				base := &http.Client{Transport: transport, Jar: jar, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { callbacks++; return nil }}
				clone := CloneHTTPClientWithoutRedirects(base)
				if clone == base || clone.Transport != transport || clone.Jar != jar || clone.Timeout != base.Timeout {
					t.Fatal("clone failed to retain policy or is not independent")
				}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, source.String(), bytes.NewBufferString(requestBody))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer synthetic-token")
				req.Header.Set("X-Private", "synthetic-private")
				resp, err := clone.Do(req)
				if err != nil {
					t.Errorf("origin redirect response not returned: %v", err)
				} else {
					defer resp.Body.Close()
					got, err := io.ReadAll(resp.Body)
					if err != nil || resp.StatusCode != status || string(got) != responseBody || resp.Header.Get("Location") != location {
						t.Errorf("origin response changed: status=%d err=%v", resp.StatusCode, err)
					}
				}
				if calls != 1 || callbacks != 0 {
					t.Errorf("redirect policy invoked second transport or caller callback: %d/%d", calls, callbacks)
				}
				if base.CheckRedirect(nil, nil) != nil || callbacks != 1 {
					t.Error("original callback mutated")
				}
				clone.Timeout = time.Second
				if base.Timeout != 2*time.Second || base.Transport != transport || base.Jar != jar {
					t.Fatal("original client mutated")
				}
			})
		}
	}
}

func TestCloneHTTPClientWithoutRedirectsOriginalNilCallback(t *testing.T) {
	base := &http.Client{}
	clone := CloneHTTPClientWithoutRedirects(base)
	if base.CheckRedirect != nil || clone.CheckRedirect == nil || clone.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("redirect policy did not isolate nil caller callback")
	}
}
