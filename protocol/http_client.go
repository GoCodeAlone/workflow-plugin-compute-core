package protocol

import "net/http"

// CloneHTTPClientWithoutRedirects returns an independent client policy while
// retaining the caller's transport, cookie jar and timeout. Only the redirect
// callback is replaced. The original client is not mutated; transport and jar
// are intentionally shared. A nil base supplies a fresh zero-value policy.
// Redirect responses are returned without following them, so callers remain
// responsible for validating the response status and closing its body.
func CloneHTTPClientWithoutRedirects(base *http.Client) *http.Client {
	clone := &http.Client{}
	if base != nil {
		*clone = *base
	}
	clone.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return clone
}
