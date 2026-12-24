// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func run08RateLimitedServer(t *testing.T) (*Server, *RateLimiter) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.EnableRateLimit = false
	srv := NewServer(cfg)
	am := NewAuthManager(DefaultAuthConfig())
	t.Cleanup(am.Stop)
	srv.SetAuthManager(am)
	rl := NewRateLimiter(&RateLimitConfig{
		Enabled:         true,
		GlobalRateLimit: 100,
		PerIPRateLimit:  1,
		BurstSize:       1,
		Window:          time.Second,
		MaxTrackedIPs:   100,
	})
	srv.SetRateLimiter(rl)
	return srv, rl
}

func run08Post(srv *Server, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(body))
	r.RemoteAddr = "203.0.113.50:54321"
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.handleHTTP(w, r)
	return w
}

// Regression test for fresh-2026-12-16 run-08 r8-qau-b
// (rpc.single-request-ratelimit-after-auth): the single-request HTTP path must
// charge the rate limiter before authentication and parsing so unauthenticated
// or malformed floods cannot bypass the buckets and ban controls.
func TestRun08SingleRequestRateLimitedBeforeAuth(t *testing.T) {
	srv, rl := run08RateLimitedServer(t)

	body := `{"jsonrpc":"2.0","id":1,"method":"personal_sign","params":[]}`

	first := run08Post(srv, body)
	if strings.Contains(first.Body.String(), "rate limit exceeded") {
		t.Fatalf("first request unexpectedly rate limited: %s", first.Body.String())
	}
	if rl.GetStats().TrackedIPs == 0 {
		t.Fatal("unauthenticated single request did not charge the rate limiter")
	}

	second := run08Post(srv, body)
	if !strings.Contains(second.Body.String(), "rate limit exceeded") {
		t.Fatalf("second unauthenticated request bypassed the rate limiter: %s", second.Body.String())
	}
}

func TestRun08MalformedJSONRequestIsRateLimited(t *testing.T) {
	srv, rl := run08RateLimitedServer(t)

	first := run08Post(srv, `{"jsonrpc":"2.0","id":1,`)
	if rl.GetStats().TrackedIPs == 0 {
		t.Fatalf("malformed JSON request did not charge the rate limiter (first status=%d body=%s)",
			first.Code, first.Body.String())
	}

	second := run08Post(srv, `{"jsonrpc":"2.0","id":1,`)
	var resp struct {
		Error *Error `json:"error"`
	}
	if err := json.Unmarshal(second.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode second response: %v (body=%s)", err, second.Body.String())
	}
	if resp.Error == nil || !strings.Contains(resp.Error.Message, "rate limit exceeded") {
		t.Fatalf("second malformed-JSON request bypassed the rate limiter: %s", second.Body.String())
	}
}
