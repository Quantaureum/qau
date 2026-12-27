// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type run19CountingReader struct {
	data  string
	off   int
	reads int
}

func (c *run19CountingReader) Read(p []byte) (int, error) {
	c.reads++
	if c.off >= len(c.data) {
		return 0, io.EOF
	}
	n := copy(p, c.data[c.off:])
	c.off += n
	return n, nil
}

func run19PostReader(t *testing.T, srv *Server, body io.Reader, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/", body)
	r.RemoteAddr = remoteAddr
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.handleHTTP(w, r)
	return w
}

// Regression test for rpc.ratelimit-http-parse-before-charge
// (fresh-2026-12-16 run-19): an over-quota single request must be rejected
// before its body is read/parsed.
func TestRun19OverQuotaSingleRequestRejectedBeforeBodyRead(t *testing.T) {
	srv, _ := run08RateLimitedServer(t)

	first := run19PostReader(t, srv, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}`), "203.0.113.50:54321")
	if strings.Contains(first.Body.String(), "rate limit exceeded") {
		t.Fatalf("first request unexpectedly rate limited: %s", first.Body.String())
	}

	cr := &run19CountingReader{data: `{"jsonrpc":"2.0","id":2,"method":"eth_chainId"}`}
	second := run19PostReader(t, srv, cr, "203.0.113.50:54321")
	if !strings.Contains(second.Body.String(), "rate limit exceeded") {
		t.Fatalf("second request was not rate limited: %s", second.Body.String())
	}
	if cr.reads != 0 {
		t.Fatalf("over-quota request body was read %d times before rejection", cr.reads)
	}
}

// Regression test for rpc.ratelimit-http-parse-before-charge (run-19), batch
// path: once the per-IP budget is exhausted, the batch body must not be read.
func TestRun19OverQuotaBatchRejectedBeforeBodyRead(t *testing.T) {
	srv, _ := run08RateLimitedServer(t)

	first := run19PostReader(t, srv, strings.NewReader(`[{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}]`), "203.0.113.51:54321")
	if strings.Contains(first.Body.String(), "rate limit exceeded") {
		t.Fatalf("first batch unexpectedly rate limited: %s", first.Body.String())
	}

	cr := &run19CountingReader{data: `[{"jsonrpc":"2.0","id":2,"method":"eth_chainId"},{"jsonrpc":"2.0","id":3,"method":"eth_chainId"}]`}
	second := run19PostReader(t, srv, cr, "203.0.113.51:54321")
	if !strings.Contains(second.Body.String(), "rate limit exceeded") {
		t.Fatalf("second batch was not rate limited: %s", second.Body.String())
	}
	if cr.reads != 0 {
		t.Fatalf("over-quota batch body was read %d times before rejection", cr.reads)
	}
}

// Regression test for rpc.ratelimit-http-parse-before-charge (run-19): the
// per-method bucket must still be charged for batch elements after the
// request-level pre-charge.
func TestRun19BatchConsumesPerElementAndMethodTokens(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableRateLimit = false
	srv := NewServer(cfg)
	am := NewAuthManager(DefaultAuthConfig())
	t.Cleanup(am.Stop)
	srv.SetAuthManager(am)
	rl := NewRateLimiter(&RateLimitConfig{
		Enabled:             true,
		GlobalRateLimit:     1000,
		PerIPRateLimit:      1,
		PerMethodRateLimit:  map[string]int{"eth_call": 1},
		BurstSize:           2,
		Window:              time.Second,
		MaxTrackedIPs:       100,
		ViolationsBeforeBan: 1000,
	})
	srv.SetRateLimiter(rl)

	body := `[{"jsonrpc":"2.0","id":1,"method":"eth_call"},{"jsonrpc":"2.0","id":2,"method":"eth_chainId"}]`
	first := run19PostReader(t, srv, strings.NewReader(body), "203.0.113.52:54321")
	if strings.Contains(first.Body.String(), "rate limit exceeded") {
		t.Fatalf("first two-element batch unexpectedly rate limited: %s", first.Body.String())
	}
	second := run19PostReader(t, srv, strings.NewReader(body), "203.0.113.52:54321")
	if !strings.Contains(second.Body.String(), "rate limit exceeded") {
		t.Fatalf("second batch bypassed the per-element request budget: %s", second.Body.String())
	}
}

// Regression test for rpc.ratelimit.nonpost-http-methods-unmetered
// (fresh-2026-12-16 run-21): non-POST methods must charge the rate limiter
// and be rejected with 429 once over quota.
func TestRun21NonPostMethodsAreRateLimited(t *testing.T) {
	srv, rl := run08RateLimitedServer(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.60:12345"
	w := httptest.NewRecorder()
	srv.handleHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("first GET status = %d, want 405", w.Code)
	}
	if rl.GetStats().TrackedIPs == 0 {
		t.Fatal("non-POST request did not charge the rate limiter")
	}

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "203.0.113.60:12345"
	w2 := httptest.NewRecorder()
	srv.handleHTTP(w2, req2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("second GET status = %d, want 429 (rate limited)", w2.Code)
	}
}
