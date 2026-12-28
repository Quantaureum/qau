// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// run03ContextServer builds a minimal RPC server with no auth manager and no
// rate limiter so handleHTTP drives context client-IP attribution directly.
func run03ContextServer(t *testing.T) *Server {
	t.Helper()
	cfg := DefaultConfig()
	cfg.EnableRateLimit = false
	srv := NewServer(cfg)
	srv.RegisterHandler("test_client_ip", func(ctx context.Context, _ json.RawMessage) (any, *Error) {
		ip, _ := ctx.Value(contextKeyClientIP{}).(string)
		return map[string]string{
			"ip":    ip,
			"scope": clientIDFromContext(ctx),
		}, nil
	})
	return srv
}

func run03Post(srv *Server, peerIP string, headers [][2]string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(body))
	r.RemoteAddr = peerIP + ":54321"
	r.Header.Set("Content-Type", "application/json")
	for _, kv := range headers {
		r.Header.Add(kv[0], kv[1])
	}
	w := httptest.NewRecorder()
	srv.handleHTTP(w, r)
	return w
}

// Finding: rpc.server-context-clientip-ignores-trusted-proxies.
// Both single and batch HTTP paths must attribute contextKeyClientIP (and thus
// anonymous filter ownership scope) to the proxied client IP, not the proxy IP.
func TestRun03ContextClientIPTrustedProxies(t *testing.T) {
	srv := run03ContextServer(t)
	proxies := []string{"127.0.0.1"}
	srv.SetTrustedProxies(proxies)
	// Mutating the caller slice after SetTrustedProxies must not alter policy.
	proxies[0] = "10.255.255.254"

	type resultItem struct {
		Result map[string]string `json:"result"`
		Error  *Error            `json:"error"`
	}

	// Single request path.
	w := run03Post(srv, "127.0.0.1", [][2]string{{"X-Forwarded-For", "203.0.113.11"}},
		`{"jsonrpc":"2.0","id":1,"method":"test_client_ip"}`)
	var single resultItem
	if err := json.Unmarshal(w.Body.Bytes(), &single); err != nil {
		t.Fatalf("decode single response: %v (body=%s)", err, w.Body.String())
	}
	if single.Error != nil {
		t.Fatalf("single request failed: %v", single.Error)
	}
	if got := single.Result["ip"]; got != "203.0.113.11" {
		t.Fatalf("single context client IP = %q, want proxied client IP 203.0.113.11", got)
	}
	if got := single.Result["scope"]; got != "ip:203.0.113.11" {
		t.Fatalf("single client scope = %q, want ip:203.0.113.11", got)
	}

	// Batch request path.
	wb := run03Post(srv, "127.0.0.1", [][2]string{{"X-Forwarded-For", "198.51.100.22"}},
		`[{"jsonrpc":"2.0","id":1,"method":"test_client_ip"},{"jsonrpc":"2.0","id":2,"method":"test_client_ip"}]`)
	var batch []resultItem
	if err := json.Unmarshal(wb.Body.Bytes(), &batch); err != nil {
		t.Fatalf("decode batch response: %v (body=%s)", err, wb.Body.String())
	}
	if len(batch) != 2 {
		t.Fatalf("batch returned %d responses, want 2", len(batch))
	}
	for i, item := range batch {
		if item.Error != nil {
			t.Fatalf("batch item %d failed: %v", i, item.Error)
		}
		if got := item.Result["ip"]; got != "198.51.100.22" {
			t.Fatalf("batch item %d context client IP = %q, want 198.51.100.22", i, got)
		}
	}

	// Two distinct clients behind the same trusted proxy must get distinct scopes.
	wA := run03Post(srv, "127.0.0.1", [][2]string{{"X-Forwarded-For", "203.0.113.11"}},
		`{"jsonrpc":"2.0","id":1,"method":"test_client_ip"}`)
	wB := run03Post(srv, "127.0.0.1", [][2]string{{"X-Forwarded-For", "198.51.100.22"}},
		`{"jsonrpc":"2.0","id":1,"method":"test_client_ip"}`)
	var ra, rb resultItem
	_ = json.Unmarshal(wA.Body.Bytes(), &ra)
	_ = json.Unmarshal(wB.Body.Bytes(), &rb)
	if ra.Result["scope"] == rb.Result["scope"] || ra.Result["scope"] == "ip:127.0.0.1" {
		t.Fatalf("proxied clients share collapsed filter scope %q vs %q", ra.Result["scope"], rb.Result["scope"])
	}
}

// Concurrent SetTrustedProxies updates must not race with context attribution
// reads on either the single or the batch request path. Run with -race.
func TestRun03ContextClientIPConcurrentSetTrustedProxies(t *testing.T) {
	srv := run03ContextServer(t)
	srv.SetTrustedProxies([]string{"127.0.0.1"})

	lists := [][]string{
		{"127.0.0.1"},
		{"127.0.0.1/32"},
	}

	var writers sync.WaitGroup
	stopWriters := make(chan struct{})
	for w := 0; w < 4; w++ {
		writers.Add(1)
		go func(id int) {
			defer writers.Done()
			for i := 0; ; i++ {
				select {
				case <-stopWriters:
					return
				default:
				}
				srv.SetTrustedProxies(lists[(id+i)%len(lists)])
			}
		}(w)
	}

	var readers sync.WaitGroup
	var errs [8]error
	for r := 0; r < 8; r++ {
		readers.Add(1)
		go func(id int) {
			defer readers.Done()
			batchBody := `{"jsonrpc":"2.0","id":1,"method":"test_client_ip"}`
			if id%2 == 1 {
				batchBody = `[{"jsonrpc":"2.0","id":1,"method":"test_client_ip"}]`
			}
			for i := 0; i < 150; i++ {
				w := run03Post(srv, "127.0.0.1", [][2]string{{"X-Forwarded-For", "203.0.113.55"}}, batchBody)
				if bytes.Contains(w.Body.Bytes(), []byte("203.0.113.55")) {
					continue
				}
				errs[id] = &run03UnexpectedIPError{body: w.Body.String()}
				return
			}
		}(r)
	}
	readers.Wait()
	close(stopWriters)
	writers.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("concurrent attribution observed wrong client IP: %v", err)
		}
	}
}

type run03UnexpectedIPError struct{ body string }

func (e *run03UnexpectedIPError) Error() string { return "unexpected response body: " + e.body }

// Finding: rpc.xff-first-header-line-identity-spoof.
// When a client-authored X-Forwarded-For line is followed by a second header
// line appended by a trusted proxy, identity must come from the proxy's line.
func TestRun03XFFMultipleHeaderLines(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Add("X-Forwarded-For", "198.51.100.99, 192.0.2.44")
	r.Header.Add("X-Forwarded-For", "203.0.113.77")
	r.Header.Set("X-Real-IP", "192.0.2.99")

	got := getClientIPWithTrust(r, []string{"127.0.0.1"})
	if got != "203.0.113.77" {
		t.Fatalf("multi-line XFF identity = %q, want rightmost proxy-attested client 203.0.113.77 (attacker line/X-Real-IP leaked)", got)
	}

	// Explicit trusted host hops are still skipped across header lines, and
	// malformed tokens never become the identity.
	r2 := httptest.NewRequest(http.MethodPost, "/", nil)
	r2.RemoteAddr = "127.0.0.1:40000"
	r2.Header.Add("X-Forwarded-For", "198.51.100.99")
	r2.Header.Add("X-Forwarded-For", "not-an-ip, 203.0.113.88")
	r2.Header.Add("X-Forwarded-For", "10.0.0.5")
	got2 := getClientIPWithTrust(r2, []string{"127.0.0.1", "10.0.0.5"})
	if got2 != "203.0.113.88" {
		t.Fatalf("multi-line XFF with trusted hop = %q, want 203.0.113.88", got2)
	}
}

// Finding: rpc.xff-trusted-cidr-identity-collision.
// A caller whose own IP lies inside a broad trusted proxy CIDR must not have
// its rightmost address skipped into attacker-controlled entries or X-Real-IP.
func TestRun03XFFTrustedCIDRCollision(t *testing.T) {
	trusted := []string{"10.0.0.0/16"}

	// Case A: walk skips the real client in the CIDR and returns attacker entry.
	r := r90ProxiedRequest("10.0.0.50", "198.51.100.99, 10.0.0.50")
	if got := getClientIPWithTrust(r, trusted); got != "10.0.0.50" {
		t.Fatalf("in-CIDR client identity walked past real address: got %q, want 10.0.0.50", got)
	}

	// Case B: walk skips the only entry and falls back to client X-Real-IP.
	r2 := r90ProxiedRequest("10.0.0.50", "10.0.0.50")
	r2.Header.Set("X-Real-IP", "198.51.100.99")
	if got := getClientIPWithTrust(r2, trusted); got != "10.0.0.50" {
		t.Fatalf("in-CIDR client identity fell back to spoofed X-Real-IP: got %q, want 10.0.0.50", got)
	}

	// Rotating attacker-controlled left entries and X-Real-IP yields one identity.
	for i, spoof := range []string{"198.51.100.1", "198.51.100.2", "203.0.113.200"} {
		rr := r90ProxiedRequest("10.0.0.50", spoof+", 10.0.0.50")
		rr.Header.Set("X-Real-IP", spoof)
		if got := getClientIPWithTrust(rr, trusted); got != "10.0.0.50" {
			t.Fatalf("rotation %d produced identity %q, want stable 10.0.0.50", i, got)
		}
	}

	// IPv6 broad trusted prefix behaves the same way.
	r6 := r90ProxiedRequest("2001:db8:abcd::50", "198.51.100.99, 2001:db8:abcd::50")
	// The direct proxy peer is trusted via /128; the client's real address lies
	// inside the broader /64 and must not be skipped as a proxy hop.
	r6.RemoteAddr = "[2001:db8:abcd::1]:40000"
	trusted6 := []string{"2001:db8:abcd::1/128", "2001:db8:abcd::/64"}
	if got := getClientIPWithTrust(r6, trusted6); got != "2001:db8:abcd::50" {
		t.Fatalf("IPv6 in-CIDR client identity = %q, want 2001:db8:abcd::50", got)
	}
}
