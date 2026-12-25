package rpc

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// TestRun12WSContextClientIPUsesTrustedProxy verifies that the RPC context
// identity for a WebSocket request behind a trusted proxy carries the
// resolved client IP, not the raw proxy address. Before the run-12 fix every
// proxied WS client collapsed into the proxy's filter bucket.
func TestRun12WSContextClientIPUsesTrustedProxy(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableRateLimit = false
	srv := NewServer(cfg)
	srv.SetTrustedProxies([]string{"127.0.0.1"})
	srv.RegisterHandler("test_ws_client_ip", func(ctx context.Context, _ json.RawMessage) (any, *Error) {
		ip, _ := ctx.Value(contextKeyClientIP{}).(string)
		return ip, nil
	})

	ws := NewWebSocketServer(srv)
	conn, _ := newR15WSConn("127.0.0.1:12345")
	conn.clientIP = "203.0.113.11"
	conn.header = http.Header{"X-Forwarded-For": []string{"203.0.113.11"}}

	resp := ws.handleRequestInternal(conn, &Request{JSONRPC: "2.0", ID: 1, Method: "test_ws_client_ip"}, true)
	if resp == nil {
		t.Fatal("nil response")
	}
	if resp.Error != nil {
		t.Fatalf("unexpected error: %v", resp.Error)
	}
	ip, _ := resp.Result.(string)
	if ip != "203.0.113.11" {
		t.Fatalf("context client IP = %q, want trusted-proxy client IP 203.0.113.11", ip)
	}
}
