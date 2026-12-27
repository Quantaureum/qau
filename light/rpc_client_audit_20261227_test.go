// Quantaureum Node source, version 1.0.0.
package light

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Regression test for the fresh-2026-12-16 run-25 finding: the light-node RPC
// client read the upstream HTTP response body without any size bound, letting
// a malicious full node exhaust the light node's memory.
func TestAudit_RPCClientRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		chunk := strings.Repeat("a", 1<<20)
		for written := 0; written <= maxRPCResponseBytes; written += len(chunk) {
			if _, err := w.Write([]byte(chunk)); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	client := NewRPCClient(srv.URL)
	_, err := client.call("eth_blockNumber", []any{})
	if err == nil {
		t.Fatal("expected an error for an oversized RPC response, got nil")
	}
	if !errors.Is(err, ErrRPCResponse) {
		t.Fatalf("expected ErrRPCResponse, got %v", err)
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected an oversized-response error, got %v", err)
	}
}

func TestAudit_RPCClientAcceptsBoundedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"0x5"}`))
	}))
	defer srv.Close()

	client := NewRPCClient(srv.URL)
	height, err := client.GetLatestHeight()
	if err != nil {
		t.Fatalf("GetLatestHeight returned error: %v", err)
	}
	if height != 5 {
		t.Fatalf("expected height 5, got %d", height)
	}
}
