// Quantaureum Node source, version 1.0.0.
package light

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Regression test for the 2026-12-15 audit finding: a malicious RPC could
// answer every eth_getBlockByNumber request with a height-0 header. The old
// SyncHeaders stored the response under the requested height without checking
// header.Height, and verifyHeaderBasic looked up headers[Height-1] (uint64
// underflow to MaxUint64 for Height 0), so every height was accepted.
func TestAudit_SyncHeadersRejectsHeightMismatch(t *testing.T) {
	fakeHeader := map[string]string{
		"height":          "0x0",
		"parentHash":      "0x" + strings.Repeat("00", 32),
		"stateRoot":       "0x" + strings.Repeat("11", 32),
		"transactionRoot": "0x" + strings.Repeat("22", 32),
		"timestamp":       "0x1",
		"proposer":        "0x" + strings.Repeat("00", 19) + "01",
		"signature":       "0x",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
			ID     int               `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var result any
		switch req.Method {
		case "eth_blockNumber":
			result = "0x2"
		case "eth_getBlockByNumber":
			result = fakeHeader
		default:
			result = nil
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result":  result,
		})
	}))
	defer srv.Close()

	ln := NewLightNode(srv.URL)
	err := ln.SyncHeaders()
	if err == nil {
		t.Fatalf("SyncHeaders accepted a height-0 header for requested height 1/2 (latestHeight=%d)", ln.GetLatestHeight())
	}
	if !strings.Contains(err.Error(), "height mismatch") {
		t.Fatalf("expected height mismatch error, got %v", err)
	}
	if got := ln.GetLatestHeight(); got != 0 {
		t.Fatalf("latestHeight advanced on rejected sync: got %d", got)
	}
}
