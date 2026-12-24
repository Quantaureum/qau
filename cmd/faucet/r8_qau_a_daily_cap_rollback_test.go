// Quantaureum Node source, version 1.0.0.
package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type r8QauARoundTripFunc func(*http.Request) (*http.Response, error)

func (f r8QauARoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestR8QauA_FailedClaimRollbackDoesNotDecrementNextDay pins the failed-claim
// rollback of the global daily cap: the reservation belongs to the UTC day it
// was made on. If the counter has already been rolled over to a new day while
// sendTransaction was in flight, the failure path must not subtract the
// claim amount from the new day's counter.
func TestR8QauA_FailedClaimRollbackDoesNotDecrementNextDay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ratelimit.json")
	fs := newPersistedFaucet(path, 0, utcToday())

	orig := http.DefaultTransport
	http.DefaultTransport = r8QauARoundTripFunc(func(req *http.Request) (*http.Response, error) {
		// Simulate a concurrent claim that already reset the daily counter
		// for the next UTC day while this claim's RPC call was in flight.
		fs.mu.Lock()
		fs.dailyDispensed = 0
		fs.dailyResetDate = utcToday().Add(24 * time.Hour)
		fs.mu.Unlock()
		body := `{"jsonrpc":"2.0","id":1,"error":{"message":"node unavailable"}}`
		return &http.Response{
			StatusCode: http.StatusInternalServerError,
			Status:     "500 Internal Server Error",
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})
	defer func() { http.DefaultTransport = orig }()

	req := httptest.NewRequest(http.MethodPost, "/api/faucet",
		strings.NewReader(`{"address":"0x1111111111111111111111111111111111111111"}`))
	w := httptest.NewRecorder()
	fs.handleFaucet(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for failed send, got %d: %s", w.Code, w.Body.String())
	}
	fs.mu.Lock()
	got := fs.dailyDispensed
	fs.mu.Unlock()
	if got != 0 {
		t.Fatalf("failed-claim rollback decremented the next UTC day's counter: dailyDispensed=%d, want 0", got)
	}
}
