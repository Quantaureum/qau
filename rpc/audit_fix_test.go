// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An unauthenticated caller who only knows the API key value must not be able
// to burn the key's rate-limit budget or inflate its usage counters with
// batches whose HMAC fails. Rate limiting and usage accounting run only after
// HMAC verification succeeds.
func TestValidateBatchRequest_FailedHMACDoesNotChargeKey(t *testing.T) {
	am, secret, apiKey := newBatchTestAuthManager(t)
	defer am.Stop()

	keyHash := hashAPIKey(apiKey)
	info := am.config.APIKeys[keyHash]
	if info == nil {
		t.Fatal("test key not registered")
	}
	// Only a single request per minute is allowed for this key. If failed
	// HMACs consumed tokens, the valid request below would be rate limited.
	info.RateLimit = 1

	methods := []string{"admin_nodeInfo"}
	body := []byte(`[{"jsonrpc":"2.0","method":"admin_nodeInfo","id":1}]`)

	for i := 0; i < 3; i++ {
		ts := time.Now().UTC().Format(time.RFC3339Nano)
		// Signature computed for a different method name -> HMAC mismatch.
		badSig := computeBatchHMACSig(secret, []string{"eth_chainId"}, keyHash, ts, "bad-nonce", body)
		r := httptest.NewRequest("POST", "/", strings.NewReader(string(body)))
		r.Header.Set("X-API-Key", apiKey)
		r.Header.Set("X-Signature", badSig)
		r.Header.Set("X-Timestamp", ts)
		r.Header.Set("X-Nonce", "bad-nonce")
		if err := am.ValidateBatchRequest(r, methods); err == nil {
			t.Fatal("expected HMAC failure")
		}
	}
	if got := info.UsageCount.Load(); got != 0 {
		t.Fatalf("failed HMAC charged usage count: got %d, want 0", got)
	}
	if !info.LastUsedTime().IsZero() {
		t.Fatal("failed HMAC updated last-used timestamp")
	}

	ts := time.Now().UTC().Format(time.RFC3339Nano)
	goodSig := computeBatchHMACSig(secret, methods, keyHash, ts, "good-nonce", body)
	r := httptest.NewRequest("POST", "/", strings.NewReader(string(body)))
	r.Header.Set("X-API-Key", apiKey)
	r.Header.Set("X-Signature", goodSig)
	r.Header.Set("X-Timestamp", ts)
	r.Header.Set("X-Nonce", "good-nonce")
	if err := am.ValidateBatchRequest(r, methods); err != nil {
		t.Fatalf("valid batch rejected (failed HMACs consumed rate budget): %v", err)
	}
	if got := info.UsageCount.Load(); got != 1 {
		t.Fatalf("usage count = %d, want 1", got)
	}
}

// Fresh nonces must never be evicted to make room in the replay cache; only
// entries older than the replay window are eligible.
func TestEvictExpiredNoncesKeepsFreshEntries(t *testing.T) {
	// audit run-02: the replay cache is scoped per API key
	// (apiKeyHash -> nonce -> expiry).
	am := &AuthManager{seenNonces: make(map[string]map[string]time.Time)}
	now := time.Now()
	am.seenNonces["key-a"] = map[string]time.Time{
		"fresh-victim": now,
		"expired":      now.Add(-NonceMaxAge - time.Minute),
	}

	am.evictExpiredNoncesLocked(now)

	share := am.seenNonces["key-a"]
	if _, ok := share["fresh-victim"]; !ok {
		t.Fatal("fresh nonce was evicted")
	}
	if _, ok := share["expired"]; ok {
		t.Fatal("expired nonce was not evicted")
	}
	// An emptied per-key share must be garbage-collected.
	am.seenNonces["key-b"] = map[string]time.Time{
		"gone": now.Add(-NonceMaxAge - time.Minute),
	}
	am.evictExpiredNoncesLocked(now)
	if _, ok := am.seenNonces["key-b"]; ok {
		t.Fatal("empty per-key share was not deleted")
	}
}

// The replay cache is scoped per API key: the same nonce string used under two
// different keys must not collide.
func TestVerifyHMACNonceScopedPerKey(t *testing.T) {
	am, secret, _ := newBatchTestAuthManager(t)
	defer am.Stop()

	body := []byte(`{}`)
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	method := "admin_nodeInfo"
	nonce := "shared-nonce"

	hashA := hashAPIKey("key-a")
	hashB := hashAPIKey("key-b")
	sigA := computeSingleHMACSig(secret, method, hashA, ts, nonce, body)
	sigB := computeSingleHMACSig(secret, method, hashB, ts, nonce, body)

	if err := am.verifyHMACWithNonce(method, hashA, ts, sigA, nonce, body); err != nil {
		t.Fatalf("key A first use failed: %v", err)
	}
	if err := am.verifyHMACWithNonce(method, hashB, ts, sigB, nonce, body); err != nil {
		t.Fatalf("key B independent nonce rejected: %v", err)
	}
	if err := am.verifyHMACWithNonce(method, hashA, ts, sigA, nonce, body); err == nil {
		t.Fatal("key A replay was accepted")
	}
}

// OPTIONS preflight goes through the same handler as POST and is rate limited.
func TestOptionsPreflightIsRateLimited(t *testing.T) {
	srv := NewServer(&Config{EnableRateLimit: false})
	srv.SetRateLimiter(NewRateLimiter(&RateLimitConfig{
		Enabled:         true,
		GlobalRateLimit: 1,
		PerIPRateLimit:  1,
		BurstSize:       1,
		Window:          time.Second,
		MaxTrackedIPs:   100,
	}))
	handler := srv.rootHandler()

	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodOptions, "/", nil))
	if first.Code != http.StatusNoContent {
		t.Fatalf("first OPTIONS status = %d, want 204", first.Code)
	}

	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodOptions, "/", nil))
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second OPTIONS status = %d, want 429", second.Code)
	}
}
