// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"strconv"
	"testing"
	"time"
)

// Regression test for qau-rpc.auth.nonce-cache-global-fill-auth-denial
// (fresh-2026-12-16 run-02): the HMAC nonce replay cache is scoped per API
// key, so one keyholder exhausting its own share must not deny a different
// key, and replay detection must stay fail-closed.
func TestRun02_NonceCacheShareScopedPerKey(t *testing.T) {
	am, secret, _ := newBatchTestAuthManager(t)
	defer am.Stop()

	fillHash := hashAPIKey("key-fill")
	otherHash := hashAPIKey("key-other")
	method := "admin_nodeInfo"
	body := []byte(`{}`)

	// Pin the filling key's share to MaxNonceCacheSize with fresh nonces
	// (inside the replay window, so proactive eviction cannot free them).
	expiry := nonceExpiry(time.Now())
	am.nonceMu.Lock()
	share := make(map[string]time.Time, MaxNonceCacheSize)
	for i := 0; i < MaxNonceCacheSize; i++ {
		share[strconv.Itoa(i)] = expiry
	}
	am.seenNonces[fillHash] = share
	am.nonceMu.Unlock()

	ts := time.Now().UTC().Format(time.RFC3339Nano)

	// The filling key is denied once its own share is full...
	fillSig := computeSingleHMACSig(secret, method, fillHash, ts, "fill-nonce", body)
	if err := am.verifyHMACWithNonce(method, fillHash, ts, fillSig, "fill-nonce", body); err == nil {
		t.Fatal("expected the key that exhausted its own nonce share to be throttled")
	}

	// ...but a different key is unaffected: its own share is empty. Before
	// the fix the aggregate node-wide cap made this request fail with
	// "nonce cache full, try again later" too.
	otherSig := computeSingleHMACSig(secret, method, otherHash, ts, "other-nonce", body)
	if err := am.verifyHMACWithNonce(method, otherHash, ts, otherSig, "other-nonce", body); err != nil {
		t.Fatalf("a full nonce share of one key must not deny another key: %v", err)
	}

	// Replay detection stays fail-closed: the same nonce under the same key
	// is rejected even though the victim key's share is nearly empty.
	if err := am.verifyHMACWithNonce(method, otherHash, ts, otherSig, "other-nonce", body); err == nil {
		t.Fatal("replayed nonce was accepted")
	}

	// Recovery: once the filling key's entries age out of the replay window,
	// its share frees up and the key works again without operator action.
	am.nonceMu.Lock()
	for n, exp := range am.seenNonces[fillHash] {
		am.seenNonces[fillHash][n] = exp.Add(-NonceMaxAge - time.Minute)
	}
	am.nonceMu.Unlock()
	fillSig2 := computeSingleHMACSig(secret, method, fillHash, ts, "fill-nonce-2", body)
	if err := am.verifyHMACWithNonce(method, fillHash, ts, fillSig2, "fill-nonce-2", body); err != nil {
		t.Fatalf("key should recover after its expired share is evicted: %v", err)
	}
}
