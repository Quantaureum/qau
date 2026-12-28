// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"strings"
	"testing"
	"time"
)

// Regression test for qau.rpc.hmac-nonce-cache-unbounded-nonce-length
// (fresh-2026-12-16 run-04): the HMAC replay cache must reject nonces longer
// than authNonceMaxLen so a single authenticated client cannot inflate the
// heap with megabyte-sized map keys.
func TestRun04_HMACReplayCacheRejectsOversizedNonce(t *testing.T) {
	am, secret, _ := newBatchTestAuthManager(t)
	defer am.Stop()

	keyHash := hashAPIKey("key-oversized")
	method := "admin_nodeInfo"
	body := []byte(`{}`)
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	oversized := strings.Repeat("a", authNonceMaxLen+1)

	sig := computeSingleHMACSig(secret, method, keyHash, ts, oversized, body)
	if err := am.verifyHMACWithNonce(method, keyHash, ts, sig, oversized, body); err == nil {
		t.Fatal("oversized HMAC nonce must be rejected")
	}

	am.nonceMu.Lock()
	stored := 0
	for n := range am.seenNonces[keyHash] {
		if len(n) > authNonceMaxLen {
			stored++
		}
	}
	am.nonceMu.Unlock()
	if stored != 0 {
		t.Fatalf("oversized nonce was stored in the replay cache: %d entries", stored)
	}
}
