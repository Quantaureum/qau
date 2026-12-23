// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

// Regression tests for qau-rpc.ratelimit.shared-method-bucket-cross-client-
// denial (fresh-2026-12-16 run-02): per-method token buckets must be scoped
// per client IP, with the node-wide GlobalRateLimit retained as the backstop
// and the tracked-bucket map kept memory-bounded.

// run02ScopeDrain consumes n paced requests from one address for one method
// and returns how many were allowed. Pausing every 25 requests lets fast
// buckets refill (a token bucket's throughput is bounded by BurstSize per
// clock tick, not by its nominal rate — this bites hardest on Windows, whose
// timer granularity is coarse), so unlimited buckets never run dry while a
// 1 req/s bucket gains only microtokens across the whole run. Same shaping
// as the R107 drain helper, kept local so this file is self-contained.
func run02ScopeDrain(rl *RateLimiter, remoteAddr, method string, n int) int {
	allowed := 0
	for i := 0; i < n; i++ {
		if i > 0 && i%25 == 0 {
			time.Sleep(2 * time.Millisecond)
		}
		req := httptest.NewRequest("POST", "/", nil)
		req.RemoteAddr = remoteAddr
		if err := rl.Allow(req, method); err == nil {
			allowed++
		}
	}
	return allowed
}

// TestRun02_MethodBucketScopedPerClient: one client draining its own
// eth_call budget must not deny eth_call to another client. Before the fix
// the bucket was keyed by method name alone, so the attacker's drain emptied
// the single node-wide bucket and the victim was rejected with "rate limit
// exceeded".
func TestRun02_MethodBucketScopedPerClient(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	cfg.GlobalRateLimit = 1000000 // effectively unlimited: the backstop is not under test here
	cfg.PerIPRateLimit = 1000000  // isolate the per-method buckets
	cfg.BurstSize = 50
	cfg.PerMethodRateLimit = map[string]int{"eth_call": 1}
	cfg.ViolationsBeforeBan = 1000 // bucket exhaustion only, no bans
	rl := NewRateLimiter(cfg)

	const attackerAddr = "203.0.113.10:1111"
	const victimAddr = "203.0.113.11:2222"
	const attempts = 300

	// The attacker drains its OWN eth_call bucket (50-token burst, 1 req/s
	// refill): roughly BurstSize requests get through, the rest are throttled.
	if allowed := run02ScopeDrain(rl, attackerAddr, "eth_call", attempts); allowed > r107Burst+5 {
		t.Fatalf("attacker should be throttled by its own method bucket: allowed %d/%d", allowed, attempts)
	}

	// Cross-client denial regression: the victim's eth_call must still be
	// served from the victim's own untouched bucket.
	req := httptest.NewRequest("POST", "/", nil)
	req.RemoteAddr = victimAddr
	if err := rl.Allow(req, "eth_call"); err != nil {
		t.Fatalf("victim denied eth_call after attacker drained its own bucket: %v", err)
	}

	// Parity: the victim's own bucket still enforces the same per-method
	// limit for the victim's subsequent traffic.
	if allowed := run02ScopeDrain(rl, victimAddr, "eth_call", attempts); allowed > r107Burst+5 {
		t.Fatalf("victim's own method bucket must still be limited: allowed %d/%d", allowed, attempts)
	}
}

// TestRun02_MethodBucketCapacityBounded pins the memory bound of the
// per-client method-bucket map: tracked (IP, method) keys never exceed
// MaxTrackedIPs, mirroring the per-IP map's cap. Beyond the cap, requests
// are rejected fail-closed (L9-017 parity) instead of growing the map.
func TestRun02_MethodBucketCapacityBounded(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	cfg.GlobalRateLimit = 1000000
	cfg.PerIPRateLimit = 1000000
	cfg.BurstSize = 50
	cfg.PerMethodRateLimit = map[string]int{"eth_call": 1}
	cfg.MaxTrackedIPs = 8
	cfg.ViolationsBeforeBan = 1000
	rl := NewRateLimiter(cfg)

	// Far more distinct clients than the cap, paced so the global bucket
	// keeps up: the map must stay at the cap.
	for i := 0; i < 200; i++ {
		if i > 0 && i%25 == 0 {
			time.Sleep(2 * time.Millisecond)
		}
		req := httptest.NewRequest("POST", "/", nil)
		req.RemoteAddr = fmt.Sprintf("203.0.113.%d:%d", i+1, i+1)
		_ = rl.Allow(req, "eth_call")
	}

	rl.mu.Lock()
	tracked := len(rl.methodLimits)
	rl.mu.Unlock()
	if tracked > 8 {
		t.Fatalf("per-method bucket map exceeded capacity cap: %d > 8", tracked)
	}
}
