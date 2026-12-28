// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"strings"
	"testing"
	"time"
)

func TestR26_HTTPBatchChargesRateLimiterBeforeWhitelistReject(t *testing.T) {
	srv, stop := newOBS15Server(t)
	defer stop()

	rl := NewRateLimiter(&RateLimitConfig{
		Enabled:         true,
		GlobalRateLimit: 1,
		PerIPRateLimit:  100,
		BurstSize:       2,
		Window:          time.Minute,
	})
	defer rl.Stop()
	srv.rateLimiter = rl

	body := `[{"jsonrpc":"2.0","id":1,"method":"eth_chainId"},{"jsonrpc":"2.0","id":2,"method":"eth_blockNumber"}]`
	first := postOBS15(t, srv, body, "203.0.113.9:12345")
	if !strings.Contains(first, "IP address not allowed") {
		t.Fatalf("first off-allowlist batch should be whitelist-rejected, got: %s", first)
	}
	second := postOBS15(t, srv, body, "203.0.113.9:12345")
	if !strings.Contains(second, "rate limit exceeded") {
		t.Fatalf("second off-allowlist batch was not rate-limited; whitelist reject skipped the limiter: %s", second)
	}
}
