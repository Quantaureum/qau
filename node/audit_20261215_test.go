// Quantaureum Node source, version 1.0.0.
package node

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/rpc"
)

// Regression test for the 2026-12-15 audit finding: eth_feeHistory with
// newestBlock=MaxUint64 and blockCount=1 spun `for i := oldest; i <= newest; i++`
// forever because i++ wrapped to 0.
func TestAudit_FeeHistoryMaxUint64Terminates(t *testing.T) {
	bs := block.NewBlockStore(db.NewMemDB())
	a := &feeHistoryReaderAdapter{blockStore: bs}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = a.GetFeeHistory(1, ^uint64(0), nil)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("GetFeeHistory(1, MaxUint64) did not terminate")
	}
}

// Regression test for the 2026-12-15 audit finding: hot-reloading rate-limit
// settings replaced the limiter config with defaults and dropped
// TrustedProxies, collapsing all proxied clients onto the proxy IP.
func TestAudit_RateLimitReloadKeepsTrustedProxies(t *testing.T) {
	base := rpc.DefaultRateLimitConfig()
	base.GlobalRateLimit = 100000
	base.PerIPRateLimit = 1
	base.BurstSize = 1
	base.ViolationsBeforeBan = 100
	base.BanDuration = time.Minute
	base.TrustedProxies = []string{"127.0.0.1"}
	rl := rpc.NewRateLimiter(base)
	rl.SetEnabled(true)
	n := &Node{rateLimiter: rl}
	oldCfg := &Config{RPCTrustedProxies: []string{"127.0.0.1"}}
	newCfg := &Config{
		RPCTrustedProxies:      []string{"127.0.0.1"},
		PerIPRequestsPerSecond: 1,
		RateLimitBurstSize:     1,
	}
	n.reloadRPCRateLimits(oldCfg, newCfg)

	req := func(xff string) error {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = "127.0.0.1:5555"
		r.Header.Set("X-Forwarded-For", xff)
		return rl.Allow(r, "eth_chainId")
	}
	if err := req("203.0.113.1"); err != nil {
		t.Fatalf("first proxied client denied: %v", err)
	}
	// Refill the global bucket (BurstSize=1) while each per-IP bucket stays
	// below one token (PerIPRateLimit=1/s).
	time.Sleep(25 * time.Millisecond)
	if err := req("203.0.113.2"); err != nil {
		t.Fatalf("second proxied client denied after reload (trusted proxy lost?): %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	if err := req("203.0.113.1"); err == nil {
		t.Fatal("second request from the same proxied client should be rate limited")
	}
}

// Regression test for the unbounded validator-key block dedupe map.
func TestAudit_AppliedVKBlocksIsBounded(t *testing.T) {
	appliedVKBlocksMu.Lock()
	appliedVKBlocks = make(map[[32]byte]struct{})
	appliedVKBlocksOrder = nil
	appliedVKBlocksMu.Unlock()
	n := &Node{}
	for i := 0; i < maxAppliedVKBlocks+500; i++ {
		var h [32]byte
		copy(h[:], []byte(fmt.Sprintf("block-%08d", i)))
		if !n.markVKBlockApplied(h) {
			t.Fatalf("fresh hash %d reported as duplicate", i)
		}
	}
	appliedVKBlocksMu.Lock()
	defer appliedVKBlocksMu.Unlock()
	if len(appliedVKBlocks) > maxAppliedVKBlocks {
		t.Fatalf("appliedVKBlocks grew to %d entries, cap is %d", len(appliedVKBlocks), maxAppliedVKBlocks)
	}
}
