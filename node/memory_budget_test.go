// Quantaureum Node source, version 1.0.0.
package node

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/quantaureum/qau/qaudb/cache"
	"github.com/quantaureum/qau/types"
)

// Tests for the full-replay memory budget fixes:
//  1. the multi-level cache config must wire the L3 tier (it previously
//     defaulted to a zero capacity, which the cache constructor promotes to
//     a degenerate 1-slot LRU with a boot-time warning), and the tier TTLs
//     must come from the config (the single TTL field was never read by
//     cache.NewMultiLevelCache, so entries never expired);
//  2. the in-memory receipt gas cache must stay bounded (it previously grew
//     one entry per executed transaction for the whole process lifetime);
//  3. the QAU_GOMEMLIMIT_MB soft-memory-limit parser mirrors the
//     QAU_MEMORY_THRESHOLD_MB contract (unset = off, invalid = off + warn).

// TestDefaultConfigCacheL3Wired locks the default L3 tier configuration:
// a deployment that never touches cacheConfig in its JSON must get a real
// L3 tier, not the degenerate 1-slot LRU the zero capacity promotes to.
func TestDefaultConfigCacheL3Wired(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.CacheConfig.L3MaxSize <= 1 {
		t.Fatalf("DefaultConfig CacheConfig.L3MaxSize = %d, want > 1 (zero value degrades to a 1-slot LRU with a boot warning)", cfg.CacheConfig.L3MaxSize)
	}
	if cfg.CacheConfig.L3MaxMemory <= 0 {
		t.Fatalf("DefaultConfig CacheConfig.L3MaxMemory = %d, want > 0", cfg.CacheConfig.L3MaxMemory)
	}
	if cfg.CacheConfig.TTLSeconds <= 0 {
		t.Fatalf("DefaultConfig CacheConfig.TTLSeconds = %d, want > 0", cfg.CacheConfig.TTLSeconds)
	}
}

// TestNewMultiLevelCacheConfigWiresL3AndTTL verifies the extracted config
// builder: the L3 tier gets a positive capacity and memory limit, and all
// three tier TTLs are populated from TTLSeconds (cache.NewMultiLevelCache
// reads L*TTL, not the single TTL field).
func TestNewMultiLevelCacheConfigWiresL3AndTTL(t *testing.T) {
	cfg := newMultiLevelCacheConfig(DefaultConfig().CacheConfig)
	if cfg.L3MaxSize <= 1 {
		t.Fatalf("L3MaxSize = %d, want > 1", cfg.L3MaxSize)
	}
	if cfg.L3MaxMemory <= 0 {
		t.Fatalf("L3MaxMemory = %d, want > 0", cfg.L3MaxMemory)
	}
	wantTTL := secondsToTTL(DefaultConfig().CacheConfig.TTLSeconds)
	if cfg.L1TTL != wantTTL || cfg.L2TTL != wantTTL || cfg.L3TTL != wantTTL {
		t.Fatalf("tier TTLs not wired from TTLSeconds: L1=%v L2=%v L3=%v want=%v", cfg.L1TTL, cfg.L2TTL, cfg.L3TTL, wantTTL)
	}

	// End-to-end through the real constructor: the L3 tier must hold more
	// than one entry (with the old zero capacity the second Put evicted the
	// first). This is the observable form of the "capacity=0; promoting to 1"
	// boot warning the node used to emit.
	mc := cache.NewMultiLevelCache(cfg)
	const probes = 4
	for i := 0; i < probes; i++ {
		key := "l3-probe-" + string(rune('a'+i))
		mc.PutCold(key, []byte{byte(i)})
	}
	for i := 0; i < probes; i++ {
		key := "l3-probe-" + string(rune('a'+i))
		if v, ok := mc.Get(key); !ok || v == nil {
			t.Fatalf("L3 tier lost entry %q after %d puts — tier capacity is degenerate", key, probes)
		}
	}
}

// TestRecordReceiptGasUsedBounded locks the receipt-cache bound: recording
// far more receipts than the cap must leave the map at the cap, not grow
// with the replayed transaction count.
func TestRecordReceiptGasUsedBounded(t *testing.T) {
	n := &Node{}
	total := maxReceiptCacheEntries + 500
	for i := 0; i < total; i++ {
		var h types.Hash
		h[0] = byte(i)
		h[1] = byte(i >> 8)
		n.recordReceiptGasUsed(h, uint64(i)+1)
	}
	n.receiptCacheMu.RLock()
	got := len(n.receiptCache)
	n.receiptCacheMu.RUnlock()
	if got != maxReceiptCacheEntries {
		t.Fatalf("receiptCache size = %d after %d records, want capped at %d", got, total, maxReceiptCacheEntries)
	}
}

// TestParseGOMELimitMBUnsetIsOff locks the opt-in contract: without the env
// var the node must NOT set a Go soft memory limit (existing deployments
// keep the Go default of effectively-unlimited).
func TestParseGOMELimitMBUnsetIsOff(t *testing.T) {
	t.Setenv("QAU_GOMEMLIMIT_MB", "")
	os.Unsetenv("QAU_GOMEMLIMIT_MB")
	limitMB, ok := parseGOMELimitMB()
	if ok {
		t.Fatalf("unset env: got limit %dMB, want off", limitMB)
	}
	t.Setenv("QAU_GOMEMLIMIT_MB", "")
	if _, ok := parseGOMELimitMB(); ok {
		t.Fatalf("empty env: got a limit, want off (repo-wide empty=unset convention)")
	}
}

// TestParseGOMELimitMBValidOverride covers the 24GB-host case: the operator
// pins the GC soft limit below the machine's OOM line so the GC paces and
// the scavenger returns freed memory instead of the process being killed.
func TestParseGOMELimitMBValidOverride(t *testing.T) {
	t.Setenv("QAU_GOMEMLIMIT_MB", "20480")
	limitMB, ok := parseGOMELimitMB()
	if !ok || limitMB != 20480 {
		t.Fatalf("env override: got (%d, %v), want (20480, true)", limitMB, ok)
	}
}

// TestParseGOMELimitMBInvalidIsOffAndWarns covers the invalid-value
// contract: non-numeric, <=0 and overflowing values must disable the limit
// AND emit a warning mentioning the env var, so a mistyped override cannot
// silently change GC behavior.
func TestParseGOMELimitMBInvalidIsOffAndWarns(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	for _, tc := range []string{"abc", "0", "-5", "12.5", " 4096", "99999999999999999999"} {
		t.Setenv("QAU_GOMEMLIMIT_MB", tc)
		if limitMB, ok := parseGOMELimitMB(); ok {
			t.Fatalf("invalid env %q: got limit %dMB, want off", tc, limitMB)
		}
	}
	if !strings.Contains(buf.String(), "QAU_GOMEMLIMIT_MB") {
		t.Fatalf("expected a warning mentioning QAU_GOMEMLIMIT_MB, got log output: %s", buf.String())
	}
}
