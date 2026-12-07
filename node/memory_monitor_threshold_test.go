// Quantaureum Node source, version 1.0.0.
package node

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"
)

// Tests for the memory monitor's configurable high-memory threshold
// (QAU_MEMORY_THRESHOLD_MB). Background: the monitor's hardcoded 2048MB
// threshold is ~6x too tight for mainnet-scale full replays, where Go alloc
// reaches ~11-12GB — every 30s tick then ran a
// full GC plus syncBuf eviction and the sync stalled. The threshold is now
// resolved once at monitor startup from the environment, defaulting to the
// historical 2048MB.

// TestParseMemoryThresholdMBDefaultWhenUnset locks the backward-compat
// contract: without the env var the monitor must keep the historical 2048MB
// threshold, so existing deployments behave exactly as before.
func TestParseMemoryThresholdMBDefaultWhenUnset(t *testing.T) {
	if memoryThresholdDefaultMB != 2048 {
		t.Fatalf("default threshold drifted: got %d, want 2048 (changing it is a compat-breaking decision)", memoryThresholdDefaultMB)
	}
	// True-unset case: t.Setenv registers a cleanup that restores whatever
	// value (if any) the surrounding environment had.
	t.Setenv("QAU_MEMORY_THRESHOLD_MB", "")
	os.Unsetenv("QAU_MEMORY_THRESHOLD_MB")
	if got := parseMemoryThresholdMB(memoryThresholdDefaultMB); got != memoryThresholdDefaultMB {
		t.Fatalf("unset env: got %d, want default %d", got, memoryThresholdDefaultMB)
	}
	// Empty string is treated the same as unset (repo-wide env convention).
	t.Setenv("QAU_MEMORY_THRESHOLD_MB", "")
	if got := parseMemoryThresholdMB(memoryThresholdDefaultMB); got != memoryThresholdDefaultMB {
		t.Fatalf("empty env: got %d, want default %d", got, memoryThresholdDefaultMB)
	}
}

// TestParseMemoryThresholdMBEnvOverride covers the large-node deployment
// case: a valid override must be honored exactly, and at the replay peak
// (~12288MB alloc) the monitor trigger predicate (allocMB > threshold) must
// stay false so GC/eviction never fires during a mainnet-scale full replay.
func TestParseMemoryThresholdMBEnvOverride(t *testing.T) {
	t.Setenv("QAU_MEMORY_THRESHOLD_MB", "16384")
	got := parseMemoryThresholdMB(memoryThresholdDefaultMB)
	if got != 16384 {
		t.Fatalf("env override: got %d, want 16384", got)
	}
	const replayPeakMB = 12288
	if replayPeakMB > got {
		t.Fatalf("monitor would still trigger at replay peak %dMB (threshold %dMB)", replayPeakMB, got)
	}
}

// TestParseMemoryThresholdMBInvalidFallsBackAndWarns covers the invalid-value
// contract: non-numeric, <=0, fractional, whitespace-padded and overflowing
// values must all fall back to the default AND emit a warning mentioning the
// env var, so a mistyped override cannot silently disable the operator's
// intent (nor silently shrink protection).
func TestParseMemoryThresholdMBInvalidFallsBackAndWarns(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	for _, tc := range []string{"abc", "0", "-5", "12.5", " 4096", "99999999999999999999"} {
		t.Setenv("QAU_MEMORY_THRESHOLD_MB", tc)
		if got := parseMemoryThresholdMB(memoryThresholdDefaultMB); got != memoryThresholdDefaultMB {
			t.Fatalf("invalid env %q: got %d, want default %d", tc, got, memoryThresholdDefaultMB)
		}
	}
	if !strings.Contains(buf.String(), "QAU_MEMORY_THRESHOLD_MB") {
		t.Fatalf("expected a warning mentioning QAU_MEMORY_THRESHOLD_MB, got log output: %s", buf.String())
	}
}
