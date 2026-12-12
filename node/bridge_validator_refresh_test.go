// Quantaureum Node source, version 1.0.0.
// Package node — VOXY-F4 regression tests.
//
// Verifies the fix for the externally reported bridge finding:
//
//	node.RefreshBridgeValidators silently early-returned when the QPOS
//	validator-set query failed (or the set was empty), leaving the bridge
//	trust set frozen on the previous epoch's set with NO error log and NO
//	metric — a staleness operators could not observe.
//
// After the fix the retained (old) trust set is kept — fail-safe, never
// reset on a query error — but every failure is recorded: an ERROR-level
// audit log plus a consecutive-failure counter exposed as the
// qau_bridge_validator_refresh_failures Prometheus gauge; a successful
// refresh resets it to 0.
package node

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/quantaureum/qau/bridge"
)

// TestVOXY_F4_RefreshFailuresAccumulateAndReset exercises the guard the
// refresh path now uses: consecutive failures accumulate (exposed on the
// bridge metrics gauge) and a success resets the counter to zero.
func TestVOXY_F4_RefreshFailuresAccumulateAndReset(t *testing.T) {
	g := newBridgeRefreshGuard(bridge.NewBridgeMetrics())

	// Simulate three consecutive refresh failures (query error / empty set).
	if got, _ := g.recordFailure("validator set query failed: boom"); got != 1 {
		t.Fatalf("first failure: consecutive count = %d, want 1", got)
	}
	g.recordFailure("validator set empty")
	if got, _ := g.recordFailure("validator set nil"); got != 3 {
		t.Fatalf("third failure: consecutive count = %d, want 3", got)
	}

	if gauge := testutil.ToFloat64(g.metrics.ValidatorRefreshFailures); gauge != 3 {
		t.Fatalf("VOXY-F4 REGRESSION: gauge = %v, want 3 (refresh failures must be observable)", gauge)
	}

	// A successful refresh resets the counter and the gauge.
	if got := g.recordSuccess(); got != 0 {
		t.Fatalf("after success: consecutive count = %d, want 0", got)
	}
	if gauge := testutil.ToFloat64(g.metrics.ValidatorRefreshFailures); gauge != 0 {
		t.Fatalf("after success: gauge = %v, want 0", gauge)
	}
}

// TestVOXY_F4_FailureReasonIsAudited pins that the audit log line carries
// the failure reason (checked via the guard's formatted reason — the log
// call itself goes through the structured node logger; the guard returns
// the rendered message so callers cannot silently drop it).
func TestVOXY_F4_FailureReasonIsAudited(t *testing.T) {
	g := newBridgeRefreshGuard(nil) // nil metrics must be nil-safe

	_, msg := g.recordFailure("GetValidatorSet: disk error")
	if !strings.Contains(msg, "GetValidatorSet: disk error") {
		t.Fatalf("failure message must carry the reason, got: %q", msg)
	}
	if got, _ := g.recordFailure("second failure"); got != 2 {
		t.Fatalf("nil-metrics guard must still count: %d, want 2", got)
	}
}
