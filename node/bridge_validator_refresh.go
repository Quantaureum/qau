// Quantaureum Node source, version 1.0.0.
// Package node — bridge validator-set refresh failure observability
// (VOXY-F4).
package node

import (
	"fmt"
	"sync/atomic"

	"github.com/quantaureum/qau/bridge"
)

// bridgeRefreshGuard tracks consecutive bridge validator-set refresh
// failures. VOXY-F4 (2026-12-12): RefreshBridgeValidators previously
// early-returned silently when the QPOS validator-set query failed or the
// set was empty, freezing the bridge trust set on the previous epoch's set
// with no observable trace. The refresh keeps its fail-safe retention (the
// old trust set is NEVER reset on a query error — resetting could drop
// legitimate validators from the arbitration set mid-epoch), but every
// failure is now auditable:
//   - ERROR-level audit log with the failure reason,
//   - a consecutive-failure counter exposed as the
//     qau_bridge_validator_refresh_failures Prometheus gauge.
//
// A successful refresh resets the counter to 0.
type bridgeRefreshGuard struct {
	failures atomic.Uint64
	metrics  *bridge.BridgeMetrics
}

func newBridgeRefreshGuard(m *bridge.BridgeMetrics) *bridgeRefreshGuard {
	return &bridgeRefreshGuard{metrics: m}
}

// recordFailure logs the refresh failure at ERROR level (audit trail),
// increments the consecutive-failure counter, and publishes it on the
// bridge metrics gauge. Returns the new consecutive-failure count and the
// rendered audit message.
func (g *bridgeRefreshGuard) recordFailure(reason string) (uint64, string) {
	count := g.failures.Add(1)
	msg := fmt.Sprintf("bridge validator-set refresh FAILED (consecutive=%d): %s — "+
		"retaining the previous trust set; new validators cannot join and removed validators "+
		"remain trusted until a refresh succeeds", count, reason)
	nodeLog.Error("BRIDGE-VOXY-F4: %s", msg)
	g.metrics.SetValidatorRefreshFailures(count)
	return count, msg
}

// recordSuccess resets the consecutive-failure counter after a successful
// refresh (bridge validator set actually updated). Returns the post-reset
// count (always 0) so callers can log the recovery consistently.
func (g *bridgeRefreshGuard) recordSuccess() uint64 {
	g.failures.Store(0)
	g.metrics.SetValidatorRefreshFailures(0)
	return 0
}
