// Quantaureum Node source, version 1.0.0.
package rpc

import (
	"testing"
	"time"
)

func TestAuditRun2NonceRetentionCoversFutureTimestampWindow(t *testing.T) {
	now := time.Now()
	// A request timestamped 5 minutes in the future is accepted by the
	// freshness gate (tsNano <= nowNano + 5m) and remains replayable until
	// ts + 5m, i.e. roughly 10 minutes after first use.
	ts := now.Add(5 * time.Minute)
	expiry := nonceExpiry(ts)
	if !expiry.After(ts.Add(5 * time.Minute)) {
		t.Fatalf("nonce expiry %s does not cover timestamp freshness end %s", expiry, ts.Add(5*time.Minute))
	}
	if expiry.Sub(now) < 10*time.Minute {
		t.Fatalf("future-stamped nonce retained only %s after first use", expiry.Sub(now))
	}
	if NonceMaxAge < 11*time.Minute {
		t.Fatalf("NonceMaxAge %s is shorter than expiry window", NonceMaxAge)
	}
}
