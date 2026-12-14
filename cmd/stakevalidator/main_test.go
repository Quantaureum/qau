// Quantaureum Node source, version 1.0.0.
package main

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/rpc"
)

// TestBuildAuthNoncePassesParseAuthNonceDeadline pins the P2-1 contract
// (GHSA-gfjj R1 review): the nonce this tool embeds in qau_stake requests
// MUST pass the node-side rpc.ParseAuthNonceDeadline gate, i.e. the
// "<unixDeadline>:<random, at least 16 characters (this tool emits 32 hex chars from 16 random bytes)>" format with the deadline inside
// the 10-minute validity window. A bare unix timestamp used to be emitted
// here and was rejected end-to-end.
func TestBuildAuthNoncePassesParseAuthNonceDeadline(t *testing.T) {
	now := time.Now()
	nonce, err := buildAuthNonce(now)
	if err != nil {
		t.Fatalf("buildAuthNonce: %v", err)
	}
	deadline, err := rpc.ParseAuthNonceDeadline(nonce, now)
	if err != nil {
		t.Fatalf("buildAuthNonce output %q rejected by ParseAuthNonceDeadline: %v", nonce, err)
	}
	if !deadline.After(now) {
		t.Fatalf("deadline %s should be in the future relative to %s", deadline, now)
	}
}
