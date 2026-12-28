// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"fmt"
	"testing"
)

// Regression test for p2p-host-prehandshake-prefix-slot-exhaustion
// (fresh-2026-12-16 run-07): addresses in one IPv6 /64 share a prefix quota,
// so one prefix cannot occupy the entire inbound handshake pool.
func TestRun07_HandshakeLimiterPerPrefix(t *testing.T) {
	const wantPrefixCap = 8
	l := newPerIPHandshakeLimiter(defaultMaxPerIPHandshakes)

	accepted := 0
	for i := 0; i < 11; i++ {
		ip := fmt.Sprintf("2001:db8:1:2::%x", i+1)
		for j := 0; j < defaultMaxPerIPHandshakes; j++ {
			if l.acquire(ip) {
				accepted++
			}
		}
	}
	if accepted != wantPrefixCap {
		t.Fatalf("accepted %d handshakes from one /64, want %d", accepted, wantPrefixCap)
	}

	// A different /64 must still be admitted.
	other := "2001:db8:1:3::1"
	if !l.acquire(other) {
		t.Fatal("handshake from a different /64 was rejected by the prefix quota")
	}

	// Releasing a slot in the first /64 must free prefix capacity.
	first := "2001:db8:1:2::1"
	l.release(first)
	if !l.acquire(first) {
		t.Fatal("releasing a handshake slot did not free prefix capacity")
	}

	// IPv4 addresses in the same /24 share the prefix quota too.
	l2 := newPerIPHandshakeLimiter(defaultMaxPerIPHandshakes)
	ipv4Accepted := 0
	for i := 0; i < 11; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		for j := 0; j < defaultMaxPerIPHandshakes; j++ {
			if l2.acquire(ip) {
				ipv4Accepted++
			}
		}
	}
	if ipv4Accepted != wantPrefixCap {
		t.Fatalf("accepted %d handshakes from one /24, want %d", ipv4Accepted, wantPrefixCap)
	}
}
