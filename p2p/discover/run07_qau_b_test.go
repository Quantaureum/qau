// Quantaureum Node source, version 1.0.0.
package discover

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// Regression test for p2p-discovery-unsolicited-pong-cookie-cache-poison
// (fresh-2026-12-16 run-07): an unsolicited PONG must never populate or
// replace the wire-auth cookie cache entry for its source address.
func TestRun07_UnsolicitedPongDoesNotPoisonCookieCache(t *testing.T) {
	tr := newWireAuthTestTransport(true)
	tr.pending = make(map[uint32]*pendingRequest)

	addr := wireAuthTestAddr("198.51.100.20", 30303)

	// Preserve a legitimate cookie for the address.
	legit := tr.issueWireAuthCookie(addr)
	if legit == nil {
		t.Fatal("test setup: cookie issuance failed")
	}
	tr.rememberWireAuthCookie(addr, legit)

	// Unsolicited PONG with a forged trailer from the same address.
	forged := &wireAuthCookie{Timestamp: legit.Timestamp, Nonce: legit.Nonce + 1, MAC: make([]byte, wireAuthMACSize)}
	echo := make([]byte, wireAuthPongEchoSize)
	payload := make([]byte, 4+wireAuthPongEchoSize+wireAuthTrailerSize)
	binary.BigEndian.PutUint32(payload[:4], 0xdeadbeef)
	copy(payload[4:], echo)
	copy(payload[4+wireAuthPongEchoSize:], forged.encode())

	tr.handlePong(addr, payload)

	cached := tr.wireAuthCookieFor(addr)
	if cached == nil {
		t.Fatal("legitimate cookie was flushed by an unsolicited PONG")
	}
	if cached.Nonce != legit.Nonce {
		t.Fatal("unsolicited PONG replaced the cached cookie (cache poisoning)")
	}

	// An unsolicited PONG to a fresh address must not create an entry either.
	fresh := wireAuthTestAddr("198.51.100.21", 30303)
	freshCookie := tr.issueWireAuthCookie(fresh)
	if freshCookie == nil {
		t.Fatal("test setup: cookie issuance failed")
	}
	payload2 := make([]byte, 4+wireAuthPongEchoSize+wireAuthTrailerSize)
	binary.BigEndian.PutUint32(payload2[:4], 0xcafebabe)
	copy(payload2[4+wireAuthPongEchoSize:], freshCookie.encode())
	tr.handlePong(fresh, payload2)
	if tr.wireAuthCookieFor(fresh) != nil {
		t.Fatal("unsolicited PONG populated the cookie cache for a new address")
	}
}

// Regression test for p2p-discovery-unsolicited-pong-cookie-cache-poison:
// a PONG that matches an outstanding request from the expected address still
// captures the cookie.
func TestRun07_SolicitedPongCapturesCookie(t *testing.T) {
	tr := newWireAuthTestTransport(true)
	addr := wireAuthTestAddr("198.51.100.22", 30303)

	reqID := uint32(0x11223344)
	tr.pending = map[uint32]*pendingRequest{
		reqID: {expectedAddr: addr, callback: func(any, error) {}},
	}
	cookie := tr.issueWireAuthCookie(addr)
	if cookie == nil {
		t.Fatal("test setup: cookie issuance failed")
	}
	payload := make([]byte, 4+wireAuthPongEchoSize+wireAuthTrailerSize)
	binary.BigEndian.PutUint32(payload[:4], reqID)
	copy(payload[4+wireAuthPongEchoSize:], cookie.encode())

	tr.handlePong(addr, payload)

	cached := tr.wireAuthCookieFor(addr)
	if cached == nil {
		t.Fatal("solicited PONG must capture the cookie for the expected address")
	}
	if cached.Nonce != cookie.Nonce {
		t.Fatal("captured cookie does not match the PONG trailer")
	}
}

// Regression test for p2p-discovery-verification-pending-map-exhaustion
// (fresh-2026-12-16 run-07): the global verification-PING cap must be
// enforced, and verification requests must not evict existing pending work.
func TestRun07_VerificationPendingBudgetEnforced(t *testing.T) {
	tr := &UDPTransport{
		pending:              make(map[uint32]*pendingRequest),
		verificationInFlight: make(map[string]int),
	}

	count := 0
	for a := 0; a < 40 && count < maxConcurrentVerificationPINGs; a++ {
		ip := net.IPv4(203, byte(a+1), 113, 7).String()
		for j := 0; j < maxConcurrentVerificationPINGsPerIP && count < maxConcurrentVerificationPINGs; j++ {
			if !tr.tryAcquireVerificationSlot(ip) {
				t.Fatalf("acquire %d for %s failed before global cap", count+1, ip)
			}
			count++
		}
	}
	blockedIP := net.IPv4(198, 51, 100, 9).String()
	if tr.tryAcquireVerificationSlot(blockedIP) {
		t.Fatal("global verification cap not enforced: slot acquired past maxConcurrentVerificationPINGs")
	}

	// A full pending table must reject a verification request instead of
	// evicting an existing legitimate entry.
	tr2 := &UDPTransport{pending: make(map[uint32]*pendingRequest)}
	const maxPending = 1000
	for i := 0; i < maxPending; i++ {
		tr2.pending[uint32(i+1)] = &pendingRequest{deadline: time.Time{}}
	}
	if tr2.tryRegisterPending(0xffffffff, func(any, error) {}, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 1}, nil) {
		t.Fatal("verification request registered into a full pending table")
	}
	if _, ok := tr2.pending[1]; !ok {
		t.Fatal("existing pending entry was evicted by a verification request")
	}
	if len(tr2.pending) != maxPending {
		t.Fatalf("pending table size = %d, want %d", len(tr2.pending), maxPending)
	}
}
