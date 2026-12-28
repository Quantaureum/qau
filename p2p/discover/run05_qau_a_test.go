// Quantaureum Node source, version 1.0.0.
package discover

import (
	"context"
	"encoding/binary"
	"net"
	"testing"

	"github.com/quantaureum/qau/p2p/enode"
)

// Regression test for
// qau.p2p.discover.allowPing-source-spoof-map-growth
// (fresh-2026-12-16 run-05): the PING rate-limiter map must stay hard-capped
// even when every source IP is unique and no entry is expired yet.
func TestRun05_AllowPingMapHardCapped(t *testing.T) {
	transport := &UDPTransport{}
	for i := 0; i < rateLimiterMaxEntries*5; i++ {
		ip := net.IPv4(198, 51, byte(i>>8), byte(i))
		if !transport.allowPing(ip.String()) {
			t.Fatalf("first PING from fresh IP %s must be allowed", ip.String())
		}
	}
	transport.rateLimiterMu.Lock()
	size := len(transport.pingRateLimiter)
	transport.rateLimiterMu.Unlock()
	if size > rateLimiterMaxEntries {
		t.Fatalf("pingRateLimiter grew to %d entries, exceeding hard cap %d", size, rateLimiterMaxEntries)
	}
}

// Regression test for
// qau.p2p.discover.verification-semaphore-spoofed-source-budget
// (fresh-2026-12-16 run-05): a spoofed-source PING flood must not starve honest
// peers' endpoint verification. Even after 100 verification attempts from
// spoofed sources, a fresh source IP must still get its verification PING
// scheduled.
func TestRun05_SpoofedPingFloodDoesNotStarveVerification(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	self := enode.NewNode(enode.ID{0x02}, net.ParseIP("127.0.0.1"), 40001, 40001)
	transport := &UDPTransport{
		conn:                 conn,
		localNode:            self,
		pending:              make(map[uint32]*pendingRequest),
		ctx:                  ctx,
		cancel:               cancel,
		verificationInFlight: make(map[string]int),
	}
	defer transport.Close()

	payload := make([]byte, 4+32)
	copy(payload[4:], enode.ID{0x77}.Bytes())
	seq := uint32(1)
	// 25 spoofed sources x 4 in-flight slots = the full legacy 100-slot
	// process-global semaphore.
	for i := 0; i < 25; i++ {
		from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, byte(10+i)), Port: 40000}
		for j := 0; j < 4; j++ {
			binary.BigEndian.PutUint32(payload[:4], seq)
			seq++
			transport.handlePing(from, payload)
		}
	}

	honest := &net.UDPAddr{IP: net.ParseIP("127.0.0.250"), Port: 40000}
	binary.BigEndian.PutUint32(payload[:4], seq)
	transport.handlePing(honest, payload)

	transport.rateLimiterMu.Lock()
	got := transport.verificationInFlight[honest.IP.String()]
	transport.rateLimiterMu.Unlock()
	if got == 0 {
		t.Fatal("honest source got no verification PING after spoofed-source flood: verification budget can be monopolized")
	}
}
