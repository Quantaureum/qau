// Quantaureum Node source, version 1.0.0.
package discover

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func newLoopbackTransportPair(t *testing.T) (*UDPTransport, *net.UDPConn) {
	t.Helper()
	serverConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP(server): %v", err)
	}
	clientConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		serverConn.Close()
		t.Fatalf("ListenUDP(client): %v", err)
	}
	t.Cleanup(func() {
		serverConn.Close()
		clientConn.Close()
	})
	tr := &UDPTransport{
		conn:       serverConn,
		pending:    make(map[uint32]*pendingRequest),
		wireAuthOn: true,
	}
	return tr, clientConn
}

func readUDPReply(t *testing.T, c *net.UDPConn) []byte {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 512)
	n, _, err := c.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

// Regression tests for qau/p2p/discover/udp-ping-reflection-amplification-cookie
// (run-13) and qau/p2p/discover/pong-wire-auth-cookie-reflection-amplification
// (run-16): a minimal 5-byte PING (no 32-byte node-ID echo) must not receive
// the 44-byte wire-auth cookie trailer.
func TestRun13PingWithoutEchoDoesNotAppendCookie(t *testing.T) {
	tr, client := newLoopbackTransportPair(t)
	from := client.LocalAddr().(*net.UDPAddr)

	// 5-byte PING: type byte + 4-byte reqID payload (no echo).
	minimal := make([]byte, 4)
	binary.BigEndian.PutUint32(minimal, 0x11223344)
	tr.handlePing(from, minimal)
	resp := readUDPReply(t, client)
	if len(resp) != 1+4 {
		t.Fatalf("minimal PING reply length = %d, want 5 (no cookie trailer)", len(resp))
	}

	// Standard 36-byte PING payload (reqID + 32-byte node ID) still receives
	// the wire-auth cookie.
	full := make([]byte, 4+wireAuthPongEchoSize)
	binary.BigEndian.PutUint32(full[:4], 0x55667788)
	for i := 4; i < len(full); i++ {
		full[i] = byte(i)
	}
	tr.handlePing(from, full)
	resp = readUDPReply(t, client)
	wantLen := 1 + 4 + len(full[4:]) + wireAuthTrailerSize
	if len(resp) != wantLen {
		t.Fatalf("full PING reply length = %d, want %d (with cookie trailer)", len(resp), wantLen)
	}
	if _, err := decodeWireAuthCookie(resp[len(resp)-wireAuthTrailerSize:]); err != nil {
		t.Fatalf("cookie trailer did not decode: %v", err)
	}
}

// Regression test for
// qau.p2p/discover/findnode-rate-limiter-quadratic-scan
// (fresh-2026-12-16 run-15): the FINDNODE limiter map must be hard-capped.
func TestRun15FindNodeRateLimiterHardCapped(t *testing.T) {
	tr := &UDPTransport{}
	for i := 0; i < rateLimiterMaxEntries*3; i++ {
		ip := net.IPv4(198, 51, byte(i>>8), byte(i)).String()
		if !tr.allowFindNode(ip) {
			t.Fatalf("first FINDNODE from fresh IP %s must be allowed", ip)
		}
	}
	tr.rateLimiterMu.Lock()
	size := len(tr.findNodeRateLimiter)
	tr.rateLimiterMu.Unlock()
	if size > rateLimiterMaxEntries {
		t.Fatalf("findNodeRateLimiter grew to %d entries, exceeding hard cap %d", size, rateLimiterMaxEntries)
	}
}
