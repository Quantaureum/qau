package rpc

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// TestRun11WSConnLimitUsesTrustedProxyClientIP verifies that the WebSocket
// per-IP connection bucket is keyed on the client IP resolved through the
// trusted-proxy configuration, not on the raw TCP peer address. Behind a
// TLS-terminating reverse proxy every client shares the proxy's RemoteAddr,
// which collapses all clients into a single 100-connection bucket.
func TestRun11WSConnLimitUsesTrustedProxyClientIP(t *testing.T) {
	ws := NewWebSocketServer(&Server{trustedProxies: []string{"127.0.0.1"}})
	ws.SetShutdownTimeout(3 * time.Second)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	go func() { _ = ws.Start(addr) }()
	time.Sleep(200 * time.Millisecond)

	clientConn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("net.Dial failed: %v", err)
	}
	defer clientConn.Close()

	handshake := fmt.Sprintf(
		"GET / HTTP/1.1\r\n" +
			"Host: 127.0.0.1\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
			"Sec-WebSocket-Version: 13\r\n" +
			"Origin: http://127.0.0.1\r\n" +
			"X-Forwarded-For: 203.0.113.10\r\n" +
			"\r\n")
	if _, err := clientConn.Write([]byte(handshake)); err != nil {
		t.Fatalf("handshake write failed: %v", err)
	}
	br := bufio.NewReader(clientConn)
	respLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("reading handshake response failed: %v", err)
	}
	if !strings.Contains(respLine, "101") {
		t.Fatalf("expected 101 Switching Protocols, got: %s", respLine)
	}

	// Wait for handleConnection to register the per-IP bucket.
	deadline := time.Now().Add(3 * time.Second)
	for {
		ws.connCountPerIPMu.Lock()
		forwarded := ws.connCountPerIP["203.0.113.10"]
		rawPeer := ws.connCountPerIP["127.0.0.1"]
		ws.connCountPerIPMu.Unlock()
		if forwarded > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("per-IP bucket not keyed on trusted-proxy client IP: forwarded=%d rawPeer=%d", forwarded, rawPeer)
		}
		time.Sleep(20 * time.Millisecond)
	}

	ws.Stop()
}
