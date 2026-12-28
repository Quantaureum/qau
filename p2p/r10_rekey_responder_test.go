// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
)

// TestR10_RotateKeysRejectsResponderConnection verifies that the responder
// side of an established encrypted connection is never asked to run an
// initiator-only handshake: there is no responder-side rekey protocol on an
// existing stream, so RotateKeys must refuse without touching the connection.
func TestR10_RotateKeysRejectsResponderConnection(t *testing.T) {
	serverKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	clientKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	clientPeerID := derivePeerIDFromKeyPair(clientKey)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serverCh := make(chan net.Conn, 1)
	serverErr := make(chan error, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		sc, err := performServerHandshake(raw, serverKey, false)
		if err != nil {
			serverErr <- err
			return
		}
		serverCh <- sc
	}()

	rawClient, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer rawClient.Close()
	clientConn, err := performClientHandshake(rawClient, clientKey, clientPeerID, "", computeTestPoWNonce(t, clientKey))
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	defer clientConn.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-serverCh:
	case err := <-serverErr:
		t.Fatalf("server handshake: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server handshake")
	}
	defer serverConn.Close()

	sc, ok := serverConn.(*encryptedConn)
	if !ok {
		t.Fatal("server connection is not an encryptedConn")
	}
	if sc.isInitiator {
		t.Fatal("precondition: server side must be the responder")
	}

	// Bound the call so a pre-fix responder-side handshake attempt cannot
	// block the test forever waiting for a reply that never comes.
	_ = sc.Conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	rotErr := sc.RotateKeys()
	if rotErr == nil {
		t.Fatal("RotateKeys on a responder-side connection must fail")
	}
	if !strings.Contains(rotErr.Error(), "responder-side") {
		t.Fatalf("RotateKeys on responder-side connection returned %v, want a responder-side refusal", rotErr)
	}
	_ = sc.Conn.SetDeadline(time.Time{})

	// The existing stream must remain intact and able to carry a message.
	writeErr := make(chan error, 1)
	go func() {
		_, werr := clientConn.Write([]byte("still-alive"))
		writeErr <- werr
	}()
	buf := make([]byte, 64)
	_ = sc.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, readErr := sc.Read(buf)
	if readErr != nil {
		t.Fatalf("connection unusable after refused rotation: %v", readErr)
	}
	if string(buf[:n]) != "still-alive" {
		t.Fatalf("got %q, want %q", string(buf[:n]), "still-alive")
	}
	if werr := <-writeErr; werr != nil {
		t.Fatalf("client write after refused rotation: %v", werr)
	}
}
