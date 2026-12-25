package p2p

import "testing"

func TestGHSAXwvpClientHandshakeTranscriptBindsNonceAndTimestamp(t *testing.T) {
	pub := make([]byte, 16)
	pub[0] = 0x42
	a := clientHandshakeTranscript(pub, 123, 1000)
	b := clientHandshakeTranscript(pub, 124, 1000)
	c := clientHandshakeTranscript(pub, 123, 1001)
	if string(a) == string(b) || string(a) == string(c) {
		t.Fatal("handshake transcript does not bind PoW nonce and timestamp")
	}
	if !isHandshakeTimestampFresh(1000, 1000) || isHandshakeTimestampFresh(1000, 1301) {
		t.Fatal("handshake timestamp freshness window incorrect")
	}
}
