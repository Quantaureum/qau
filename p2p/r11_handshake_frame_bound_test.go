// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// r11HandshakeConn serves a fixed byte stream to readHandshakeMessage.
type r11HandshakeConn struct {
	bytes.Reader
}

func (c *r11HandshakeConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c *r11HandshakeConn) Close() error                       { return nil }
func (c *r11HandshakeConn) LocalAddr() net.Addr                { return nil }
func (c *r11HandshakeConn) RemoteAddr() net.Addr               { return nil }
func (c *r11HandshakeConn) SetDeadline(t time.Time) error      { return nil }
func (c *r11HandshakeConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *r11HandshakeConn) SetWriteDeadline(t time.Time) error { return nil }

func r11HandshakeConnFrom(data []byte) *r11HandshakeConn {
	return &r11HandshakeConn{Reader: *bytes.NewReader(data)}
}

// Run-11 audit: handshake status frames are read before any PoW/QNR/challenge
// check yet trusted the general 10 MB MaxMsgSize. A handshake frame must be
// bounded to the handshake message size and rejected before its payload is
// allocated.
func TestRun11_HandshakeFrameRejectsOversizedDeclaration(t *testing.T) {
	header := make([]byte, MsgHeaderSize)
	header[0] = MsgTypeStatus
	binary.BigEndian.PutUint32(header[1:5], 1<<20)
	binary.BigEndian.PutUint64(header[5:13], uint64(time.Now().UnixNano()))

	_, err := readHandshakeMessage(r11HandshakeConnFrom(header))
	if err == nil {
		t.Fatal("oversized handshake frame was accepted")
	}
	if !strings.Contains(err.Error(), "handshake message too large") {
		t.Fatalf("oversized handshake frame was not rejected before reading its payload: %v", err)
	}
}

// Run-11 audit: a compressed handshake frame may expand up to 16 MB during
// DecodeMessage. Its declared decompressed size must be bounded too.
func TestRun11_HandshakeFrameRejectsOversizedDecompressedPayload(t *testing.T) {
	big := make([]byte, 512*1024)
	encoded, err := EncodeMessage(MsgTypeQNR, big)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if encoded[0]&MsgFlagCompressed == 0 {
		t.Fatal("precondition: the fixture frame must be compressed")
	}

	if msg, err := readHandshakeMessage(r11HandshakeConnFrom(encoded)); err == nil {
		t.Fatalf("compressed handshake frame expanded to %d bytes was accepted", len(msg.Payload))
	}
}
