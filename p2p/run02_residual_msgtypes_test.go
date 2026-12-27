// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// Regression test for residual cases of
// qau.p2p/das-msgtype-unregistered-badmessage-penalty (fresh-2026-12-16
// run-02): MsgTypeQTDPartialSeal (27) and MsgTypeProofOfWork (14) must be
// registered so honest frames are not rejected as protocol violations.
func TestRun02ResidualQTDSealAndPowValidatorsRegistered(t *testing.T) {
	v := NewMessageValidator()

	// Partial seal: slot(8) || validatorIndex(8) || sigLen(4) || sig(10)
	sealPayload := make([]byte, 20+10)
	binary.BigEndian.PutUint32(sealPayload[16:20], 10)
	sealHdr := make([]byte, MsgHeaderSize)
	sealHdr[0] = MsgTypeQTDPartialSeal
	binary.BigEndian.PutUint32(sealHdr[1:5], uint32(len(sealPayload)))
	if err := v.ValidateRawMessage(sealHdr); err != nil {
		t.Fatalf("registered partial seal header rejected: %v", err)
	}
	sealMsg := &Message{Type: MsgTypeQTDPartialSeal, Payload: sealPayload, Timestamp: time.Now()}
	if err := v.ValidateMessage(sealMsg); err != nil {
		t.Fatalf("well-formed partial seal rejected: %v", err)
	}

	// Oversized declared sigLen still fails format validation.
	badSeal := make([]byte, 20+4)
	binary.BigEndian.PutUint32(badSeal[16:20], 4097)
	badMsg := &Message{Type: MsgTypeQTDPartialSeal, Payload: badSeal, Timestamp: time.Now()}
	if err := v.ValidateMessage(badMsg); !errors.Is(err, ErrInvalidMessageFormat) {
		t.Fatalf("oversized partial seal sigLen: err=%v, want ErrInvalidMessageFormat", err)
	}

	// Proof-of-work handshake nonce: 8-byte payload.
	powPayload := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	powHdr := make([]byte, MsgHeaderSize)
	powHdr[0] = MsgTypeProofOfWork
	binary.BigEndian.PutUint32(powHdr[1:5], 8)
	if err := v.ValidateRawMessage(powHdr); err != nil {
		t.Fatalf("registered PoW header rejected: %v", err)
	}
	powMsg := &Message{Type: MsgTypeProofOfWork, Payload: powPayload, Timestamp: time.Now()}
	if err := v.ValidateMessage(powMsg); err != nil {
		t.Fatalf("well-formed PoW nonce rejected: %v", err)
	}
}
