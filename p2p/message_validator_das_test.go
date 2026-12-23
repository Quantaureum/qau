// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/encoding"
)

// Regression tests for the P0-10 DAS validator registration: message types
// 50-53 (MsgTypeDASSampleReq / MsgTypeDASSampleResp / MsgTypeDASAttestation /
// MsgTypeDASAggregateAttest) were never registered in NewMessageValidator, so
// every inbound DAS frame died in ValidateRawMessage with ErrInvalidMessageType
// — which readLoop classifies as a ViolationBadMessage penalty against the
// honest sending peer AND its IP — before handleDASProtocol could ever route
// it. Registering explicit envelope bounds keeps honest DAS traffic flowing
// while malformed frames still fail validation (and are penalized as before).

func TestDASTypesRegistered_HonestFramesNotRejectedAsInvalidType(t *testing.T) {
	v := NewMessageValidator()

	cases := []struct {
		name    string
		msgType uint8
		payload []byte
	}{
		{"DASSampleReq", MsgTypeDASSampleReq, make([]byte, encoding.DASSampleRequestSize)},
		{"DASSampleResp", MsgTypeDASSampleResp, make([]byte, encoding.DASSampleResponseSize)},
		// 61 fixed attestation bytes + 4-byte signature length prefix: the
		// decoder's minimum for an empty signature (ENCODING-P0-02).
		{"DASAttestation", MsgTypeDASAttestation, make([]byte, 65)},
		{"DASAggregateAttest", MsgTypeDASAggregateAttest, make([]byte, 20)},
	}
	for _, tc := range cases {
		frame, err := EncodeMessage(tc.msgType, tc.payload)
		if err != nil {
			t.Fatalf("%s: EncodeMessage: %v", tc.name, err)
		}
		if err := v.ValidateRawMessage(frame); err != nil {
			t.Fatalf("%s: honest DAS frame rejected at ValidateRawMessage (readLoop would charge the sender a ViolationBadMessage): %v", tc.name, err)
		}
		if err := v.ValidateMessage(&Message{Type: tc.msgType, Payload: tc.payload}); err != nil {
			t.Fatalf("%s: honest DAS message rejected at ValidateMessage: %v", tc.name, err)
		}
	}
}

func TestDASTypesRegistered_MalformedFramesStillRejected(t *testing.T) {
	v := NewMessageValidator()

	// Undersized sample request (the decoder requires exactly
	// DASSampleRequestSize) must fail the registered size validator — and
	// must NOT surface as ErrInvalidMessageType, which would mean the type
	// is still unregistered.
	err := v.ValidateMessage(&Message{Type: MsgTypeDASSampleReq, Payload: make([]byte, encoding.DASSampleRequestSize-1)})
	if err == nil {
		t.Fatal("undersized DASSampleReq passed validation")
	}
	if errors.Is(err, ErrInvalidMessageType) {
		t.Fatalf("DASSampleReq is still unregistered: %v", err)
	}

	// Oversized attestation must fail the size gate on the actual payload
	// length (EncodeMessage would compress an all-zero payload, so the
	// payload-level ValidateMessage gate is the deterministic place to pin
	// the 10KB handler cap).
	if err := v.ValidateMessage(&Message{Type: MsgTypeDASAttestation, Payload: make([]byte, 11*1024)}); err == nil {
		t.Fatal("oversized DASAttestation passed ValidateMessage")
	}
}
