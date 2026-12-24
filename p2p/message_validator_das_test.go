// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/consensus"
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

// TestDASAggregateAttest_BoundTracksEncoderEnvelope pins the type-53
// (MsgTypeDASAggregateAttest) size bound against the honest aggregate
// envelope produced by encoding.DASAggregateAttestation.Encode. The previous
// 10KB cap rejected honest transition-mode multi-sig aggregates (up to 64
// Dilithium3 signatures ≈ 206KB from the QTD-failure fallback in
// DAAttestationCollector.BuildAggregateAttestation); because
// ErrMessageTooLarge is a penalized ViolationBadMessage — not a silent drop —
// an undersized bound would charge honest broadcasters once the (currently
// dormant) aggregate broadcast path is wired.
func TestDASAggregateAttest_BoundTracksEncoderEnvelope(t *testing.T) {
	v := NewMessageValidator()

	// Pin the numeric value: if this fires, a protocol constant feeding the
	// derivation changed — re-derive the bound from the encoder envelope (see
	// dasAggregateAttestMaxSize) instead of silently widening it.
	// 33 fixed bytes + 6*48 commitments + 64 validator bits + 64*(4+3293)
	// transition signatures = 211393.
	const wantBound = 211393
	if dasAggregateAttestMaxSize != wantBound {
		t.Fatalf("dasAggregateAttestMaxSize drifted: got %d, want %d — re-derive from the encoding.DASAggregateAttestation.Encode envelope",
			dasAggregateAttestMaxSize, wantBound)
	}

	// Types 50/51/52 keep their exact pre-existing bounds; only type 53 is
	// widened. Sample req/resp are exact-size, attestation stays at 10KB.
	bounds := []struct {
		name             string
		typ              uint8
		wantMin, wantMax uint64
	}{
		{"DASSampleReq", MsgTypeDASSampleReq, uint64(encoding.DASSampleRequestSize), uint64(encoding.DASSampleRequestSize)},
		{"DASSampleResp", MsgTypeDASSampleResp, uint64(encoding.DASSampleResponseSize), uint64(encoding.DASSampleResponseSize)},
		{"DASAttestation", MsgTypeDASAttestation, 65, 10 * 1024},
		{"DASAggregateAttest", MsgTypeDASAggregateAttest, 20, dasAggregateAttestMaxSize},
	}
	for _, tc := range bounds {
		rv, ok := v.validators[tc.typ]
		if !ok {
			t.Fatalf("%s: no validator registered", tc.name)
		}
		sr, ok := rv.(*sizeRangeValidator)
		if !ok {
			t.Fatalf("%s: registered validator is %T, want *sizeRangeValidator", tc.name, rv)
		}
		if sr.minSize != tc.wantMin || sr.maxSize != tc.wantMax {
			t.Errorf("%s: bounds drifted: got [%d, %d], want [%d, %d]", tc.name, sr.minSize, sr.maxSize, tc.wantMin, tc.wantMax)
		}
	}

	// End-to-end: the largest honest transition-mode aggregate — 6 blob
	// commitments, 64-attestation validator bits, 64 Dilithium3-sized
	// signatures — must pass payload-level validation (and its encoded frame
	// must pass ValidateRawMessage).
	agg := &encoding.DASAggregateAttestation{
		Slot:            1,
		BlobCommitments: make([]encoding.KZGCommitment, encoding.MaxBlobsPerBlock),
		AvailableCount:  43,
		TotalCount:      64,
		ValidatorBits:   make([]byte, (64+7)/8),
		Signatures:      make([][]byte, consensus.DAMaxTransitionSignatures),
		CommitteeSize:   64,
	}
	for i := range agg.Signatures {
		agg.Signatures[i] = make([]byte, encoding.Dilithium3SignatureSize)
	}
	payload := agg.Encode()
	if uint64(len(payload)) > dasAggregateAttestMaxSize {
		t.Fatalf("encoder produced %d bytes, exceeds derived bound %d", len(payload), dasAggregateAttestMaxSize)
	}
	if err := v.ValidateMessage(&Message{Type: MsgTypeDASAggregateAttest, Payload: payload}); err != nil {
		t.Fatalf("honest max-envelope DASAggregateAttest rejected (readLoop would charge the sender a ViolationBadMessage): %v", err)
	}
	frame, err := EncodeMessage(MsgTypeDASAggregateAttest, payload)
	if err != nil {
		t.Fatalf("EncodeMessage: %v", err)
	}
	if err := v.ValidateRawMessage(frame); err != nil {
		t.Fatalf("honest max-envelope DASAggregateAttest frame rejected: %v", err)
	}

	// One byte over the derived envelope must still fail the size gate.
	if err := v.ValidateMessage(&Message{Type: MsgTypeDASAggregateAttest, Payload: make([]byte, dasAggregateAttestMaxSize+1)}); err == nil {
		t.Fatal("oversized DASAggregateAttest passed ValidateMessage")
	}
}
