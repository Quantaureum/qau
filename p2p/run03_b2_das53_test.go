// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"testing"
	"time"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/encoding"
)

// maxHonestAggregatePayload builds the largest honest transition-mode
// aggregate attestation (type 53), which the validator admits up to
// dasAggregateAttestMaxSize (211,393 bytes).
func maxHonestAggregatePayload() []byte {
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
	return agg.Encode()
}

// TestRun03DAS_Type53LargePayloadReachesDispatch verifies the handler's size
// ceiling for type 53 matches the validator bound: a legitimate >10KB
// aggregate that passes readLoop validation must reach the DAS dispatch
// channel instead of being silently dropped in handleDASProtocol.
func TestRun03DAS_Type53LargePayloadReachesDispatch(t *testing.T) {
	payload := maxHonestAggregatePayload()
	if len(payload) <= 10*1024 {
		t.Fatalf("test payload unexpectedly small: %d", len(payload))
	}

	// Validator admits it.
	v := NewMessageValidator()
	frame, err := EncodeMessage(MsgTypeDASAggregateAttest, payload)
	if err != nil {
		t.Fatalf("EncodeMessage: %v", err)
	}
	if err := v.ValidateRawMessage(frame); err != nil {
		t.Fatalf("validator rejected honest max aggregate: %v", err)
	}
	if err := v.ValidateMessage(&Message{Type: MsgTypeDASAggregateAttest, Payload: payload}); err != nil {
		t.Fatalf("ValidateMessage rejected honest max aggregate: %v", err)
	}

	// Handler must route it to dasReqCh.
	h := &Host{dasReqCh: make(chan PeerMessage, 4)}
	if err := h.handleDASProtocol(&Message{Type: MsgTypeDASAggregateAttest, From: PeerID("peer-1"), Payload: payload}); err != nil {
		t.Fatalf("handleDASProtocol: %v", err)
	}
	select {
	case got := <-h.dasReqCh:
		if got.Type != MsgTypeDASAggregateAttest || len(got.Payload) != len(payload) {
			t.Fatalf("dispatched message mismatch: type=%d len=%d want type=%d len=%d", got.Type, len(got.Payload), MsgTypeDASAggregateAttest, len(payload))
		}
	case <-time.After(time.Second):
		t.Fatal("honest >10KB type-53 aggregate was silently dropped by handleDASProtocol (handler cap still 10KB)")
	}
}

// TestRun03DAS_Type53OverValidatorBoundDropped verifies the handler still
// rejects payloads beyond the derived bound (no unbounded dispatch), and that
// the type-52 attestation keeps its 10KB cap.
func TestRun03DAS_Type53OverValidatorBoundDropped(t *testing.T) {
	h := &Host{dasReqCh: make(chan PeerMessage, 4)}

	oversized := make([]byte, dasAggregateAttestMaxSize+1)
	if err := h.handleDASProtocol(&Message{Type: MsgTypeDASAggregateAttest, From: PeerID("peer-1"), Payload: oversized}); err != nil {
		t.Fatalf("handleDASProtocol return: %v", err)
	}
	if len(h.dasReqCh) != 0 {
		t.Fatal("oversized type-53 payload was dispatched")
	}

	type52 := make([]byte, 10*1024+1)
	if err := h.handleDASProtocol(&Message{Type: MsgTypeDASAttestation, From: PeerID("peer-1"), Payload: type52}); err != nil {
		t.Fatalf("handleDASProtocol return: %v", err)
	}
	if len(h.dasReqCh) != 0 {
		t.Fatal("oversized type-52 payload was dispatched")
	}
}
