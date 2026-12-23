// Quantaureum Node source, version 1.0.0.
package p2p

import (
	"context"
	"errors"
	"testing"
)

func TestGHSA_BlockResponseValidatorRejectsMalformed(t *testing.T) {
	v := &BlockResponseValidator{}
	if err := v.Validate([]byte{0, 0}); err == nil {
		t.Fatal("short BlockResp payload was accepted")
	}
	// count=2 but no entries.
	bad := []byte{0, 0, 0, 2}
	if err := v.Validate(bad); err == nil {
		t.Fatal("BlockResp declaring missing entries was accepted")
	}
	// One entry shorter than the 32-byte minimum.
	shortEntry := make([]byte, 4+4+8)
	shortEntry[3] = 1
	shortEntry[7] = 8
	if err := v.Validate(shortEntry); err == nil {
		t.Fatal("BlockResp with undersized block entry was accepted")
	}
	// Zero blocks parses cleanly.
	if err := v.Validate([]byte{0, 0, 0, 0}); err != nil {
		t.Fatalf("empty BlockResp rejected: %v", err)
	}
	// One valid 32-byte entry passes.
	resp := EncodeBlockResponse(&BlockResponse{Blocks: [][]byte{make([]byte, 32)}})
	if err := v.Validate(resp); err != nil {
		t.Fatalf("valid BlockResp rejected: %v", err)
	}
}

func TestGHSA_BlockRespHandlerVerifiesEachBlock(t *testing.T) {
	wantErr := errors.New("signature invalid")
	blockVerify := func(payload []byte) error {
		if len(payload) == 32 && payload[0] == 0xAA {
			return wantErr
		}
		return nil
	}
	mv := NewMessageValidator()
	mv.SetPayloadSignatureVerifier(&Dilithium3PayloadVerifier{BlockVerify: blockVerify})

	h := &Host{
		ctx:              context.Background(),
		blockCh:          make(chan []byte, 4),
		messageValidator: mv,
		config:           &Config{},
	}

	badBlock := make([]byte, 32)
	badBlock[0] = 0xAA
	goodBlock := make([]byte, 32)
	goodBlock[0] = 0xBB
	msg := &Message{
		Type:    MsgTypeBlockResp,
		From:    PeerID("peer-1"),
		Payload: EncodeBlockResponse(&BlockResponse{Blocks: [][]byte{badBlock, goodBlock}}),
	}
	if err := h.handleBaseProtocol(msg); err != nil {
		t.Fatalf("handleBaseProtocol: %v", err)
	}
	if len(h.blockCh) != 1 {
		t.Fatalf("blockCh len=%d, want 1 (bad block must be dropped)", len(h.blockCh))
	}
	got := <-h.blockCh
	if len(got) != 32 || got[0] != 0xBB {
		t.Fatalf("unexpected block enqueued: len=%d first=%x", len(got), got[0])
	}
}
