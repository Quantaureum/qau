package bridge

import (
	"context"
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
)

func TestR24_SubmitMessageForcesPendingStatus(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	defer b.Stop(context.Background())
	if err := b.Initialize(context.Background()); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	b.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}
	keyPair, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	b.SetTrustedValidatorKeys([][]byte{keyPair.Public.Bytes()})
	msg := &BridgeMessage{
		ID:            "r24-status-spoof",
		SourceChain:   "source-chain",
		TargetChain:   "target-chain",
		SourceAddress: keyPair.Public.Address().ToHexAddress(),
		TargetAddress: "0xRecipient",
		AssetType:     AssetTypeNative,
		AssetID:       "QAU",
		Amount:        "1000000000000000000",
		MessageType:   MessageTypeAssetTransfer,
		Nonce:         77,
		Timestamp:     time.Now().Unix(),
		BlockNumber:   100,
		Status:        MessageStatusVerified,
	}
	signH01Message(t, b, msg, keyPair)
	if err := b.SubmitMessage(context.Background(), msg); err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	b.mu.RLock()
	got := b.messages[msg.ID].Status
	b.mu.RUnlock()
	if got != MessageStatusPending {
		t.Fatalf("status after submit = %s, want PENDING", got)
	}
}
