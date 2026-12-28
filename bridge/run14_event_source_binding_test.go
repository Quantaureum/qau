// Quantaureum Node source, version 1.0.0.
// Run-14 audit regression test: qau-bridge/event-source-address-binding.
//
// External-chain bridge events parsed from source-chain logs carry the event
// user's address in SourceAddress (decodeBridgeEvent), while the message is
// signed with the adapter's trusted relayer/validator key. The signature gate
// must authorize the signer through the trusted key set; it must not require
// the signer's derived address to equal the user's SourceAddress, otherwise
// every legitimate user event is rejected.
package bridge

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
)

func TestR14EventSourceAddressTrustedRelayerSignatureAccepted(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	defer b.Stop(context.Background())

	if err := b.Initialize(context.Background()); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	b.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}

	relayer, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	b.SetTrustedValidatorKeys([][]byte{relayer.Public.Bytes()})

	// SourceAddress is the source-chain user from the parsed event and is
	// unrelated to the relayer key that signs the message.
	userAddr := "0x1111111111111111111111111111111111111111"
	if userAddr == relayer.Public.Address().ToHexAddress() {
		t.Fatal("test setup error: user address must differ from relayer address")
	}

	msg := &BridgeMessage{
		ID:            "run14-event-source-binding-1",
		SourceChain:   "source-chain",
		TargetChain:   "target-chain",
		SourceAddress: userAddr,
		TargetAddress: "0xRecipientR14",
		AssetType:     AssetTypeNative,
		AssetID:       "QAU",
		Amount:        "1000000000000000000",
		MessageType:   MessageTypeAssetTransfer,
		Nonce:         7,
		Timestamp:     time.Now().Unix(),
		BlockNumber:   100,
		Status:        MessageStatusPending,
	}

	msgHash := computeMessageHash(msg)
	sig, err := relayer.Private.Sign(msgHash)
	if err != nil {
		t.Fatalf("Private.Sign failed: %v", err)
	}
	msg.QuantumSignature = sig
	msg.QuantumPublicKey = relayer.Public.Bytes()

	err = b.SubmitMessage(context.Background(), msg)
	if err != nil {
		if strings.Contains(err.Error(), "does not match source address") {
			t.Fatalf("trusted relayer-signed event with user SourceAddress was rejected: %v", err)
		}
		t.Fatalf("SubmitMessage failed: %v", err)
	}
}
