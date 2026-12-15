// Quantaureum Node source, version 1.0.0.
package bridge

import (
	"bytes"
	"testing"
)

// Regression test for the 2026-12-15 audit finding: computeMessageHash did not
// cover BlockHash or TxHash, so a signed message's SPV reorg-check fields could
// be rewritten without invalidating the validator signature.
func TestAudit_BridgeMessageHashBindsBlockHashAndTxHash(t *testing.T) {
	base := &BridgeMessage{
		ID:            "msg-1",
		SourceChain:   "ethereum",
		TargetChain:   "quantaureum",
		SourceAddress: "0x1111111111111111111111111111111111111111",
		TargetAddress: "0x2222222222222222222222222222222222222222",
		AssetType:     AssetTypeNative,
		Amount:        "100",
		Nonce:         1,
		Timestamp:     1_700_000_000,
		MessageType:   MessageTypeAssetTransfer,
		BlockNumber:   42,
		BlockHash:     "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		TxHash:        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	baseHash := computeMessageHash(base)

	changedBlock := *base
	changedBlock.BlockHash = "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	if bytes.Equal(computeMessageHash(&changedBlock), baseHash) {
		t.Fatal("BlockHash is not covered by computeMessageHash")
	}

	changedTx := *base
	changedTx.TxHash = "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	if bytes.Equal(computeMessageHash(&changedTx), baseHash) {
		t.Fatal("TxHash is not covered by computeMessageHash")
	}
}
