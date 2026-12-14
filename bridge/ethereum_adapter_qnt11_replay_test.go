// Quantaureum Node source, version 1.0.0.
package bridge

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

// Regression test for QNT-11 (GHSA-725p-h8w3-p6r6): ExternalChainAdapter.
// SubmitMessage previously performed no replay protection — the same
// message (same ID, same nonce) could be submitted any number of times, each
// submission re-signed with a fresh synthetic identifier, unlike
// QuantaureumChainAdapter.SubmitMessage which enforces nonce discipline.
// The fix records every successfully submitted message ID and rejects exact
// re-submission. Note the fix deliberately does NOT port the strict
// monotonic-nonce check: parsed bridge events carry nonces derived from
// their keccak-based message IDs (deriveEventNonce), which are not
// monotonic, so a monotonicity gate would reject legitimate distinct events.
func TestQNT11_ExternalAdapterRejectsDuplicateSubmission(t *testing.T) {
	ctx := context.Background()

	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mode3.GenerateKey: %v", err)
	}
	adapter := NewExternalChainAdapter("ethereum", "http://localhost:8546", "0xBridgeEth", 0, "0xInitializer").(*ExternalChainAdapter)
	if err := adapter.SetGovernanceAddress("0xGovEth", "0xInitializer"); err != nil {
		t.Fatalf("SetGovernanceAddress: %v", err)
	}
	if err := adapter.SetRelayerKeys(pub, priv, testProposalID, "0xGovEth"); err != nil {
		t.Fatalf("SetRelayerKeys: %v", err)
	}

	msg := &BridgeMessage{
		ID:            "qnt11-duplicate-msg",
		SourceChain:   "ethereum",
		TargetChain:   "quantaureum",
		SourceAddress: "0xAAA",
		TargetAddress: "0xBBB",
		AssetType:     AssetTypeNative,
		AssetID:       "",
		Amount:        "1000",
		MessageType:   MessageTypeAssetTransfer,
		Nonce:         7,
		Timestamp:     time.Now().Unix(),
	}

	// First submission must succeed and attach the relayer signature.
	if _, err := adapter.SubmitMessage(ctx, msg); err != nil {
		t.Fatalf("first SubmitMessage should succeed: %v", err)
	}
	if len(msg.QuantumSignature) != Dilithium3SignatureSize {
		t.Fatalf("first submission should attach a Dilithium3 signature, got %d bytes", len(msg.QuantumSignature))
	}

	// Exact re-submission of the same message must be rejected (QNT-11).
	if _, err := adapter.SubmitMessage(ctx, msg); err == nil {
		t.Fatal("duplicate SubmitMessage of the same message must be rejected (QNT-11): adapter accepted the replay")
	} else if !strings.Contains(err.Error(), "already submitted") {
		t.Fatalf("expected replay-protection rejection, got: %v", err)
	}

	// A distinct message is still accepted — the gate is per-message, not a
	// submission-rate limiter.
	distinct := *msg
	distinct.ID = "qnt11-distinct-msg"
	distinct.Nonce = 8
	if _, err := adapter.SubmitMessage(ctx, &distinct); err != nil {
		t.Fatalf("distinct message should still be accepted after the fix: %v", err)
	}
}

// TestQNT11_FailedSubmissionDoesNotConsumeMessageID verifies that a
// submission failing before the signing step (no relayer keys configured)
// does not burn the message ID: after keys are configured, the same message
// can still be submitted. Guards against a fix defect where the replay
// record is written before a submission actually succeeds.
func TestQNT11_FailedSubmissionDoesNotConsumeMessageID(t *testing.T) {
	ctx := context.Background()

	// Adapter without relayer keys: SubmitMessage fails at the key check.
	adapter := NewExternalChainAdapter("ethereum", "http://localhost:8546", "0xBridgeEth", 0, "0xInitializer").(*ExternalChainAdapter)

	msg := &BridgeMessage{
		ID:            "qnt11-retry-msg",
		SourceChain:   "ethereum",
		TargetChain:   "quantaureum",
		SourceAddress: "0xAAA",
		TargetAddress: "0xBBB",
		AssetType:     AssetTypeNative,
		Amount:        "1",
		MessageType:   MessageTypeAssetTransfer,
		Nonce:         1,
		Timestamp:     time.Now().Unix(),
	}
	if _, err := adapter.SubmitMessage(ctx, msg); err == nil {
		t.Fatal("SubmitMessage without relayer keys should fail")
	}

	// Configure keys; the same message must now be submittable.
	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("mode3.GenerateKey: %v", err)
	}
	if err := adapter.SetGovernanceAddress("0xGovEth", "0xInitializer"); err != nil {
		t.Fatalf("SetGovernanceAddress: %v", err)
	}
	if err := adapter.SetRelayerKeys(pub, priv, testProposalID, "0xGovEth"); err != nil {
		t.Fatalf("SetRelayerKeys: %v", err)
	}
	if _, err := adapter.SubmitMessage(ctx, msg); err != nil {
		t.Fatalf("message whose first submission failed should be retriable: %v", err)
	}
}
