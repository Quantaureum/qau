// Quantaureum Node source, version 1.0.0.
// Package bridge — BRIDGE-R15-M regression tests for lock ID handling.
//
// AUDIT (2026 security review) BRIDGE-R15-M: Bridge message IDs were previously
// predictable because the client supplied the lock ID via the API, and
// derived message IDs ("<lockID>-mint", "<lockID>-burn", etc.) inherited
// that predictability. The original fix generated a cryptographically
// random 16-byte lock ID (128 bits of entropy) when the caller did not
// provide one.
//
// SUPERSEDED by QNT-08 (GHSA-2g5j-q4cq-xr4j, 2026-12-13): the OwnerAuth
// signature binds lock.ID, so the signer must know the ID before signing
// and the server can no longer generate one. The unpredictability burden
// moved to the caller (use ~128 bits of entropy); the empty-ID path is now
// rejected fail-closed (see bridge_qnt08_ownerauth_lockid_test.go).
package bridge

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

// signLockForOwnerAuth generates a fresh Dilithium3 keypair, sets lock.Owner
// to the derived address, and signs the canonical lock message so the lock
// passes the R41-BRIDGE-03 OwnerAuth gate. Returns nothing; mutates lock
// in place. Recipient / TokenAddress / Amount / SourceChain / TargetChain
// / AssetType MUST be set on lock before calling.
func signLockForOwnerAuth(t *testing.T, lock *AssetLock) {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	lock.Owner = kp.Public.Address()
	msg, err := canonicalLockMessage(lock)
	if err != nil {
		t.Fatalf("canonicalLockMessage: %v", err)
	}
	sig, err := kp.Private.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	lock.OwnerAuth = &OwnerAuth{
		PublicKey: kp.Public.Bytes(),
		Signature: sig,
	}
}

// TestBRIDGE_R15_M_EmptyIDRejected verifies that LockAsset rejects an empty
// caller-supplied ID. Originally (BRIDGE-R15-M) the server generated a
// random ID in this case; QNT-08 removed that path because the OwnerAuth
// signature binds the lock ID, so the ID must exist before signing.
func TestBRIDGE_R15_M_EmptyIDRejected(t *testing.T) {
	alm := setupAssetLockManagerForR15M(t)

	recipient := types.BytesToAddress([]byte{0x02})
	tokenAddr := types.BytesToAddress([]byte{0x03})

	lock1 := &AssetLock{
		// ID intentionally empty — LockAsset must reject it.
		Recipient:    recipient,
		TokenAddress: tokenAddr,
		Amount:       big.NewInt(100),
		SourceChain:  "source-chain",
		TargetChain:  "target-chain",
		AssetType:    AssetTypeQRC20,
		CreatedAt:    time.Now().Unix(),
	}
	signLockForOwnerAuth(t, lock1) // R41-BRIDGE-03: owner + signature
	if err := alm.LockAsset(context.Background(), lock1); err == nil {
		t.Fatal("QNT-08: empty lock ID must be rejected (server-side generation removed)")
	}
	if lock1.ID != "" {
		t.Errorf("server must not generate a lock ID anymore, got %q", lock1.ID)
	}
}

// TestBRIDGE_R15_M_ProvidedIDPreserved verifies that when the caller
// provides an explicit ID, LockAsset preserves it (backward compatibility).
func TestBRIDGE_R15_M_ProvidedIDPreserved(t *testing.T) {
	alm := setupAssetLockManagerForR15M(t)

	recipient := types.BytesToAddress([]byte{0x02})
	tokenAddr := types.BytesToAddress([]byte{0x03})

	lock := &AssetLock{
		ID:           "my-custom-lock-id",
		Recipient:    recipient,
		TokenAddress: tokenAddr,
		Amount:       big.NewInt(100),
		SourceChain:  "source-chain",
		TargetChain:  "target-chain",
		AssetType:    AssetTypeQRC20,
		CreatedAt:    time.Now().Unix(),
	}
	signLockForOwnerAuth(t, lock) // R41-BRIDGE-03: owner + signature
	if err := alm.LockAsset(context.Background(), lock); err != nil {
		t.Fatalf("LockAsset failed: %v", err)
	}
	if lock.ID != "my-custom-lock-id" {
		t.Errorf("expected custom ID to be preserved, got %q", lock.ID)
	}
}

// setupAssetLockManagerForR15M creates a minimal AssetLockManager for
// BRIDGE-R15-M tests. It uses NewQuantumBridge so the logger and other
// internal fields are properly initialized (avoids nil-pointer panics
// in LockAsset which logs structured fields after submission).
func setupAssetLockManagerForR15M(t *testing.T) *AssetLockManager {
	t.Helper()
	bridge := NewQuantumBridge(nil).(*QuantumBridge)
	bridge.adapters["source-chain"] = &mockAdapterR15M{}
	bridge.adapters["target-chain"] = &mockAdapterR15M{}

	alm := &AssetLockManager{
		bridge:        bridge,
		locks:         make(map[string]*AssetLock),
		locksByOwner:  make(map[types.Address][]string),
		locksByStatus: make(map[LockStatus]map[string]bool),
	}
	return alm
}

// mockAdapterR15M is a minimal ChainAdapter that accepts any message.
// All interface methods are stubbed so the mock satisfies ChainAdapter
// without forcing the test to exercise unrelated functionality.
type mockAdapterR15M struct{}

func (m *mockAdapterR15M) ChainID() ChainID { return "source-chain" }
func (m *mockAdapterR15M) SubmitMessage(ctx context.Context, msg *BridgeMessage) (string, error) {
	return "mock-tx-hash", nil
}
func (m *mockAdapterR15M) VerifyMessage(ctx context.Context, msg *BridgeMessage) (bool, error) {
	return true, nil
}
func (m *mockAdapterR15M) ExecuteMessage(ctx context.Context, msg *BridgeMessage) (bool, error) {
	return true, nil
}
func (m *mockAdapterR15M) HasSufficientConfirmations(ctx context.Context, blockNumber uint64) (bool, error) {
	return true, nil
}
func (m *mockAdapterR15M) GetTransactionBlockNumber(ctx context.Context, txHash string) (uint64, error) {
	return 1, nil
}
func (m *mockAdapterR15M) GetMessageProof(ctx context.Context, msgID string) ([]byte, error) {
	return nil, nil
}
func (m *mockAdapterR15M) WatchEvents(ctx context.Context, callback func(*BridgeMessage) error) error {
	return nil
}
func (m *mockAdapterR15M) FetchMerkleRootFromChain(ctx context.Context) (types.Hash, error) {
	return types.Hash{}, nil
}

// R38-P1-11 DEEP FIX (2026-08-02): signature changed to *BurnVerificationRequest.
func (m *mockAdapterR15M) VerifyBurnTransaction(ctx context.Context, req *BurnVerificationRequest) (bool, error) {
	return true, nil
}
