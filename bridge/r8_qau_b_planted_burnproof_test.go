// Quantaureum Node source, version 1.0.0.
package bridge

import (
	"context"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// Regression test for fresh-2026-12-16 run-08 r8-qau-b
// (qau/bridge/lockasset-caller-planted-burnproof): LockAsset must discard
// caller-supplied lifecycle/evidence fields so a planted BurnProof cannot
// satisfy the BRIDGE-H06 refund gate on a minted lock.
func TestRun08LockAssetDropsCallerPlantedBurnProof(t *testing.T) {
	alm := setupAssetLockManagerForR15M(t)

	lock := &AssetLock{
		ID:           "r8-qau-b-planted-burnproof",
		Recipient:    types.BytesToAddress([]byte{0x02}),
		TokenAddress: types.BytesToAddress([]byte{0x03}),
		Amount:       big.NewInt(100),
		SourceChain:  "source-chain",
		TargetChain:  "target-chain",
		AssetType:    AssetTypeQRC20,
		CreatedAt:    time.Now().Unix(),
		// Attacker-planted lifecycle/evidence fields from the JSON body.
		BurnProof:    &BurnProof{TxHash: "forged-burn", ChainID: "target-chain", Amount: big.NewInt(100)},
		MintedAt:     time.Now().Unix(),
		MintTxHash:   "forged-mint",
		FailedReason: "Minted (forged)",
	}
	signLockForOwnerAuth(t, lock)

	if err := alm.LockAsset(context.Background(), lock); err != nil {
		t.Fatalf("LockAsset failed: %v", err)
	}

	stored, ok := alm.GetLock(lock.ID)
	if !ok {
		t.Fatal("accepted lock missing from manager")
	}
	if stored.BurnProof != nil {
		t.Fatalf("caller-planted BurnProof survived LockAsset: %+v", stored.BurnProof)
	}
	if stored.MintedAt != 0 || stored.MintTxHash != "" || stored.FailedReason != "" {
		t.Fatalf("caller-planted lifecycle fields survived LockAsset: MintedAt=%d MintTxHash=%q FailedReason=%q",
			stored.MintedAt, stored.MintTxHash, stored.FailedReason)
	}

	// Emulate the legitimate post-mint failure path (timeout watcher marks
	// the lock Failed after a real mint). With the planted proof stripped the
	// legacy refund path must still fail closed with BRIDGE-H06.
	alm.mu.Lock()
	live := alm.locks[stored.ID]
	live.LockedAt = time.Now().Unix()
	live.LockTxHash = "real-lock-tx"
	live.MintedAt = time.Now().Unix()
	live.MintTxHash = "real-mint"
	live.FailedReason = "Minted: timeout"
	live.Status = LockStatusFailed
	alm.mu.Unlock()
	if err := alm.refundFailedLockLegacy(context.Background(), stored.ID); err == nil {
		t.Fatal("minted lock refund succeeded without a verified burn proof")
	} else if !strings.Contains(err.Error(), "BRIDGE-H06") {
		t.Fatalf("expected BRIDGE-H06 refusal, got: %v", err)
	}
}
