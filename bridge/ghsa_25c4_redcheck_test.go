// Quantaureum Node source, version 1.0.0.
package bridge

// GHSA-25c4-j9gm-8pf8 (QNT-06) pre-fix red check.
//
// This file is deliberately written against ONLY the pre-existing public and
// package-internal APIs (no registry types, no new helpers) so it compiles
// both on the fix branch and on the vulnerable base commit c734add. Copied
// into a base worktree it must FAIL (red): the second refund with the same
// burn tx passes validation there and attaches the proof to a second lock.
// On the fix branch it must PASS (green): the global one-time-consumption
// registry rejects the second refund.
//
// Scenario: two distinct Failed locks with the same (chain, amount); one
// genuine burn tx of that amount; an authorized operator refunds both locks
// with the same proof.

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// qnt06RCBurnAdapter is a self-contained ChainAdapter stub: burn verification
// succeeds, the burn tx sits at block 100 with (stubbed) sufficient depth.
type qnt06RCBurnAdapter struct {
	chainID ChainID
}

func (a *qnt06RCBurnAdapter) ChainID() ChainID { return a.chainID }

func (a *qnt06RCBurnAdapter) SubmitMessage(ctx context.Context, msg *BridgeMessage) (string, error) {
	return "", nil
}

func (a *qnt06RCBurnAdapter) VerifyMessage(ctx context.Context, msg *BridgeMessage) (bool, error) {
	return true, nil
}

func (a *qnt06RCBurnAdapter) ExecuteMessage(ctx context.Context, msg *BridgeMessage) (bool, error) {
	return true, nil
}

func (a *qnt06RCBurnAdapter) HasSufficientConfirmations(ctx context.Context, blockNumber uint64) (bool, error) {
	return true, nil
}

func (a *qnt06RCBurnAdapter) GetTransactionBlockNumber(ctx context.Context, txHash string) (uint64, error) {
	return 100, nil
}

func (a *qnt06RCBurnAdapter) GetMessageProof(ctx context.Context, msgID string) ([]byte, error) {
	return nil, nil
}

func (a *qnt06RCBurnAdapter) WatchEvents(ctx context.Context, callback func(*BridgeMessage) error) error {
	return nil
}

func (a *qnt06RCBurnAdapter) FetchMerkleRootFromChain(ctx context.Context) (types.Hash, error) {
	return types.Hash{}, nil
}

func (a *qnt06RCBurnAdapter) VerifyBurnTransaction(ctx context.Context, req *BurnVerificationRequest) (bool, error) {
	return true, nil
}

// qnt06RCContains is a self-contained substring helper (avoids depending on
// helpers defined in other test files of the package).
func qnt06RCContains(s, substr string) bool {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// TestGHSA25c4RedCheck_SecondRefundWithSameBurnProofMustBeRejected pins the
// one-burn-many-locks defect: the second refund attempt with the same burn
// tx must be rejected as already consumed, with no proof attached to the
// second lock.
func TestGHSA25c4RedCheck_SecondRefundWithSameBurnProofMustBeRejected(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	defer b.Stop(context.Background())
	b.adapters["source-chain"] = &qnt06RCBurnAdapter{chainID: "source-chain"}
	b.adapters["target-chain"] = &qnt06RCBurnAdapter{chainID: "target-chain"}

	alm := NewAssetLockManager(b, types.Address{})
	op := types.Address{0xAA}
	alm.mu.Lock()
	alm.authorizedOperators[op] = true
	alm.mu.Unlock()

	// Two distinct Failed locks with the same (chain, amount).
	for _, id := range []string{"qnt06-rc-lock-a", "qnt06-rc-lock-b"} {
		alm.mu.Lock()
		alm.locks[id] = &AssetLock{
			ID:           id,
			SourceChain:  "source-chain",
			TargetChain:  "target-chain",
			AssetType:    AssetTypeQRC20,
			TokenAddress: types.Address{0x11},
			Amount:       big.NewInt(1000),
			Owner:        types.Address{0xAA},
			Recipient:    types.Address{0xBB},
			Status:       LockStatusFailed,
			LockTxHash:   "0xmocktxhash",
			CreatedAt:    time.Now().Unix(),
			FailedAt:     time.Now().Unix(),
			FailedReason: "burn submit failed: simulated (was Minted)",
		}
		alm.mu.Unlock()
	}

	proof := &BurnProof{
		TxHash:  "0xqnt06-rc-burn-tx",
		ChainID: "target-chain",
		Amount:  big.NewInt(1000),
	}

	// First refund consumes the proof for lock A (downstream submission may
	// fail without trusted validator keys — tolerated; the proof must be
	// attached, proving the gates opened).
	errA := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-rc-lock-a", op, proof)
	if errA != nil && qnt06RCContains(errA.Error(), "already consumed") {
		t.Fatalf("first refund must not be rejected as already consumed: %v", errA)
	}
	lockA, ok := alm.GetLock("qnt06-rc-lock-a")
	if !ok || lockA.BurnProof == nil {
		t.Fatalf("first refund must attach the burn proof (gates opened), ok=%v", ok)
	}

	// Second refund, same burn tx, different lock: must be rejected.
	errB := alm.RefundFailedLockWithBurnProof(context.Background(), "qnt06-rc-lock-b", op, proof)
	if errB == nil {
		t.Fatal("GHSA-25c4: second refund with the same burn tx must be rejected (one burn justifies exactly one refund)")
	}
	if !qnt06RCContains(errB.Error(), "already consumed") {
		t.Fatalf("GHSA-25c4: second refund must fail with an already-consumed rejection; got: %v", errB)
	}
	lockB, ok := alm.GetLock("qnt06-rc-lock-b")
	if !ok {
		t.Fatal("lock B must still exist after the rejected refund")
	}
	if lockB.BurnProof != nil {
		t.Fatal("GHSA-25c4: rejected refund must not attach the burn proof to the second lock")
	}
	if lockB.Status != LockStatusFailed {
		t.Fatalf("lock B should remain Failed after rejection, got %d", lockB.Status)
	}
}
