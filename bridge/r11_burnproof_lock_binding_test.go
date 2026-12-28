// Quantaureum Node source, version 1.0.0.
package bridge

import (
	"context"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// r11BurnBoundAdapter verifies only a burn whose on-chain beneficiary equals
// burnBeneficiary, mirroring the chain adapters' calldata beneficiary check.
type r11BurnBoundAdapter struct {
	*qnt06BurnAdapter
	burnBeneficiary types.Address
}

func (a *r11BurnBoundAdapter) VerifyBurnTransaction(ctx context.Context, req *BurnVerificationRequest) (bool, error) {
	a.burnCalls.Add(1)
	return req.Beneficiary == a.burnBeneficiary, nil
}

// Run-11 audit: the burn proof was verified only on (chain, amount) and its
// beneficiary was passed through from the operator-supplied proof, so a
// genuine burn belonging to one user could satisfy the refund of a different
// Failed lock of the same amount. The refund must verify the burn against the
// lock's own owner, not against the proof's claimed beneficiary.
func TestRun11_BurnProofBoundToRefundedLockOwner(t *testing.T) {
	userA := types.Address{0xA1}
	userB := types.Address{0xB1}

	target := &r11BurnBoundAdapter{
		qnt06BurnAdapter: &qnt06BurnAdapter{chainID: "target-chain", blockNumber: 100, hasConf: true},
		burnBeneficiary:  userA,
	}
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	t.Cleanup(func() { b.Stop(context.Background()) })
	b.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}
	b.adapters["target-chain"] = target
	alm := NewAssetLockManager(b, types.Address{})
	op := types.Address{0xAA}
	alm.mu.Lock()
	alm.authorizedOperators[op] = true
	alm.mu.Unlock()

	// Lock B is owned by userB and has no burn of its own. The operator
	// presents userA's genuine burn (beneficiary userA) to refund it.
	lockB := qnt06InsertFailedLock(alm, "r11-lock-b", "source-chain", "target-chain")
	lockB.Owner = userB
	lockB.Recipient = userB

	proof := &BurnProof{
		TxHash:      "0xr11-user-a-burn",
		ChainID:     "target-chain",
		Amount:      big.NewInt(1000),
		Beneficiary: userA,
	}
	if err := alm.RefundFailedLockWithBurnProof(context.Background(), "r11-lock-b", op, proof); err == nil {
		t.Fatal("a burn belonging to another user refunded lock B")
	}
	alm.mu.RLock()
	attached := lockB.BurnProof
	status := lockB.Status
	alm.mu.RUnlock()
	if attached != nil || status != LockStatusFailed {
		t.Fatalf("lock B changed after the rejected refund: proof=%v status=%d", attached, status)
	}

	// A burn whose beneficiary is the lock's own owner still refunds.
	lockA := qnt06InsertFailedLock(alm, "r11-lock-a", "source-chain", "target-chain")
	lockA.Owner = userA
	lockA.Recipient = userA
	if err := alm.RefundFailedLockWithBurnProof(context.Background(), "r11-lock-a", op, proof); err != nil {
		t.Fatalf("burn bound to the lock owner was rejected: %v", err)
	}
}
