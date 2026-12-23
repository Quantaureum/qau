// Quantaureum Node source, version 1.0.0.
package economics

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression test for the pending-rewards loss on a full unstake: the stake
// record must survive with its pending rewards intact through unstake
// completion, and ProcessRewardClaimFromTx must pay those rewards even though
// the staked principal is zero.
func TestAudit_PendingRewardsSurviveFullUnstake(t *testing.T) {
	cfg := DefaultStakingConfig()
	sm := NewStakingManager(cfg)

	from := types.Address{19: 0x51}
	amount := new(big.Int).Mul(big.NewInt(32), big.NewInt(1e18))
	const stakeHeight uint64 = 10
	if err := sm.AddStakeFromTx(from, amount, stakeHeight); err != nil {
		t.Fatalf("AddStakeFromTx: %v", err)
	}
	sm.stakes[from].PendingRewards = big.NewInt(1000)

	unstakeHeight := stakeHeight + 5
	if err := sm.ProcessUnstakeFromTx(from, new(big.Int).Set(amount), unstakeHeight); err != nil {
		t.Fatalf("ProcessUnstakeFromTx: %v", err)
	}
	sm.mu.RLock()
	stake := sm.stakes[from]
	amountAfterUnstake := big.NewInt(0)
	if stake != nil && stake.Amount != nil {
		amountAfterUnstake.Set(stake.Amount)
	}
	pendingAfterUnstake := big.NewInt(0)
	if stake != nil && stake.PendingRewards != nil {
		pendingAfterUnstake.Set(stake.PendingRewards)
	}
	sm.mu.RUnlock()
	if amountAfterUnstake.Sign() != 0 {
		t.Fatalf("stake amount after full unstake = %s, want 0", amountAfterUnstake)
	}
	if pendingAfterUnstake.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("pending rewards after full unstake = %s, want 1000", pendingAfterUnstake)
	}

	completionHeight := unstakeHeight + cfg.UnbondingPeriod
	completed, err := sm.CompleteUnstakeFromTx(from, completionHeight)
	if err != nil {
		t.Fatalf("CompleteUnstakeFromTx: %v", err)
	}
	if completed.Cmp(amount) != 0 {
		t.Fatalf("completed amount = %s, want %s", completed, amount)
	}
	if sm.stakes[from] == nil {
		t.Fatal("stake record deleted on completion while pending rewards remain")
	}

	claimed, err := sm.ProcessRewardClaimFromTx(from, completionHeight)
	if err != nil {
		t.Fatalf("ProcessRewardClaimFromTx: %v", err)
	}
	if claimed.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("claimed rewards = %s, want 1000", claimed)
	}
	if sm.stakes[from] != nil {
		t.Fatal("zero-amount stake record with no pending rewards should be removed after claim")
	}
}
