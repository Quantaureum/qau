// Quantaureum Node source, version 1.0.0.
package node

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// GHSA-6g7f-ww4j-xvr3: a 32 QAU stake minus 1 wei unstake request must fully
// deactivate the validator in StakingManager, QPOS and ValidatorManager, so it
// cannot contribute to count-based finality / bridge quorums as a dust entry.
func TestGHSA6g7f_DustUnstakeDeactivatesValidatorEverywhere(t *testing.T) {
	n := newStakingTestNode(t, "ghsa6g7f-dust")
	defer closeNodeDB(n)

	if n.stakingManager == nil || n.blockProducer == nil || n.blockProducer.QPOS() == nil {
		t.Fatal("staking/consensus not initialized")
	}
	staker := types.Address{0x6a, 0xaa, 0xbb, 0xcc}
	stake := new(big.Int).Mul(big.NewInt(32), big.NewInt(1e18))

	if err := n.stakingManager.Stake(staker, new(big.Int).Set(stake), 100, 1); err != nil {
		t.Fatalf("Stake: %v", err)
	}
	n.blockProducer.QPOS().AddStakingValidator(staker, stake)
	if !qposHasValidator(n, staker) {
		t.Fatal("precondition: staker not in QPOS set")
	}
	if n.validatorManager == nil {
		t.Fatal("validatorManager not initialized")
	}
	if err := n.validatorManager.AddGenesisValidator(staker, staker, nil, new(big.Int).Set(stake), 100, 1); err != nil {
		t.Fatalf("AddGenesisValidator: %v", err)
	}

	dustUnstake := new(big.Int).Sub(stake, big.NewInt(1))
	if err := n.stakingManager.ProcessUnstakeFromTx(staker, dustUnstake, 2); err != nil {
		t.Fatalf("ProcessUnstakeFromTx: %v", err)
	}
	n.syncValidatorSetAfterUnstake(staker)

	info, err := n.stakingManager.GetStake(staker)
	if err != nil {
		t.Fatalf("GetStake: %v", err)
	}
	if info.Amount.Sign() != 0 || info.Active {
		t.Fatalf("staking entry after dust unstake: amount=%s active=%v, want 0/false", info.Amount, info.Active)
	}
	if qposHasValidator(n, staker) {
		t.Fatal("dust validator still present in QPOS set")
	}
	vmVal, vmErr := n.validatorManager.GetValidator(staker)
	if vmErr != nil || vmVal == nil {
		t.Fatalf("validatorManager entry unexpectedly missing: %v", vmErr)
	}
	if vmVal.Active {
		t.Fatal("dust validator still Active in ValidatorManager")
	}
}
