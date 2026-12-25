package economics

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpLiquidStakingContinuousFormulaSmallSupply(t *testing.T) {
	lsm, pool, _ := newQNT05Manager(t)
	delegator := types.Address{0x77}
	if _, err := lsm.Deposit(delegator, StakeAsset, big.NewInt(1)); err != nil {
		t.Fatalf("Deposit: %v", err)
	}
	if _, err := lsm.StakeLiquid(pool.ID, delegator, big.NewInt(1)); err != nil {
		t.Fatalf("StakeLiquid: %v", err)
	}
	// Simulate 99 wei of accrued rewards while TotalLiquidSupply == 1.
	lsm.mu.Lock()
	lsm.pools[pool.ID].TotalStaked.Add(lsm.pools[pool.ID].TotalStaked, big.NewInt(99))
	lsm.totalLiquidStaked.Add(lsm.totalLiquidStaked, big.NewInt(99))
	lsm.mu.Unlock()

	got, err := lsm.UnstakeLiquid(pool.ID, delegator, big.NewInt(1))
	if err != nil {
		t.Fatalf("UnstakeLiquid: %v", err)
	}
	// Live ratio = 100 assets / 1 share; both the old virtual formula (50)
	// and the stale cached rate (1) would underpay.
	if got.Cmp(big.NewInt(100)) != 0 {
		t.Fatalf("small-supply redemption = %s, want 100", got)
	}
}

func TestGHSAXwvpLiquidStakingStakeUsesLiveRatioAcrossBoundary(t *testing.T) {
	lsm, pool, _ := newQNT05Manager(t)
	delegator := types.Address{0x78}
	if _, err := lsm.Deposit(delegator, StakeAsset, big.NewInt(1000)); err != nil {
		t.Fatalf("Deposit: %v", err)
	}
	if _, err := lsm.StakeLiquid(pool.ID, delegator, big.NewInt(1000)); err != nil {
		t.Fatalf("StakeLiquid: %v", err)
	}
	// Backing doubles to 2000 while cached exchangeRate stays 1e18.
	lsm.mu.Lock()
	lsm.pools[pool.ID].TotalStaked.Add(lsm.pools[pool.ID].TotalStaked, big.NewInt(1000))
	lsm.totalLiquidStaked.Add(lsm.totalLiquidStaked, big.NewInt(1000))
	lsm.exchangeRate[pool.ID] = big.NewInt(1e18)
	lsm.mu.Unlock()
	delegator2 := types.Address{0x79}
	if _, err := lsm.Deposit(delegator2, StakeAsset, big.NewInt(500)); err != nil {
		t.Fatalf("Deposit2: %v", err)
	}
	tok, err := lsm.StakeLiquid(pool.ID, delegator2, big.NewInt(500))
	if err != nil {
		t.Fatalf("StakeLiquid2: %v", err)
	}
	// 500 assets at 2 assets/share must mint 250 shares, not stale-cache 500.
	if tok.Amount.Cmp(big.NewInt(250)) != 0 {
		t.Fatalf("minted shares = %s, want 250", tok.Amount)
	}
}
