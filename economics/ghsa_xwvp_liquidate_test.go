package economics

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpLiquidateZeroDebtDoesNotSeizeCollateral(t *testing.T) {
	oracle := NewAggregatedPriceOracle(nil)
	oracle.WatchAsset("QAU", big.NewInt(1))
	oracle.WatchAsset("USDC", big.NewInt(100))
	oracle.RegisterSource("src1", 100, func(asset string) (*big.Int, error) {
		if asset == "USDC" {
			return big.NewInt(100), nil
		}
		return big.NewInt(1), nil
	})
	lm := NewLendingManager(75, 85, 5, oracle)
	poolA, err := lm.CreatePool("QAU", 75, 85)
	if err != nil {
		t.Fatalf("CreatePool QAU: %v", err)
	}
	poolB, err := lm.CreatePool("USDC", 75, 85)
	if err != nil {
		t.Fatalf("CreatePool USDC: %v", err)
	}

	borrower := types.Address{0xB1, 0x01}
	liquidator := types.Address{0x11, 0x01}
	lm.Deposit(borrower, "QAU", big.NewInt(1000))
	if err := lm.Supply(poolA.PoolID, borrower, big.NewInt(1000)); err != nil {
		t.Fatalf("Supply QAU: %v", err)
	}
	lm.Deposit(liquidator, "USDC", big.NewInt(1000))
	if err := lm.Supply(poolB.PoolID, liquidator, big.NewInt(1000)); err != nil {
		t.Fatalf("Supply USDC: %v", err)
	}
	if err := lm.Borrow(poolB.PoolID, borrower, big.NewInt(1), 1); err != nil {
		t.Fatalf("Borrow USDC: %v", err)
	}

	// Reduce the borrower's QAU supply so the position is deeply underwater
	// while maxCloseValue (50% of 100) truncates to zero actualDebt at price 100.
	lm.mu.Lock()
	lm.pools[poolA.PoolID].Supplies[borrower] = big.NewInt(10)
	lm.pools[poolA.PoolID].TotalSupply = big.NewInt(10)
	lm.mu.Unlock()

	err = lm.Liquidate(poolB.PoolID, liquidator, borrower, big.NewInt(1), 2)
	if err == nil {
		t.Fatal("Liquidate accepted a zero actualDebt close-factor truncation")
	}

	lm.mu.RLock()
	supply := new(big.Int)
	if v := lm.pools[poolA.PoolID].Supplies[borrower]; v != nil {
		supply.Set(v)
	}
	total := new(big.Int).Set(lm.pools[poolA.PoolID].TotalSupply)
	lm.mu.RUnlock()
	if supply.Cmp(big.NewInt(10)) != 0 || total.Cmp(big.NewInt(10)) != 0 {
		t.Fatalf("failed liquidation mutated collateral: supply=%s total=%s, want both 10", supply, total)
	}
}
