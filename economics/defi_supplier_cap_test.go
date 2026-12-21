package economics

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression test: a full withdrawal must remove the zero-balance supplier entry.
func TestLendingWithdrawRemovesZeroSupplierEntry(t *testing.T) {
	lm, poolID := newR12_004LendingManager(t)
	user := types.Address{0x91}
	r12_004DepositQAU(t, lm, user, big.NewInt(1000))

	if err := lm.Supply(poolID, user, big.NewInt(1000)); err != nil {
		t.Fatalf("Supply failed: %v", err)
	}
	if err := lm.Withdraw(poolID, user, big.NewInt(1000), 1); err != nil {
		t.Fatalf("Withdraw failed: %v", err)
	}

	lm.mu.RLock()
	_, exists := lm.pools[poolID].Supplies[user]
	lm.mu.RUnlock()
	if exists {
		t.Fatal("zero-balance supplier entry must be removed after full withdrawal")
	}
}

// Regression test: zero-balance entries must not count toward the supplier cap.
func TestLendingSupplierCapIgnoresZeroBalanceEntries(t *testing.T) {
	lm, poolID := newR12_004LendingManager(t)

	lm.mu.Lock()
	pool := lm.pools[poolID]
	for i := 0; i < MaxSuppliersPerLendingPool; i++ {
		var addr types.Address
		addr[0] = byte(i)
		addr[1] = byte(i >> 8)
		pool.Supplies[addr] = big.NewInt(0)
	}
	lm.mu.Unlock()

	user := types.Address{0x92}
	r12_004DepositQAU(t, lm, user, big.NewInt(1000))
	if err := lm.Supply(poolID, user, big.NewInt(1000)); err != nil {
		t.Fatalf("zero-balance entries must not consume the supplier cap: %v", err)
	}
}
