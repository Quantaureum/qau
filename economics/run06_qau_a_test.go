// Quantaureum Node source, version 1.0.0.
package economics

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression test for
// qau/economics/lending-total-borrowed-interest-repay-drift
// (fresh-2026-12-16 run-06): repaid interest must also be removed from
// pool.TotalBorrowed so the pool debt returns to zero after full repayment.
func TestRun06_RepayFullDebtClearsTotalBorrowed(t *testing.T) {
	lm, poolID := makeLendingManagerR13(t)

	borrower := types.Address{0x42}
	lm.Deposit(borrower, "QAU", big.NewInt(1_000_000))
	if err := lm.Supply(poolID, borrower, big.NewInt(1_000_000)); err != nil {
		t.Fatalf("Supply failed: %v", err)
	}
	if err := lm.Borrow(poolID, borrower, big.NewInt(100_000), 1); err != nil {
		t.Fatalf("Borrow failed: %v", err)
	}
	// Fund the borrower so the pre-clamp balance check passes for a large
	// requested repayment.
	lm.Deposit(borrower, "QAU", big.NewInt(1_000_000))

	// Advance far enough that positive interest accrues.
	if err := lm.Repay(poolID, borrower, big.NewInt(1_000_000), 1000); err != nil {
		t.Fatalf("Repay failed: %v", err)
	}

	pool, err := lm.GetPool(poolID)
	if err != nil {
		t.Fatalf("GetPool failed: %v", err)
	}
	borrow := pool.Borrows[borrower]
	if borrow != nil && (borrow.Principal.Sign() != 0 || borrow.Interest.Sign() != 0) {
		t.Fatalf("expected debt fully repaid, principal=%s interest=%s",
			borrow.Principal, borrow.Interest)
	}
	if pool.TotalBorrowed.Sign() != 0 {
		t.Fatalf("TotalBorrowed should be 0 after full repayment, got %s", pool.TotalBorrowed)
	}
}
