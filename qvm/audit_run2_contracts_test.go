// Quantaureum Node source, version 1.0.0.
package qvm

import (
	"math/big"
	"testing"
)

// Audit run-2: extractForStaking must not treat the wrapped (SELFBALANCE -
// totalQueued) subtraction as an unlimited allowance when queued debt exceeds
// the liquid native balance after principal extraction.
func TestAuditRun2StqauExtractRevertsWhenQueuedExceedsLiquid(t *testing.T) {
	f := newStqauFixture(t)
	f.mustDeposit(t, f.alice, stqauE18(100))
	if _, err := f.call(f.owner, append(append([]byte{}, stSelExtract...), u256(stqauE18(90))...), 8_000_000); err != nil {
		t.Fatalf("extract 90: %v", err)
	}
	// Alice queues a 60 QAU withdrawal; contract now holds 10 native against
	// 60 queued while 90 is an extracted receivable (S=10, Q=60, O=90).
	if _, err := f.call(f.alice, stqauWithdrawInput(stqauE18(60)), 8_000_000); err != nil {
		t.Fatalf("withdraw 60 shares: %v", err)
	}
	beforeOwner := new(big.Int).Set(f.nativeBal(f.owner))
	if _, err := f.call(f.owner, append(append([]byte{}, stSelExtract...), u256(stqauE18(1))...), 8_000_000); err == nil {
		t.Fatal("extractForStaking succeeded while totalQueued > SELFBALANCE")
	}
	if after := f.nativeBal(f.owner); after.Cmp(beforeOwner) != 0 {
		t.Fatalf("owner balance changed despite revert: %s -> %s", beforeOwner, after)
	}
}
