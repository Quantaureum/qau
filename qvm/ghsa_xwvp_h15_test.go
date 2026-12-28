package qvm

import (
	"math/big"
	"testing"
)

func TestGHSAXwvpH15StqauRecordSlashReducesExtractedOutstanding(t *testing.T) {
	f := newStqauFixture(t)
	f.mustDeposit(t, f.alice, stqauE18(100))

	// Extract 60 QAU of principal to the operator (slot 11 = 60).
	if _, err := f.call(f.owner, append(append([]byte{}, stSelExtract...), u256(stqauE18(60))...), 8_000_000); err != nil {
		t.Fatalf("extractForStaking: %v", err)
	}
	if got := f.rate(t); got.Cmp(stqauE18(1)) != 0 {
		t.Fatalf("exchangeRate before slash = %s, want 1e18", got.String())
	}

	// A 30 QAU slash must stop counting the lost principal as backing.
	if _, err := f.call(f.owner, recordSlashInput(stqauE18(30)), 500_000); err != nil {
		t.Fatalf("recordSlash: %v", err)
	}
	// Contract balance is 40, outstanding is now 30, supply is 100:
	// rate = (40 + 30) / 100 = 0.7e18.
	want := big.NewInt(700_000_000_000_000_000) // 0.7e18
	if got := f.rate(t); got.Cmp(want) != 0 {
		t.Fatalf("exchangeRate after slash = %s, want %s", got.String(), want.String())
	}
	if got := f.backing(t); got.Cmp(stqauE18(70)) != 0 {
		t.Fatalf("totalBacking after slash = %s, want 70e18", got.String())
	}

	// A slash larger than outstanding clamps the receivable to zero.
	if _, err := f.call(f.owner, recordSlashInput(stqauE18(1000)), 500_000); err != nil {
		t.Fatalf("recordSlash clamp: %v", err)
	}
	if got := f.backing(t); got.Cmp(stqauE18(40)) != 0 {
		t.Fatalf("totalBacking after clamped slash = %s, want 40e18", got.String())
	}
}
