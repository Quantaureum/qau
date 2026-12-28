package txpool

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/economics"
)

func TestGHSAXwvpC03StateMarkerBlocksWithdraw(t *testing.T) {
	owner := ledgerTestAddr(0xC3)
	unlock := uint64(100) + unstakeLedgerUnbondingPeriod
	state := newLedgerTestState()
	executor := newLedgerTestExecutor(100)
	state.SetBalance(owner, big.NewInt(1_000_000))
	if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 0, 1000), 100); r.Status != 1 {
		t.Fatalf("stake failed: %s", r.Error)
	}
	if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 1, 1000), 100); r.Status != 1 {
		t.Fatalf("unstake failed: %s", r.Error)
	}

	ApplyPermanentSlash(state, owner)
	if !IsPermanentlySlashedInState(state, owner) {
		t.Fatal("permanent slash marker not present in StateDB")
	}
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPendingAmount, 0)
	assertLedgerAmount(t, state, owner, unstakeLedgerFieldPrincipal, 0)
	if got := state.GetBalance(economics.StakingContractAddress); got.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("contract balance changed on marker-only slash: %s", got.String())
	}
	receipt := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 2), unlock)
	if receipt.Status != 0 {
		t.Fatal("withdraw succeeded for consensus-StateDB permanently slashed account")
	}
	// New unstake/stake attempts must also fail closed.
	if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 3, 500), unlock+1); r.Status != 0 {
		t.Fatal("stake succeeded for permanently slashed account")
	}
}
