// Quantaureum Node source, version 1.0.0.
package txpool

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/types"
)

// R123-GHSA-m3h2 regression test: a permanently slashed account must not be
// able to withdraw its contract-backed unstake principal (the slashing path
// only reduces the in-memory validator stake and never debits the ledger).
func TestR123_PermanentSlashBlocksWithdrawUnstake(t *testing.T) {
	owner := ledgerTestAddr(0xB1)
	unlock := uint64(100) + unstakeLedgerUnbondingPeriod

	run := func(permanentlySlashed bool) (*Receipt, *ledgerTestState) {
		state := newLedgerTestState()
		executor := newLedgerTestExecutor(100)
		executor.SetUnstakeLedgerPermanentSlashLookup(func(addr types.Address, _ uint64) bool {
			return permanentlySlashed && addr == owner
		})
		state.SetBalance(owner, big.NewInt(1_000_000))
		if r := execLedgerTestTx(executor, state, ledgerTestStakeTx(owner, 0, 1000), 100); r.Status != 1 {
			t.Fatalf("stake failed: %s", r.Error)
		}
		if r := execLedgerTestTx(executor, state, ledgerTestUnstakeTx(owner, 1, 1000), 100); r.Status != 1 {
			t.Fatalf("unstake failed: %s", r.Error)
		}
		receipt := execLedgerTestTx(executor, state, ledgerTestWithdrawTx(owner, 2), unlock)
		return receipt, state
	}

	// Control: not slashed -> full principal paid.
	okReceipt, okState := run(false)
	if okReceipt.Status != 1 {
		t.Fatalf("control withdraw failed: %s", okReceipt.Error)
	}
	if got := okState.GetBalance(economics.StakingContractAddress); got.Sign() != 0 {
		t.Fatalf("control withdraw left contract balance %s, want 0", got.String())
	}

	// Permanently slashed -> withdraw rejected, pending principal stays in the
	// contract and the owner receives nothing.
	slashedReceipt, slashedState := run(true)
	if slashedReceipt.Status != 0 {
		t.Fatalf("permanently slashed withdraw must fail, got status=%d", slashedReceipt.Status)
	}
	if got := slashedState.GetBalance(owner); got.Cmp(big.NewInt(1_000_000-1000)) != 0 {
		t.Fatalf("slashed owner balance = %s, want %d", got.String(), 1_000_000-1000)
	}
	if got := slashedState.GetBalance(economics.StakingContractAddress); got.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("slashed withdraw must leave 1000 in contract, got %s", got.String())
	}
	assertLedgerAmount(t, slashedState, owner, unstakeLedgerFieldPendingAmount, 1000)
}
