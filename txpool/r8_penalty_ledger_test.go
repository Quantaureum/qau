// Quantaureum Node source, version 1.0.0.
package txpool

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/economics"
)

// R8-GHSA-mf75-3m76-43c8: inactivity-penalty collection from the contract
// unstake ledger debits pending first, then principal, and burns the same
// amount from the staking contract balance.
func TestR8_ApplyUnstakeLedgerPenalty(t *testing.T) {
	state := newLedgerTestState()
	owner := ledgerTestAddr(0xC1)
	state.SetBalance(owner, big.NewInt(1_000_000))
	// Stake 1000 and request 400 unstake -> pending 400, principal 600.
	if err := recordUnstakeLedgerStake(state, owner, big.NewInt(1000)); err != nil {
		t.Fatal(err)
	}
	state.SetBalance(economics.StakingContractAddress, big.NewInt(1000))
	if err := recordUnstakeLedgerRequest(state, owner, big.NewInt(400), 10); err != nil {
		t.Fatal(err)
	}
	got := ApplyUnstakeLedgerPenalty(state, owner, big.NewInt(500))
	if got.Cmp(big.NewInt(500)) != 0 {
		t.Fatalf("first penalty collected = %s, want 500", got)
	}
	if p := readUnstakeLedgerAmount(state, owner, unstakeLedgerFieldPendingAmount); p.Sign() != 0 {
		t.Fatalf("pending should be fully debited first, got %s", p)
	}
	if p := readUnstakeLedgerAmount(state, owner, unstakeLedgerFieldPrincipal); p.Cmp(big.NewInt(500)) != 0 {
		t.Fatalf("principal after first penalty = %s, want 500", p)
	}
	if h := readUnstakeLedgerUnlockHeight(state, owner); h != 0 {
		t.Fatalf("cleared pending unlock height = %d, want 0", h)
	}
	if b := state.GetBalance(economics.StakingContractAddress); b.Cmp(big.NewInt(500)) != 0 {
		t.Fatalf("contract balance after first penalty = %s, want 500", b)
	}
	got = ApplyUnstakeLedgerPenalty(state, owner, big.NewInt(600))
	if got.Cmp(big.NewInt(500)) != 0 {
		t.Fatalf("second penalty collected = %s, want 500 (clamped to remaining)", got)
	}
	if p := readUnstakeLedgerAmount(state, owner, unstakeLedgerFieldPrincipal); p.Sign() != 0 {
		t.Fatalf("principal after second penalty = %s, want 0", p)
	}
	if b := state.GetBalance(economics.StakingContractAddress); b.Sign() != 0 {
		t.Fatalf("contract balance after second penalty = %s, want 0", b)
	}
}
