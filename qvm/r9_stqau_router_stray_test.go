// Quantaureum Node source, version 1.0.0.
package qvm

import (
	"math/big"
	"testing"
)

// R9-GHSA-vjfw-39rp-7x7f: extracted principal remains backing receivable, so a
// deposit during the extraction window cannot mint inflated shares.
func TestR9StqauExtractionWindowBacking(t *testing.T) {
	f := newStqauFixture(t)
	f.mustDeposit(t, f.alice, stqauE18(100))
	f.mustDeposit(t, f.bob, stqauE18(100))

	// Owner extracts 50 QAU for consensus staking: principal is still an asset.
	if _, err := f.call(f.owner, append(append([]byte{}, stSelExtract...), u256(stqauE18(50))...), 8_000_000); err != nil {
		t.Fatalf("extract: %v", err)
	}
	if got := f.backing(t); got.Cmp(stqauE18(200)) != 0 {
		t.Fatalf("backing after extract = %s, want 200e18 (extracted principal receivable)", got)
	}
	if got := f.rate(t); got.Cmp(stqauE18(1)) != 0 {
		t.Fatalf("rate after extract = %s, want 1e18 (no artificial drop)", got)
	}

	// Depositor at the extraction window gets fair shares: 50 QAU -> 50 shares.
	f.mustDeposit(t, f.bob, stqauE18(50))
	if got := f.stqauBal(t, f.bob); got.Cmp(stqauE18(150)) != 0 {
		t.Fatalf("bob shares = %s, want 150e18 (100 old + 50 fair new)", got)
	}
	if got := f.totalSupplyOf(t); got.Cmp(stqauE18(250)) != 0 {
		t.Fatalf("supply = %s, want 250e18", got)
	}

	// Returning the 50 principal remains backing-neutral (reduces outstanding);
	// an extra 10 rewards raise the rate for all 250 shares equally.
	if _, err := f.callValue(f.owner, stSelInjectRewards, 8_000_000, stqauE18(50)); err != nil {
		t.Fatalf("return principal: %v", err)
	}
	if got := f.backing(t); got.Cmp(stqauE18(250)) != 0 {
		t.Fatalf("backing after principal return = %s, want 250e18", got)
	}
	raw := f.db.GetState(f.st, slotKey(11))
	if new(big.Int).SetBytes(raw[:]).Sign() != 0 {
		t.Fatalf("slot11 extractedOutstanding = %s, want 0", new(big.Int).SetBytes(raw[:]))
	}
	if _, err := f.callValue(f.alice, stSelInjectRewards, 8_000_000, stqauE18(10)); err != nil {
		t.Fatalf("inject rewards: %v", err)
	}
	wantRate := new(big.Int).Div(stqauE18(260), big.NewInt(250))
	if got := f.rate(t); got.Cmp(wantRate) != 0 {
		t.Fatalf("rate after rewards = %s, want %s", got, wantRate)
	}
}

// R9-GHSA-9p2x-m5v3-6mfj: stray LP sent to the router is swept to the owner
// instead of permanently freezing removeLiquidity.
func TestR9RouterStrayLPDoesNotFreezeRemoval(t *testing.T) {
	f := newRouterFixture(t)
	f.seedPool(t, 1_000_000, 4_000_000)

	// Anyone can send 1 wei LP to the router.
	f.mustSendToken(t, f.pair, f.alice, f.router, big.NewInt(1))
	if got := f.lpBalanceOf(t, f.router); got.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("router stray LP = %s, want 1", got)
	}

	lpBal := f.lpBalanceOf(t, f.alice)
	apLP := append(append([]byte{}, pSelApprove...), padAddressWord(f.router)...)
	apLP = append(apLP, u256(lpBal)...)
	if _, err := f.callToken(t, f.pair, f.alice, apLP, 1_000_000); err != nil {
		t.Fatalf("alice approve LP: %v", err)
	}
	in := append(append(append([]byte{}, rSelRemoveLiquidity...), u256(lpBal)...), rDeadlineWord()...)
	if _, err := f.callRouter(f.alice, in, 5_000_000); err != nil {
		t.Fatalf("removeLiquidity froze on 1 wei stray LP: %v", err)
	}
	if got := f.lpBalanceOf(t, f.alice); got.Sign() != 0 {
		t.Fatalf("alice LP after remove = %s, want 0", got)
	}
	if got := f.lpBalanceOf(t, f.router); got.Sign() != 0 {
		t.Fatalf("router LP after remove = %s, want 0", got)
	}
	if got := f.lpBalanceOf(t, f.owner); got.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("owner swept LP = %s, want 1", got)
	}
}
