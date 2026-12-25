// Quantaureum Node source, version 1.0.0.
// GHSA-8jw7-665m-7wf6 (QNT-05) regression tests.
//
// Defect: the UnstakeLiquid feasibility guard compared the delegator's
// recorded PRINCIPAL (pool.Delegators) against the redemption value of the
// surrendered shares at the CURRENT exchange rate (liquidAmount * rate).
// Once DistributeRewards/CompoundRewards raised the rate above 1.0, the
// redemption value exceeded the recorded principal for any full exit, so
// the guard rejected it forever and the appreciated portion of every
// position was permanently stranded.
//
// Fix under test: the redemption guard is based on the liquid shares held
// (token.Amount), the pool liquid supply, and the underlying backing
// (pool.TotalStaked / lsm.totalLiquidStaked). The principal ledger is
// updated pro-rata (floor(principal * unstakedShares / sharesBefore)) and
// is no longer a redemption constraint. CompoundRewards keeps
// lsm.totalLiquidStaked in lockstep with pool.TotalStaked. The exchange
// rate formula itself is unchanged.
package economics

import (
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"

	"github.com/quantaureum/qau/types"
)

// qnt05E18 is 1e18, the fixed-point scale of the exchange rate.
var qnt05E18 = big.NewInt(1e18)

// newQNT05Manager creates a manager with one pool (5% commission) and
// unverified compounding opted in, so tests can drive the real
// DistributeRewards -> CompoundRewards rate-appreciation path.
func newQNT05Manager(t *testing.T) (*LiquidStakingManager, *StakingPool, types.Address) {
	t.Helper()
	cfg := DefaultStakingConfig()
	sm := NewStakingManager(cfg)
	lsm := NewLiquidStakingManager(cfg, sm)
	operator := types.Address{0xAA}
	pool, err := lsm.CreatePool(operator, "QNT-05 Pool", 500)
	if err != nil {
		t.Fatalf("CreatePool failed: %v", err)
	}
	lsm.AllowUnverifiedCompounding()
	return lsm, pool, operator
}

// qnt05Appreciate drives the real reward path: the operator deposits and
// distributes rewardAmount, then compounds it into TotalStaked, raising the
// exchange rate. Returns the post-compound rate.
func qnt05Appreciate(t *testing.T, lsm *LiquidStakingManager, poolID string, operator types.Address, rewardAmount *big.Int) *big.Int {
	t.Helper()
	if _, err := lsm.Deposit(operator, StakeAsset, new(big.Int).Set(rewardAmount)); err != nil {
		t.Fatalf("operator Deposit failed: %v", err)
	}
	if err := lsm.DistributeRewards(poolID, operator, rewardAmount); err != nil {
		t.Fatalf("DistributeRewards failed: %v", err)
	}
	if err := lsm.CompoundRewards(poolID, operator); err != nil {
		t.Fatalf("CompoundRewards failed: %v", err)
	}
	rate, err := lsm.GetExchangeRate(poolID)
	if err != nil {
		t.Fatalf("GetExchangeRate failed: %v", err)
	}
	return rate
}

// qnt05Shares returns the delegator's liquid share balance for a pool.
func qnt05Shares(t *testing.T, lsm *LiquidStakingManager, delegator types.Address, poolID string) *big.Int {
	t.Helper()
	lsm.mu.RLock()
	defer lsm.mu.RUnlock()
	tok, ok := lsm.liquidTokens[delegator][poolID]
	if !ok || tok == nil {
		t.Fatalf("no liquid token for delegator %x in pool %s", delegator, poolID)
	}
	return new(big.Int).Set(tok.Amount)
}

// checkQNT05Invariants asserts the accounting invariants that must hold
// after every operation:
//   - no negative ledgers (pool and global);
//   - backing sufficiency: pool.TotalStaked*1e18 >= supply*rate, so the
//     stored (floor) rate is always redeemable against the backing;
//   - principal subset: sum(pool.Delegators) <= pool.TotalStaked;
//   - global mirror: lsm.totalLiquidStaked == sum over pools of TotalStaked;
//   - no negative liquid token amounts.
func checkQNT05Invariants(t *testing.T, lsm *LiquidStakingManager, poolID, stage string) {
	t.Helper()
	lsm.mu.RLock()
	defer lsm.mu.RUnlock()
	pool := lsm.pools[poolID]
	if pool == nil {
		t.Fatalf("%s: pool missing", stage)
	}
	if pool.TotalStaked.Sign() < 0 {
		t.Errorf("%s: TotalStaked negative: %s", stage, pool.TotalStaked)
	}
	if pool.TotalLiquidSupply.Sign() < 0 {
		t.Errorf("%s: TotalLiquidSupply negative: %s", stage, pool.TotalLiquidSupply)
	}
	if pool.RewardPool.Sign() < 0 {
		t.Errorf("%s: RewardPool negative: %s", stage, pool.RewardPool)
	}
	if lsm.totalLiquidStaked.Sign() < 0 {
		t.Errorf("%s: global totalLiquidStaked negative: %s", stage, lsm.totalLiquidStaked)
	}
	principalSum := new(big.Int)
	for addr, p := range pool.Delegators {
		if p.Sign() < 0 {
			t.Errorf("%s: delegator %x principal negative: %s", stage, addr, p)
		}
		principalSum.Add(principalSum, p)
	}
	if principalSum.Cmp(pool.TotalStaked) > 0 {
		t.Errorf("%s: principal sum %s exceeds pool backing %s", stage, principalSum, pool.TotalStaked)
	}
	if pool.TotalLiquidSupply.Sign() > 0 {
		rate := lsm.exchangeRate[poolID]
		lhs := new(big.Int).Mul(pool.TotalStaked, qnt05E18)
		rhs := new(big.Int).Mul(pool.TotalLiquidSupply, rate)
		if lhs.Cmp(rhs) < 0 {
			t.Errorf("%s: backing insufficient: TotalStaked*1e18=%s < supply*rate=%s", stage, lhs, rhs)
		}
	}
	mirror := new(big.Int)
	for _, p := range lsm.pools {
		mirror.Add(mirror, p.TotalStaked)
	}
	if mirror.Cmp(lsm.totalLiquidStaked) != 0 {
		t.Errorf("%s: global mirror broken: totalLiquidStaked=%s != sum(TotalStaked)=%s",
			stage, lsm.totalLiquidStaked, mirror)
	}
	for _, tokens := range lsm.liquidTokens {
		for poolTok, tok := range tokens {
			if tok.Amount.Sign() < 0 {
				t.Errorf("%s: negative liquid token amount in pool %s: %s", stage, poolTok, tok.Amount)
			}
		}
	}
}

// TestQNT05_FullExitAfterRewardAppreciation is the core defect scenario:
// a delegator stakes, rewards raise the exchange rate, then a FULL exit
// must succeed and pay exactly shares * currentRate. Before the fix the
// principal-vs-underlying guard rejected this exit forever.
func TestQNT05_FullExitAfterRewardAppreciation(t *testing.T) {
	lsm, pool, operator := newQNT05Manager(t)
	delegator := types.Address{0x42}

	if _, err := lsm.Deposit(delegator, StakeAsset, big.NewInt(1000)); err != nil {
		t.Fatalf("Deposit failed: %v", err)
	}
	if _, err := lsm.StakeLiquid(pool.ID, delegator, big.NewInt(1000)); err != nil {
		t.Fatalf("StakeLiquid failed: %v", err)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "after stake")

	// Appreciate: distribute 1000 (5% commission = 50, 950 folded) ->
	// rate = 1950e18*1e18 / 1000e18 = 1.95e18.
	rate := qnt05Appreciate(t, lsm, pool.ID, operator, big.NewInt(1000))
	// wantRate = 1950 * 1e18 backing / 1000 shares = 1.95e18.
	wantRate := new(big.Int).Mul(big.NewInt(1950), big.NewInt(1_000_000_000_000_000))
	if rate.Cmp(wantRate) != 0 {
		t.Fatalf("expected rate 1.95e18 after compounding, got %s", rate)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "after compound")

	// Full exit: surrender all shares; payout must be shares * rate.
	shares := qnt05Shares(t, lsm, delegator, pool.ID)
	wantPayout := new(big.Int).Mul(shares, rate)
	wantPayout.Div(wantPayout, qnt05E18) // 1000e18 * 1.95e18 / 1e18 = 1950

	got, err := lsm.UnstakeLiquid(pool.ID, delegator, shares)
	if err != nil {
		t.Fatalf("GHSA-8jw7 REGRESSION: full exit after reward accrual rejected: %v", err)
	}
	if got.Cmp(wantPayout) != 0 {
		t.Errorf("expected payout %s (shares*currentRate), got %s", wantPayout, got)
	}

	// Principal ledger and pool backing must be fully drained.
	if ps := lsm.GetDelegatorStake(pool.ID, delegator); ps.Sign() != 0 {
		t.Errorf("expected Delegators=0 after full exit, got %s", ps)
	}
	p, err := lsm.GetPool(pool.ID)
	if err != nil {
		t.Fatalf("GetPool failed: %v", err)
	}
	if p.TotalStaked.Sign() != 0 || p.TotalLiquidSupply.Sign() != 0 {
		t.Errorf("expected fully drained pool, got TotalStaked=%s supply=%s", p.TotalStaked, p.TotalLiquidSupply)
	}
	if tot := lsm.GetTotalLiquidStaked(); tot.Sign() != 0 {
		t.Errorf("expected global totalLiquidStaked=0 after full exit, got %s", tot)
	}
	if bal := lsm.GetUserTokenBalance(delegator, StakeAsset); bal.Cmp(big.NewInt(1950)) != 0 {
		t.Errorf("expected delegator balance 1950 after full exit, got %s", bal)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "after full exit")
}

// TestQNT05_PartialExitsThenFullExit exercises repeated partial exits at an
// appreciated rate followed by a full exit. Total payouts plus the residual
// pool dust must equal the pool backing, and the principal ledger must land
// exactly at zero on the final exit.
func TestQNT05_PartialExitsThenFullExit(t *testing.T) {
	lsm, pool, operator := newQNT05Manager(t)
	delegator := types.Address{0x42}

	if _, err := lsm.Deposit(delegator, StakeAsset, big.NewInt(1000)); err != nil {
		t.Fatalf("Deposit failed: %v", err)
	}
	if _, err := lsm.StakeLiquid(pool.ID, delegator, big.NewInt(1000)); err != nil {
		t.Fatalf("StakeLiquid failed: %v", err)
	}
	rate := qnt05Appreciate(t, lsm, pool.ID, operator, big.NewInt(1000)) // 1.95e18
	_ = rate

	// Partial exit #1: 400 of 1000 shares -> 780 underlying,
	// principal 1000 -> 600.
	got1, err := lsm.UnstakeLiquid(pool.ID, delegator, big.NewInt(400))
	if err != nil {
		t.Fatalf("partial exit #1 rejected: %v", err)
	}
	if want := big.NewInt(780); got1.Cmp(want) != 0 {
		t.Errorf("partial exit #1: expected payout 780, got %s", got1)
	}
	if ps := lsm.GetDelegatorStake(pool.ID, delegator); ps.Cmp(big.NewInt(600)) != 0 {
		t.Errorf("partial exit #1: expected remaining principal 600, got %s", ps)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "after partial exit #1")

	// Partial exit #2: 350 of the remaining 600 shares ->
	// floor(350*1.95)=682 underlying, principal 600 -> 250.
	got2, err := lsm.UnstakeLiquid(pool.ID, delegator, big.NewInt(350))
	if err != nil {
		t.Fatalf("partial exit #2 rejected: %v", err)
	}
	if want := big.NewInt(682); got2.Cmp(want) != 0 {
		t.Errorf("partial exit #2: expected payout 682, got %s", got2)
	}
	if ps := lsm.GetDelegatorStake(pool.ID, delegator); ps.Cmp(big.NewInt(250)) != 0 {
		t.Errorf("partial exit #2: expected remaining principal 250, got %s", ps)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "after partial exit #2")

	// Full exit of the remaining 250 shares redeems the exact remaining live
	// backing: floor(250 * 488 / 250) = 488 (no trapped dust).
	remaining := qnt05Shares(t, lsm, delegator, pool.ID)
	if remaining.Cmp(big.NewInt(250)) != 0 {
		t.Fatalf("expected 250 remaining shares, got %s", remaining)
	}
	got3, err := lsm.UnstakeLiquid(pool.ID, delegator, remaining)
	if err != nil {
		t.Fatalf("full exit after partial exits rejected: %v", err)
	}
	if want := big.NewInt(488); got3.Cmp(want) != 0 {
		t.Errorf("full exit: expected payout 488, got %s", got3)
	}
	if ps := lsm.GetDelegatorStake(pool.ID, delegator); ps.Sign() != 0 {
		t.Errorf("expected principal exactly 0 after full exit, got %s", ps)
	}

	// Total payouts (780+682+488=1950) + residual pool backing (0) must equal
	// the compounded backing (1950).
	totalPaid := new(big.Int).Add(got1, got2)
	totalPaid.Add(totalPaid, got3)
	p, err := lsm.GetPool(pool.ID)
	if err != nil {
		t.Fatalf("GetPool failed: %v", err)
	}
	if p.TotalStaked.Sign() != 0 {
		t.Errorf("expected residual pool backing 0, got %s", p.TotalStaked)
	}
	backing := new(big.Int).Add(totalPaid, p.TotalStaked)
	if backing.Cmp(big.NewInt(1950)) != 0 {
		t.Errorf("conservation violated: payouts+dust=%s, expected 1950", backing)
	}
	if bal := lsm.GetUserTokenBalance(delegator, StakeAsset); bal.Cmp(totalPaid) != 0 {
		t.Errorf("delegator balance %s != total payouts %s", bal, totalPaid)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "after full exit")
}

// TestQNT05_DepreciatedRateGuard verifies the guard stays correct in the
// rate<1 direction (e.g. a future slashing integration). The rate is set
// directly to 0.5e18 (the exchange-rate map is manager-private; setting it
// mirrors the R39-P0-04 test precedent). A full exit must pay
// shares*0.5 and drain the principal ledger to exactly zero.
func TestQNT05_DepreciatedRateGuard(t *testing.T) {
	lsm, pool, _ := newQNT05Manager(t)
	delegator := types.Address{0x42}

	// Depreciate the rate before the stake so shares = amount*1e18/rate
	// = 1000*1e18/0.5e18 = 2000e18.
	lsm.mu.Lock()
	lsm.exchangeRate[pool.ID] = big.NewInt(500_000_000_000_000_000) // 0.5e18
	lsm.mu.Unlock()

	if _, err := lsm.Deposit(delegator, StakeAsset, big.NewInt(1000)); err != nil {
		t.Fatalf("Deposit failed: %v", err)
	}
	if _, err := lsm.StakeLiquid(pool.ID, delegator, big.NewInt(1000)); err != nil {
		t.Fatalf("StakeLiquid failed: %v", err)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "after stake at 0.5 rate")

	// Partial exit of half the shares (1000 of 2000) -> 500 underlying,
	// principal 1000 -> 500.
	got1, err := lsm.UnstakeLiquid(pool.ID, delegator, big.NewInt(1000))
	if err != nil {
		t.Fatalf("partial exit at depreciated rate rejected: %v", err)
	}
	if want := big.NewInt(500); got1.Cmp(want) != 0 {
		t.Errorf("expected payout 500 at rate 0.5, got %s", got1)
	}
	if ps := lsm.GetDelegatorStake(pool.ID, delegator); ps.Cmp(big.NewInt(500)) != 0 {
		t.Errorf("expected remaining principal 500, got %s", ps)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "after partial exit at 0.5 rate")

	// Full exit of the remaining 1000 shares -> 500 more, principal -> 0.
	got2, err := lsm.UnstakeLiquid(pool.ID, delegator, big.NewInt(1000))
	if err != nil {
		t.Fatalf("full exit at depreciated rate rejected: %v", err)
	}
	if want := big.NewInt(500); got2.Cmp(want) != 0 {
		t.Errorf("expected payout 500, got %s", got2)
	}
	if ps := lsm.GetDelegatorStake(pool.ID, delegator); ps.Sign() != 0 {
		t.Errorf("expected principal exactly 0 after full exit, got %s", ps)
	}
	if bal := lsm.GetUserTokenBalance(delegator, StakeAsset); bal.Cmp(big.NewInt(1000)) != 0 {
		t.Errorf("expected delegator balance 1000 (principal returned at 0.5 rate), got %s", bal)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "after full exit at 0.5 rate")
}

// TestQNT05_OverRedemptionRejected pins the fail-closed negative cases:
// every illegitimate exit is rejected with ErrLiquidTokenInsufficient and
// leaves all ledgers untouched.
func TestQNT05_OverRedemptionRejected(t *testing.T) {
	lsm, pool, operator := newQNT05Manager(t)
	delegator := types.Address{0x42}

	if _, err := lsm.Deposit(delegator, StakeAsset, big.NewInt(1000)); err != nil {
		t.Fatalf("Deposit failed: %v", err)
	}
	if _, err := lsm.StakeLiquid(pool.ID, delegator, big.NewInt(1000)); err != nil {
		t.Fatalf("StakeLiquid failed: %v", err)
	}
	rate := qnt05Appreciate(t, lsm, pool.ID, operator, big.NewInt(1000))
	_ = rate

	// snapshot returns [principal, pool.TotalStaked, pool supply, global
	// totalLiquidStaked, delegator balance] as an ordered slice so rejected
	// unstakes can be checked for "no state change".
	snapshot := func() []*big.Int {
		p, _ := lsm.GetPool(pool.ID)
		return []*big.Int{
			lsm.GetDelegatorStake(pool.ID, delegator),
			p.TotalStaked,
			p.TotalLiquidSupply,
			lsm.GetTotalLiquidStaked(),
			lsm.GetUserTokenBalance(delegator, StakeAsset),
		}
	}
	before := snapshot()
	unchanged := func(stage string) {
		t.Helper()
		after := snapshot()
		for i := range before {
			if after[i].Cmp(before[i]) != 0 {
				t.Errorf("%s: ledger %d mutated by rejected unstake: before=%s after=%s",
					stage, i, before[i], after[i])
			}
		}
	}

	shares := qnt05Shares(t, lsm, delegator, pool.ID)

	// 1) More shares than held.
	tooMuch := new(big.Int).Add(shares, big.NewInt(1))
	if _, err := lsm.UnstakeLiquid(pool.ID, delegator, tooMuch); !errors.Is(err, ErrLiquidTokenInsufficient) {
		t.Errorf("over-held unstake: expected ErrLiquidTokenInsufficient, got %v", err)
	}
	unchanged("over-held")

	// 2) Nil and zero amounts.
	if _, err := lsm.UnstakeLiquid(pool.ID, delegator, nil); err == nil {
		t.Error("nil unstake amount: expected error, got nil")
	}
	if _, err := lsm.UnstakeLiquid(pool.ID, delegator, new(big.Int)); err == nil {
		t.Error("zero unstake amount: expected error, got nil")
	}
	unchanged("nil/zero")

	// 3) Unknown pool and positionless delegator.
	if _, err := lsm.UnstakeLiquid("no-such-pool", delegator, shares); !errors.Is(err, ErrPoolNotFound) {
		t.Errorf("unknown pool: expected ErrPoolNotFound, got %v", err)
	}
	outsider := types.Address{0xEE}
	if _, err := lsm.UnstakeLiquid(pool.ID, outsider, big.NewInt(1)); !errors.Is(err, ErrLiquidTokenInsufficient) {
		t.Errorf("positionless delegator: expected ErrLiquidTokenInsufficient, got %v", err)
	}
	unchanged("unknown pool/outsider")

	// 4) After a legitimate full exit, any further unstake is rejected.
	if _, err := lsm.UnstakeLiquid(pool.ID, delegator, shares); err != nil {
		t.Fatalf("full exit rejected: %v", err)
	}
	if _, err := lsm.UnstakeLiquid(pool.ID, delegator, big.NewInt(1)); !errors.Is(err, ErrLiquidTokenInsufficient) {
		t.Errorf("post-exit unstake: expected ErrLiquidTokenInsufficient, got %v", err)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "after full exit + rejected re-exit")
}

// TestQNT05_LifecycleInvariants drives a two-delegator lifecycle with
// stakes at different rates, two reward rounds, and mixed partial/full
// exits, asserting the full invariant set after EVERY operation and
// conservation of value (payouts + residual dust == final backing).
func TestQNT05_LifecycleInvariants(t *testing.T) {
	lsm, pool, operator := newQNT05Manager(t)
	d1 := types.Address{0x11}
	d2 := types.Address{0x22}

	// Round 1: d1 stakes 1000 at rate 1e18, pool appreciates to 1.95e18.
	if _, err := lsm.Deposit(d1, StakeAsset, big.NewInt(1000)); err != nil {
		t.Fatalf("Deposit d1 failed: %v", err)
	}
	if _, err := lsm.StakeLiquid(pool.ID, d1, big.NewInt(1000)); err != nil {
		t.Fatalf("StakeLiquid d1 failed: %v", err)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "r1: d1 staked")

	qnt05Appreciate(t, lsm, pool.ID, operator, big.NewInt(1000))
	checkQNT05Invariants(t, lsm, pool.ID, "r1: appreciated")

	// Round 2: d2 stakes 1000 at the appreciated rate; pool appreciates again.
	if _, err := lsm.Deposit(d2, StakeAsset, big.NewInt(1000)); err != nil {
		t.Fatalf("Deposit d2 failed: %v", err)
	}
	if _, err := lsm.StakeLiquid(pool.ID, d2, big.NewInt(1000)); err != nil {
		t.Fatalf("StakeLiquid d2 failed: %v", err)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "r2: d2 staked")

	qnt05Appreciate(t, lsm, pool.ID, operator, big.NewInt(2000))
	checkQNT05Invariants(t, lsm, pool.ID, "r2: appreciated")

	backingBefore, err := lsm.GetPool(pool.ID)
	if err != nil {
		t.Fatalf("GetPool failed: %v", err)
	}
	total := backingBefore.TotalStaked

	// d1 partial exit (half), then full exit; d2 full exit. Payouts must
	// equal floor(shares * rateAtUnstake) each time; value must be conserved.
	paid := new(big.Int)
	visits := make(map[types.Address]int)
	for _, d := range []types.Address{d1, d2, d1, d2} {
		visits[d]++
		shares := qnt05Shares(t, lsm, d, pool.ID)
		if shares.Sign() == 0 {
			continue
		}
		var amt *big.Int
		if d == d1 && visits[d] == 1 {
			// First visit: partial exit of half the shares.
			amt = new(big.Int).Div(shares, big.NewInt(2))
		} else {
			// Final visit for this delegator: full exit.
			amt = shares
		}
		poolBefore, err := lsm.GetPool(pool.ID)
		if err != nil {
			t.Fatalf("GetPool failed: %v", err)
		}
		want := new(big.Int).Mul(amt, poolBefore.TotalStaked)
		want.Div(want, poolBefore.TotalLiquidSupply)
		got, err := lsm.UnstakeLiquid(pool.ID, d, amt)
		if err != nil {
			t.Fatalf("GHSA-8jw7 REGRESSION: exit for %x rejected: %v", d, err)
		}
		if got.Cmp(want) != 0 {
			t.Errorf("exit for %x: payout %s != shares*rate %s", d, got, want)
		}
		paid.Add(paid, got)
		checkQNT05Invariants(t, lsm, pool.ID, "post-exit loop")
	}

	// Both principals must be exactly zero after their final full exits.
	if ps := lsm.GetDelegatorStake(pool.ID, d1); ps.Sign() != 0 {
		t.Errorf("d1 principal not drained: %s", ps)
	}
	if ps := lsm.GetDelegatorStake(pool.ID, d2); ps.Sign() != 0 {
		t.Errorf("d2 principal not drained: %s", ps)
	}
	// Conservation: payouts + residual backing == backing before exits.
	final, err := lsm.GetPool(pool.ID)
	if err != nil {
		t.Fatalf("GetPool failed: %v", err)
	}
	conserved := new(big.Int).Add(paid, final.TotalStaked)
	if conserved.Cmp(total) != 0 {
		t.Errorf("conservation violated: payouts %s + residual %s != backing %s",
			paid, final.TotalStaked, total)
	}
}

// TestQNT05_ConcurrentFullExits verifies that concurrent full exits under
// the manager mutex are serialized correctly: every delegator receives
// exactly shares*rate, all ledgers drain to zero, and no invariant breaks.
func TestQNT05_ConcurrentFullExits(t *testing.T) {
	lsm, pool, operator := newQNT05Manager(t)

	const n = 8
	delegators := make([]types.Address, n)
	for i := range delegators {
		delegators[i] = types.Address{byte(0x50 + i)}
		if _, err := lsm.Deposit(delegators[i], StakeAsset, big.NewInt(1000)); err != nil {
			t.Fatalf("Deposit %d failed: %v", i, err)
		}
		if _, err := lsm.StakeLiquid(pool.ID, delegators[i], big.NewInt(1000)); err != nil {
			t.Fatalf("StakeLiquid %d failed: %v", i, err)
		}
	}
	checkQNT05Invariants(t, lsm, pool.ID, "concurrent: all staked")

	// Appreciate: 8000 reward -> 400 commission, 7600 folded ->
	// TotalStaked 15600, rate 1.95e18.
	rate := qnt05Appreciate(t, lsm, pool.ID, operator, big.NewInt(8000))
	wantRate := new(big.Int).Mul(big.NewInt(1950), big.NewInt(1_000_000_000_000_000))
	if rate.Cmp(wantRate) != 0 {
		t.Fatalf("expected rate 1.95e18, got %s", rate)
	}
	// Each delegator holds 1000 shares; full exit pays 1000*1.95 = 1950.
	want := big.NewInt(1950)

	var wg sync.WaitGroup
	errCh := make(chan error, n)
	payouts := make([]*big.Int, n)
	for i := range delegators {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			shares := qnt05Shares(t, lsm, delegators[i], pool.ID)
			got, err := lsm.UnstakeLiquid(pool.ID, delegators[i], shares)
			if err != nil {
				errCh <- fmt.Errorf("delegator %d: full exit rejected: %w", i, err)
				return
			}
			payouts[i] = got
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	for i := range delegators {
		if payouts[i] == nil || payouts[i].Cmp(want) != 0 {
			t.Errorf("delegator %d: expected payout 1950e18, got %v", i, payouts[i])
		}
		if ps := lsm.GetDelegatorStake(pool.ID, delegators[i]); ps.Sign() != 0 {
			t.Errorf("delegator %d: principal not drained: %s", i, ps)
		}
	}
	p, err := lsm.GetPool(pool.ID)
	if err != nil {
		t.Fatalf("GetPool failed: %v", err)
	}
	if p.TotalStaked.Sign() != 0 || p.TotalLiquidSupply.Sign() != 0 {
		t.Errorf("expected fully drained pool, got TotalStaked=%s supply=%s", p.TotalStaked, p.TotalLiquidSupply)
	}
	if tot := lsm.GetTotalLiquidStaked(); tot.Sign() != 0 {
		t.Errorf("expected global totalLiquidStaked=0, got %s", tot)
	}
	checkQNT05Invariants(t, lsm, pool.ID, "concurrent: after all exits")
}
