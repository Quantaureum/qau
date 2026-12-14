// Quantaureum Node source, version 1.0.0.
package economics

import (
	"math/big"
	"math/rand"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression tests for GHSA-phg5-w59c-qq37 (QNT-10): gas-fee distribution
// silently dropped funds in two places inside GasFeeCollector.DistributeFees:
//
//  1. Zero total stake: the whole validator-pool share was neither credited
//     nor burned, while accumulatedFees was reset to zero (silent loss).
//  2. Per-validator floor division dust: sum(per-validator fees) could be
//     less than validatorPool; the remainder vanished.
//
// Post-fix both amounts are routed to BurnedFees, making the conservation
// invariant exact on every path:
//
//	TotalFees == BurnedFees + sum(ValidatorFees)
//
// Hand-computed expectations below use the default config at height 0
// (CalculateBurnRate(0) = 1000 bps burn, 3000 bps proposer, 2000 bps
// validator pool, remainder of the post-burn share swept to burn by M-6).

// ghsaPhg5SumValidatorFees sums all values in dist.ValidatorFees.
func ghsaPhg5SumValidatorFees(dist *GasFeeDistribution) *big.Int {
	sum := new(big.Int)
	for _, fee := range dist.ValidatorFees {
		sum.Add(sum, fee)
	}
	return sum
}

// ghsaPhg5CheckConservation asserts the exact per-call conservation invariant
// and non-negativity of every reported amount.
func ghsaPhg5CheckConservation(t *testing.T, dist *GasFeeDistribution) {
	t.Helper()
	total := ghsaPhg5SumValidatorFees(dist)
	total.Add(total, dist.BurnedFees)
	if total.Cmp(dist.TotalFees) != 0 {
		t.Errorf("conservation violated: TotalFees=%s but BurnedFees=%s + sum(ValidatorFees)=%s (sum=%s)",
			dist.TotalFees, dist.BurnedFees, ghsaPhg5SumValidatorFees(dist), total)
	}
	if dist.BurnedFees.Sign() < 0 {
		t.Errorf("negative BurnedFees: %s", dist.BurnedFees)
	}
	for addr, fee := range dist.ValidatorFees {
		if fee == nil {
			t.Errorf("nil fee for validator %x", addr)
		} else if fee.Sign() < 0 {
			t.Errorf("negative fee %s for validator %x", fee, addr)
		}
	}
}

// TestGHSAPhg5_ZeroStakePoolShareBurned pins the original defect scenario:
// with no positive-stake validator the entire validator-pool share must be
// burned instead of vanishing, and accumulatedFees must not be reset while
// funds are unaccounted.
//
// Default rates at height 0, total = 100,000,000:
//
//	burned          = 10%            = 10,000,000
//	remaining       =  90,000,000
//	proposerFees    = 30% of rem     = 27,000,000
//	validatorPool   = 20% of rem     = 18,000,000
//	M-6 rate dust   = rem - prop - pool = 45,000,000 -> burn
//	GHSA div dust   = pool - 0       = 18,000,000 -> burn (THE FIX)
//	BurnedFees      = 10M + 45M + 18M = 73,000,000
//
// Pre-fix the accounted total was 82,000,000 (burn + proposer only) and
// 18,000,000 vanished — exactly the amount reported in the advisory's
// qnt10_exec.txt case 2.
func TestGHSAPhg5_ZeroStakePoolShareBurned(t *testing.T) {
	cases := []struct {
		name       string
		validators map[types.Address]*big.Int
	}{
		{"threeZeroStakeValidators", map[types.Address]*big.Int{
			{2}: big.NewInt(0),
			{3}: big.NewInt(0),
			{4}: big.NewInt(0),
		}},
		{"emptyValidatorMap", map[types.Address]*big.Int{}},
		{"nilAndZeroStakes", map[types.Address]*big.Int{
			{2}: nil,
			{3}: big.NewInt(0),
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gfc, err := NewGasFeeCollector(nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			gfc.accumulatedFees = big.NewInt(100000000)

			dist, err := gfc.DistributeFees(types.Address{1}, tc.validators, 0)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			wantBurned := big.NewInt(73000000)
			if dist.BurnedFees.Cmp(wantBurned) != 0 {
				t.Errorf("expected BurnedFees=%s (incl. burned 18,000,000 pool share), got %s",
					wantBurned, dist.BurnedFees)
			}
			wantProposer := big.NewInt(27000000)
			if dist.ValidatorFees[types.Address{1}].Cmp(wantProposer) != 0 {
				t.Errorf("expected proposer fees %s, got %s", wantProposer, dist.ValidatorFees[types.Address{1}])
			}
			if len(dist.ValidatorFees) != 1 {
				t.Errorf("only the proposer should be credited at zero stake, got %d entries", len(dist.ValidatorFees))
			}
			ghsaPhg5CheckConservation(t, dist)

			// accumulatedFees is reset, but nothing is lost: the burned
			// tracker includes the whole pool share.
			if gfc.GetAccumulatedFees().Sign() != 0 {
				t.Error("accumulated fees should be reset after distribution")
			}
			if gfc.GetTotalBurned().Cmp(wantBurned) != 0 {
				t.Errorf("totalBurned should include the burned pool share, got %s", gfc.GetTotalBurned())
			}
		})
	}
}

// TestGHSAPhg5_DivisionDustToBurn pins the second defect: per-validator
// floor-division dust must land in BurnedFees. Uses the advisory's harness
// totals (123457 -> 1 wei, 7777777 -> 2 wei) with three equal-stake
// validators, proposer = validator {1}.
func TestGHSAPhg5_DivisionDustToBurn(t *testing.T) {
	cases := []struct {
		name        string
		total       int64
		wantBurned  int64 // base burn + M-6 dust + division dust
		wantPoolCut int64 // per-validator pool credit (equal stakes)
		wantDivDust int64
	}{
		// total=123457: burn=12345, rem=111112, proposer=33333, pool=22222,
		// M6dust=55557; fee_i = floor(22222/3) = 7407, sum=22221, divDust=1.
		// BurnedFees = 12345+55557+1 = 67903.
		{"total123457_dust1wei", 123457, 67903, 7407, 1},
		// total=7777777: burn=777777, rem=7000000, proposer=2100000,
		// pool=1400000, M6dust=3500000; fee_i = floor(1400000/3) = 466666,
		// sum=1399998, divDust=2. BurnedFees = 777777+3500000+2 = 4277779.
		{"total7777777_dust2wei", 7777777, 4277779, 466666, 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gfc, err := NewGasFeeCollector(nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			gfc.accumulatedFees = big.NewInt(tc.total)

			validators := map[types.Address]*big.Int{
				{1}: big.NewInt(1),
				{2}: big.NewInt(1),
				{3}: big.NewInt(1),
			}
			dist, err := gfc.DistributeFees(types.Address{1}, validators, 0)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if dist.BurnedFees.Cmp(big.NewInt(tc.wantBurned)) != 0 {
				t.Errorf("expected BurnedFees=%d (incl. %d wei division dust), got %s",
					tc.wantBurned, tc.wantDivDust, dist.BurnedFees)
			}

			// Pool cuts keep the pre-fix floor-division values; the dust
			// exactness: pool cuts sum + divDust == validatorPool.
			poolCuts := new(big.Int)
			for _, fee := range dist.ValidatorFees {
				poolCuts.Add(poolCuts, fee)
			}
			poolCuts.Sub(poolCuts, dist.ProposerFees) // strip the merged proposer share
			if wantCuts := tc.wantPoolCut * 3; poolCuts.Cmp(big.NewInt(wantCuts)) != 0 {
				t.Errorf("expected pool cuts sum %d, got %s", wantCuts, poolCuts)
			}
			// validatorPool at these totals: (total - burn) * 2000 / 10000
			pool := new(big.Int).Sub(big.NewInt(tc.total), big.NewInt(tc.total/10))
			pool.Mul(pool, big.NewInt(2000))
			pool.Div(pool, big.NewInt(10000))
			accounted := new(big.Int).Add(poolCuts, big.NewInt(tc.wantDivDust))
			if accounted.Cmp(pool) != 0 {
				t.Errorf("pool conservation: validatorPool=%s but cuts+divDust=%s", pool, accounted)
			}
			ghsaPhg5CheckConservation(t, dist)
		})
	}
}

// TestGHSAPhg5_SingleValidatorNoDust pins that the single-validator path is
// unchanged: the full pool is credited (pool * stake / totalStake is exact),
// no division dust is produced, and BurnedFees is exactly base burn + M-6
// rate dust.
func TestGHSAPhg5_SingleValidatorNoDust(t *testing.T) {
	// total=10000: burn=1000, rem=9000, proposer=2700, pool=1800,
	// M6dust=4500, fee = 1800*100/100 = 1800 (exact), divDust=0.
	// BurnedFees = 1000 + 4500 = 5500.
	t.Run("proposerIsTheValidator", func(t *testing.T) {
		gfc, _ := NewGasFeeCollector(nil)
		gfc.accumulatedFees = big.NewInt(10000)
		dist, err := gfc.DistributeFees(types.Address{1}, map[types.Address]*big.Int{
			{1}: big.NewInt(100),
		}, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := dist.ValidatorFees[types.Address{1}]; got.Cmp(big.NewInt(4500)) != 0 { // 1800 pool + 2700 proposer
			t.Errorf("expected merged fee 4500, got %s", got)
		}
		if dist.BurnedFees.Cmp(big.NewInt(5500)) != 0 {
			t.Errorf("expected BurnedFees=5500 with zero division dust, got %s", dist.BurnedFees)
		}
		ghsaPhg5CheckConservation(t, dist)
	})

	t.Run("proposerOutsideSet", func(t *testing.T) {
		gfc, _ := NewGasFeeCollector(nil)
		gfc.accumulatedFees = big.NewInt(10000)
		dist, err := gfc.DistributeFees(types.Address{9}, map[types.Address]*big.Int{
			{1}: big.NewInt(100),
		}, 0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := dist.ValidatorFees[types.Address{1}]; got.Cmp(big.NewInt(1800)) != 0 {
			t.Errorf("validator fee formula changed: expected 1800, got %s", got)
		}
		if got := dist.ValidatorFees[types.Address{9}]; got.Cmp(big.NewInt(2700)) != 0 {
			t.Errorf("proposer fee changed: expected 2700, got %s", got)
		}
		if dist.BurnedFees.Cmp(big.NewInt(5500)) != 0 {
			t.Errorf("expected BurnedFees=5500 with zero division dust, got %s", dist.BurnedFees)
		}
		ghsaPhg5CheckConservation(t, dist)
	})
}

// TestGHSAPhg5_ConservationInvariantRandomized sweeps randomized (but
// deterministic, fixed seed) totals, stake sets (including nil/zero stakes,
// empty maps, proposer inside and outside the set) and all four burn-rate
// tiers, asserting the exact conservation invariant, the unchanged
// per-validator share formula, and no oversubscription of the pool.
func TestGHSAPhg5_ConservationInvariantRandomized(t *testing.T) {
	rng := rand.New(rand.NewSource(20261214)) //nolint:gosec // deterministic test sweep, no crypto need
	heights := []uint64{0, BlocksPerYearGas, 2 * BlocksPerYearGas, 3 * BlocksPerYearGas, 3*BlocksPerYearGas + 1}

	scenarios := 0
	for _, height := range heights {
		for iter := 0; iter < 40; iter++ {
			scenarios++

			var total int64
			if iter%10 == 0 {
				total = int64(rng.Intn(50)) + 1 // tiny totals stress truncation
			} else {
				total = rng.Int63n(1000000000) + 1
			}

			gfc, err := NewGasFeeCollector(nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			gfc.accumulatedFees = big.NewInt(total)

			n := rng.Intn(6) // 0..5 validators; n==0 covers the empty map
			validators := make(map[types.Address]*big.Int, n)
			var proposer types.Address
			if n > 0 && rng.Intn(2) == 0 {
				proposer = types.Address{1} // proposer inside the set
			} else {
				proposer = types.Address{200}
			}
			for v := 0; v < n; v++ {
				addr := types.Address{byte(v + 1)}
				switch rng.Intn(10) {
				case 0:
					validators[addr] = nil
				case 1, 2:
					validators[addr] = big.NewInt(0)
				default:
					validators[addr] = big.NewInt(rng.Int63n(1000000) + 1)
				}
			}

			dist, err := gfc.DistributeFees(proposer, validators, height)
			if err != nil {
				t.Fatalf("scenario %d (height %d, total %d): unexpected error: %v", scenarios, height, total, err)
			}

			if dist.TotalFees.Cmp(big.NewInt(total)) != 0 {
				t.Fatalf("scenario %d: TotalFees=%s, injected %d", scenarios, dist.TotalFees, total)
			}
			ghsaPhg5CheckConservation(t, dist)
			if gfc.GetAccumulatedFees().Sign() != 0 {
				t.Fatalf("scenario %d: accumulated fees not reset", scenarios)
			}

			// Pin the unchanged share formula: with accumulatedBurn == 0 the
			// legacy rate path is used, so every intermediate amount is
			// reproducible from the config.
			burn := new(big.Int).Mul(big.NewInt(total), big.NewInt(int64(CalculateBurnRate(height))))
			burn.Div(burn, big.NewInt(10000))
			remaining := new(big.Int).Sub(big.NewInt(total), burn)
			wantProposer := new(big.Int).Mul(remaining, big.NewInt(int64(gfc.config.ProposerRate)))
			wantProposer.Div(wantProposer, big.NewInt(10000))
			pool := new(big.Int).Mul(remaining, big.NewInt(int64(gfc.config.ValidatorPoolRate)))
			pool.Div(pool, big.NewInt(10000))

			if dist.ProposerFees.Cmp(wantProposer) != 0 {
				t.Errorf("scenario %d: ProposerFees=%s, expected %s", scenarios, dist.ProposerFees, wantProposer)
			}

			totalStake := new(big.Int)
			for _, stake := range validators {
				if stake != nil && stake.Sign() > 0 {
					totalStake.Add(totalStake, stake)
				}
			}
			poolCuts := new(big.Int)
			for addr, stake := range validators {
				if stake == nil || stake.Sign() <= 0 {
					continue
				}
				want := new(big.Int).Mul(pool, stake)
				want.Div(want, totalStake)
				// Compare against the reported entry, which carries the
				// merged proposer share on top of the pool cut for the
				// proposer; sum only the pure pool cut.
				reported := new(big.Int).Set(want)
				if addr == proposer {
					reported.Add(reported, wantProposer)
				}
				if got := dist.ValidatorFees[addr]; got.Cmp(reported) != 0 {
					t.Errorf("scenario %d: validator %x fee %s changed from formula %s (+%s proposer)", scenarios, addr, got, want, wantProposer)
				}
				poolCuts.Add(poolCuts, want)
			}
			if poolCuts.Cmp(pool) > 0 {
				t.Errorf("scenario %d: pool oversubscribed: cuts %s > pool %s", scenarios, poolCuts, pool)
			}
			// The unallocated pool remainder must be exactly the extra burn.
			wantBurned := new(big.Int).Add(burn, new(big.Int).Sub(remaining, wantProposer))
			wantBurned.Sub(wantBurned, poolCuts)
			if dist.BurnedFees.Cmp(wantBurned) != 0 {
				t.Errorf("scenario %d: BurnedFees=%s, expected %s", scenarios, dist.BurnedFees, wantBurned)
			}
		}
	}
	t.Logf("conservation invariant verified across %d randomized scenarios", scenarios)
}

// TestGHSAPhg5_ConservationEIP1559Path pins conservation on the real
// EIP-1559 accumulation path (accumulatedBurn > 0), with and without
// division dust.
func TestGHSAPhg5_ConservationEIP1559Path(t *testing.T) {
	cases := []struct {
		name       string
		validators map[types.Address]*big.Int
		wantDust   int64
	}{
		// stakes {3,1}: pool 10000, fee1 = 7500, fee2 = 2500, divDust = 0.
		{
			name: "noDust",
			validators: map[types.Address]*big.Int{
				{1}: big.NewInt(3),
				{2}: big.NewInt(1),
			},
			wantDust: 0,
		},
		// stakes {1,1,1}: fee_i = floor(10000/3) = 3333, divDust = 1.
		{
			name: "dust1wei",
			validators: map[types.Address]*big.Int{
				{1}: big.NewInt(1),
				{2}: big.NewInt(1),
				{3}: big.NewInt(1),
			},
			wantDust: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gfc, err := NewGasFeeCollector(nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			// gasUsed=1000, baseFee=1000, tip=50:
			// totalFee = 1,050,000; accumulatedBurn = 1,000,000.
			if _, _, _, err := gfc.CollectEIP1559Fee(1000, big.NewInt(1000), big.NewInt(50)); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			dist, err := gfc.DistributeFees(types.Address{9}, tc.validators, 0)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			ghsaPhg5CheckConservation(t, dist)

			// burn=1,000,000 (actual), rem=50,000, proposer=15,000,
			// pool=10,000, M6dust=25,000, divDust=tc.wantDust.
			wantBurned := big.NewInt(1025000 + tc.wantDust)
			if dist.BurnedFees.Cmp(wantBurned) != 0 {
				t.Errorf("expected BurnedFees=%s, got %s", wantBurned, dist.BurnedFees)
			}
			wantProposer := big.NewInt(15000)
			if dist.ValidatorFees[types.Address{9}].Cmp(wantProposer) != 0 {
				t.Errorf("expected proposer fees %s, got %s", wantProposer, dist.ValidatorFees[types.Address{9}])
			}
		})
	}
}
