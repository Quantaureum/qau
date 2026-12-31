// Quantaureum Node source, version 1.0.0.
package economics

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// GHSA-6g7f-ww4j-xvr3: a partial unstake that would leave a positive remainder
// below MinStakeAmount must unstake the full remaining stake, matching
// RequestUnstake and preventing dust validators from staying Active.
func TestGHSA6g7f_ProcessUnstakeBelowMinTakesAll(t *testing.T) {
	cfg := DefaultStakingConfig()
	sm := NewStakingManager(cfg)
	addr := types.Address{0x6a, 0x01}
	minStake := new(big.Int).Mul(big.NewInt(32), big.NewInt(1e18))
	if err := sm.Stake(addr, new(big.Int).Set(minStake), 100, 1); err != nil {
		t.Fatalf("Stake: %v", err)
	}
	// Leave 1 wei: previously this produced Amount=1, Active=true.
	dustUnstake := new(big.Int).Sub(minStake, big.NewInt(1))
	if err := sm.ProcessUnstakeFromTx(addr, dustUnstake, 2); err != nil {
		t.Fatalf("ProcessUnstakeFromTx: %v", err)
	}
	stake, err := sm.GetStake(addr)
	if err != nil {
		t.Fatalf("GetStake: %v", err)
	}
	if stake.Amount.Sign() != 0 {
		t.Fatalf("stake.Amount = %s, want 0 (dust remainder must be unstaked in full)", stake.Amount)
	}
	if stake.Active {
		t.Fatal("stake.Active = true, want false after below-minimum remainder")
	}
	req, err := sm.GetUnstakeRequest(addr)
	if err != nil {
		t.Fatalf("GetUnstakeRequest: %v", err)
	}
	if req.Amount.Cmp(minStake) != 0 {
		t.Fatalf("unstake request amount = %s, want full %s", req.Amount, minStake)
	}
	if got := sm.GetTotalStaked(); got.Sign() != 0 {
		t.Fatalf("totalStaked = %s, want 0", got)
	}
	if len(sm.GetActiveValidators()) != 0 {
		t.Fatal("GetActiveValidators still returns the dust validator")
	}
}

// A partial unstake that leaves at least MinStakeAmount remains a normal
// partial unstake.
func TestGHSA6g7f_ProcessUnstakeAboveMinStaysPartial(t *testing.T) {
	cfg := DefaultStakingConfig()
	sm := NewStakingManager(cfg)
	addr := types.Address{0x6a, 0x02}
	total := new(big.Int).Mul(big.NewInt(64), big.NewInt(1e18))
	one := new(big.Int).Mul(big.NewInt(1), big.NewInt(1e18))
	if err := sm.Stake(addr, new(big.Int).Set(total), 100, 1); err != nil {
		t.Fatalf("Stake: %v", err)
	}
	if err := sm.ProcessUnstakeFromTx(addr, one, 2); err != nil {
		t.Fatalf("ProcessUnstakeFromTx: %v", err)
	}
	stake, _ := sm.GetStake(addr)
	if stake.Amount.Cmp(new(big.Int).Sub(total, one)) != 0 || !stake.Active {
		t.Fatalf("expected partial 63 QAU active, got amount=%s active=%v", stake.Amount, stake.Active)
	}
}
