package economics

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpYieldFarmRewardShareDenominatorBounded(t *testing.T) {
	yfm := newYieldFarmingManagerForTest(t)
	farm := createAndFundFarmForTest(t, yfm)

	user0 := types.Address{0x10}
	if err := yfm.DepositTokens(user0, "LPT", big.NewInt(1_000_000_007)); err != nil {
		t.Fatalf("DepositTokens user0: %v", err)
	}
	if err := yfm.Stake(farm.FarmID, user0, big.NewInt(1_000_000_007)); err != nil {
		t.Fatalf("Stake user0: %v", err)
	}
	for i := 0; i < 60; i++ {
		user := types.Address{byte(i + 1), 0x77}
		amt := int64(1009 + i*37)
		if err := yfm.DepositTokens(user, "LPT", big.NewInt(amt)); err != nil {
			t.Fatalf("DepositTokens %d: %v", i, err)
		}
		if err := yfm.Stake(farm.FarmID, user, big.NewInt(amt)); err != nil {
			t.Fatalf("Stake %d: %v", i, err)
		}
		yfm.SetCurrentBlock(yfm.currentBlock + 1)
		yfm.mu.Lock()
		yfm.updateFarm(farm)
		yfm.mu.Unlock()
		if bl := farm.AccRewardPerShare.Denom().BitLen(); bl > rewardShareFractionBits+1 {
			t.Fatalf("AccRewardPerShare denominator bit length %d exceeds %d after round %d", bl, rewardShareFractionBits, i)
		}
		if _, err := yfm.Unstake(farm.FarmID, user, big.NewInt(amt)); err != nil {
			t.Fatalf("Unstake %d: %v", i, err)
		}
	}
	if farm.AccRewardPerShare.Sign() <= 0 {
		t.Fatal("AccRewardPerShare did not accumulate")
	}
}
