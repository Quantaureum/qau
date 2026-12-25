package txpool

import (
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpDynamicFeeValidation(t *testing.T) {
	v := NewTxValidator(big.NewInt(1), 10_000_000, 1668)
	base := func() *encoding.Transaction {
		to := types.Address{0x02}
		return &encoding.Transaction{
			Version:              1,
			Type:                 encoding.TxTypeDynamicFee,
			Nonce:                1,
			ChainID:              1668,
			From:                 types.Address{0x01},
			To:                   &to,
			Value:                big.NewInt(1000),
			GasLimit:             100_000,
			GasPrice:             big.NewInt(2),
			MaxFeePerGas:         big.NewInt(10),
			MaxPriorityFeePerGas: big.NewInt(1),
		}
	}
	cases := []struct {
		name   string
		mutate func(*encoding.Transaction)
		want   string
	}{
		{"priority exceeds cap", func(tx *encoding.Transaction) { tx.MaxPriorityFeePerGas = big.NewInt(11) }, "exceeds MaxFeePerGas"},
		{"nil max fee", func(tx *encoding.Transaction) { tx.MaxFeePerGas = nil }, "MaxFeePerGas"},
		{"zero max fee", func(tx *encoding.Transaction) { tx.MaxFeePerGas = big.NewInt(0) }, "MaxFeePerGas"},
		{"nil priority fee", func(tx *encoding.Transaction) { tx.MaxPriorityFeePerGas = nil }, "MaxPriorityFeePerGas"},
		{"cap below min gas price", func(tx *encoding.Transaction) {
			tx.MaxFeePerGas = big.NewInt(1)
			tx.MaxPriorityFeePerGas = big.NewInt(1)
		}, "below minimum"},
	}
	v.SetMinGasPrice(big.NewInt(2))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := base()
			tc.mutate(tx)
			err := v.validateBasicFields(tx)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}

	// calculateTxCost must value dynamic fee txs at MaxFeePerGas, not GasPrice.
	v2 := NewTxValidator(big.NewInt(1), 10_000_000, 1668)
	tx := base()
	cost, err := v2.calculateTxCost(tx)
	if err != nil {
		t.Fatalf("calculateTxCost: %v", err)
	}
	want := new(big.Int).Mul(big.NewInt(int64(tx.GasLimit)), tx.MaxFeePerGas)
	want.Add(want, tx.Value)
	if cost.Cmp(want) != 0 {
		t.Fatalf("cost = %s, want %s (gas priced at MaxFeePerGas)", cost, want)
	}
}

func TestGHSAXwvpDynamicFeeSortingCapsTipByMaxFee(t *testing.T) {
	lowCap := &encoding.Transaction{Type: encoding.TxTypeDynamicFee, MaxFeePerGas: big.NewInt(5), MaxPriorityFeePerGas: big.NewInt(100)}
	highCap := &encoding.Transaction{Type: encoding.TxTypeDynamicFee, MaxFeePerGas: big.NewInt(100), MaxPriorityFeePerGas: big.NewInt(10)}
	if got := effectiveGasPriceForSorting(lowCap); got.Cmp(big.NewInt(5)) != 0 {
		t.Fatalf("lowCap effective tip = %s, want 5", got)
	}
	if effectiveGasPriceForSorting(lowCap).Cmp(effectiveGasPriceForSorting(highCap)) >= 0 {
		t.Fatal("tx with low MaxFeePerGas outranked higher-fee-cap transaction")
	}
}
