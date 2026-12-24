// Quantaureum Node source, version 1.0.0.
package core

import (
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

func r8QauATxWithDataSize(dataLen int) *encoding.Transaction {
	from := types.BytesToAddress([]byte{1})
	to := types.BytesToAddress([]byte{2})
	return &encoding.Transaction{
		Version:   1,
		Type:      encoding.TxTypeTransfer,
		Nonce:     1,
		From:      from,
		To:        &to,
		Value:     big.NewInt(1000),
		GasLimit:  21000,
		GasPrice:  big.NewInt(1),
		ChainID:   1,
		Signature: []byte{0x01},
		Data:      make([]byte, dataLen),
	}
}

// TestR8QauA_ForkMaxTxSizeEnforced pins the fork-selected MaxTxSize rule:
// validateTransactions must reject a transaction whose serialized size
// exceeds the active fork's MaxTxSize. Pre-fix, the rule was plumbed into
// core.ForkRules but only MaxBlockGas was consulted.
func TestR8QauA_ForkMaxTxSizeEnforced(t *testing.T) {
	v := NewBlockValidator(1, 30_000_000)
	v.SetForkRuleProvider(&mockForkRuleProvider{
		rules: &ForkRules{
			MaxBlockGas: 30_000_000,
			MaxTxSize:   100,
			BlockTime:   12,
		},
	})

	tx := r8QauATxWithDataSize(256)
	if tx.Size() <= 100 {
		t.Fatalf("test tx is too small (%d bytes) to exceed MaxTxSize=100", tx.Size())
	}
	block := &encoding.Block{
		Header:       &encoding.BlockHeader{Height: 10},
		Transactions: []*encoding.Transaction{tx},
	}

	err := v.validateTransactions(block)
	if err == nil {
		t.Fatal("block with tx size > fork MaxTxSize should be rejected")
	}
	if !strings.Contains(err.Error(), "MaxTxSize") {
		t.Errorf("expected MaxTxSize error, got: %v", err)
	}
}

// TestR8QauA_ForkMaxTxSizeUnderLimitAccepted verifies that a tx under the
// fork MaxTxSize is not rejected by the size rule.
func TestR8QauA_ForkMaxTxSizeUnderLimitAccepted(t *testing.T) {
	v := NewBlockValidator(1, 30_000_000)
	v.SetForkRuleProvider(&mockForkRuleProvider{
		rules: &ForkRules{
			MaxBlockGas: 30_000_000,
			MaxTxSize:   131072,
			BlockTime:   12,
		},
	})

	block := &encoding.Block{
		Header:       &encoding.BlockHeader{Height: 10},
		Transactions: []*encoding.Transaction{r8QauATxWithDataSize(16)},
	}

	if err := v.validateTransactions(block); err != nil {
		t.Fatalf("small tx rejected under fork MaxTxSize: %v", err)
	}
}
