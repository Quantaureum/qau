package txpool

import (
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpTxPoolRejectsEVMContractDeployment(t *testing.T) {
	v := NewTxValidator(big.NewInt(1), 10_000_000, 1668)
	tx := &encoding.Transaction{
		Version:  1,
		Type:     encoding.TxTypeCreate,
		Nonce:    1,
		ChainID:  1668,
		From:     types.Address{0x01},
		Value:    big.NewInt(0),
		GasLimit: 200_000,
		GasPrice: big.NewInt(1),
		Data:     []byte{0x60, 0x80, 0x60, 0x40, 0x52, 0x60, 0x00, 0x60, 0x00, 0xf3},
	}
	err := v.validateBasicFields(tx)
	if err == nil || !strings.Contains(err.Error(), "EVM contract deployment is disabled") {
		t.Fatalf("EVM create err = %v, want deployment disabled", err)
	}
}
