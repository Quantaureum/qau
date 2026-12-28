package txpool

import (
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpExecutorRejectsNegativeFee(t *testing.T) {
	state := newMockState()
	from := types.Address{0x01}
	to := types.Address{0x02}
	state.SetBalance(from, big.NewInt(1_000_000))
	executor := NewTxExecutor()
	receipt := executor.Execute(&encoding.Transaction{
		Version: 1, Type: encoding.TxTypeTransfer, Nonce: 0, From: from, To: &to,
		Value: big.NewInt(1000), GasLimit: 100000, GasPrice: big.NewInt(-1), ChainID: 1668,
	}, state, &BlockContext{BlockNumber: 1, Timestamp: 100, GasLimit: 10_000_000})
	if receipt.Error == "" || !strings.Contains(receipt.Error, "negative fee") {
		t.Fatalf("negative fee receipt error = %q", receipt.Error)
	}
}
