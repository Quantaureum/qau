package rollup

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpSigningHashDistinguishesNilTo(t *testing.T) {
	from := types.Address{1}
	zero := types.Address{}
	a := &RollupTransaction{From: from, To: nil, Nonce: 1, GasPrice: 1, GasLimit: 21000, ChainID: 1670}
	b := &RollupTransaction{From: from, To: &zero, Nonce: 1, GasPrice: 1, GasLimit: 21000, ChainID: 1670}
	if a.SigningHash() == b.SigningHash() {
		t.Fatal("nil To and zero-address To produce identical SigningHash")
	}
	if ComputeTxContentHash(a) == ComputeTxContentHash(b) {
		t.Fatal("nil To and zero-address To produce identical content hash")
	}
}
