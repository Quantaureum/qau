// Quantaureum Node source, version 1.0.0.
package encoding

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression test for qau/encoding/ethhash-unsigned-txhash-malleability
// (fresh-2026-12-16 run-17): the unsigned legacy EthHash field must not
// influence tx.Hash() identity or be emitted on the wire, so a relay cannot
// mint a new transaction hash for the same signed authorization.
func TestRun17_EthHashDoesNotChangeTxIdentity(t *testing.T) {
	to := types.Address{0x22}
	tx := &Transaction{
		Version:   1,
		Type:      TxTypeTransfer,
		Nonce:     7,
		From:      types.Address{0x11},
		To:        &to,
		Value:     big.NewInt(5),
		GasLimit:  21000,
		GasPrice:  big.NewInt(1),
		Data:      []byte{0xaa, 0xbb},
		ChainID:   1668,
		Signature: []byte{0x01, 0x02},
		PublicKey: []byte{0x03, 0x04},
	}
	baseHash := tx.Hash()

	tx.EthHash = types.Hash{0xAB, 0xCD}
	if got := tx.Hash(); got != baseHash {
		t.Fatalf("tx.Hash() changed when unsigned EthHash changed: got %x want %x", got, baseHash)
	}

	raw, err := MarshalTransaction(tx)
	if err != nil {
		t.Fatalf("MarshalTransaction: %v", err)
	}
	zero := *tx
	zero.EthHash = types.Hash{}
	rawZero, err := MarshalTransaction(&zero)
	if err != nil {
		t.Fatalf("MarshalTransaction(zero EthHash): %v", err)
	}
	if !bytes.Equal(raw, rawZero) {
		t.Fatal("MarshalTransaction emitted the unsigned legacy EthHash field")
	}

	// A relay-injected field 12 (tag 0x62, length 32) must decode without
	// changing the transaction identity.
	injected := append(append([]byte{}, rawZero...), 0x62, 0x20)
	ethHash := types.Hash{0xEE}
	injected = append(injected, ethHash[:]...)
	decoded, err := UnmarshalTransaction(injected)
	if err != nil {
		t.Fatalf("UnmarshalTransaction with legacy field: %v", err)
	}
	if decoded.EthHash != (types.Hash{}) {
		t.Fatal("decoder copied the unsigned legacy EthHash field into the transaction")
	}
	if decoded.Hash() != baseHash {
		t.Fatalf("injected legacy field changed tx.Hash(): got %x want %x", decoded.Hash(), baseHash)
	}
}
