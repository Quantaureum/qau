// Quantaureum Node source, version 1.0.0.
package encoding

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Legacy wire compatibility test (supersedes run-17's removal): historical
// blocks may carry the unsigned legacy EthHash field and older nodes include
// it in TxRoot. The field is preserved on marshal/unmarshal by default until a
// coordinated protocol activation can drop it from the wire format.
func TestRun17_EthHashLegacyRoundTrip(t *testing.T) {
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
		EthHash:   types.Hash{0xAB, 0xCD},
	}
	signingHash, sErr := tx.SigningHash()
	if sErr != nil {
		t.Fatalf("SigningHash: %v", sErr)
	}
	raw, err := MarshalTransaction(tx)
	if err != nil {
		t.Fatalf("MarshalTransaction: %v", err)
	}
	decoded, err := UnmarshalTransaction(raw)
	if err != nil {
		t.Fatalf("UnmarshalTransaction: %v", err)
	}
	if decoded.EthHash != tx.EthHash {
		t.Fatalf("legacy EthHash lost on roundtrip: got %x want %x", decoded.EthHash, tx.EthHash)
	}
	decodedHash, err := decoded.SigningHash()
	if err != nil {
		t.Fatalf("decoded SigningHash: %v", err)
	}
	if decodedHash != signingHash {
		t.Fatalf("EthHash must stay excluded from SigningHash")
	}
}
