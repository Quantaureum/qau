package encoding

import (
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

func ghsaXwvpMultiSigTx(t *testing.T, total, required int, bitmap []byte) *Transaction {
	t.Helper()
	addr := types.Address{0x11}
	return &Transaction{
		Type:                 TxTypeMultiSig,
		Nonce:                1,
		ChainID:              1668,
		From:                 addr,
		To:                   &addr,
		Value:                big.NewInt(0),
		GasLimit:             100_000,
		GasPrice:             big.NewInt(1),
		MultiSigRequiredSigs: required,
		MultiSigTotalSigners: total,
		MultiSigSignerBitmap: bitmap,
		Signature:            make([]byte, 1),
	}
}

func ghsaXwvpRoster(t *testing.T, n int) [][]byte {
	t.Helper()
	roster := make([][]byte, n)
	for i := range roster {
		kp, err := crypto.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}
		pub, err := kp.Private.PublicKeySafe()
		if err != nil {
			t.Fatalf("PublicKeySafe: %v", err)
		}
		roster[i] = pub.Bytes()
	}
	return roster
}

func TestGHSAXwvpMultiSigAuthRejectsMalformedThresholdAndBitmap(t *testing.T) {
	cases := []struct {
		name    string
		tx      *Transaction
		roster  [][]byte
		wantErr string
	}{
		{
			name:    "empty bitmap does not panic",
			tx:      ghsaXwvpMultiSigTx(t, 5, 3, nil),
			roster:  ghsaXwvpRoster(t, 5),
			wantErr: "bitmap length",
		},
		{
			name:    "zero threshold rejected",
			tx:      ghsaXwvpMultiSigTx(t, 5, 0, []byte{0}),
			roster:  ghsaXwvpRoster(t, 5),
			wantErr: "must be positive",
		},
		{
			name:    "zero total rejected",
			tx:      ghsaXwvpMultiSigTx(t, 0, 0, nil),
			roster:  ghsaXwvpRoster(t, 0),
			wantErr: "must be positive",
		},
		{
			name:    "roster length mismatch",
			tx:      ghsaXwvpMultiSigTx(t, 5, 3, []byte{0x07}),
			roster:  ghsaXwvpRoster(t, 4),
			wantErr: "roster length",
		},
		{
			name:    "trailing bitmap bits rejected",
			tx:      ghsaXwvpMultiSigTx(t, 5, 1, []byte{0xff}),
			roster:  ghsaXwvpRoster(t, 5),
			wantErr: "beyond total_signers",
		},
		{
			name: "trailing signatures rejected",
			tx: func() *Transaction {
				tx := ghsaXwvpMultiSigTx(t, 2, 1, []byte{0x01})
				tx.MultiSigSignatures = [][]byte{make([]byte, crypto.Dilithium3SignatureSize), make([]byte, crypto.Dilithium3SignatureSize)}
				return tx
			}(),
			roster:  ghsaXwvpRoster(t, 2),
			wantErr: "do not match bitmap signer count",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("VerifyMultiSigAuthorization panicked: %v", r)
				}
			}()
			err := VerifyMultiSigAuthorization(tc.tx, tc.roster)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}
