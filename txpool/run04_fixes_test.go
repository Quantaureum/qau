// Quantaureum Node source, version 1.0.0.
package txpool

import (
	"errors"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
)

func signRun04Tx(t *testing.T, from byte, tx *encoding.Transaction) {
	t.Helper()
	keypairCacheMu.Lock()
	kp, ok := keypairCache[from]
	keypairCacheMu.Unlock()
	if !ok {
		t.Fatalf("keypair for sender byte %d not initialized", from)
	}
	tx.Version = 1
	tx.ChainID = 1
	tx.From = kp.Public.Address()
	tx.PublicKey = kp.Public.Bytes()
	h, err := tx.SigningHash()
	if err != nil {
		t.Fatalf("signing hash: %v", err)
	}
	sig, err := crypto.Sign(kp.Private, h[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	tx.Signature = sig
	testRegistry.keys[tx.From] = kp.Public
}

// Regression test for
// qau/txpool/commit-reveal-gate-bypassed-by-contract-envelope
// (fresh-2026-12-16 run-04): a high-value value transfer wrapped in a
// Contract or DynamicFee envelope to a code-less account must still require a
// commit-reveal commitment.
func TestRun04_CommitRevealGateCoversContractEnvelope(t *testing.T) {
	resetKeypairCache()
	state := newMockState()
	addr := getCachedSender(t, 1)
	state.SetBalance(addr, new(big.Int).Exp(big.NewInt(10), big.NewInt(30), nil))
	state.SetNonce(addr, 0)
	validator := testValidator(1)
	pool := NewTxPool(validator, state)

	to := createTestAddress(2)
	value := new(big.Int).Exp(big.NewInt(10), big.NewInt(19), nil) // 10 QAU

	for _, typ := range []encoding.TxType{encoding.TxTypeContract, encoding.TxTypeDynamicFee} {
		tx := &encoding.Transaction{
			Type:                 typ,
			Nonce:                0,
			To:                   &to,
			Value:                new(big.Int).Set(value),
			GasLimit:             100000,
			GasPrice:             big.NewInt(100),
			Data:                 []byte{1},
			MaxFeePerGas:         big.NewInt(100),
			MaxPriorityFeePerGas: big.NewInt(1),
		}
		signRun04Tx(t, 1, tx)
		if err := pool.Add(tx); !errors.Is(err, ErrCommitmentRequired) {
			t.Fatalf("tx type %d: expected ErrCommitmentRequired, got %v", typ, err)
		}
	}
}

// Regression test for qau/txpool/dynamicfee-tip-priority-unbounded-by-maxfee
// (fresh-2026-12-16 run-04): dynamic-fee transactions must carry sane fee
// fields so the pool priority key cannot exceed the executed fee cap.
func TestRun04_DynamicFeeFeeValidation(t *testing.T) {
	resetKeypairCache()
	state := newMockState()
	addr := getCachedSender(t, 2)
	state.SetBalance(addr, new(big.Int).Exp(big.NewInt(10), big.NewInt(30), nil))
	state.SetNonce(addr, 0)
	validator := testValidator(1)
	pool := NewTxPool(validator, state)
	to := createTestAddress(3)

	cases := []struct {
		name   string
		maxFee *big.Int
		tip    *big.Int
	}{
		{"nil max fee", nil, big.NewInt(1)},
		{"nil priority fee", big.NewInt(100), nil},
		{"priority fee above max fee", big.NewInt(100), big.NewInt(101)},
		{"max fee below minimum gas price", big.NewInt(0), big.NewInt(0)},
	}
	for _, tc := range cases {
		tx := &encoding.Transaction{
			Type:                 encoding.TxTypeDynamicFee,
			Nonce:                0,
			To:                   &to,
			Value:                big.NewInt(1000),
			GasLimit:             100000,
			GasPrice:             big.NewInt(100),
			Data:                 []byte{1},
			MaxFeePerGas:         tc.maxFee,
			MaxPriorityFeePerGas: tc.tip,
		}
		signRun04Tx(t, 2, tx)
		if err := pool.Add(tx); err == nil {
			t.Fatalf("%s: expected dynamic-fee validation error, tx was admitted", tc.name)
		}
	}
}

// Regression test for
// qau/txpool/intrinsic-gas-validation-misses-dynamicfee-create
// (fresh-2026-12-16 run-04): a DynamicFee contract creation must be charged
// creation gas during pool validation, matching the executor.
func TestRun04_IntrinsicGasDynamicFeeCreate(t *testing.T) {
	resetKeypairCache()
	state := newMockState()
	addr := getCachedSender(t, 3)
	state.SetBalance(addr, new(big.Int).Exp(big.NewInt(10), big.NewInt(30), nil))
	state.SetNonce(addr, 0)
	validator := testValidator(1)
	pool := NewTxPool(validator, state)

	tx := &encoding.Transaction{
		Type:                 encoding.TxTypeDynamicFee,
		Nonce:                0,
		To:                   nil,
		Value:                big.NewInt(0),
		GasLimit:             21000,
		GasPrice:             big.NewInt(100),
		MaxFeePerGas:         big.NewInt(100),
		MaxPriorityFeePerGas: big.NewInt(1),
	}
	signRun04Tx(t, 3, tx)
	if err := pool.Add(tx); !errors.Is(err, ErrIntrinsicGas) {
		t.Fatalf("expected ErrIntrinsicGas for DynamicFee creation, got %v", err)
	}
}
