// Quantaureum Node source, version 1.0.0.
package txpool

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/encoding"
)

// TestR10ConsumeRevealRejectsHeightBelowCommitment verifies that ConsumeReveal
// fails closed when the manager's current height is below the commitment's
// stamped BlockHeight (registration height + 1). Previously the uint64
// subtraction wrapped to MaxUint64 and skipped the MinRevealBlocks delay check.
func TestR10ConsumeRevealRejectsHeightBelowCommitment(t *testing.T) {
	const registrationHeight uint64 = 10

	mgr := NewCommitRevealManager(DefaultCommitRevealConfig())
	defer mgr.Stop()

	sender := createTestAddress(1)
	recipient := createTestAddress(2)
	value := new(big.Int).Exp(big.NewInt(10), big.NewInt(19), nil) // 10 QAU
	salt := make([]byte, 32)
	for i := range salt {
		salt[i] = byte(i + 1)
	}

	mgr.SetBlockHeight(registrationHeight)
	commitHash := ComputeCommitHash(recipient, value, salt)
	if err := mgr.RegisterCommitment(commitHash, sender); err != nil {
		t.Fatalf("register: %v", err)
	}

	revealTx := &encoding.Transaction{
		Version: 1, Type: encoding.TxTypeTransfer, Nonce: 1,
		From: sender, To: &recipient, Value: value,
		GasLimit: 40000, GasPrice: big.NewInt(1), Data: salt, ChainID: 1,
	}

	// At the registration height the commitment is stamped for N+1.
	if mgr.ConsumeReveal(revealTx) {
		t.Fatal("consume must fail closed when currentBlockHeight < commit.BlockHeight")
	}
	// At the stamped height the delay is zero, still below MinRevealBlocks.
	mgr.SetBlockHeight(registrationHeight + 1)
	if mgr.ConsumeReveal(revealTx) {
		t.Fatal("consume must fail before MinRevealBlocks elapse")
	}
	// Once the delay is satisfied the reveal is consumed exactly once.
	mgr.SetBlockHeight(registrationHeight + 1 + mgr.config.MinRevealBlocks)
	if !mgr.ConsumeReveal(revealTx) {
		t.Fatal("consume should succeed after MinRevealBlocks")
	}
	if mgr.ConsumeReveal(revealTx) {
		t.Fatal("commitment must be single-use")
	}
}
