// Quantaureum Node source, version 1.0.0.
package txpool

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// Regression test for
// qau/txpool/commit-reveal-commit-hash-sender-squat
// (fresh-2026-12-16 run-06): a different sender registering the same commit
// hash must not prevent the owner from revealing.
func TestRun06_CommitHashSquatDoesNotBlockOwnerReveal(t *testing.T) {
	cfg := DefaultCommitRevealConfig()
	m := NewCommitRevealManager(cfg)
	m.SetBlockHeight(100)

	owner := types.Address{0xA1}
	squatter := types.Address{0xB2}
	recipient := types.Address{0xC3}
	value := new(big.Int).Mul(big.NewInt(50), new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil))
	salt := make([]byte, CRV2SaltLen)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	commitHash := ComputeCommitHash(recipient, value, salt)

	// The squatter submits the copied commit hash first.
	if err := m.RegisterCommitment(commitHash, squatter); err != nil {
		t.Fatalf("squatter register: %v", err)
	}
	if err := m.RegisterCommitment(commitHash, owner); err != nil {
		t.Fatalf("owner register: %v", err)
	}

	reveal := &encoding.Transaction{
		Type:  encoding.TxTypeTransfer,
		From:  owner,
		To:    &recipient,
		Value: value,
		Data:  salt,
	}
	if err := m.CheckReveal(reveal); err != nil {
		t.Fatalf("owner reveal rejected after commit-hash squat: %v", err)
	}
}
