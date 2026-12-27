// Quantaureum Node source, version 1.0.0.
package txpool

import (
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// Regression test for
// qau/txpool/commit-registration-error-leaves-tx-in-pool
// (fresh-2026-12-16 run-12): a TxTypeCommit rejected by RegisterCommitment
// must be rolled back out of every pool index.
func TestRun12RejectedCommitIsRolledBackOutOfPool(t *testing.T) {
	resetKeypairCache()
	addr := getCachedSender(t, 7)

	// Fetch the cached key pair to build/sign the commit transaction.
	keypairCacheMu.Lock()
	kp := keypairCache[7]
	keypairCacheMu.Unlock()
	if kp == nil {
		t.Fatal("cached sender keypair missing")
	}
	testRegistry.keys[addr] = kp.Public

	state := newMockState()
	state.SetBalance(addr, big.NewInt(1e18))
	state.SetNonce(addr, 0)
	validator := testValidator(1)
	pool := NewTxPool(validator, state)
	defer pool.Stop()

	cfg := DefaultCommitRevealConfig()
	cfg.MaxPendingCommits = 1
	mgr := NewCommitRevealManager(cfg)
	defer mgr.Stop()
	pool.SetCommitRevealManager(mgr)

	// Fill the sender's pending-commit quota so registration of the next
	// commit fails with "too many pending commits".
	if err := mgr.RegisterCommitment(types.Hash{0xAA}, addr); err != nil {
		t.Fatalf("seed commitment: %v", err)
	}

	zero := types.Address{}
	data := make([]byte, CRV2CommitHashLen)
	for i := range data {
		data[i] = byte(i + 1)
	}
	tx := &encoding.Transaction{
		Version:   1,
		Type:      encoding.TxTypeCommit,
		Nonce:     0,
		From:      addr,
		To:        &zero,
		Value:     big.NewInt(0),
		GasLimit:  100000,
		GasPrice:  big.NewInt(1_000_000_000),
		Data:      data,
		PublicKey: kp.Public.Bytes(),
		ChainID:   1,
	}
	h, err := tx.SigningHash()
	if err != nil {
		t.Fatalf("SigningHash: %v", err)
	}
	sig, err := crypto.Sign(kp.Private, h[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	tx.Signature = sig

	if err := pool.Add(tx); err == nil {
		t.Fatal("commit exceeding the pending-commit cap was accepted")
	} else if !strings.Contains(err.Error(), "too many pending commits") {
		t.Fatalf("unexpected rejection error: %v", err)
	}

	hash := tx.Hash()
	if got := pool.Get(hash); got != nil {
		t.Fatal("rejected commit transaction is still retrievable from the pool")
	}
	if total := pool.Stats().TotalCount; total != 0 {
		t.Fatalf("pool total count = %d after rejected commit, want 0", total)
	}
	if got := len(pool.GetPendingTransactions()); got != 0 {
		t.Fatalf("pending transactions = %d after rejected commit, want 0", got)
	}
	if got := len(pool.getReadyTransactions()); got != 0 {
		t.Fatalf("ready transactions = %d after rejected commit, want 0", got)
	}
	pool.mu.RLock()
	pricedLen := pool.priced.Len()
	evictLen := pool.evictionHeap.Len()
	_, senderListExists := pool.pending[addr]
	pool.mu.RUnlock()
	if pricedLen != 0 || evictLen != 0 {
		t.Fatalf("rejected commit left heap entries: priced=%d eviction=%d", pricedLen, evictLen)
	}
	if senderListExists {
		t.Fatal("rejected commit left a sender txList behind")
	}
}
