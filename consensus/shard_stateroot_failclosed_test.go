// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

// vnodeFailBatch records the keys queued into the wrapped batch and fails
// Write() when any verkle tree node entry ("vnode:" key prefix) is queued.
// Account/code/marker batches (other key prefixes) still succeed, which
// reproduces the exact M4-F5 condition: account data durable, state index
// not updatable → CommitWithBlock returns state.ErrStateIndexUnavailable.
type vnodeFailBatch struct {
	db.Batch
	vnodeQueued bool
}

func (b *vnodeFailBatch) Put(key, value []byte) error {
	if strings.HasPrefix(string(key), "vnode:") {
		b.vnodeQueued = true
	}
	return b.Batch.Put(key, value)
}

func (b *vnodeFailBatch) Reset() {
	b.vnodeQueued = false
	b.Batch.Reset()
}

func (b *vnodeFailBatch) Write() error {
	if b.vnodeQueued {
		return errors.New("injected verkle node write failure (state index unavailable)")
	}
	return b.Batch.Write()
}

// vnodeFailDB hands out vnodeFailBatch instances while delegating all other
// database operations to the wrapped (healthy) database.
type vnodeFailDB struct {
	db.Database
}

func (d *vnodeFailDB) NewBatch() db.Batch {
	return &vnodeFailBatch{Batch: d.Database.NewBatch()}
}

// newVnodeFailStateDB builds a StateDB whose Verkle node writes always fail
// (state index unavailable) while account-batch commits stay healthy.
func newVnodeFailStateDB() *state.StateDB {
	return state.NewStateDB(&vnodeFailDB{Database: db.NewMemDB()})
}

// TestShardChain_ComputeStateRoot_IndexUnavailableFailsClosed verifies the
// R9 fail-closed fix: when the shard's stateDB is attached but the state
// index is unavailable (CommitWithBlock returns ErrStateIndexUnavailable),
// NO state root is produced and NO block can be prepared or anchored.
// Previously the error was discarded and the deterministic content
// commitment was anchored instead — a fake state root on a stateDB-backed
// (mainnet) shard.
func TestShardChain_ComputeStateRoot_IndexUnavailableFailsClosed(t *testing.T) {
	validators := generateShardAddrs(t, 3)
	chain := NewShardChain(1, validators)
	chain.status = ShardStatusActive
	setupShardValidators(chain, validators)

	sdb := newVnodeFailStateDB()
	if err := sdb.AddBalance(validators[0], big.NewInt(1000000)); err != nil {
		t.Fatalf("AddBalance failed: %v", err)
	}
	chain.SetStateDB(sdb)

	parentHash := types.Hash{0x01}
	txRoot := types.Hash{0x02}
	crossMsgRoot := types.Hash{0x03}

	root, err := chain.ComputeStateRoot(1, parentHash, txRoot, crossMsgRoot)
	if err == nil {
		t.Fatal("R9 NOT FIXED: ComputeStateRoot succeeded despite an unavailable state index")
	}
	if !errors.Is(err, state.ErrStateIndexUnavailable) {
		t.Fatalf("expected ErrStateIndexUnavailable, got %v", err)
	}
	if root != (types.Hash{}) {
		t.Fatalf("expected zero root on failure, got %x", root[:8])
	}
	if root == computeShardStateCommitment(1, 1, parentHash, txRoot, crossMsgRoot) {
		t.Fatal("R9 NOT FIXED: content commitment produced while the state index is unavailable")
	}

	// The prepare path must refuse to build a block — nothing can be
	// proposed, signed, finalized, or committed to the main chain.
	if _, _, prepErr := chain.PrepareBlockSigningHash(validators[0], nil, nil, nil, types.Hash{}); prepErr == nil {
		t.Fatal("R9 NOT FIXED: PrepareBlockSigningHash must fail when the state index is unavailable")
	} else if !errors.Is(prepErr, state.ErrStateIndexUnavailable) {
		t.Fatalf("PrepareBlockSigningHash error should wrap ErrStateIndexUnavailable, got %v", prepErr)
	}

	// Nothing was anchored: there is no block at the next height, so the
	// commitment path has nothing to commit.
	if _, commitErr := chain.CommitBlockToMainChain(1); commitErr == nil {
		t.Fatal("R9 NOT FIXED: CommitBlockToMainChain anchored a block despite the failed prepare")
	}
}

// TestShardChain_ComputeStateRoot_NilStateDBFallbackUnchanged verifies that
// the nil-stateDB dev/test path is unchanged: ComputeStateRoot returns the
// deterministic content commitment with a nil error, and block preparation
// still succeeds.
func TestShardChain_ComputeStateRoot_NilStateDBFallbackUnchanged(t *testing.T) {
	validators := generateShardAddrs(t, 3)
	chain := NewShardChain(1, validators)
	chain.status = ShardStatusActive
	setupShardValidators(chain, validators)

	parentHash := types.Hash{0x01}
	txRoot := types.Hash{0x02}
	crossMsgRoot := types.Hash{0x03}

	want := computeShardStateCommitment(1, 1, parentHash, txRoot, crossMsgRoot)
	root, err := chain.ComputeStateRoot(1, parentHash, txRoot, crossMsgRoot)
	if err != nil {
		t.Fatalf("nil-stateDB path must not fail, got %v", err)
	}
	if root != want {
		t.Fatalf("nil-stateDB fallback changed: got %x, want commitment %x", root[:8], want[:8])
	}

	header, _, err := chain.PrepareBlockSigningHash(validators[0], nil, nil, nil, types.Hash{})
	if err != nil {
		t.Fatalf("nil-stateDB dev path must still prepare blocks: %v", err)
	}
	wantHeaderRoot := computeShardStateCommitment(
		1, header.Height, header.ParentHash, computeTxRoot(nil), computeCrossMsgRoot(nil))
	if header.StateRoot != wantHeaderRoot {
		t.Fatalf("dev path header state root is not the deterministic commitment: got %x, want %x",
			header.StateRoot[:8], wantHeaderRoot[:8])
	}
}

// TestShardChain_ComputeStateRoot_HealthyIndexUnchanged verifies the healthy
// index path is unchanged: with a working stateDB holding an account,
// ComputeStateRoot returns the real Verkle trie root (not the fallback
// commitment) with a nil error.
func TestShardChain_ComputeStateRoot_HealthyIndexUnchanged(t *testing.T) {
	validators := generateShardAddrs(t, 3)
	chain := NewShardChain(1, validators)
	chain.status = ShardStatusActive
	setupShardValidators(chain, validators)

	sdb := state.NewStateDB()
	if err := sdb.AddBalance(validators[0], big.NewInt(1000000)); err != nil {
		t.Fatalf("AddBalance failed: %v", err)
	}
	chain.SetStateDB(sdb)

	parentHash := types.Hash{0x01}
	txRoot := types.Hash{0x02}
	crossMsgRoot := types.Hash{0x03}

	root, err := chain.ComputeStateRoot(1, parentHash, txRoot, crossMsgRoot)
	if err != nil {
		t.Fatalf("healthy index path must not fail, got %v", err)
	}
	if root == (types.Hash{}) {
		t.Fatal("expected non-zero real state root")
	}
	if root == computeShardStateCommitment(1, 1, parentHash, txRoot, crossMsgRoot) {
		t.Fatal("healthy index path returned the fallback commitment instead of the real root")
	}
	if root != sdb.Root() {
		t.Fatalf("ComputeStateRoot = %x, expected StateDB.Root() = %x", root, sdb.Root())
	}
}
