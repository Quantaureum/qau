// Quantaureum Node source, version 1.0.0.
package bridge

import (
	"context"
	"strings"
	"testing"

	"github.com/quantaureum/qau/types"
)

// qnt12SourceAdapter is a test ChainAdapter used to prove the QNT-12 fix
// (GHSA-qm72-f9m5-p8vr): MintAsset must anchor the source-chain Merkle proof
// to the adapter's committed root (a value the adapter vouches for) and bind
// the proof leaf to the lock's own event, instead of trusting a proof that
// only carries its own root. The adapter serves a fixed proof while exposing
// an independently chosen committed root, so tests can construct proofs that
// are self-consistent but NOT anchored to anything committed.
type qnt12SourceAdapter struct {
	chainID ChainID

	committedRoot types.Hash
	proof         *MerkleProof
}

func (a *qnt12SourceAdapter) ChainID() ChainID { return a.chainID }

func (a *qnt12SourceAdapter) SubmitMessage(ctx context.Context, msg *BridgeMessage) (string, error) {
	return "0xqnt12-submitted", nil
}

func (a *qnt12SourceAdapter) VerifyMessage(ctx context.Context, msg *BridgeMessage) (bool, error) {
	return true, nil
}

func (a *qnt12SourceAdapter) ExecuteMessage(ctx context.Context, msg *BridgeMessage) (bool, error) {
	return true, nil
}

func (a *qnt12SourceAdapter) HasSufficientConfirmations(ctx context.Context, blockNumber uint64) (bool, error) {
	return true, nil
}

func (a *qnt12SourceAdapter) GetTransactionBlockNumber(ctx context.Context, txHash string) (uint64, error) {
	return 1, nil
}

func (a *qnt12SourceAdapter) GetMessageProof(ctx context.Context, msgID string) ([]byte, error) {
	return EncodeMerkleProof(a.proof), nil
}

func (a *qnt12SourceAdapter) WatchEvents(ctx context.Context, callback func(*BridgeMessage) error) error {
	return nil
}

func (a *qnt12SourceAdapter) FetchMerkleRootFromChain(ctx context.Context) (types.Hash, error) {
	return a.committedRoot, nil
}

func (a *qnt12SourceAdapter) VerifyBurnTransaction(ctx context.Context, req *BurnVerificationRequest) (bool, error) {
	return true, nil
}

func (a *qnt12SourceAdapter) GetCommittedRoot() types.Hash {
	return a.committedRoot
}

// qnt12Setup builds a bridge + AssetLockManager with a qnt12SourceAdapter as
// the source adapter and a Locked lock ready for MintAsset.
func qnt12Setup(t *testing.T, src *qnt12SourceAdapter, lockID string) (*QuantumBridge, *AssetLockManager) {
	t.Helper()
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	t.Cleanup(func() { b.Stop(context.Background()) })

	b.adapters[src.chainID] = src
	b.adapters["qnt12-dst"] = &trackingAdapter{chainID: "qnt12-dst"}

	alm := NewAssetLockManager(b, types.Address{})
	insertLockedLock(alm, lockID, src.chainID, "qnt12-dst")
	return b, alm
}

// TestQNT12_MintRefusesFabricatedSelfReferentialProof reproduces the QNT-12
// attack: a fully fabricated proof whose LeafHash equals its own Root (a
// single-leaf "tree" for data that was never committed anywhere) must NOT
// satisfy MintAsset's Merkle gate. Before the fix, VerifyMerkleProof checked
// the proof only against the root carried inside the proof itself, so this
// forged proof was accepted and the mint proceeded.
func TestQNT12_MintRefusesFabricatedSelfReferentialProof(t *testing.T) {
	lockID := "lock-qnt12-fabricated"

	// The committed root the adapter vouches for is unrelated to the proof.
	committedRoot := hashLeaf([]byte("governance-committed-root"))
	fabricated := hashLeaf([]byte("leaf that was never committed to any tree"))
	src := &qnt12SourceAdapter{
		chainID:       "qnt12-src",
		committedRoot: committedRoot,
		proof: &MerkleProof{
			LeafHash:  fabricated,
			Neighbors: nil,
			LeafIndex: 0,
			Root:      fabricated, // self-referential: leaf IS the root
		},
	}

	_, alm := qnt12Setup(t, src, lockID)

	err := alm.MintAsset(context.Background(), lockID)
	if err == nil {
		t.Fatal("MintAsset must refuse a self-referential fabricated proof (QNT-12): unanchored proof accepted")
	}
	if !strings.Contains(err.Error(), "committed root") && !strings.Contains(err.Error(), "leaf") {
		t.Fatalf("expected root-anchoring rejection, got: %v", err)
	}
}

// TestQNT12_MintRefusesProofForDifferentLeaf verifies the leaf binding: a
// structurally valid membership proof for a DIFFERENT message (committed in
// the same tree) must not authorize minting for this lock. Before the fix,
// any self-consistent proof passed MintAsset's gate regardless of which leaf
// it attested.
func TestQNT12_MintRefusesProofForDifferentLeaf(t *testing.T) {
	lockID := "lock-qnt12-wrongleaf"

	// An honestly committed two-leaf tree containing the lock's event AND an
	// unrelated message. The adapter returns the genuine proof for the
	// unrelated leaf — valid membership, wrong subject.
	tree, err := NewMerkleTree([]string{lockID, "unrelated-msg"})
	if err != nil {
		t.Fatalf("NewMerkleTree: %v", err)
	}
	otherProof, err := tree.GenerateProof(hashLeaf([]byte("unrelated-msg")))
	if err != nil {
		t.Fatalf("GenerateProof: %v", err)
	}
	src := &qnt12SourceAdapter{
		chainID:       "qnt12-src",
		committedRoot: tree.Root(),
		proof:         otherProof,
	}

	_, alm := qnt12Setup(t, src, lockID)

	err = alm.MintAsset(context.Background(), lockID)
	if err == nil {
		t.Fatal("MintAsset must refuse a proof attesting a different message (QNT-12 leaf binding)")
	}
	if !strings.Contains(err.Error(), "leaf") {
		t.Fatalf("expected leaf-binding rejection, got: %v", err)
	}
}

// TestQNT12_MintAcceptsHonestAnchoredProof is the positive control: a proof
// whose leaf is the lock's own event and whose root equals the adapter's
// committed root still mints.
func TestQNT12_MintAcceptsHonestAnchoredProof(t *testing.T) {
	lockID := "lock-qnt12-honest"

	leaf := hashLeaf([]byte(lockID))
	src := &qnt12SourceAdapter{
		chainID:       "qnt12-src",
		committedRoot: leaf, // single-leaf tree: the committed root IS the leaf
		proof: &MerkleProof{
			LeafHash:  leaf,
			Neighbors: nil,
			LeafIndex: 0,
			Root:      leaf,
		},
	}

	_, alm := qnt12Setup(t, src, lockID)

	if err := alm.MintAsset(context.Background(), lockID); err != nil {
		t.Fatalf("MintAsset should succeed with an anchored proof for the lock's own event: %v", err)
	}
	lock, ok := alm.GetLock(lockID)
	if !ok || lock.Status != LockStatusMinted {
		t.Fatalf("lock should be Minted after an honestly anchored mint, got %+v (ok=%v)", lock, ok)
	}
}
