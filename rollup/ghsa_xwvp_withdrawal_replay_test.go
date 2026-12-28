package rollup

import (
	"errors"
	"math/big"
	"testing"
)

// TestGHSAXwvpRollupWithdrawalReplayBatchHashIndependent pins GHSA-xwvp-f45j-9xvq
// C-11: a valid withdrawal proof must not be replayable by supplying a
// different caller-controlled batchHash.
func TestGHSAXwvpRollupWithdrawalReplayBatchHashIndependent(t *testing.T) {
	l1Bridge, _, l2Bridge, user, batch := setupWithdrawalBatch(t, 10000, 300)
	withdrawalSMT := buildWithdrawalSMT(batch.Transactions, l2Bridge.GetBridgeAddress())
	root := withdrawalSMT.Root()
	if err := l1Bridge.RecordWithdrawalRoot(batch.Index, root); err != nil {
		t.Fatalf("RecordWithdrawalRoot: %v", err)
	}
	treeKey := ComputeWithdrawalTreeKey(user, 0)
	merkleProof, err := withdrawalSMT.Prove(treeKey)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	proof := &MerkleWithdrawalProof{WithdrawalRoot: root, Proof: merkleProof, TreeKey: treeKey}
	if err := l1Bridge.ProcessWithdrawal(user, big.NewInt(300), batch.Index, 0, batch.BatchHash, proof); err != nil {
		t.Fatalf("first ProcessWithdrawal: %v", err)
	}
	// Replay the same committed withdrawal with a different caller batchHash.
	otherHash := batch.BatchHash
	otherHash[0] ^= 0xff
	err = l1Bridge.ProcessWithdrawal(user, big.NewInt(300), batch.Index, 0, otherHash, proof)
	if !errors.Is(err, ErrWithdrawalAlreadyProcessed) {
		t.Fatalf("replay with altered batchHash returned %v, want ErrWithdrawalAlreadyProcessed", err)
	}
	if liq := l1Bridge.GetLiquidity(); liq.Cmp(big.NewInt(20000-300)) != 0 {
		t.Fatalf("liquidity after replay attempt = %s, want %d", liq.String(), 20000-300)
	}
}

func TestGHSAXwvpRollupWithdrawalRejectsMismatchedTreeKey(t *testing.T) {
	l1Bridge, _, l2Bridge, user, batch := setupWithdrawalBatch(t, 10000, 300)
	withdrawalSMT := buildWithdrawalSMT(batch.Transactions, l2Bridge.GetBridgeAddress())
	root := withdrawalSMT.Root()
	if err := l1Bridge.RecordWithdrawalRoot(batch.Index, root); err != nil {
		t.Fatalf("RecordWithdrawalRoot: %v", err)
	}
	actualKey := ComputeWithdrawalTreeKey(user, 0)
	merkleProof, err := withdrawalSMT.Prove(actualKey)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	wrongKey := ComputeWithdrawalTreeKey(user, 1)
	proof := &MerkleWithdrawalProof{WithdrawalRoot: root, Proof: merkleProof, TreeKey: wrongKey}
	if err := l1Bridge.ProcessWithdrawal(user, big.NewInt(300), batch.Index, 0, batch.BatchHash, proof); !errors.Is(err, ErrInvalidWithdrawalProof) {
		t.Fatalf("mismatched TreeKey returned %v, want ErrInvalidWithdrawalProof", err)
	}
}
