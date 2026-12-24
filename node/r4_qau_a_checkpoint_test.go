// Quantaureum Node source, version 1.0.0.
package node

import (
	"context"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

// Regression test for fresh-2026-12-16 run-04 batch r4-qau-a
// (consensus/checkpoint-signature-timestamp-mismatch): checkpoint signers must
// hash the same Checkpoint image that AddCheckpointSignature verifies
// (Timestamp = int64(height)), otherwise no checkpoint can ever finalize.
func TestRun04QauA_CheckpointSignatureAcceptedAndFinalized(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	addr := kp.Public.Address()

	vm := consensus.NewValidatorManager()
	if err := vm.AddGenesisValidator(addr, addr, kp.Public, new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18)), 1000, 0); err != nil {
		t.Fatalf("AddGenesisValidator: %v", err)
	}

	cfg := consensus.DefaultCheckpointConfig()
	cfg.MinSignatures = 1
	cm := consensus.NewCheckpointManager(cfg, vm)

	height := uint64(1000)
	blockHash := types.Hash{0xAB}
	stateRoot := types.Hash{0xCD}
	if err := cm.StartCheckpoint(height, blockHash, stateRoot); err != nil {
		t.Fatalf("StartCheckpoint: %v", err)
	}

	bp := &BlockProducer{validatorAddr: addr, validatorKey: kp.Private}
	n := &Node{checkpointManager: cm, blockProducer: bp, ctx: context.Background()}

	// The signature is recorded before the P2P broadcast, which panics without
	// a host; recover so FinalizeCheckpoint can be observed.
	func() {
		defer func() { _ = recover() }()
		n.broadcastCheckpointSignature(height, blockHash, stateRoot)
	}()

	if _, err := cm.FinalizeCheckpoint(); err != nil {
		t.Fatalf("FinalizeCheckpoint: %v", err)
	}
}
