// Quantaureum Node source, version 1.0.0.
package core

import (
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// r8QauANewDABindingEngine builds a minimal DankshardingEngine whose DA
// attestation collector accepts test attestations and considers a 3-member
// committee sufficient.
func r8QauANewDABindingEngine(t *testing.T) *DankshardingEngine {
	t.Helper()
	engine := r5DA02NewEngine(t)
	engine.attestCollector.SetCommitteeSize(3)
	engine.attestCollector.SetAttestationVerifier(func(*encoding.DASAttestation) error { return nil })
	return engine
}

// r8QauASubmitAvailableAttestations submits count available attestations for
// slot bound to the given blob commitment set.
func r8QauASubmitAvailableAttestations(t *testing.T, engine *DankshardingEngine, slot uint64, commitments []encoding.KZGCommitment, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		att := &encoding.DASAttestation{
			Slot:            slot,
			Available:       true,
			ValidatorIndex:  i,
			BlobCommitments: commitments,
		}
		if err := engine.SubmitAttestation(att); err != nil {
			t.Fatalf("SubmitAttestation(%d) failed: %v", i, err)
		}
	}
}

func r8QauABlobTxWithVersionedHashes(hashes ...types.Hash) *encoding.Transaction {
	to := types.Address{0xab}
	return &encoding.Transaction{
		Version:             1,
		Type:                encoding.TxTypeBlob,
		Nonce:               1,
		To:                  &to,
		GasLimit:            21000,
		BlobVersionedHashes: hashes,
	}
}

// TestR8QauA_DAAggregate_MismatchedCommitmentsRejected pins the DA fallback
// binding: a block whose blob tx has no sidecar must only be accepted when
// the DA aggregate attestation is bound to the block's blob commitments.
// Pre-fix, verifyBlockDA queried the slot-only aggregate (nil commitments), so
// a sufficient aggregate for another commitment set at the same slot passed.
func TestR8QauA_DAAggregate_MismatchedCommitmentsRejected(t *testing.T) {
	engine := r8QauANewDABindingEngine(t)
	v := NewBlockValidator(1, 30_000_000)
	v.SetDankshardingEngine(engine)
	v.SetDACheckEnabled(true)
	v.SetSyncingMode(false)

	const slot = uint64(100)
	// Attesters attested to a commitment set that is NOT the block's.
	otherCommitment := encoding.KZGCommitment{0x42}
	r8QauASubmitAvailableAttestations(t, engine, slot, []encoding.KZGCommitment{otherCommitment}, 3)

	blockCommitment := encoding.KZGCommitment{0x24}
	block := &encoding.Block{
		Header: &encoding.BlockHeader{Version: 1, Height: 100, Slot: slot},
		Transactions: []*encoding.Transaction{
			r8QauABlobTxWithVersionedHashes(encoding.KZGCommitmentToVersionedHash(blockCommitment)),
		},
	}

	if err := v.verifyBlockDA(block, engine); err == nil {
		t.Fatal("block accepted although the DA aggregate commits to a different blob commitment set")
	}
}

// TestR8QauA_DAAggregate_MatchingCommitmentsAccepted is the positive control:
// an aggregate whose commitments match the block's blob versioned hashes is
// accepted.
func TestR8QauA_DAAggregate_MatchingCommitmentsAccepted(t *testing.T) {
	engine := r8QauANewDABindingEngine(t)
	v := NewBlockValidator(1, 30_000_000)
	v.SetDankshardingEngine(engine)
	v.SetDACheckEnabled(true)
	v.SetSyncingMode(false)

	const slot = uint64(101)
	commitment := encoding.KZGCommitment{0x24}
	r8QauASubmitAvailableAttestations(t, engine, slot, []encoding.KZGCommitment{commitment}, 3)

	block := &encoding.Block{
		Header: &encoding.BlockHeader{Version: 1, Height: 101, Slot: slot},
		Transactions: []*encoding.Transaction{
			r8QauABlobTxWithVersionedHashes(encoding.KZGCommitmentToVersionedHash(commitment)),
		},
	}

	if err := v.verifyBlockDA(block, engine); err != nil {
		t.Fatalf("block with matching DA commitment set rejected: %v", err)
	}
}
