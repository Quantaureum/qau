// Quantaureum Node source, version 1.0.0.
package node

// Node-level regression tests for the GHSA-vgrq-2x72-7m5h (QNT-01) fix:
// at or after the CENSUS-VERIFY activation epoch, an epoch-boundary block
// whose header census fails signature verification is REJECTED by
// applyBlockInternal (the settlement gate in ApplyEpochRewards), while an
// honestly signed census settles exactly as before. Below the activation
// epoch (0 / unset) the legacy behavior is preserved bit-for-bit.

import (
	"bytes"
	"errors"
	"math/big"
	"sort"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

// buildCensusVerifyNodeQPOS builds a QPOS with 2 active validators carrying
// REAL Dilithium3 keypairs. Keypairs are returned in the validator-set order
// (NewValidatorSet sorts by address), so keypairs[i] signs for ValidatorIndex
// i. The canonical epoch boundary roots for epoch 0 (genesis-justified source)
// and epoch 1 (attested target) are recorded on the QPOS so the verifier can
// reconstruct the signed payload.
func buildCensusVerifyNodeQPOS(t *testing.T) (*consensus.QPOS, []*crypto.KeyPair, types.Address, types.Address) {
	t.Helper()
	stake := new(big.Int).Mul(big.NewInt(6000), big.NewInt(1_000_000_000_000_000_000))
	type keyedValidator struct {
		validator *consensus.Validator
		keypair   *crypto.KeyPair
	}
	pairs := make([]keyedValidator, 0, 2)
	for i := 0; i < 2; i++ {
		kp, err := crypto.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair[%d] failed: %v", i, err)
		}
		pubBytes := kp.Public.Bytes()
		var addr types.Address
		copy(addr[:], pubBytes[len(pubBytes)-len(addr):])
		pairs = append(pairs, keyedValidator{
			validator: &consensus.Validator{
				Address:        addr,
				Stake:          new(big.Int).Set(stake),
				Active:         true,
				PublicKeyBytes: append([]byte(nil), pubBytes...),
			},
			keypair: kp,
		})
	}
	sort.Slice(pairs, func(i, j int) bool {
		return bytes.Compare(pairs[i].validator.Address[:], pairs[j].validator.Address[:]) < 0
	})
	validators := make([]*consensus.Validator, len(pairs))
	keypairs := make([]*crypto.KeyPair, len(pairs))
	for i, p := range pairs {
		validators[i] = p.validator
		keypairs[i] = p.keypair
	}
	vs, err := consensus.NewValidatorSet(validators)
	if err != nil {
		t.Fatalf("NewValidatorSet failed: %v", err)
	}
	q, err := consensus.NewQPOS(vs)
	if err != nil {
		t.Fatalf("NewQPOS failed: %v", err)
	}
	sourceRoot := types.Hash{0xA1}
	targetRoot := types.Hash{0xB2}
	q.SetEpochBlockRoot(0, sourceRoot)
	q.SetEpochBlockRoot(1, targetRoot)
	return q, keypairs, validators[0].Address, validators[1].Address
}

// signCensusVerifyEpoch1Census builds the honest epoch-1 census (slots 32-33)
// exactly as an honest producer would: real signatures over the canonical
// boundary roots, committed proposer table for the attested slots.
func signCensusVerifyEpoch1Census(t *testing.T, q *consensus.QPOS, kps []*crypto.KeyPair) []byte {
	t.Helper()
	sourceRoot := types.Hash{0xA1}
	targetRoot := types.Hash{0xB2}
	var atts []*consensus.Attestation
	proposers := map[uint64]int{}
	for vi, kp := range kps {
		att := &consensus.Attestation{
			Slot:            uint64(32 + vi),
			BeaconBlockRoot: types.Hash{byte(vi + 1)},
			Source:          consensus.AttestationCheckpoint{Epoch: 0, Root: sourceRoot},
			Target:          consensus.AttestationCheckpoint{Epoch: 1, Root: targetRoot},
			ValidatorIndex:  vi,
			KeyVersion:      0,
		}
		if err := q.SignAttestation(att, kp.Private); err != nil {
			t.Fatalf("SignAttestation[%d] failed: %v", vi, err)
		}
		atts = append(atts, att)
		proposers[att.Slot] = vi
	}
	return consensus.SerializeAttestationCensus(atts, proposers)
}

// censusVerifyBoundaryBlock wraps a census into an epoch-boundary block
// (slot 64 → epoch 2, prevEpoch 1), the same fixture shape the R60/M4-F2
// regressions use.
func censusVerifyBoundaryBlock(t *testing.T, census []byte, proposer types.Address) *encoding.Block {
	t.Helper()
	header := &encoding.BlockHeader{
		Version:        1,
		Height:         64,
		Slot:           64,
		Epoch:          2,
		Timestamp:      1700000000 + 64*12,
		ChainID:        1333,
		ProposerAddr:   proposer,
		GasLimit:       30000000,
		Attestations:   census,
		StateRoot:      types.Hash{},
		ReceiptRoot:    types.Hash{},
		GasUsed:        0,
		VRFAccumulator: consensus.ComputeNextVRFAccumulator(types.Hash{}, 0, 2, types.Hash{0x01}),
	}
	return &encoding.Block{Header: header, Transactions: nil}
}

// TestCensusVerifyRejectedBlock pins the fail-closed settlement gate: with
// the activation armed, a boundary block carrying a fabricated census
// (attacker signature bytes) is rejected by applyBlockInternal, and neither
// the fabricated rewards nor any penalty reaches the state.
func TestCensusVerifyRejectedBlock(t *testing.T) {
	prev := consensus.EpochRewardsCensusVerifyActivation()
	consensus.SetEpochRewardsCensusVerifyActivation(1)
	t.Cleanup(func() { consensus.SetEpochRewardsCensusVerifyActivation(prev) })

	s, _, _ := r38p1_08_newSyncerWithStore(t)
	q, _, addr0, addr1 := buildCensusVerifyNodeQPOS(t)
	s.SetQPOS(q)

	baseline := big.NewInt(1000)
	s.stateDB.SetBalance(addr0, new(big.Int).Set(baseline))
	s.stateDB.SetBalance(addr1, new(big.Int).Set(baseline))

	// Fabricated census: structurally well-formed, garbage signatures — the
	// exact GHSA attack payload (attacker-chosen entries, no valid signing
	// key involvement).
	fabricated := censusVerifyBoundaryBlock(t, r60_epoch1Census(), addr0)

	if err := s.applyBlockInternal(fabricated, true); err == nil {
		t.Fatal("GHSA-vgrq-2x72-7m5h NOT FIXED: boundary block with fabricated census was ACCEPTED")
	}
	if got := s.stateDB.GetBalance(addr0); got.Cmp(baseline) != 0 {
		t.Fatalf("fabricated census credited rewards anyway: addr0 %s → %s", baseline, got)
	}
	if got := s.stateDB.GetBalance(addr1); got.Cmp(baseline) != 0 {
		t.Fatalf("fabricated census credited rewards anyway: addr1 %s → %s", baseline, got)
	}
	if s.stateDB.EpochRewardApplied(1) {
		t.Fatal("epoch reward marker written for a rejected block")
	}
}

// TestCensusVerifyHonestBlockSettles pins the positive control: an honestly
// signed census (real Dilithium3 signatures over the canonical boundary
// roots) passes the gate at the same activation epoch, and the epoch rewards
// settle exactly as the pre-fix arithmetic computes them.
func TestCensusVerifyHonestBlockSettles(t *testing.T) {
	prev := consensus.EpochRewardsCensusVerifyActivation()
	consensus.SetEpochRewardsCensusVerifyActivation(1)
	t.Cleanup(func() { consensus.SetEpochRewardsCensusVerifyActivation(prev) })

	s, _, _ := r38p1_08_newSyncerWithStore(t)
	q, kps, addr0, addr1 := buildCensusVerifyNodeQPOS(t)
	s.SetQPOS(q)

	baseline := big.NewInt(1000)
	s.stateDB.SetBalance(addr0, new(big.Int).Set(baseline))
	s.stateDB.SetBalance(addr1, new(big.Int).Set(baseline))

	honest := censusVerifyBoundaryBlock(t, signCensusVerifyEpoch1Census(t, q, kps), addr0)

	if err := s.applyBlockInternal(honest, true); err != nil {
		t.Fatalf("honest boundary block rejected: %v", err)
	}
	if got := s.stateDB.GetBalance(addr0); got.Cmp(baseline) == 0 {
		t.Fatal("honest census did not credit epoch rewards")
	}
	if got := s.stateDB.GetBalance(addr1); got.Cmp(baseline) == 0 {
		t.Fatal("honest census did not credit epoch rewards")
	}
	if !s.stateDB.EpochRewardApplied(1) {
		t.Fatal("epoch reward marker missing after honest settlement")
	}
}

// TestCensusVerifyGateOffKeepsLegacySettlement pins the compatibility window
// at the node layer: with the activation unset (0), the SAME fabricated
// census settles as it always did — historical boundary blocks replay
// byte-identically until the network arms the verification.
func TestCensusVerifyGateOffKeepsLegacySettlement(t *testing.T) {
	if consensus.EpochRewardsCensusVerifyActivation() != 0 {
		t.Fatalf("precondition: activation gate must default to 0, got %d", consensus.EpochRewardsCensusVerifyActivation())
	}

	s, _, _ := r38p1_08_newSyncerWithStore(t)
	q, _, addr0, _ := buildCensusVerifyNodeQPOS(t)
	s.SetQPOS(q)

	baseline := big.NewInt(1000)
	s.stateDB.SetBalance(addr0, new(big.Int).Set(baseline))

	fabricated := censusVerifyBoundaryBlock(t, r60_epoch1Census(), addr0)
	if err := s.applyBlockInternal(fabricated, true); err != nil {
		t.Fatalf("gate off: legacy settlement must accept the block unchanged, got: %v", err)
	}
	if !s.stateDB.EpochRewardApplied(1) {
		t.Fatal("gate off: legacy settlement did not apply epoch rewards")
	}
}

// TestCensusInvalidBlockRemovedAndReplacementAccepted (P2-b) pins the
// liveness contract of the CENSUS-VERIFY settlement gate: a boundary block
// whose census fails verification is INVALID — ProcessBlock must roll it
// back and REMOVE it from the store (the M4-F1 semantics it shares with
// ErrStateRootMismatch), so an honest replacement block at the same height
// can be stored and settle its rewards instead of wedging on
// block.ErrBlockConflict forever.
func TestCensusInvalidBlockRemovedAndReplacementAccepted(t *testing.T) {
	prev := consensus.EpochRewardsCensusVerifyActivation()
	consensus.SetEpochRewardsCensusVerifyActivation(1)
	t.Cleanup(func() { consensus.SetEpochRewardsCensusVerifyActivation(prev) })

	s, bs, _ := r38p1_08_newSyncerWithStore(t)
	q, kps, addr0, addr1 := buildCensusVerifyNodeQPOS(t)
	s.SetQPOS(q)
	// Lenient root posture: this test targets the census-invalid removal and
	// same-height replacement semantics, not root validation. The census gate
	// rejects the fabricated block before any root check either way, and the
	// honest replacement's header root is a fixture value.
	s.SetStrictStateRoot(false)

	// Build the parent chain (heights 1..63, empty blocks) so the boundary
	// block at height 64 passes the parent-existence check.
	parent := r38p1_08_seedGenesis(t, s, bs)
	for h := uint64(1); h <= 63; h++ {
		hdr := r38p1_08_makeValidChildHeader(parent)
		hdr.Signature = make([]byte, 3293)
		hdr.StateRoot = types.Hash{0xAA}
		hdr.ReceiptRoot = types.Hash{0xBB}
		if err := s.ProcessBlock(&encoding.Block{Header: hdr, Transactions: nil}); err != nil {
			t.Fatalf("chain build failed at height %d: %v", h, err)
		}
		parent = hdr
	}

	// Fabricated census block: slot 64 → epoch 2 boundary, prevEpoch 1, gate
	// armed at 1 — the fake-signature fixture census must fail verification.
	fabricated := r38p1_08_makeValidChildHeader(parent)
	fabricated.Signature = make([]byte, 3293)
	fabricated.StateRoot = types.Hash{0xAA}
	fabricated.ReceiptRoot = types.Hash{0xBB}
	fabricated.Attestations = r60_epoch1Census()
	fabricatedBlk := &encoding.Block{Header: fabricated, Transactions: nil}
	fabricatedHash := block.ComputeBlockHash(fabricated)

	baseline := big.NewInt(1000)
	s.stateDB.SetBalance(addr0, new(big.Int).Set(baseline))
	s.stateDB.SetBalance(addr1, new(big.Int).Set(baseline))

	err := s.ProcessBlock(fabricatedBlk)
	if err == nil {
		t.Fatal("GHSA-vgrq-2x72-7m5h NOT FIXED: fabricated census block accepted")
	}
	if !errors.Is(err, ErrCensusInvalid) {
		t.Fatalf("expected ErrCensusInvalid, got: %v", err)
	}
	if exists, _ := bs.HasBlock(fabricatedHash); exists {
		t.Fatal("census-invalid block stayed in the store — an honest replacement at this height would be refused with ErrBlockConflict (liveness wedge)")
	}
	if got := s.stateDB.GetBalance(addr0); got.Cmp(baseline) != 0 {
		t.Fatalf("fabricated census credited rewards anyway: addr0 %s → %s", baseline, got)
	}

	// Honest replacement at the same height (same parent): must store, apply,
	// and settle the epoch rewards.
	honest := r38p1_08_makeValidChildHeader(parent)
	honest.Signature = make([]byte, 3293)
	honest.StateRoot = types.Hash{0xAA}
	honest.ReceiptRoot = types.Hash{0xBB}
	honest.Attestations = signCensusVerifyEpoch1Census(t, q, kps)
	if err := s.ProcessBlock(&encoding.Block{Header: honest, Transactions: nil}); err != nil {
		t.Fatalf("honest replacement block rejected after the census-invalid rollback: %v", err)
	}
	if got := s.stateDB.GetBalance(addr0); got.Cmp(baseline) == 0 {
		t.Fatal("honest replacement did not credit epoch rewards")
	}
	if !s.stateDB.EpochRewardApplied(1) {
		t.Fatal("epoch reward marker missing after the honest replacement settled")
	}
}

// TestCensusVerifyProducerSelfConsumeVoidsEpoch (P3-b-③) pins the producer's
// own settlement gate: when the cached census fails self-verification, the
// boundary block is still BUILT, embeds only the 8-byte empty census frame
// (no census), and applies ZERO rewards — the exact verdict every verifier
// reproduces from the empty header frame, so the block stays consistent.
// The honest-control half proves a verified census still embeds and pays.
func TestCensusVerifyProducerSelfConsumeVoidsEpoch(t *testing.T) {
	prev := consensus.EpochRewardsCensusVerifyActivation()
	consensus.SetEpochRewardsCensusVerifyActivation(1)
	t.Cleanup(func() { consensus.SetEpochRewardsCensusVerifyActivation(prev) })

	q, kps, addr0, addr1 := buildCensusVerifyNodeQPOS(t)
	newProducer := func() *BlockProducer {
		return &BlockProducer{
			node: &Node{
				config:       &Config{Name: "census-selfconsume", MaxGasLimit: 30_000_000},
				chainID:      1333,
				receiptCache: make(map[types.Hash]uint64),
			},
			validatorAddr: addr0,
			qpos:          q,
		}
	}

	t.Run("self-verification failure embeds no census and pays zero", func(t *testing.T) {
		sdb := state.NewStateDB()
		baseline := big.NewInt(1_000_000)
		sdb.SetBalance(addr0, new(big.Int).Set(baseline))
		sdb.SetBalance(addr1, new(big.Int).Set(baseline))

		bp := newProducer()
		bp.mu.Lock()
		bp.epochCensus = map[uint64][]byte{1: r60_epoch1Census()} // fabricated cache
		bp.mu.Unlock()

		blk := bp.buildBlock(64, 63, types.Hash{0x50}, nil, &blockBuildState{stateDB: sdb})
		if blk == nil {
			t.Fatal("buildBlock aborted — a self-verification failure must void the epoch, not abort the build")
		}
		if len(blk.Header.Attestations) != 8 {
			t.Fatalf("header census not voided: %d bytes, want the 8-byte empty frame", len(blk.Header.Attestations))
		}
		for i, b := range blk.Header.Attestations {
			if b != 0 {
				t.Fatalf("empty frame byte %d not zero: %d", i, b)
			}
		}
		if got := sdb.GetBalance(addr0); got.Cmp(baseline) != 0 {
			t.Fatalf("self-verification failure paid rewards anyway: addr0 %s → %s", baseline, got)
		}
		if got := sdb.GetBalance(addr1); got.Cmp(baseline) != 0 {
			t.Fatalf("self-verification failure paid rewards anyway: addr1 %s → %s", baseline, got)
		}
	})

	t.Run("honest census still embeds and settles", func(t *testing.T) {
		sdb := state.NewStateDB()
		baseline := big.NewInt(1_000_000)
		sdb.SetBalance(addr0, new(big.Int).Set(baseline))
		sdb.SetBalance(addr1, new(big.Int).Set(baseline))

		bp := newProducer()
		bp.mu.Lock()
		bp.epochCensus = map[uint64][]byte{1: signCensusVerifyEpoch1Census(t, q, kps)}
		bp.mu.Unlock()

		blk := bp.buildBlock(64, 63, types.Hash{0x50}, nil, &blockBuildState{stateDB: sdb})
		if blk == nil {
			t.Fatal("buildBlock aborted for an honest census")
		}
		if len(blk.Header.Attestations) <= 8 {
			t.Fatalf("honest census not embedded in the header: %d bytes", len(blk.Header.Attestations))
		}
		if got := sdb.GetBalance(addr0); got.Cmp(baseline) == 0 {
			t.Fatal("honest census did not settle epoch rewards")
		}
	})
}
