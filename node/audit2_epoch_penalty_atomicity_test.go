// Quantaureum Node source, version 1.0.0.
package node

import (
	"errors"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/economics"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/block"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
)

func audit2ArmPenaltyAtomicity(t *testing.T) {
	t.Helper()
	prevPresence := consensus.EpochRewardsCensusPresenceActivation()
	prevVerify := consensus.EpochRewardsCensusVerifyActivation()
	prevAtomic := consensus.EpochPenaltyStateAtomicityActivation()
	// Strict census presence starts at block epoch 2 so the fixture parent chain
	// (which crosses slot 32 / block epoch 1 without a census) builds cleanly.
	consensus.SetEpochRewardsCensusPresenceActivation(2)
	consensus.SetEpochRewardsCensusVerifyActivation(1)
	consensus.SetEpochPenaltyStateAtomicityActivation(2)
	t.Cleanup(func() {
		consensus.SetEpochRewardsCensusPresenceActivation(prevPresence)
		consensus.SetEpochRewardsCensusVerifyActivation(prevVerify)
		consensus.SetEpochPenaltyStateAtomicityActivation(prevAtomic)
	})
}

func audit2BuildParentChain(t *testing.T, s *Syncer, bs *block.BlockStore) *encoding.BlockHeader {
	t.Helper()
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
	return parent
}

func audit2Epoch1Census(t *testing.T, q *consensus.QPOS, kps []*crypto.KeyPair) []byte {
	t.Helper()
	att := &consensus.Attestation{
		Slot:            32,
		BeaconBlockRoot: types.Hash{1},
		Source:          consensus.AttestationCheckpoint{Epoch: 0, Root: types.Hash{0xA1}},
		Target:          consensus.AttestationCheckpoint{Epoch: 1, Root: types.Hash{0xB2}},
		ValidatorIndex:  0,
	}
	if err := q.SignAttestation(att, kps[0].Private); err != nil {
		t.Fatalf("sign attestation: %v", err)
	}
	return consensus.SerializeAttestationCensus([]*consensus.Attestation{att}, map[uint64]int{32: 0})
}

func TestAudit2_EpochPenaltyRollbackAndHydration(t *testing.T) {
	audit2ArmPenaltyAtomicity(t)
	s, bs, _ := r38p1_08_newSyncerWithStore(t)
	q, kps, addr0, addr1 := buildCensusVerifyNodeQPOS(t)
	s.SetQPOS(q)
	s.SetStrictStateRoot(false)
	parent := audit2BuildParentChain(t, s, bs)

	census := audit2Epoch1Census(t, q, kps)
	atts, _, err := consensus.DeserializeAttestationCensus(census)
	if err != nil {
		t.Fatalf("deserialize census: %v", err)
	}
	rewards := q.ComputeEpochRewardsFromCensus(1, atts, map[uint64]int{32: 0})
	penalty := new(big.Int)
	if p := rewards.Penalties[1]; p != nil {
		penalty.Set(p)
	}
	if penalty.Sign() <= 0 {
		t.Fatal("fixture: expected positive inactivity penalty for validator 1")
	}

	// Make stake the only source able to cover the penalty.
	s.stateDB.SetBalance(addr0, big.NewInt(0))
	s.stateDB.SetBalance(addr1, big.NewInt(0))
	// Give the staking contract an existing non-zero balance and persist it at
	// the parent height: the boundary block then writes ONLY storage there, so
	// rollback must restore the account instead of deleting it.
	stakingBalance := big.NewInt(777)
	s.stateDB.SetBalance(economics.StakingContractAddress, new(big.Int).Set(stakingBalance))
	if _, err := s.stateDB.CommitWithBlock(63); err != nil {
		t.Fatalf("persist parent-height staking balance: %v", err)
	}
	qBefore := q.GetValidatorSet().GetValidator(addr1)
	if qBefore == nil {
		t.Fatal("validator 1 missing from QPOS")
	}
	stakeBefore := new(big.Int).Set(qBefore.Stake)

	// Rejected boundary block: valid census, invalid state root.
	s.SetStrictStateRoot(true)
	bad := r38p1_08_makeValidChildHeader(parent)
	bad.Signature = make([]byte, 3293)
	bad.StateRoot = types.Hash{0xCC}
	bad.ReceiptRoot = types.Hash{0xBB}
	bad.Attestations = census
	if err := s.ProcessBlock(&encoding.Block{Header: bad, Transactions: nil}); err == nil {
		t.Fatal("boundary block with mismatched state root was ACCEPTED")
	} else if !errors.Is(err, ErrStateRootMismatch) {
		t.Fatalf("expected ErrStateRootMismatch, got %v", err)
	}

	qAfterReject := q.GetValidatorSet().GetValidator(addr1)
	if qAfterReject.Stake.Cmp(stakeBefore) != 0 {
		t.Fatalf("rejected block mutated QPOS stake: before=%s after=%s", stakeBefore, qAfterReject.Stake)
	}
	if got := s.stateDB.GetState(economics.StakingContractAddress, epochStakePenaltyStorageKey(addr1)); got != (types.Hash{}) {
		t.Fatalf("rejected block left stake-penalty ledger entry after rollback: %x", got)
	}
	if s.stateDB.EpochRewardApplied(1) {
		t.Fatal("rejected block left epoch reward marker")
	}
	if got := s.stateDB.GetBalance(economics.StakingContractAddress); got.Cmp(stakingBalance) != 0 {
		t.Fatalf("rollback damaged existing staking contract balance: got=%s want=%s", got, stakingBalance)
	}

	// Honest replacement at the same height: accepted with lenient root
	// validation, persists the ledger, and applies the deferred QPOS debit.
	s.SetStrictStateRoot(false)
	good := r38p1_08_makeValidChildHeader(parent)
	good.Signature = make([]byte, 3293)
	good.StateRoot = types.Hash{0xAA}
	good.ReceiptRoot = types.Hash{0xBB}
	good.Attestations = census
	if err := s.ProcessBlock(&encoding.Block{Header: good, Transactions: nil}); err != nil {
		t.Fatalf("honest replacement block rejected: %v", err)
	}

	qAfterGood := q.GetValidatorSet().GetValidator(addr1)
	delta := new(big.Int).Sub(stakeBefore, qAfterGood.Stake)
	if delta.Cmp(penalty) != 0 {
		t.Fatalf("accepted block stake penalty = %s, want %s", delta, penalty)
	}
	raw := s.stateDB.GetState(economics.StakingContractAddress, epochStakePenaltyStorageKey(addr1))
	if got := new(big.Int).SetBytes(raw[:]); got.Cmp(penalty) != 0 {
		t.Fatalf("persisted stake-penalty ledger = %s, want %s", got, penalty)
	}

	// Restart-style hydration: a fresh QPOS with the original base stakes
	// reconciles to the same effective stake from the persisted ledger.
	vals := q.GetValidatorSet().Validators()
	for _, v := range vals {
		if v.Address == addr1 {
			v.Stake = new(big.Int).Set(stakeBefore)
		}
	}
	vs2, err := consensus.NewValidatorSet(vals)
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	q2, err := consensus.NewQPOS(vs2)
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	restartedState := state.NewStateDB(s.stateDB.DurableDatabaseForTesting())
	reconcileQPOSStakePenaltiesFromState(q2, restartedState)
	rehydrated := q2.GetValidatorSet().GetValidator(addr1)
	if rehydrated.Stake.Cmp(qAfterGood.Stake) != 0 {
		t.Fatalf("restart hydration stake = %s, want %s", rehydrated.Stake, qAfterGood.Stake)
	}

	// A base stake update must not erase the persisted penalty.
	q2.AddStakingValidator(addr1, stakeBefore)
	restaked := q2.GetValidatorSet().GetValidator(addr1)
	if restaked.Stake.Cmp(qAfterGood.Stake) != 0 {
		t.Fatalf("restake erased persisted epoch penalty: stake=%s want=%s", restaked.Stake, qAfterGood.Stake)
	}

	// Fork-style state rollback restores the ledger and reconciles QPOS back.
	if err := s.stateDB.WithExecutionFrame(func() error {
		return s.stateDB.RollbackToHeight(64)
	}); err != nil {
		t.Fatalf("rollback to height 64: %v", err)
	}
	reconcileQPOSStakePenaltiesFromState(q, s.stateDB)
	qAfterRollback := q.GetValidatorSet().GetValidator(addr1)
	if qAfterRollback.Stake.Cmp(stakeBefore) != 0 {
		t.Fatalf("post-rollback QPOS stake = %s, want restored %s", qAfterRollback.Stake, stakeBefore)
	}
}

func TestAudit2_ProducerPenaltyLedgerDeferredUntilAdoption(t *testing.T) {
	prevPresence := consensus.EpochRewardsCensusPresenceActivation()
	prevVerify := consensus.EpochRewardsCensusVerifyActivation()
	prevAtomic := consensus.EpochPenaltyStateAtomicityActivation()
	consensus.SetEpochRewardsCensusPresenceActivation(2)
	consensus.SetEpochRewardsCensusVerifyActivation(1)
	consensus.SetEpochPenaltyStateAtomicityActivation(2)
	t.Cleanup(func() {
		consensus.SetEpochRewardsCensusPresenceActivation(prevPresence)
		consensus.SetEpochRewardsCensusVerifyActivation(prevVerify)
		consensus.SetEpochPenaltyStateAtomicityActivation(prevAtomic)
	})

	q, kps, addr0, addr1 := buildCensusVerifyNodeQPOS(t)
	att := &consensus.Attestation{
		Slot:            32,
		BeaconBlockRoot: types.Hash{1},
		Source:          consensus.AttestationCheckpoint{Epoch: 0, Root: types.Hash{0xA1}},
		Target:          consensus.AttestationCheckpoint{Epoch: 1, Root: types.Hash{0xB2}},
		ValidatorIndex:  0,
	}
	if err := q.SignAttestation(att, kps[0].Private); err != nil {
		t.Fatalf("sign attestation: %v", err)
	}
	table := map[uint64]int{32: 0}
	census := consensus.SerializeAttestationCensus([]*consensus.Attestation{att}, table)
	rewards := q.ComputeEpochRewardsFromCensus(1, []*consensus.Attestation{att}, table)
	penalty := rewards.Penalties[1]
	if penalty == nil || penalty.Sign() <= 0 {
		t.Fatal("fixture: expected positive inactivity penalty for validator 1")
	}
	stakeBefore := q.GetValidatorStake(addr1)

	bp := &BlockProducer{
		node: &Node{
			config:       &Config{Name: "audit2-producer-penalty", MaxGasLimit: 30_000_000},
			chainID:      1333,
			receiptCache: make(map[types.Hash]uint64),
		},
		validatorAddr: addr0,
		qpos:          q,
	}
	bp.epochCensus = map[uint64][]byte{1: census}
	sdb := state.NewStateDB()
	buildState := &blockBuildState{stateDB: sdb}
	blk := bp.buildBlock(64, 63, types.Hash{0x50}, nil, buildState)
	if blk == nil {
		t.Fatal("buildBlock returned nil")
	}
	if len(buildState.stakePenalties) != 1 {
		t.Fatalf("expected 1 deferred stake penalty, got %d", len(buildState.stakePenalties))
	}
	if buildState.stakePenalties[0].Validator != addr1 || buildState.stakePenalties[0].Amount.Cmp(penalty) != 0 {
		t.Fatalf("deferred stake penalty mismatch: %+v want %s -> %s", buildState.stakePenalties[0], addr1, penalty)
	}
	if got := q.GetValidatorStake(addr1); got.Cmp(stakeBefore) != 0 {
		t.Fatalf("producer build mutated QPOS before adoption: before=%s after=%s", stakeBefore, got)
	}
	raw := sdb.GetState(economics.StakingContractAddress, epochStakePenaltyStorageKey(addr1))
	if got := new(big.Int).SetBytes(raw[:]); got.Cmp(penalty) != 0 {
		t.Fatalf("producer state ledger = %s, want %s", got, penalty)
	}

	applyEpochStakePenalties(q, buildState.stakePenalties)
	if got := q.GetValidatorStake(addr1); new(big.Int).Sub(stakeBefore, got).Cmp(penalty) != 0 {
		t.Fatalf("post-adoption stake = %s, want %s", got, new(big.Int).Sub(stakeBefore, penalty))
	}
}
