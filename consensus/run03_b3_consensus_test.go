// Quantaureum Node source, version 1.0.0.
// Run-03 b3-qau-cons-rollup regression tests.
package consensus

import (
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

// run03B3ColdStartQPOS builds a QPOS with n signing validators (n > 32 so
// per-slot committees are derived from the epoch shuffle).
func run03B3ColdStartQPOS(t *testing.T, n int) (*QPOS, []*crypto.KeyPair) {
	t.Helper()
	keys := make([]*crypto.KeyPair, n)
	keyByAddr := make(map[types.Address]*crypto.KeyPair, n)
	validators := make([]*Validator, n)
	for i := 0; i < n; i++ {
		kp, err := crypto.GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}
		keys[i] = kp
		keyByAddr[kp.Public.Address()] = kp
		validators[i] = &Validator{
			Address:        kp.Public.Address(),
			PublicKeyBytes: kp.Public.Bytes(),
			Stake:          new(big.Int).Mul(big.NewInt(32), big.NewInt(1e18)),
			Active:         true,
		}
	}
	vs, err := NewValidatorSet(validators)
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	q, err := NewQPOS(vs)
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	sortedKeys := make([]*crypto.KeyPair, n)
	for i, v := range vs.Validators() {
		sortedKeys[i] = keyByAddr[v.Address]
	}
	return q, sortedKeys
}

func run03B3CommitteeHas(committee []*Validator, addr types.Address) bool {
	for _, v := range committee {
		if v.Address == addr {
			return true
		}
	}
	return false
}

// TestRun03B3_ColdStartFallbackAdmissionRejected verifies that an attestation
// for an epoch whose seed still depends on a missing VRF accumulator is
// rejected instead of being admitted against the cold-start fallback
// committee and permanently counted toward finality.
func TestRun03B3_ColdStartFallbackAdmissionRejected(t *testing.T) {
	const n = 40
	cold, keys := run03B3ColdStartQPOS(t, n)
	warmVs, err := NewValidatorSet(cold.validators.Validators())
	if err != nil {
		t.Fatalf("NewValidatorSet (warm): %v", err)
	}
	warm, err := NewQPOS(warmVs)
	if err != nil {
		t.Fatalf("NewQPOS (warm): %v", err)
	}
	declareNetworkForTest(t, 1668)

	acc0 := types.Hash{0xAA, 0x01}
	warm.SetEpochVRFAccumulator(0, acc0)

	const targetEpoch = 2
	const slot = targetEpoch*SlotsPerEpoch + 5

	fallbackCommittee, err := cold.GetCommitteeForSlot(slot)
	if err != nil {
		t.Fatalf("cold GetCommitteeForSlot: %v", err)
	}
	canonicalCommittee, err := warm.GetCommitteeForSlot(slot)
	if err != nil {
		t.Fatalf("warm GetCommitteeForSlot: %v", err)
	}
	attackerIdx := -1
	for _, v := range fallbackCommittee {
		if !run03B3CommitteeHas(canonicalCommittee, v.Address) {
			attackerIdx = cold.validators.GetValidatorIndex(v.Address)
			break
		}
	}
	if attackerIdx < 0 {
		t.Fatalf("setup: fallback and canonical committees for slot %d are identical", slot)
	}

	rewind := int64(slot) * int64(SlotDuration.Seconds())
	genesisTs := time.Now().Unix() - rewind
	if err := SetGenesisTime(genesisTs); err != nil {
		t.Skipf("SetGenesisTime failed: %v", err)
	}
	defer func() { _ = SetGenesisTime(time.Now().Unix()) }()

	cold.SetEpochBlockRoot(targetEpoch-1, types.Hash{0x11})
	cold.SetEpochBlockRoot(targetEpoch, types.Hash{0x22})
	cold.SetGenesisRoot(types.Hash{0x42})

	att := cold.CreateAttestation(slot, types.Hash{0x22}, attackerIdx)
	if att == nil {
		t.Fatalf("CreateAttestation returned nil")
	}
	if err := cold.SignAttestation(att, keys[attackerIdx].Private); err != nil {
		t.Fatalf("SignAttestation: %v", err)
	}
	err = cold.ProcessAttestation(att)
	if err == nil {
		t.Fatalf("cold-start fallback attestation from non-canonical validator %d was accepted", attackerIdx)
	}
	if !errors.Is(err, ErrCommitteeSeedCold) {
		t.Fatalf("expected ErrCommitteeSeedCold, got %v", err)
	}
	cold.mu.RLock()
	stored := len(cold.attestations[slot])
	cold.mu.RUnlock()
	if stored != 0 {
		t.Fatalf("rejected cold-start attestation was stored (%d entries)", stored)
	}

	// Sanity: once the accumulator lands, a canonical committee member is
	// admitted normally.
	cold.SetEpochVRFAccumulator(0, acc0)
	memberIdx := cold.validators.GetValidatorIndex(canonicalCommittee[0].Address)
	good := cold.CreateAttestation(slot, types.Hash{0x22}, memberIdx)
	if good == nil {
		t.Fatalf("CreateAttestation (canonical member) returned nil")
	}
	if err := cold.SignAttestation(good, keys[memberIdx].Private); err != nil {
		t.Fatalf("SignAttestation (canonical member): %v", err)
	}
	if err := cold.ProcessAttestation(good); err != nil {
		t.Fatalf("canonical committee member attestation rejected after accumulator arrival: %v", err)
	}
}

// TestRun03B3_AccumulatorArrivalPurgesFallbackState verifies that recording
// the authoritative accumulator invalidates committee/shuffle caches for
// dependent epochs and drops attestations that may have been admitted against
// the fallback committee.
func TestRun03B3_AccumulatorArrivalPurgesFallbackState(t *testing.T) {
	const n = 40
	q, _ := run03B3ColdStartQPOS(t, n)
	const targetEpoch = 2
	const slot = targetEpoch*SlotsPerEpoch + 7

	if _, err := q.GetCommitteeForSlot(slot); err != nil {
		t.Fatalf("GetCommitteeForSlot: %v", err)
	}

	fake := &Attestation{Slot: slot, ValidatorIndex: 0, Target: AttestationCheckpoint{Epoch: targetEpoch}}
	q.mu.Lock()
	q.attestations[slot] = []*Attestation{fake}
	q.validatorAttestations[0] = map[uint64]*Attestation{slot: fake}
	q.mu.Unlock()

	q.SetEpochVRFAccumulator(0, types.Hash{0xBB})

	q.mu.RLock()
	defer q.mu.RUnlock()
	if _, ok := q.shuffleCache[targetEpoch]; ok {
		t.Fatalf("shuffleCache[%d] survived accumulator arrival", targetEpoch)
	}
	if _, ok := q.committeeCache[slot]; ok {
		t.Fatalf("committeeCache[%d] survived accumulator arrival", slot)
	}
	if len(q.attestations[slot]) != 0 {
		t.Fatalf("stored attestations for epoch %d survived accumulator arrival", targetEpoch)
	}
	if slots := q.validatorAttestations[0]; len(slots) != 0 {
		t.Fatalf("validator attestation index slot %d survived accumulator arrival", slot)
	}
}

// TestRun03B3_FinalityRejectsNonCommitteeAttestations verifies that finality
// counting does not credit attestations whose validator is not in the
// canonical committee for the attestation slot.
func TestRun03B3_FinalityRejectsNonCommitteeAttestations(t *testing.T) {
	const n = 40
	q, _ := run03B3ColdStartQPOS(t, n)
	declareNetworkForTest(t, 1668)

	// Make epochs 2..4 use canonical (non-cold) committees.
	for e := uint64(0); e <= 2; e++ {
		q.SetEpochVRFAccumulator(e, types.Hash{byte(0x90 + e)})
	}

	const prevEpoch = 2
	genesisTs := int64(1700000000)
	if err := SetGenesisTime(genesisTs); err != nil {
		t.Skipf("SetGenesisTime failed: %v", err)
	}
	defer func() { _ = SetGenesisTime(time.Now().Unix()) }()
	q.SetGenesisRoot(types.Hash{0x42})
	q.SetEpochBlockRoot(prevEpoch-1, types.Hash{0x11})
	q.SetEpochBlockRoot(prevEpoch, types.Hash{0x22})

	slot := EpochStartSlot(prevEpoch)
	committee, err := q.GetCommitteeForSlot(slot)
	if err != nil {
		t.Fatalf("GetCommitteeForSlot: %v", err)
	}

	q.mu.Lock()
	for i := 0; i < n; i++ {
		v := q.validators.GetValidatorByIndex(i)
		if v == nil || run03B3CommitteeHas(committee, v.Address) {
			continue
		}
		q.attestations[slot] = append(q.attestations[slot], &Attestation{
			Slot:           slot,
			ValidatorIndex: i,
			Target:         AttestationCheckpoint{Epoch: prevEpoch, Root: types.Hash{0x22}},
			Source:         AttestationCheckpoint{Epoch: 0, Root: types.Hash{}},
		})
	}
	q.mu.Unlock()

	// Pin the block-derived clock to the next epoch so tryUpdateFinality
	// evaluates prevEpoch.
	atomic.StoreInt64(&q.lastKnownBlockTime,
		genesisTs+int64(uint64(prevEpoch+1)*SlotsPerEpoch*uint64(SlotDuration.Seconds()))+1)

	justified, _, _ := q.CheckFinality()
	if justified >= prevEpoch {
		t.Fatalf("finality counted non-committee attestations: justified epoch advanced to %d", justified)
	}
}

// TestRun03B3_WeightedProposerTableInvalidatedOnSlash verifies that a
// mid-epoch slash invalidates the cached weighted proposer table so a node
// that built the table pre-slash elects the same proposer as a node that
// builds it post-slash.
func TestRun03B3_WeightedProposerTableInvalidatedOnSlash(t *testing.T) {
	stakes := []int64{1000000, 1, 1, 1}
	preSlash := r102NewQPOS(t, stakes, 0)
	postSlash := r102NewQPOS(t, stakes, 0)

	// Populate the weighted epoch table before the slash on preSlash.
	if _, err := preSlash.GetProposerForSlot(0); err != nil {
		t.Fatalf("pre-slash GetProposerForSlot: %v", err)
	}
	if preSlash.weightedCumCache[0] == nil {
		t.Fatalf("setup: weighted table not cached before slash")
	}

	addr0 := postSlash.validators.GetValidatorByIndex(0).Address
	if err := postSlash.MarkValidatorSlashedByAddress(addr0, true, 0); err != nil {
		t.Fatalf("postSlash MarkValidatorSlashedByAddress: %v", err)
	}
	if err := preSlash.MarkValidatorSlashedByAddress(addr0, true, 0); err != nil {
		t.Fatalf("preSlash MarkValidatorSlashedByAddress: %v", err)
	}
	if preSlash.weightedCumCache[0] != nil {
		t.Fatalf("weighted proposer table survived the slash")
	}

	for slot := uint64(0); slot < SlotsPerEpoch; slot++ {
		a, errA := preSlash.GetProposerForSlot(slot)
		b, errB := postSlash.GetProposerForSlot(slot)
		if (errA != nil) != (errB != nil) {
			t.Fatalf("slot %d: error asymmetry after slash: %v vs %v", slot, errA, errB)
		}
		if a != nil && b != nil && a.Address != b.Address {
			t.Fatalf("slot %d: proposer divergence after slash: %x vs %x", slot, a.Address[:4], b.Address[:4])
		}
		ia := preSlash.GetProposerIndexForSlot(slot)
		ib := postSlash.GetProposerIndexForSlot(slot)
		if ia != ib {
			t.Fatalf("slot %d: census proposer divergence after slash: %d vs %d", slot, ia, ib)
		}
	}
}
