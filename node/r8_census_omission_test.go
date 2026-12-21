// Quantaureum Node source, version 1.0.0.
package node

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/types"
)

// R8-GHSA-mf75-3m76-43c8 regression tests: strict census presence rejects
// boundary blocks that omit the census, zero-reward epochs still settle
// inactivity penalties, and penalties are collected from stake when the
// liquid balance is insufficient.

func r8CensusSetup(t *testing.T) (*Syncer, *consensus.QPOS, r8CensusAddrs, []*consensus.Attestation) {
	t.Helper()
	prevPresence := consensus.EpochRewardsCensusPresenceActivation()
	prevVerify := consensus.EpochRewardsCensusVerifyActivation()
	consensus.SetEpochRewardsCensusPresenceActivation(1)
	consensus.SetEpochRewardsCensusVerifyActivation(1)
	t.Cleanup(func() {
		consensus.SetEpochRewardsCensusPresenceActivation(prevPresence)
		consensus.SetEpochRewardsCensusVerifyActivation(prevVerify)
	})
	s, _, _ := r38p1_08_newSyncerWithStore(t)
	q, kps, addr0, addr1 := buildCensusVerifyNodeQPOS(t)
	s.SetQPOS(q)
	baseline := new(big.Int).Mul(big.NewInt(10000), big.NewInt(1_000_000_000_000_000_000))
	s.stateDB.SetBalance(addr0, new(big.Int).Set(baseline))
	s.stateDB.SetBalance(addr1, new(big.Int).Set(baseline))
	att := &consensus.Attestation{
		Slot:            32,
		BeaconBlockRoot: [32]byte{1},
		Source:          consensus.AttestationCheckpoint{Epoch: 0, Root: [32]byte{0xA1}},
		Target:          consensus.AttestationCheckpoint{Epoch: 1, Root: [32]byte{0xB2}},
		ValidatorIndex:  0,
	}
	if err := q.SignAttestation(att, kps[0].Private); err != nil {
		t.Fatalf("sign attestation: %v", err)
	}
	return s, q, r8CensusAddrs{a0: addr0, a1: addr1, baseline: baseline}, []*consensus.Attestation{att}
}

type r8CensusAddrs struct {
	a0, a1   types.Address
	baseline *big.Int
}

func TestR8_MissingCensusRejectedUnderStrictActivation(t *testing.T) {
	s, _, addrs, _ := r8CensusSetup(t)
	block := censusVerifyBoundaryBlock(t, nil, addrs.a0)
	if err := s.applyBlockInternal(block, true); err == nil {
		t.Fatal("strict census activation: null boundary census must be rejected")
	}
	if got := s.stateDB.GetBalance(addrs.a1); got.Cmp(addrs.baseline) != 0 {
		t.Fatalf("rejected block mutated balance: %s", got)
	}
	if s.stateDB.EpochRewardApplied(1) {
		t.Fatal("rejected block wrote epoch reward marker")
	}
}

func TestR8_ZeroRewardEpochStillSettlesPenalty(t *testing.T) {
	s, q, addrs, atts := r8CensusSetup(t)
	// Slash the only attester so TotalRewards is zero while the inactive
	// validator still owes an inactivity penalty.
	if err := q.MarkValidatorSlashedByAddress(addrs.a0, false, 0); err != nil {
		t.Fatalf("mark slashed: %v", err)
	}
	census := consensus.SerializeAttestationCensus(atts, map[uint64]int{32: 0})
	block := censusVerifyBoundaryBlock(t, census, addrs.a0)
	if err := s.applyBlockInternal(block, true); err != nil {
		t.Fatalf("zero-reward boundary block rejected: %v", err)
	}
	if got := s.stateDB.GetBalance(addrs.a1); got.Cmp(addrs.baseline) >= 0 {
		t.Fatalf("inactive validator was not penalized: before=%s after=%s", addrs.baseline, got)
	}
	if !s.stateDB.EpochRewardApplied(1) {
		t.Fatal("strict zero-reward settlement must write epoch reward marker")
	}
}

func TestR8_PenaltyCollectedFromStakeWhenLiquidZero(t *testing.T) {
	s, q, addrs, atts := r8CensusSetup(t)
	s.stateDB.SetBalance(addrs.a1, big.NewInt(0))
	rewards := q.ComputeEpochRewardsFromCensus(1, atts, map[uint64]int{32: 0})
	expected := new(big.Int)
	if p := rewards.Penalties[1]; p != nil {
		expected.Set(p)
	}
	if expected.Sign() <= 0 {
		t.Fatal("test setup: expected a positive inactivity penalty for validator 1")
	}
	before := q.GetValidatorSet().GetValidator(addrs.a1)
	if before == nil {
		t.Fatal("validator 1 missing from QPOS set")
	}
	stakeBefore := new(big.Int).Set(before.Stake)
	census := consensus.SerializeAttestationCensus(atts, map[uint64]int{32: 0})
	block := censusVerifyBoundaryBlock(t, census, addrs.a0)
	if err := s.applyBlockInternal(block, true); err != nil {
		t.Fatalf("boundary block rejected: %v", err)
	}
	after := q.GetValidatorSet().GetValidator(addrs.a1)
	if after == nil {
		t.Fatal("validator 1 missing after apply")
	}
	delta := new(big.Int).Sub(stakeBefore, after.Stake)
	if delta.Cmp(expected) != 0 {
		t.Fatalf("stake penalty collected = %s, want %s", delta, expected)
	}
	if got := s.stateDB.GetBalance(addrs.a1); got.Sign() != 0 {
		t.Fatalf("liquid balance changed: %s", got)
	}
}
