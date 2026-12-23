// Quantaureum Node source, version 1.0.0.
package node

import (
	"errors"
	"testing"

	"github.com/quantaureum/qau/consensus"
)

func TestAudit2_BoundaryBlockForgedProposerTableRejected(t *testing.T) {
	prevProp := consensus.EpochRewardsCensusProposerVerifyActivation()
	consensus.SetEpochRewardsCensusProposerVerifyActivation(1)
	t.Cleanup(func() { consensus.SetEpochRewardsCensusProposerVerifyActivation(prevProp) })

	s, q, addrs, atts := r8CensusSetup(t)
	elected := q.GetProposerIndexForSlot(32)
	if elected < 0 {
		t.Fatal("fixture: no elected proposer for slot 32")
	}
	forgedIdx := 0
	if forgedIdx == elected {
		forgedIdx = 1
	}
	census := consensus.SerializeAttestationCensus(atts, map[uint64]int{32: forgedIdx})
	block := censusVerifyBoundaryBlock(t, census, addrs.a0)
	err := s.applyBlockInternal(block, true)
	if err == nil {
		t.Fatal("boundary block with forged proposer table was ACCEPTED")
	}
	if !errors.Is(err, ErrCensusInvalid) {
		t.Fatalf("expected ErrCensusInvalid, got %v", err)
	}
	if got := s.stateDB.GetBalance(addrs.a1); got.Cmp(addrs.baseline) != 0 {
		t.Fatalf("rejected forged proposer table mutated balance: got %s want %s", got, addrs.baseline)
	}
	if s.stateDB.EpochRewardApplied(1) {
		t.Fatal("rejected forged proposer table left epoch reward marker")
	}
}
