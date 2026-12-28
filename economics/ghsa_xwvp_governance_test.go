package economics

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpFinalizeRejectsZeroYesWithSingleNoVote(t *testing.T) {
	gm := NewGovernanceManager(nil)
	defer gm.Close()
	gm.proposals[1] = &Proposal{
		ID:                     1,
		Proposer:               types.Address{1},
		Status:                 ProposalStatusActive,
		EndHeight:              10,
		YesVotes:               big.NewInt(0),
		NoVotes:                big.NewInt(1),
		AbstainVotes:           big.NewInt(0),
		SnapshotTotalVotePower: big.NewInt(1),
	}
	if err := gm.FinalizeProposal(1, big.NewInt(1), 11); err != nil {
		t.Fatalf("FinalizeProposal: %v", err)
	}
	gm.mu.RLock()
	status := gm.proposals[1].Status
	gm.mu.RUnlock()
	if status != ProposalStatusRejected {
		t.Fatalf("zero-yes proposal status = %d, want Rejected", status)
	}
}
