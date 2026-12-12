// Quantaureum Node source, version 1.0.0.
// Package economics — VOXY-F1 regression tests.
//
// Verifies the fix for the externally reported governance finding:
//
//	The quorum denominator (totalVotePower) was client-supplied. A proposer
//	could submit totalVotePower=1 with their proposal (it was part of the
//	signed payload, so signing it was enough) and FinalizeProposal adopted
//	the snapshot verbatim, letting a minimal-stake attacker pass arbitrary
//	proposals with ~zero participation.
//
// After the fix the denominator is server-authoritative: when a
// TotalStakeQuerier is wired, CreateProposal stores an ON-CHAIN aggregate
// (GetTotalStaked) as the snapshot and ignores the client value;
// FinalizeProposal uses the snapshot and ignores the caller-supplied
// parameter. Failure to obtain the aggregate is fail-closed.
package economics

import (
	"errors"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// voxyF1MockTotalStakeQuerier implements StakeQuerier,
// StakeSnapshotQuerier and TotalStakeQuerier. Per-address stakes back the
// proposer/voter checks; totalStake backs the denominator aggregation.
type voxyF1MockTotalStakeQuerier struct {
	stakes     map[types.Address]*big.Int
	totalStake *big.Int
	totalErr   error
}

func newVoxyF1MockTotalStakeQuerier(total *big.Int) *voxyF1MockTotalStakeQuerier {
	return &voxyF1MockTotalStakeQuerier{
		stakes:     make(map[types.Address]*big.Int),
		totalStake: new(big.Int).Set(total),
	}
}

func (m *voxyF1MockTotalStakeQuerier) SetStake(addr types.Address, amount *big.Int) {
	m.stakes[addr] = new(big.Int).Set(amount)
}

func (m *voxyF1MockTotalStakeQuerier) GetStakeAmount(addr types.Address) (*big.Int, error) {
	if stake, ok := m.stakes[addr]; ok {
		return new(big.Int).Set(stake), nil
	}
	return big.NewInt(0), nil
}

func (m *voxyF1MockTotalStakeQuerier) GetStakeAmountAtHeight(addr types.Address, height uint64) (*big.Int, error) {
	return m.GetStakeAmount(addr)
}

func (m *voxyF1MockTotalStakeQuerier) GetTotalStaked() (*big.Int, error) {
	if m.totalErr != nil {
		return nil, m.totalErr
	}
	if m.totalStake == nil {
		return nil, errors.New("total stake unavailable")
	}
	return new(big.Int).Set(m.totalStake), nil
}

// voxyF1QAU scales whole QAU into atomic units (1e18).
func voxyF1QAU(n int64) *big.Int {
	return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18))
}

// TestVOXY_F1_ForgedDenominatorIgnored_AtCreate is the core regression
// test: a proposer who signs and submits totalVotePower=1 must NOT get a
// proposal whose quorum denominator is 1. The server-computed on-chain
// aggregate replaces the client value.
func TestVOXY_F1_ForgedDenominatorIgnored_AtCreate(t *testing.T) {
	proposer := types.Address{0xA1}

	sq := newVoxyF1MockTotalStakeQuerier(voxyF1QAU(1_000_000))
	sq.SetStake(proposer, voxyF1QAU(200)) // covers the 100 QAU deposit check

	cfg := DefaultGovernanceConfig()
	cfg.VotingPeriod = 1000
	gm := NewGovernanceManager(cfg)
	defer gm.Close()
	gm.SetStakeQuerier(sq)
	gm.SetTotalStakeQuerier(sq)

	proposal, err := gm.CreateProposal(
		proposer,
		ProposalTypeUpgrade,
		"Test",
		"VOXY-F1 forged denominator",
		nil,
		new(big.Int).Set(defaultDeposit),
		100,
		big.NewInt(1), // FORGED client-supplied denominator
		1,
		nil,
	)
	if err != nil {
		t.Fatalf("CreateProposal failed: %v", err)
	}

	if proposal.SnapshotTotalVotePower == nil {
		t.Fatal("VOXY-F1 REGRESSION: proposal stored with nil snapshot denominator")
	}
	if proposal.SnapshotTotalVotePower.Cmp(voxyF1QAU(1_000_000)) != 0 {
		t.Fatalf("VOXY-F1 REGRESSION: snapshot denominator = %s, want server aggregate %s (client value must be ignored)",
			proposal.SnapshotTotalVotePower.String(), voxyF1QAU(1_000_000).String())
	}
}

// TestVOXY_F1_ForgedDenominatorRejected_AtFinalize reproduces the exact
// attack: forged denominator=1 at creation, then FinalizeProposal called
// with totalVotePower=1. Before the fix the tiny denominator made quorum
// trivially satisfiable (or ErrVoteInflation left the proposal stuck
// Active). After the fix the server snapshot governs and the minimal-vote
// proposal is REJECTED on quorum.
func TestVOXY_F1_ForgedDenominatorRejected_AtFinalize(t *testing.T) {
	proposer := types.Address{0xA2}

	sq := newVoxyF1MockTotalStakeQuerier(voxyF1QAU(1_000_000))
	sq.SetStake(proposer, voxyF1QAU(200))

	cfg := DefaultGovernanceConfig()
	cfg.VotingPeriod = 1000
	gm := NewGovernanceManager(cfg)
	defer gm.Close()
	gm.SetStakeQuerier(sq)
	gm.SetTotalStakeQuerier(sq)

	proposal, err := gm.CreateProposal(
		proposer,
		ProposalTypeUpgrade,
		"Test",
		"VOXY-F1 forged denominator at finalize",
		nil,
		new(big.Int).Set(defaultDeposit),
		100,
		big.NewInt(1), // FORGED client-supplied denominator
		1,
		nil,
	)
	if err != nil {
		t.Fatalf("CreateProposal failed: %v", err)
	}

	// Attacker votes with minimal power (their 200 QAU stake).
	if err := gm.Vote(proposal.ID, proposer, VoteOptionYes, voxyF1QAU(200), 110); err != nil {
		t.Fatalf("Vote failed: %v", err)
	}

	// Forged finalize call: client still claims totalVotePower=1.
	if err := gm.FinalizeProposal(proposal.ID, big.NewInt(1), 100+1000+1); err != nil {
		t.Fatalf("VOXY-F1: FinalizeProposal must not fail (denominator comes from the server snapshot), got: %v", err)
	}

	p, err := gm.GetProposal(proposal.ID)
	if err != nil {
		t.Fatalf("GetProposal failed: %v", err)
	}
	if p.Status != ProposalStatusRejected {
		t.Fatalf("VOXY-F1 REGRESSION: proposal status = %d, want Rejected (200 QAU of votes cannot meet 33%% quorum of 1,000,000 QAU)", p.Status)
	}
}

// TestVOXY_F1_ServerDenominatorNormalPath verifies that an honest proposal
// meeting quorum against the SERVER-computed denominator still passes.
func TestVOXY_F1_ServerDenominatorNormalPath(t *testing.T) {
	proposer := types.Address{0xA3}
	voter := types.Address{0xA4}

	sq := newVoxyF1MockTotalStakeQuerier(voxyF1QAU(1_000_000))
	sq.SetStake(proposer, voxyF1QAU(200))
	sq.SetStake(voter, voxyF1QAU(500_000))

	cfg := DefaultGovernanceConfig()
	cfg.VotingPeriod = 1000
	gm := NewGovernanceManager(cfg)
	defer gm.Close()
	gm.SetStakeQuerier(sq)
	gm.SetTotalStakeQuerier(sq)

	proposal, err := gm.CreateProposal(
		proposer,
		ProposalTypeUpgrade,
		"Test",
		"VOXY-F1 normal path",
		nil,
		new(big.Int).Set(defaultDeposit),
		100,
		nil, // client omits the field entirely
		1,
		nil,
	)
	if err != nil {
		t.Fatalf("CreateProposal failed: %v", err)
	}

	if err := gm.Vote(proposal.ID, voter, VoteOptionYes, voxyF1QAU(400_000), 110); err != nil {
		t.Fatalf("Vote failed: %v", err)
	}

	if err := gm.FinalizeProposal(proposal.ID, nil, 100+1000+1); err != nil {
		t.Fatalf("FinalizeProposal failed: %v", err)
	}

	p, err := gm.GetProposal(proposal.ID)
	if err != nil {
		t.Fatalf("GetProposal failed: %v", err)
	}
	if p.Status != ProposalStatusPassed {
		t.Fatalf("VOXY-F1: honest proposal status = %d, want Passed (400,000 QAU yes >= 33%% quorum of 1,000,000 QAU)", p.Status)
	}
}

// TestVOXY_F1_TotalQuerierErrorFailClosed verifies that a total-stake
// querier failure blocks proposal creation (fail-closed) instead of
// silently storing a missing/attacker-controlled denominator.
func TestVOXY_F1_TotalQuerierErrorFailClosed(t *testing.T) {
	proposer := types.Address{0xA5}

	sq := newVoxyF1MockTotalStakeQuerier(voxyF1QAU(1_000_000))
	sq.SetStake(proposer, voxyF1QAU(200))
	sq.totalErr = errors.New("state unavailable")

	cfg := DefaultGovernanceConfig()
	cfg.VotingPeriod = 1000
	gm := NewGovernanceManager(cfg)
	defer gm.Close()
	gm.SetStakeQuerier(sq)
	gm.SetTotalStakeQuerier(sq)

	_, err := gm.CreateProposal(
		proposer,
		ProposalTypeUpgrade,
		"Test",
		"VOXY-F1 querier error",
		nil,
		new(big.Int).Set(defaultDeposit),
		100,
		nil,
		1,
		nil,
	)
	if err == nil {
		t.Fatal("VOXY-F1 REGRESSION: CreateProposal accepted while the total-stake querier was failing (must fail-closed)")
	}
	if !errors.Is(err, ErrTotalStakeQuerierUnavailable) {
		t.Fatalf("VOXY-F1: expected ErrTotalStakeQuerierUnavailable, got: %v", err)
	}
}

// TestVOXY_F1_ProductionModeRequiresTotalQuerier verifies that a production
// node without a wired TotalStakeQuerier cannot create proposals with a
// client-controlled denominator (fail-closed, mirroring R42-GOVDEP-01).
func TestVOXY_F1_ProductionModeRequiresTotalQuerier(t *testing.T) {
	proposer := types.Address{0xA6}

	sq := newVoxyF1MockTotalStakeQuerier(voxyF1QAU(1_000_000))
	sq.SetStake(proposer, voxyF1QAU(200))

	cfg := DefaultGovernanceConfig()
	cfg.VotingPeriod = 1000
	gm := NewGovernanceManager(cfg)
	defer gm.Close()
	gm.SetStakeQuerier(sq)
	// NOTE: SetTotalStakeQuerier deliberately NOT called.
	gm.SetProductionMode(true)

	_, err := gm.CreateProposal(
		proposer,
		ProposalTypeUpgrade,
		"Test",
		"VOXY-F1 production without total querier",
		nil,
		new(big.Int).Set(defaultDeposit),
		100,
		big.NewInt(1),
		1,
		nil,
	)
	if !errors.Is(err, ErrTotalStakeQuerierUnavailable) {
		t.Fatalf("VOXY-F1: production mode without TotalStakeQuerier must fail-closed with ErrTotalStakeQuerierUnavailable, got: %v", err)
	}
}

// TestVOXY_F1_FinalizeFailsClosedWhenQuerierErrors verifies that
// FinalizeProposal refuses to fall back to the caller-supplied denominator
// when the legacy (nil-snapshot) proposal is finalized on a node whose
// total-stake querier fails.
func TestVOXY_F1_FinalizeFailsClosedWhenQuerierErrors(t *testing.T) {
	proposer := types.Address{0xA7}

	sq := newVoxyF1MockTotalStakeQuerier(voxyF1QAU(1_000_000))
	sq.SetStake(proposer, voxyF1QAU(200))

	cfg := DefaultGovernanceConfig()
	cfg.VotingPeriod = 1000
	gm := NewGovernanceManager(cfg)
	defer gm.Close()
	gm.SetStakeQuerier(sq)
	gm.SetTotalStakeQuerier(sq)

	proposal, err := gm.CreateProposal(
		proposer,
		ProposalTypeUpgrade,
		"Test",
		"VOXY-F1 finalize querier error",
		nil,
		new(big.Int).Set(defaultDeposit),
		100,
		nil, // no client value, no querier failure yet -> server snapshot is taken
		1,
		nil,
	)
	if err != nil {
		t.Fatalf("CreateProposal failed: %v", err)
	}

	// Force the stored snapshot away (simulating a legacy proposal created
	// before the fix: snapshot was nil because no total querier was wired
	// at creation time).
	proposal.SnapshotTotalVotePower = nil
	sq.totalErr = errors.New("state unavailable at finalize")

	err = gm.FinalizeProposal(proposal.ID, big.NewInt(1), 100+1000+1)
	if !errors.Is(err, ErrTotalStakeQuerierUnavailable) {
		t.Fatalf("VOXY-F1: FinalizeProposal must fail-closed when the querier errors, got: %v", err)
	}
}
