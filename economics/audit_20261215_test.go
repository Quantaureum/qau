// Quantaureum Node source, version 1.0.0.
package economics

import (
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression tests for the 2026-12-15 audit finding: the tx-driven staking
// paths bypassed MaxStakeAmount/MaxValidators and allowed a dust top-up to
// reactivate a below-minimum validator.
func TestAudit_AddStakeFromTxEnforcesCaps(t *testing.T) {
	cfg := DefaultStakingConfig()
	cfg.MaxValidators = 1
	sm := NewStakingManager(cfg)

	from := types.Address{19: 1}
	overMax := new(big.Int).Add(cfg.MaxStakeAmount, big.NewInt(1))
	if err := sm.AddStakeFromTx(from, overMax, 10); err == nil {
		t.Fatal("AddStakeFromTx accepted a new stake above MaxStakeAmount")
	}

	okStake := new(big.Int).Mul(big.NewInt(32), big.NewInt(1e18))
	if err := sm.AddStakeFromTx(from, okStake, 10); err != nil {
		t.Fatalf("valid stake rejected: %v", err)
	}
	from2 := types.Address{19: 2}
	if err := sm.AddStakeFromTx(from2, okStake, 10); err == nil {
		t.Fatal("AddStakeFromTx accepted a second validator past MaxValidators")
	}

	// A zeroed stake (after a full unstake) must not be reactivated by 1 wei.
	from3 := types.Address{19: 3}
	sm.stakes[from3] = &StakeInfo{Address: from3, Amount: big.NewInt(0), Active: false}
	if err := sm.AddStakeFromTx(from3, big.NewInt(1), 11); err == nil {
		t.Fatal("1-wei top-up reactivated a zero-stake validator")
	}
}

// Regression test for the 2026-12-15 audit finding: individual Vote records
// were not persisted, so Load() rebuilt gm.votes empty and voters could vote
// again after a restart.
func TestAudit_GovernanceVotesPersistAcrossLoad(t *testing.T) {
	dir := t.TempDir()
	gm := NewGovernanceManager(DefaultGovernanceConfig())
	if err := gm.SetDataDir(dir); err != nil {
		t.Fatalf("SetDataDir: %v", err)
	}
	voter := types.Address{19: 7}
	gm.mu.Lock()
	gm.proposals[1] = &Proposal{
		ID: 1, Status: ProposalStatusActive, StartHeight: 1, EndHeight: 1000,
		YesVotes: big.NewInt(5000), NoVotes: big.NewInt(0), AbstainVotes: big.NewInt(0),
	}
	gm.votes[1] = map[types.Address]*Vote{
		voter: {ProposalID: 1, Voter: voter, Option: VoteOptionYes, VotePower: big.NewInt(5000), Height: 10},
	}
	gm.mu.Unlock()
	if err := gm.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	gm2 := NewGovernanceManager(DefaultGovernanceConfig())
	if err := gm2.SetDataDir(dir); err != nil {
		t.Fatalf("SetDataDir reload: %v", err)
	}
	gm2.mu.RLock()
	_, voted := gm2.votes[1][voter]
	unknown := gm2.voteHistoryUnknown[1]
	gm2.mu.RUnlock()
	if !voted {
		t.Fatal("persisted vote not restored after Load")
	}
	if unknown {
		t.Fatal("proposal with persisted votes marked as unknown history")
	}

	// A legacy state file with tallies but no votes array must be marked
	// unknown so its voters cannot double-vote after the upgrade.
	dir2 := t.TempDir()
	gm3 := NewGovernanceManager(DefaultGovernanceConfig())
	gm3.mu.Lock()
	gm3.proposals[2] = &Proposal{ID: 2, Status: ProposalStatusActive, YesVotes: big.NewInt(1)}
	gm3.mu.Unlock()
	if err := gm3.SetDataDir(dir2); err != nil {
		t.Fatalf("SetDataDir legacy: %v", err)
	}
	gm3.mu.Lock()
	gm3.proposals[2].YesVotes = big.NewInt(1)
	gm3.votes[2] = map[types.Address]*Vote{}
	gm3.mu.Unlock()
	if err := gm3.Save(); err != nil {
		t.Fatalf("Save legacy: %v", err)
	}
	// Strip the votes field to emulate a pre-upgrade file.
	raw, err := os.ReadFile(filepath.Join(dir2, "governance.json"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	delete(doc, "votes")
	raw, _ = json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(filepath.Join(dir2, "governance.json"), raw, 0600); err != nil {
		t.Fatalf("write legacy: %v", err)
	}
	gm4 := NewGovernanceManager(DefaultGovernanceConfig())
	if err := gm4.SetDataDir(dir2); err != nil {
		t.Fatalf("SetDataDir legacy reload: %v", err)
	}
	gm4.mu.RLock()
	legacyUnknown := gm4.voteHistoryUnknown[2]
	gm4.mu.RUnlock()
	if !legacyUnknown {
		t.Fatal("legacy proposal with tallies and no recorded voters not marked unknown")
	}
}
