// Quantaureum Node source, version 1.0.0.
package consensus

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

func newR7QTDSealerQPOS(t *testing.T) *QPOS {
	t.Helper()
	validators := make([]*Validator, 4)
	for i := 0; i < 4; i++ {
		var addr types.Address
		addr[0] = byte(i + 1)
		validators[i] = &Validator{
			Address:        addr,
			Stake:          big.NewInt(int64((i + 1) * 1000)),
			Active:         true,
			PublicKeyBytes: make([]byte, 1952),
		}
	}
	vs, err := NewValidatorSet(validators)
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}
	qpos, err := NewQPOS(vs)
	if err != nil {
		t.Fatalf("NewQPOS: %v", err)
	}
	qpos.InitChambers()
	return qpos
}

// Audit run-07 regression: inactive and slashed validators must not count
// toward the QTD seal quorum basis (numerator or denominator).
func TestAudit_R7_QTDSealerStakesExcludeInactiveAndSlashed(t *testing.T) {
	qpos := newR7QTDSealerQPOS(t)
	qpos.validators.DeactivateValidator(2)
	qpos.mu.Lock()
	qpos.slashedValidators[3] = &SlashedEntry{Epoch: 0}
	qpos.mu.Unlock()
	qfs := qpos.GetQTDFinality()

	stakes, total, required := qfs.snapshotSealerStakes()
	if len(stakes) != 2 {
		t.Fatalf("expected only validators 0 and 1 in stake basis, got %v", stakes)
	}
	if _, ok := stakes[2]; ok {
		t.Fatal("inactive validator 2 must not be in stake basis")
	}
	if _, ok := stakes[3]; ok {
		t.Fatal("slashed validator 3 must not be in stake basis")
	}
	// Stakes 1000 + 2000 = 3000; required = ceil(2/3 * 3000) = 2000.
	if total.Cmp(big.NewInt(3000)) != 0 {
		t.Fatalf("totalStake = %s, want 3000", total)
	}
	if required.Cmp(big.NewInt(2000)) != 0 {
		t.Fatalf("requiredWeight = %s, want 2000", required)
	}
}

// Audit run-07 regression: an inactive validator must not pass CanSeal.
func TestAudit_R7_CanSealRejectsInactiveValidator(t *testing.T) {
	declareDevnetForTest(t)
	qpos := newR7QTDSealerQPOS(t)
	coordinator := qpos.GetChambersCoordinator()
	if coordinator == nil {
		t.Fatal("coordinator is nil")
	}
	if err := coordinator.AssignExecutive([]int{0, 1, 2, 3}, 1); err != nil {
		t.Fatalf("AssignExecutive: %v", err)
	}
	executive := coordinator.GetExecutiveChamber()
	if executive == nil {
		t.Fatal("executive chamber is nil")
	}
	_ = executive.SetDKGComplete(make([]byte, minGroupPublicKeyLen))

	qpos.validators.DeactivateValidator(1)
	if !qpos.CanSeal(0, 1) {
		t.Fatal("active validator 0 must be allowed to seal")
	}
	if qpos.CanSeal(1, 1) {
		t.Fatal("inactive validator 1 must not be allowed to seal")
	}
}
