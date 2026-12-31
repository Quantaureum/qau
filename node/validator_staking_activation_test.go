package node

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/crypto"
)

// TestRegisterStakingValidatorFromRecord_ActivatesValidator verifies the
// rescan path makes the ValidatorManager entry active, matching the QPOS
// consensus set that is populated from the same stake transaction. Before this
// fix the path called SetActive(addr, addr, true), which VAL-H04 rejects for
// first-time activation, leaving the validator inactive in ValidatorManager
// while it was already active in QPOS.
func TestRegisterStakingValidatorFromRecord_ActivatesValidator(t *testing.T) {
	n := newStakingTestNode(t, "stake-activation")
	defer closeNodeDB(n)

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pub := kp.Public
	addr := pub.Address()
	value := new(big.Int).Mul(big.NewInt(32), big.NewInt(1e18))
	rec := stakingScanRecord{
		From:        addr.ToHexAddress(),
		Value:       value.String(),
		PublicKey:   pub.Bytes(),
		BlockHeight: 7,
		TxHash:      "0x01",
	}
	n.registerStakingValidatorFromRecord(rec)

	info, err := n.validatorManager.GetValidator(addr)
	if err != nil {
		t.Fatalf("validator not registered: %v", err)
	}
	if !info.Active || !info.EverActivated {
		t.Fatalf("validator left inactive after stake sync: active=%v everActivated=%v",
			info.Active, info.EverActivated)
	}

	// Replaying the same record (or a re-stake after a full unstake, which
	// leaves the ValidatorManager entry inactive) must reactivate the entry.
	if err := n.validatorManager.SetActive(addr, addr, false); err != nil {
		t.Fatalf("SetActive(false): %v", err)
	}
	n.registerStakingValidatorFromRecord(rec)
	info, err = n.validatorManager.GetValidator(addr)
	if err != nil {
		t.Fatalf("GetValidator after re-stake: %v", err)
	}
	if !info.Active {
		t.Fatal("validator not reactivated by re-stake replay")
	}
}
