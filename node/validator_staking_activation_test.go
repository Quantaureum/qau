package node

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/consensus"
	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/types"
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

// TestSyncStakingFromBlock_ActivatesValidatorInValidatorManager covers the
// live per-block path: once the stake transaction is applied, the validator
// is in QPOS and ValidatorManager must be active too (Active + EverActivated).
func TestSyncStakingFromBlock_ActivatesValidatorInValidatorManager(t *testing.T) {
	kp := gateKeyPair(t)
	from := kp.Public.Address()
	st := state.NewStateDB()
	st.SetBalance(from, new(big.Int).Add(gateStakeUnit, big.NewInt(200000)))

	tx := gateStakeTx(t, kp, 0, gateStakeUnit, "live-activation")
	receipts := gateExecute(t, []*encoding.Transaction{tx}, st, 1)
	if receipts[0].Status != 1 {
		t.Fatalf("precondition: stake tx must succeed, got status=%d", receipts[0].Status)
	}
	bs := gateNewBlockStore(t)
	blk := &encoding.Block{
		Header:       &encoding.BlockHeader{Height: 1, Timestamp: 1700000000, ProposerAddr: types.Address{19: 0x77}},
		Transactions: []*encoding.Transaction{tx},
	}
	gateStoreReceipts(t, bs, blk, receipts)

	n, qpos := gateNewNode(t, bs)
	n.validatorManager = consensus.NewValidatorManager()
	n.syncStakingFromBlock(blk)

	if qpos.GetValidatorSet().GetValidator(from) == nil {
		t.Fatal("validator missing from QPOS set after live stake sync")
	}
	info, err := n.validatorManager.GetValidator(from)
	if err != nil {
		t.Fatalf("validator missing from ValidatorManager after live stake sync: %v", err)
	}
	if !info.Active || !info.EverActivated {
		t.Fatalf("ValidatorManager entry not activated after live stake sync: active=%v everActivated=%v",
			info.Active, info.EverActivated)
	}
}
