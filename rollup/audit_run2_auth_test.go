// Quantaureum Node source, version 1.0.0.
package rollup

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

type auditRun2Verifier struct{ accept bool }

func (v auditRun2Verifier) VerifyTxSignature(types.Address, []byte, []byte, []byte) bool {
	return v.accept
}

func TestAuditRun2BatchSimulationEnforcesTxAuthorization(t *testing.T) {
	cfg := DefaultRollupConfig()
	from := types.Address{0x41}
	tx := &RollupTransaction{
		From: from, To: nil, Nonce: 0, GasLimit: 21000, GasPrice: 1,
		Value: big.NewInt(1), ChainID: cfg.ChainID,
		PublicKey: []byte{1}, Signature: []byte{2},
	}
	newSM := func(v TxSignatureVerifier, require bool) *StateManager {
		sm := NewStateManager(cfg)
		sm.getOrCreateAccount(from)
		sm.accountStates[from].Balance = big.NewInt(1_000_000)
		sm.SetTxSignatureVerifier(v)
		sm.SetRequireTxSig(require)
		return sm
	}
	rejectSM := newSM(auditRun2Verifier{accept: false}, false)
	if _, _, err := rejectSM.ProcessBatch(0, rejectSM.computeStateRoot(), []*RollupTransaction{tx}); err == nil {
		t.Fatal("batch execution accepted a transaction rejected by the verifier")
	}
	acceptSM := newSM(auditRun2Verifier{accept: true}, false)
	if _, _, err := acceptSM.ProcessBatch(0, acceptSM.computeStateRoot(), []*RollupTransaction{tx}); err != nil {
		t.Fatalf("valid authorized transaction rejected: %v", err)
	}
	requireSM := newSM(nil, true)
	if _, _, err := requireSM.ProcessBatch(0, requireSM.computeStateRoot(), []*RollupTransaction{tx}); err == nil {
		t.Fatal("requireTxSig without verifier accepted a batch")
	}
}
