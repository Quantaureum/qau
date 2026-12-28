// Quantaureum Node source, version 1.0.0.
package parallel

import (
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression test for fresh-2026-12-16 run-06 batch r6-qau-c
// (qvm.parallel.parallel-qvm.reverted-call-value-transfer-persists-in-mvmemory):
// a reverting contract call must roll back its value transfer too, so a later
// call executed against the same MVMemory cannot observe the phantom balance.
func TestRun06QauC_RevertedCallValueTransferDoesNotPersist(t *testing.T) {
	base := newMinimalMockState()
	writer := types.Address{0xC0}
	recipient := types.Address{0xBB}
	sender := types.Address{0xAA}

	// QVM bytecode: PUSH1 0x42, PUSH1 0x01, SSTORE, PUSH1 0x00, PUSH1 0x00, REVERT
	revertingCode := []byte{0x10, 0x42, 0x10, 0x01, 0x61, 0x10, 0x00, 0x10, 0x00, 0x07}
	base.SetCode(writer, revertingCode)
	base.SetBalance(sender, big.NewInt(1_000_000))

	cfg := DefaultParallelQVMConfig()
	cfg.ChainID = 1
	cfg.NumWorkers = 2
	cfg.MaxRetries = 2
	cfg.EnableSpeculativeExecution = true
	pq := NewParallelQVM(cfg)
	pq.EnableConsensusMode()

	calls := []*ContractCall{
		NewContractCall(0, writer, sender, nil, 100000, 5000),
		NewContractCall(1, recipient, sender, nil, 100000, 100),
	}

	if _, err := pq.Execute(calls, base); err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if got := base.GetBalance(writer); got.Sign() != 0 {
		t.Fatalf("reverted call credited the contract: balance=%s", got)
	}
	if got := base.GetBalance(recipient); got.Cmp(big.NewInt(100)) != 0 {
		t.Fatalf("recipient balance=%s, want 100", got)
	}
	if got := base.GetBalance(sender); got.Cmp(big.NewInt(999_900)) != 0 {
		t.Fatalf("sender balance=%s, want 999900 (reverted transfer must not persist)", got)
	}
}

// Regression test for fresh-2026-12-16 run-06 batch r6-qau-c
// (qvm.parallel.executor.validate-transaction-misses-same-incarnation-value-change):
// validation must reject a read of an intermediate MVMemory value even when
// the final version carries the same (TxIndex, Incarnation).
func TestRun06QauC_ValidateTransactionRejectsSameIncarnationValueChange(t *testing.T) {
	addr := types.Address{0xA1}

	newExec := func(mv *MVMemory, readValue *big.Int) *ParallelExecutor {
		pe := NewParallelExecutor(&Config{NumWorkers: 2, MaxRetries: 3})
		pe.mvMemory = mv
		pe.scheduler = NewScheduler(2)
		pe.results = make([]*Receipt, 2)
		readSet := []ReadDescriptor{{
			Key: balanceKey{addr: addr},
			Version: Version{
				TxIndex:     0,
				Incarnation: 0,
				Value:       readValue,
			},
		}}
		pe.scheduler.FinishExecution(1, readSet, nil)
		return pe
	}

	mv := NewMVMemory()
	mv.WriteBalance(addr, 0, 0, big.NewInt(400))
	pe := newExec(mv, big.NewInt(500))
	pe.validateTransaction(1)
	if st := TxStatus(atomic.LoadInt32(&pe.scheduler.GetState(1).Status)); st != TxStatusAborted {
		t.Fatalf("tx reading intermediate balance validated (status=%v); must abort for same-incarnation value change", st)
	}

	mv = NewMVMemory()
	mv.WriteBalance(addr, 0, 0, big.NewInt(400))
	pe = newExec(mv, big.NewInt(400))
	pe.validateTransaction(1)
	if st := TxStatus(atomic.LoadInt32(&pe.scheduler.GetState(1).Status)); st != TxStatusValidated {
		t.Fatalf("tx reading final balance should validate (status=%v)", st)
	}
}
