// Quantaureum Node source, version 1.0.0.
package parallel

import (
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/quantaureum/qau/qvm"
	"github.com/quantaureum/qau/types"
)

// Regression tests for fresh-2026-12-16 run-03 batch b4-qau-qvm-tss:
//
//   - qau.qvm.parallel.blockstm-no-dependency-revalidation: validation must
//     run in transaction-index order so a lower-index writer is final before
//     a higher-index read set is checked.
//   - qau.qvm.parallel.selfdestruct-clear-outside-write-set: selfdestruct
//     must clear balance/nonce/code through the tracked wrapper so those
//     writes are visible to validateResults.

// TestRun03B4_BlockSTMValidationInOrder pins the in-order validation cursor:
// transaction 1 must not validate while transaction 0 (a potential
// lower-index writer) is still pending. Pre-fix, a one-shot validation of tx 1
// succeeded against base state and was never revisited after tx 0 landed.
func TestRun03B4_BlockSTMValidationInOrder(t *testing.T) {
	sched := NewScheduler(2)
	sched.Start()

	// Execute tx 0 normally so the scheduler leaves Pending.
	if idx := sched.NextExecution(); idx != 0 {
		t.Fatalf("NextExecution returned %d, want 0", idx)
	}
	// Simulate tx 1 finishing first (out-of-order completion).
	sched.FinishExecution(1, nil, nil)

	if idx := sched.NextValidation(); idx != -1 {
		t.Fatalf("tx 1 validated while lower-index tx 0 was still executing; got idx=%d", idx)
	}
	if st := TxStatus(atomic.LoadInt32(&sched.GetState(1).Status)); st != TxStatusExecuted {
		t.Fatalf("tx 1 status = %v, want TxStatusExecuted while waiting for tx 0", st)
	}

	// tx 0 finishes and validates first, then tx 1 becomes eligible.
	sched.FinishExecution(0, nil, nil)
	if idx := sched.NextValidation(); idx != 0 {
		t.Fatalf("NextValidation returned %d, want 0 (in-order cursor)", idx)
	}
	sched.FinishValidation(0, true)
	if idx := sched.NextValidation(); idx != 1 {
		t.Fatalf("NextValidation returned %d, want 1 after tx 0 was validated", idx)
	}
}

// TestRun03B4_SelfDestructClearsThroughTrackedWrapper pins that a
// selfdestruct executed through the ParallelQVM state adapter records the
// balance/nonce/code clears in the call's write set, and that validateResults
// therefore rejects a concurrent read of the destroyed account's code.
func TestRun03B4_SelfDestructClearsThroughTrackedWrapper(t *testing.T) {
	base := newMinimalMockState()
	contract := types.Address{0xC0}
	base.SetCode(contract, []byte{0x60, 0x00})
	base.SetNonce(contract, 7)
	base.SetBalance(contract, big.NewInt(100))

	// tx 0 self-destructs the contract through the adapter under test.
	changes0 := NewStateChanges()
	rs0 := make(map[types.Address]map[stateResourceKey]Version)
	ws0 := make(map[types.Address]map[stateResourceKey]any)
	w0 := &isolatedStateWrapper{
		baseState: base,
		changes:   changes0,
		mvMemory:  NewMVMemory(),
		txIndex:   0,
		readSet:   rs0,
		writeSet:  ws0,
	}
	var cAddr qvm.Address
	copy(cAddr[:], contract[:])
	(&qvmStateAdapter{wrapper: w0}).SelfDestruct(cAddr)

	codeKey := stateResourceKey{kind: resourceCode}
	if _, wrote := ws0[contract][codeKey]; !wrote {
		t.Fatalf("selfdestruct did not record a tracked code write; writeSet=%+v", ws0)
	}

	// tx 1 read the contract's code from base state before destruction landed.
	rs1 := map[types.Address]map[stateResourceKey]Version{
		contract: {codeKey: {TxIndex: -1, Incarnation: 0, Value: []byte{0x60, 0x00}}},
	}
	ws1 := map[types.Address]map[stateResourceKey]any{}

	cfg := DefaultParallelQVMConfig()
	cfg.ChainID = 1
	pq := NewParallelQVM(cfg)
	pq.baseState = base
	pq.incarnations = []int32{0, 0}
	pq.results = []*ContractExecutionResult{
		{Index: 0, Success: true, Incarnation: 0, StateChanges: changes0, ReadSet: rs0, WriteSet: ws0},
		{Index: 1, Success: true, Incarnation: 0, StateChanges: NewStateChanges(), ReadSet: rs1, WriteSet: ws1},
	}
	if pq.validateResults() {
		t.Fatal("stale code read survived a lower-index selfdestruct (write set must cover code clear)")
	}
}
