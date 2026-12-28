// Quantaureum Node source, version 1.0.0.
package parallel

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression test for fresh-2026-12-16 run-08 r8-qau-b
// (qvm.parallel.isolated-state.read-set-map-drops-earlier-cross-tx-read):
// a transaction that reads the same key twice while a lower-index transaction
// updates it in flight must keep the earlier cross-transaction dependency, so
// validation rejects the stale read instead of committing non-serial state.
func TestRun08ReadSetKeepsEarlierCrossTxRead(t *testing.T) {
	base := newMinimalMockState()
	addr := types.Address{0x92}
	key := types.Hash{0x09}
	baseVal := types.Hash{0x10}
	v1 := types.Hash{0x21}
	v2 := types.Hash{0x32}
	base.SetState(addr, key, baseVal)

	newResult := func(index int) *ContractExecutionResult {
		return &ContractExecutionResult{
			Index:        index,
			Success:      true,
			StateChanges: NewStateChanges(),
			ReadSet:      make(map[types.Address]map[stateResourceKey]Version),
			WriteSet:     make(map[types.Address]map[stateResourceKey]any),
		}
	}
	newWrapper := func(index int, result *ContractExecutionResult, mv *MVMemory) *isolatedStateWrapper {
		return &isolatedStateWrapper{
			baseState:   base,
			changes:     result.StateChanges,
			call:        NewContractCall(index, addr, addr, nil, 100000, 0),
			mvMemory:    mv,
			txIndex:     index,
			incarnation: 0,
			readSet:     result.ReadSet,
			writeSet:    result.WriteSet,
		}
	}

	mv := NewMVMemory()
	r0 := newResult(0)
	r1 := newResult(1)
	w0 := newWrapper(0, r0, mv)
	w1 := newWrapper(1, r1, mv)

	// tx0 writes an intermediate value; tx1 reads it.
	w0.SetState(addr, key, v1)
	if got := w1.GetState(addr, key); got != v1 {
		t.Fatalf("tx1 first read = %x, want %x", got, v1)
	}
	// tx0 replaces its in-flight value; tx1 reads again and observes v2.
	w0.SetState(addr, key, v2)
	if got := w1.GetState(addr, key); got != v2 {
		t.Fatalf("tx1 second read = %x, want %x", got, v2)
	}

	// The earlier v1 dependency must not be overwritten by the second read.
	dep := r1.ReadSet[addr][storageResourceKey(key)]
	if dep.TxIndex != 0 {
		t.Fatalf("readSet tx index = %d, want 0 (lower in-flight writer)", dep.TxIndex)
	}
	if dep.Value != v1 {
		t.Fatalf("readSet value = %v, want the first-read value %x", dep.Value, v1)
	}

	cfg := DefaultParallelQVMConfig()
	cfg.ChainID = 1
	pq := NewParallelQVM(cfg)
	pq.EnableConsensusMode()
	pq.incarnations = make([]int32, 2)
	pq.results = []*ContractExecutionResult{r0, r1}
	if pq.validateResults() {
		t.Fatal("non-serial read validated against only the last in-flight value")
	}
}
