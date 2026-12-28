// Quantaureum Node source, version 1.0.0.
package parallel

import (
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression test for fresh-2026-12-16 run-07 batch r7-qau-c
// (qvm.parallel.parallel-qvm.readset-overwrite-self-read-hides-prior-writer):
// a transaction that reads base state, writes, then reads its own write must
// keep the earlier read dependency so validateResults rejects it when a
// lower-index transaction also wrote the key.
func TestRun07QauC_SelfReadDoesNotHidePriorReadDependency(t *testing.T) {
	base := newMinimalMockState()
	addr := types.Address{0x91}
	key := types.Hash{0x07}
	resKey := storageResourceKey(key)
	baseVal := types.Hash{0x11}
	lowerWrite := types.Hash{0x33}
	selfVal := types.Hash{0x22}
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

	if got := w1.GetState(addr, key); got != baseVal {
		t.Fatalf("tx1 base read = %x, want %x", got, baseVal)
	}
	w0.SetState(addr, key, lowerWrite)
	w1.SetState(addr, key, selfVal)
	if got := w1.GetState(addr, key); got != selfVal {
		t.Fatalf("tx1 self-read = %x, want %x", got, selfVal)
	}

	if dep := r1.ReadSet[addr][resKey]; dep.TxIndex != -1 {
		t.Fatalf("self-read overwrote earlier base-state dependency: TxIndex = %d, want -1", dep.TxIndex)
	}

	cfg := DefaultParallelQVMConfig()
	cfg.ChainID = 1
	pq := NewParallelQVM(cfg)
	pq.EnableConsensusMode()
	pq.incarnations = make([]int32, 2)
	pq.results = []*ContractExecutionResult{r0, r1}
	if pq.validateResults() {
		t.Fatal("stale read-then-write result validated despite lower-index conflicting writer")
	}
}
