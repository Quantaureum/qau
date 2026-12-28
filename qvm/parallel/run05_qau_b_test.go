// Quantaureum Node source, version 1.0.0.
package parallel

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/encoding"
	"github.com/quantaureum/qau/types"
)

// Regression test for fresh-2026-12-16 run-05 batch r5-qau-b
// (qvm-parallel.isolated-state.revert-detaches-read-write-sets-from-result):
// RevertToSnapshot must restore the read/write sets in place so post-revert
// reads and writes remain visible to validateResults via the result maps.
func TestRun05QauB_RevertKeepsResultSetsAttached(t *testing.T) {
	base := newMinimalMockState()
	addr := types.Address{0x71}
	caller := types.Address{0x72}
	kept := storageResourceKey(types.Hash{0x01})
	reverted := storageResourceKey(types.Hash{0x02})
	mv := NewMVMemory()

	result := &ContractExecutionResult{
		Index:        0,
		StateChanges: NewStateChanges(),
		ReadSet:      make(map[types.Address]map[stateResourceKey]Version),
		WriteSet:     make(map[types.Address]map[stateResourceKey]any),
	}
	w := &isolatedStateWrapper{
		baseState:   base,
		changes:     result.StateChanges,
		call:        NewContractCall(0, addr, caller, nil, 100000, 0),
		mvMemory:    mv,
		txIndex:     0,
		incarnation: 0,
		readSet:     result.ReadSet,
		writeSet:    result.WriteSet,
	}

	w.SetState(addr, kept.slot, types.Hash{0xA1})
	snap := w.Snapshot()
	w.SetState(addr, reverted.slot, types.Hash{0xB2})
	w.RevertToSnapshot(snap)

	if _, ok := result.WriteSet[addr][reverted]; ok {
		t.Fatalf("reverted write still present in result.WriteSet")
	}

	w.SetState(addr, reverted.slot, types.Hash{0xC3})
	if got, ok := result.WriteSet[addr][reverted]; !ok || got != (types.Hash{0xC3}) {
		t.Fatalf("post-revert write escaped result.WriteSet: value=%v present=%v", got, ok)
	}
	_ = w.GetState(addr, kept.slot)
	if _, ok := result.ReadSet[addr][kept]; !ok {
		t.Fatalf("post-revert read escaped result.ReadSet")
	}
}

// panicOnNonceState panics on GetNonce for one address so the executor panics
// after the upfront gas debit has already written to MVMemory.
type panicOnNonceState struct {
	*minimalMockState
	panicAddr types.Address
}

func (p *panicOnNonceState) GetNonce(addr types.Address) uint64 {
	if addr == p.panicAddr {
		panic("injected GetNonce panic")
	}
	return p.minimalMockState.GetNonce(addr)
}

// Regression test for fresh-2026-12-16 run-05 batch r5-qau-b
// (qvm-parallel.executor.panic-recovery-leaves-partial-mvmemory-writes):
// per-tx panic recovery must purge partial MVMemory writes made by the
// panicking incarnation before finishing the transaction.
func TestRun05QauB_PanicRecoveryPurgesPartialMVMemoryWrites(t *testing.T) {
	base := newMinimalMockState()
	panicking := types.Address{0xD1}
	healthy := types.Address{0xD2}
	recipient := types.Address{0xCC}
	base.SetBalance(panicking, big.NewInt(1_000_000))
	base.SetBalance(healthy, big.NewInt(1_000_000))
	state := &panicOnNonceState{minimalMockState: base, panicAddr: panicking}

	to := recipient
	tx0 := &encoding.Transaction{
		Type:     encoding.TxTypeTransfer,
		From:     panicking,
		To:       &to,
		Value:    big.NewInt(1),
		GasLimit: 100_000,
		GasPrice: big.NewInt(1),
	}
	tx1 := &encoding.Transaction{
		Type:     encoding.TxTypeTransfer,
		From:     healthy,
		To:       &to,
		Value:    big.NewInt(1),
		GasLimit: 100_000,
		GasPrice: big.NewInt(1),
	}

	pe := NewParallelExecutor(&Config{NumWorkers: 2, MaxRetries: 1, EnablePrefetch: false})
	if _, err := pe.ExecuteBlock([]*encoding.Transaction{tx0, tx1}, state, &BlockContext{}); err != nil {
		t.Fatalf("ExecuteBlock failed: %v", err)
	}

	if balance, _, found := pe.mvMemory.ReadBalance(panicking, 99); found {
		t.Fatalf("panic recovery left partial MVMemory balance write visible: %v", balance)
	}
	if nonce, _, found := pe.mvMemory.ReadNonce(panicking, 99); found {
		t.Fatalf("panic recovery left partial MVMemory nonce write visible: %d", nonce)
	}
}
