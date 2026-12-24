// Quantaureum Node source, version 1.0.0.
package parallel

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

// Regression test for fresh-2026-12-16 run-04 batch r4-qau-a
// (qvm.parallel.parallel-qvm.reverted-writes-leak-into-sequential-fallback):
// a reverted call must not leave its writes in MVMemory, so the sequential
// fallback cannot observe them as prior versions.
func TestRun04QauA_RevertedWritesDoNotLeakIntoSequentialFallback(t *testing.T) {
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
		NewContractCall(0, writer, sender, nil, 100000, 0),
		NewContractCall(1, recipient, sender, nil, 100000, 0),
	}

	if _, err := pq.Execute(calls, base); err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	slot1 := types.Hash{31: 0x01}
	if val, _, ok := pq.mvMemory.ReadStorage(writer, slot1, 1); ok {
		t.Fatalf("reverted call's write leaked into MVMemory: value=%x", val)
	}
	if got := base.GetState(writer, slot1); got != (types.Hash{}) {
		t.Fatalf("reverted call's write was applied to base state: %x", got)
	}
}
