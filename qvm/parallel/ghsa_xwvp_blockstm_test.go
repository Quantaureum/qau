package parallel

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpIsolatedStateSlotZeroDoesNotAliasBalance(t *testing.T) {
	addr := types.Address{0xC9, 0x01}
	base := newMinimalMockState()
	base.SetBalance(addr, big.NewInt(1000))
	mvm := NewMVMemory()
	w := &isolatedStateWrapper{
		baseState:   base,
		changes:     NewStateChanges(),
		call:        NewContractCall(0, types.Address{0xC9, 0x02}, addr, nil, 100000, 0),
		mvMemory:    mvm,
		txIndex:     0,
		incarnation: 0,
		readSet:     make(map[types.Address]map[stateResourceKey]Version),
		writeSet:    make(map[types.Address]map[stateResourceKey]any),
	}

	w.SetBalance(addr, big.NewInt(900))
	w.SetState(addr, types.Hash{}, types.Hash{0xAB}) // storage slot 0
	_ = w.GetBalance(addr)
	gotSlot0 := w.GetState(addr, types.Hash{})
	if gotSlot0 != (types.Hash{0xAB}) {
		t.Fatalf("GetState(slot 0) = %x, want ab", gotSlot0)
	}
	w.rwMu.Lock()
	readCount := len(w.readSet[addr])
	writeCount := len(w.writeSet[addr])
	w.rwMu.Unlock()
	if readCount != 2 || writeCount != 2 {
		t.Fatalf("balance and storage slot 0 aliased: reads=%d writes=%d, want 2/2", readCount, writeCount)
	}

	snap := w.Snapshot()
	w.SetState(addr, types.Hash{1}, types.Hash{0xCD})
	w.RevertToSnapshot(snap)

	if bal, _, ok := mvm.ReadBalance(addr, 1); !ok || bal.Cmp(big.NewInt(900)) != 0 {
		t.Fatalf("pre-snapshot balance lost: bal=%v ok=%v", bal, ok)
	}
	if sv, _, ok := mvm.ReadStorage(addr, types.Hash{}, 1); !ok || sv != (types.Hash{0xAB}) {
		t.Fatalf("pre-snapshot storage slot 0 lost after revert: value=%x ok=%v", sv, ok)
	}
	if _, _, ok := mvm.ReadStorage(addr, types.Hash{1}, 1); ok {
		t.Fatal("post-snapshot storage write survived revert")
	}
}

func TestGHSAXwvpValidateTransactionRejectsPhantomRead(t *testing.T) {
	addr := types.Address{0xC9, 0x03}

	// A speculative read whose version was aborted/deleted is a phantom read.
	pe := &ParallelExecutor{mvMemory: NewMVMemory(), scheduler: NewScheduler(1)}
	pe.scheduler.states[0].Status = int32(TxStatusExecuted)
	pe.scheduler.states[0].ReadSet = []ReadDescriptor{{
		Key:     balanceKey{addr},
		Version: Version{TxIndex: 1, Incarnation: 0},
	}}
	pe.validateTransaction(0)
	if got := pe.scheduler.GetIncarnation(0); got == 0 {
		t.Fatal("phantom read validated without retry (incarnation stayed 0)")
	}

	// A base-state read with no current writer is still valid.
	pe2 := &ParallelExecutor{mvMemory: NewMVMemory(), scheduler: NewScheduler(1)}
	pe2.scheduler.states[0].Status = int32(TxStatusExecuted)
	pe2.scheduler.states[0].ReadSet = []ReadDescriptor{{
		Key:     balanceKey{addr},
		Version: Version{TxIndex: -1, Incarnation: 0},
	}}
	pe2.validateTransaction(0)
	if got := pe2.scheduler.GetIncarnation(0); got != 0 {
		t.Fatalf("base-state read triggered retry, incarnation=%d", got)
	}
}
