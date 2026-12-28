// Quantaureum Node source, version 1.0.0.
package rollup

import (
	"math"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qaudb/state"
	"github.com/quantaureum/qau/qvm"
	"github.com/quantaureum/qau/qvm/qvmasync"
	"github.com/quantaureum/qau/types"
)

// Regression test for fresh-2026-12-16 run-08 r8-qau-b
// (qau/rollup/l1bridge-root-slot-aliasing): finalized state-root and
// withdrawal-root storage namespaces must never collide, including after
// batch index 4096.
func TestRun08L1BridgeRootSlotsDoNotAlias(t *testing.T) {
	for _, i := range []uint64{0, 1, 0xfff, 0x1000, 0x1001, 0x2000, 1 << 32, math.MaxUint64} {
		s := L1BridgeFinalizedRootSlot(i)
		w := L1BridgeWithdrawalRootSlot(i)
		if s.Cmp(w) == 0 {
			t.Fatalf("batch %d: finalized and withdrawal root slots collide at %s", i, s.String())
		}
	}
	for i := uint64(0); i < 20000; i++ {
		if L1BridgeFinalizedRootSlot(i+0x1000).Cmp(L1BridgeWithdrawalRootSlot(i)) == 0 {
			t.Fatalf("finalized slot for batch %d aliases withdrawal slot for batch %d",
				i+0x1000, i)
		}
		if L1BridgeWithdrawalRootSlot(i+0x1000).Cmp(L1BridgeFinalizedRootSlot(i+0x2000)) == 0 {
			t.Fatalf("withdrawal slot for batch %d aliases finalized slot for batch %d",
				i+0x1000, i+0x2000)
		}
	}
}

// TestRun08L1BridgeRootSlotAliasingInContract deploys the assembled QASM
// bytecode and verifies that recording a state root for batch 4096 does not
// overwrite the withdrawal root for batch 0 (and vice versa).
func TestRun08L1BridgeRootSlotAliasingInContract(t *testing.T) {
	code, err := L1BridgeBytecode()
	if err != nil {
		t.Fatalf("L1BridgeBytecode: %v", err)
	}
	sdb := state.NewStateDB()
	adapter := &qvmasync.StateDBAdapter{StateDB: sdb}

	var owner types.Address
	owner[19] = 0x01
	sdb.SetNonce(owner, 1)
	sdb.SetBalance(owner, big.NewInt(2_000_000))

	exec := qvm.NewExecutor()
	ctx := &qvm.BlockContext{
		BlockNumber: 1, Timestamp: 1_700_000_000, GasLimit: 30_000_000,
		GasPrice: big.NewInt(1), ChainID: 1668, BlockHashes: make(map[uint64]qvm.Hash),
	}
	var qOwner qvm.Address
	copy(qOwner[:], owner[:])
	createRes, deployed := exec.Create(adapter, qOwner, code, 5_000_000, big.NewInt(0), ctx, 0)
	if createRes.Err != nil {
		t.Fatalf("deploy L1Bridge: %v", createRes.Err)
	}
	call := func(data []byte) *qvm.ExecutionResult {
		return exec.CallWithRollback(adapter, qOwner, deployed, data, 5_000_000, big.NewInt(0), ctx, true, 0)
	}

	stateRoot := types.Hash{0xa1}
	withdrawalRoot := types.Hash{0xb2}

	// Batch 4096 state root (formerly collided with batch 0 withdrawal root).
	if res := call(EncodeRecordFinalizedBatch(4096, stateRoot)); res.Err != nil {
		t.Fatalf("recordFinalizedBatch(4096): %v", res.Err)
	}
	if res := call(EncodeRecordWithdrawalRoot(0, withdrawalRoot)); res.Err != nil {
		t.Fatalf("recordWithdrawalRoot(0): %v", res.Err)
	}

	var stateSlot, rootSlot types.Hash
	L1BridgeFinalizedRootSlot(4096).FillBytes(stateSlot[:])
	L1BridgeWithdrawalRootSlot(0).FillBytes(rootSlot[:])
	if got := sdb.GetState(types.Address(deployed), stateSlot); got != stateRoot {
		t.Fatalf("state root for batch 4096 overwritten: got %x, want %x", got, stateRoot)
	}
	if got := sdb.GetState(types.Address(deployed), rootSlot); got != withdrawalRoot {
		t.Fatalf("withdrawal root for batch 0 = %x, want %x", got, withdrawalRoot)
	}
}
