// Quantaureum Node source, version 1.0.0.
package qvm

import (
	"math/big"
	"testing"
)

// Regression test for QNT-13 (GHSA-2vh8-v6vx-5vj9): Executor.CallWithRollback
// previously dispatched precompile calls with the value passed only as a
// CALLVALUE observation — no balance check and no balance transfer — while
// the plain-transfer and contract-call branches both check the caller balance
// and move the value. A caller could therefore invoke a precompile with an
// arbitrary unbacked value through the AA EntryPoint or the parallel
// executor. The fix gives the precompile branch the same check-and-transfer
// semantics as the other two branches (and the interpreter's opCall),
// executed inside the frame snapshot so a failed precompile call reverts the
// transfer.
func TestQNT13_PrecompileCallValueIsBacked(t *testing.T) {
	exec := NewExecutor()
	stateDB := newMockStateDB()

	caller := Address{0xAA}
	// sha256 precompile: registered at types.Address{..., 0x02} (EVM-style
	// precompile address space), i.e. the last byte of the 20-byte address.
	precompile := Address{19: 0x02}
	eoa := Address{0xBB}

	blockCtx := &BlockContext{
		BlockNumber: 1, Timestamp: 100, Coinbase: Address{0x10}, GasLimit: 1000000,
		GasPrice: big.NewInt(1), ChainID: 1, BlockHashes: make(map[uint64]Hash),
	}

	// Control: a plain transfer with an unbacked value is rejected.
	stateDB.SetBalance(caller, big.NewInt(100))
	res := exec.CallWithRollback(stateDB, caller, eoa, nil, 100000, big.NewInt(1000000), blockCtx, true, 0)
	if res.Err != ErrInsufficientBalance {
		t.Fatalf("plain transfer with value > balance: want ErrInsufficientBalance, got %v", res.Err)
	}

	// Attack (QNT-13): a precompile call carrying the same unbacked value
	// must be rejected exactly like the transfer branch.
	stateDB.SetBalance(caller, big.NewInt(100))
	res = exec.CallWithRollback(stateDB, caller, precompile, []byte("qnt13 input"), 100000, big.NewInt(1000000), blockCtx, true, 0)
	if res.Err == nil {
		t.Fatalf("precompile call with unbacked value must fail (QNT-13): call succeeded, caller balance %s", stateDB.GetBalance(caller))
	}
	if got := stateDB.GetBalance(caller); got.Cmp(big.NewInt(100)) != 0 {
		t.Fatalf("caller balance changed on rejected precompile call: got %s, want 100", got)
	}

	// Positive control: a precompile call with a backed value succeeds and
	// the value actually moves caller -> callee.
	stateDB.SetBalance(caller, big.NewInt(2000))
	res = exec.CallWithRollback(stateDB, caller, precompile, []byte("qnt13 input"), 100000, big.NewInt(1000), blockCtx, true, 0)
	if res.Err != nil {
		t.Fatalf("precompile call with backed value should succeed: %v", res.Err)
	}
	if len(res.ReturnData) != 32 {
		t.Fatalf("sha256 precompile should return a 32-byte digest, got %d bytes", len(res.ReturnData))
	}
	if got := stateDB.GetBalance(caller); got.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("caller balance after backed precompile call: got %s, want 1000", got)
	}
	if got := stateDB.GetBalance(precompile); got.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("precompile balance after backed call: got %s, want 1000", got)
	}

	// Revert control: a precompile call that fails (insufficient gas for the
	// required gas) must roll the value transfer back with the rest of the
	// frame state.
	stateDB.SetBalance(caller, big.NewInt(2000))
	res = exec.CallWithRollback(stateDB, caller, precompile, []byte("qnt13 input"), 0, big.NewInt(1000), blockCtx, true, 0)
	if res.Err == nil {
		t.Fatalf("precompile call with zero gas should fail")
	}
	if got := stateDB.GetBalance(caller); got.Cmp(big.NewInt(2000)) != 0 {
		t.Fatalf("caller balance not restored after failed precompile call: got %s, want 2000", got)
	}
	if got := stateDB.GetBalance(precompile); got.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("callee balance not rolled back after failed precompile call: got %s, want 1000 (pre-transfer)", got)
	}
}
