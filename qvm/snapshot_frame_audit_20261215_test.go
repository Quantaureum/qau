// Quantaureum Node source, version 1.0.0.
package qvm

// Regression tests for journal-frame leaks found in the 2026-12-15 audit.
// R4-08 bounded the snapshot stack by releasing a frame entry when a frame
// completed, but three paths were missed:
//   - CallWithRollback's contract-call branch returned ErrInsufficientBalance
//     without releaseFrame (leaking one deep-copied journal entry per call);
//   - opCall and opAuthCall returned after a successful precompile execution
//     without releaseFrame, so a contract looping over a precompile could
//     exhaust state.maxSnapshotDepth inside a single transaction.

import (
	"math/big"
	"testing"
)

// leakMockStateDB wraps mockStateDB and tracks the live snapshot depth the
// same way the real StateDB's positional snapshot stack does.
type leakMockStateDB struct {
	*mockStateDB
	depth int
}

func (m *leakMockStateDB) Snapshot() int {
	m.depth++
	return m.mockStateDB.Snapshot()
}

func (m *leakMockStateDB) ReleaseSnapshot(id int) {
	if id < m.depth {
		m.depth = id
	}
}

func (m *leakMockStateDB) RevertToSnapshot(id int) {
	if id < m.depth {
		m.depth = id
	}
	m.mockStateDB.RevertToSnapshot(id)
}

func leakAuditPrecompileEnv(t *testing.T) (*Interpreter, *Environment, *leakMockStateDB) {
	t.Helper()
	interp := NewInterpreter()
	sdb := &leakMockStateDB{mockStateDB: newMockStateDB()}
	caller := Address{0x01}
	sdb.SetBalance(caller, big.NewInt(1_000_000))
	env := &Environment{
		ctx: &ExecutionContext{
			Origin: caller, GasPrice: big.NewInt(1), Caller: caller, Address: caller,
			Value: big.NewInt(0), BlockNumber: 1, Timestamp: 100, Coinbase: Address{0x10},
			GasLimit: 10_000_000, ChainID: 1668, Code: []byte{byte(STOP)}, Input: []byte{}, Gas: 10_000_000,
		},
		stateDB: sdb, stack: NewStack(), memory: NewMemory(), gas: NewGasMeter(10_000_000),
		gasTable: DefaultGasTable(), jumpDests: map[uint64]bool{0: true}, precompiled: interp.precompiled,
	}
	addrWord := Word{}
	addrWord[31] = 0x02 // sha256 precompile
	// QVM call order (top to bottom): outSize, outOffset, inSize, inOffset,
	// value, addr, gas.
	if err := env.stack.PushBigInt(big.NewInt(500_000)); err != nil {
		t.Fatal(err)
	}
	if err := env.stack.Push(addrWord); err != nil {
		t.Fatal(err)
	}
	if err := env.stack.PushBigInt(big.NewInt(0)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := env.stack.PushUint64(0); err != nil {
			t.Fatal(err)
		}
	}
	return interp, env, sdb
}

func TestAudit_OpCallPrecompileReleasesJournal(t *testing.T) {
	interp, env, sdb := leakAuditPrecompileEnv(t)
	if err := interp.opCall(env); err != nil {
		t.Fatalf("opCall: %v", err)
	}
	top, err := env.stack.Peek()
	if err != nil || top.ToBigInt().Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("expected CALL success flag 1 on stack, top=%v err=%v", top.ToBigInt(), err)
	}
	if sdb.depth != 0 {
		t.Fatalf("opCall precompile success leaked journal entry: depth=%d", sdb.depth)
	}
}

func TestAudit_OpAuthCallPrecompileReleasesJournal(t *testing.T) {
	interp, env, sdb := leakAuditPrecompileEnv(t)
	if err := interp.opAuthCall(env); err != nil {
		t.Fatalf("opAuthCall: %v", err)
	}
	if sdb.depth != 0 {
		t.Fatalf("opAuthCall precompile success leaked journal entry: depth=%d", sdb.depth)
	}
}

func TestAudit_CallWithRollbackInsufficientBalanceReleasesJournal(t *testing.T) {
	sdb := &leakMockStateDB{mockStateDB: newMockStateDB()}
	caller := Address{19: 0xa1}
	callee := Address{19: 0xc3}
	sdb.SetCode(callee, []byte{byte(PUSH1), 0x2a, byte(PUSH1), 0x00, byte(SSTORE)})
	sdb.SetBalance(caller, big.NewInt(1))
	exec := NewExecutor()
	ctx := &BlockContext{
		BlockNumber: 1, Timestamp: 1_700_000_000, GasLimit: 30_000_000,
		GasPrice: big.NewInt(1), ChainID: 1668, BlockHashes: make(map[uint64]Hash),
	}
	res := exec.CallWithRollback(sdb, caller, callee, nil, 200_000, big.NewInt(1000), ctx, true, 0)
	if res.Err != ErrInsufficientBalance {
		t.Fatalf("err = %v, want ErrInsufficientBalance", res.Err)
	}
	if sdb.depth != 0 {
		t.Fatalf("insufficient-balance contract call leaked journal entry: depth=%d", sdb.depth)
	}
}
