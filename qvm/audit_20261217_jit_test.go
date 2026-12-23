// Quantaureum Node source, version 1.0.0.
package qvm

import (
	"bytes"
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qvm/precompiled"
)

func newAuditJITAdapter(t *testing.T, readOnly bool) (*jitEnvAdapter, *mockStateDB, Address, Address) {
	t.Helper()
	callerAddr := Address{0xAA}
	targetAddr := Address{0xBB}
	stateDB := newMockStateDB()
	stateDB.SetBalance(callerAddr, big.NewInt(1000000))
	stateDB.exist[callerAddr] = true
	stateDB.exist[targetAddr] = true

	// target code: SSTORE(0x00, 0x42) then STOP
	targetCode := []byte{
		byte(PUSH1), 0x42,
		byte(PUSH1), 0x00,
		byte(SSTORE),
		byte(STOP),
	}
	stateDB.SetCode(targetAddr, targetCode)
	stateDB.SetCode(callerAddr, []byte{byte(STOP)})

	ctx := &ExecutionContext{
		Origin:      callerAddr,
		GasPrice:    big.NewInt(1),
		Caller:      callerAddr,
		Address:     callerAddr,
		Value:       big.NewInt(0),
		BlockNumber: 42,
		Timestamp:   1000,
		Coinbase:    Address{0x10},
		GasLimit:    1000000,
		ChainID:     1668,
		BlockHashes: make(map[uint64]Hash),
		Code:        stateDB.GetCode(callerAddr),
		Input:       []byte{},
		Gas:         100000,
		Depth:       0,
		ReadOnly:    readOnly,
	}
	env := &Environment{
		ctx:                ctx,
		stateDB:            stateDB,
		stack:              NewStack(),
		memory:             NewMemory(),
		gas:                NewGasMeter(ctx.Gas),
		gasTable:           DefaultGasTable(),
		precompiled:        precompiled.NewRegistry(),
		pc:                 0,
		logs:               make([]*Log, 0),
		blockHashes:        ctx.BlockHashes,
		activeAddresses:    make([]Address, 0, 2),
		transientStorage:   make(map[Address]map[Hash]Hash),
		txCreatedContracts: make(map[Address]bool),
		reentryCounts:      make(map[Address]int),
		jumpDests:          make(map[uint64]bool),
	}
	env.PushActiveAddress(callerAddr)
	return newJITEnvAdapter(env, NewInterpreter()), stateDB, callerAddr, targetAddr
}

// Audit 2026-12-17: the JIT call paths used to execute the target address
// directly and never consulted the precompile registry, so a CALL to a
// precompiled address behaved like a call to an empty account (returned
// success with no output) instead of running the precompile.
func TestAudit_JITCallDispatchesSHA256Precompile(t *testing.T) {
	adapter, _, callerAddr, _ := newAuditJITAdapter(t, false)
	shaAddr := Address{19: 2}
	input := []byte("abc")
	want := sha256.Sum256(input)

	out, gasUsed, err := adapter.Call(addrToJIT(callerAddr), addrToJIT(shaAddr), input, 5000, big.NewInt(0))
	if err != nil {
		t.Fatalf("Call to sha256 precompile failed: %v", err)
	}
	if !bytes.Equal(out, want[:]) {
		t.Fatalf("precompile output = %x, want %x", out, want[:])
	}
	if gasUsed != 72 {
		t.Fatalf("precompile gasUsed = %d, want 72", gasUsed)
	}
}

// Audit 2026-12-17: Call / CallCode / DelegateCall / AuthCall used to build
// their child ExecutionContext without ReadOnly, letting a write sneak into
// a statically-enforced frame. StaticCall already set it.
func TestAudit_JITCallPathsPropagateReadOnly(t *testing.T) {
	key := Hash{}
	for _, name := range []string{"call", "callcode", "delegatecall"} {
		t.Run(name, func(t *testing.T) {
			adapter, stateDB, callerAddr, targetAddr := newAuditJITAdapter(t, true)
			var err error
			switch name {
			case "call":
				_, _, err = adapter.Call(addrToJIT(callerAddr), addrToJIT(targetAddr), nil, 50000, big.NewInt(0))
			case "callcode":
				_, _, err = adapter.CallCode(addrToJIT(callerAddr), addrToJIT(targetAddr), nil, 50000, big.NewInt(0))
			case "delegatecall":
				_, _, err = adapter.DelegateCall(addrToJIT(callerAddr), addrToJIT(targetAddr), nil, 50000)
			}
			if err == nil {
				t.Fatalf("%s under ReadOnly should fail on SSTORE", name)
			}
			if got := stateDB.GetState(callerAddr, key); got != (Hash{}) {
				t.Fatalf("%s under ReadOnly mutated storage[0] = %x", name, got)
			}
		})
	}
}
