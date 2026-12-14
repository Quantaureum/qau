// Quantaureum Node source, version 1.0.0.
package qvm

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qvm/precompiled"
	"github.com/quantaureum/qau/types"
)

type auditV2Precompile struct {
	addr types.Address
	got  *precompiled.PrecompileContext
}

func (c *auditV2Precompile) Address() types.Address { return c.addr }
func (c *auditV2Precompile) RequiredGas([]byte) uint64 {
	return 100
}
func (c *auditV2Precompile) Run([]byte) ([]byte, error) { return nil, nil }
func (c *auditV2Precompile) RunWithContextV2(ctx precompiled.PrecompileContext, _ precompiled.MultisigStateDB, input []byte) ([]byte, error) {
	cp := ctx
	c.got = &cp
	return input, nil
}

// Regression test for the 2026-12-15 audit finding: nested CALL precompiles
// received the enclosing environment's Caller/Origin/Value (e.g. the victim
// EOA that called the attacker contract) instead of the calling contract and
// the call value; call kind was also misreported.
func TestAudit_PrecompileContextUsesCalleeSideCallerAndValue(t *testing.T) {
	pc := &auditV2Precompile{addr: types.Address{19: 0x99}}
	interp := NewInterpreter()
	interp.precompiled.Register(pc)

	eoa := Address{19: 0x01}
	contract := Address{19: 0x02}
	sdb := newMockStateDB()
	sdb.SetBalance(contract, big.NewInt(1_000_000))
	env := &Environment{
		ctx: &ExecutionContext{
			Origin: eoa, GasPrice: big.NewInt(1), Caller: eoa, Address: contract,
			Value: big.NewInt(99), BlockNumber: 1, Timestamp: 100, Coinbase: Address{0x10},
			GasLimit: 10_000_000, ChainID: 1668, Code: []byte{byte(STOP)}, Input: []byte{}, Gas: 10_000_000,
		},
		stateDB: sdb, stack: NewStack(), memory: NewMemory(), gas: NewGasMeter(10_000_000),
		gasTable: DefaultGasTable(), jumpDests: map[uint64]bool{}, precompiled: interp.precompiled,
	}
	// CALL stack order (top first): outSize, outOffset, inSize, inOffset,
	// value, addr, gas.
	if err := env.stack.PushBigInt(big.NewInt(500_000)); err != nil {
		t.Fatal(err)
	}
	addrw := Word{}
	copy(addrw[12:], pc.addr[:])
	if err := env.stack.Push(addrw); err != nil {
		t.Fatal(err)
	}
	if err := env.stack.PushBigInt(big.NewInt(7)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := env.stack.PushUint64(0); err != nil {
			t.Fatal(err)
		}
	}
	if err := interp.opCall(env); err != nil {
		t.Fatalf("opCall: %v", err)
	}
	if pc.got == nil {
		t.Fatal("precompile not invoked")
	}
	if types.Address(pc.got.Caller) != types.Address(contract) {
		t.Fatalf("Caller = %x, want calling contract %x", pc.got.Caller, contract)
	}
	if types.Address(pc.got.Origin) != types.Address(eoa) {
		t.Fatalf("Origin = %x, want EOA %x", pc.got.Origin, eoa)
	}
	if pc.got.Value == nil || pc.got.Value.Cmp(big.NewInt(7)) != 0 {
		t.Fatalf("Value = %v, want 7", pc.got.Value)
	}
	if pc.got.CallKind != precompiled.CallKindCall {
		t.Fatalf("CallKind = %v, want CallKindCall", pc.got.CallKind)
	}
}
