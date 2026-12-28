package qvm

import "testing"

func TestGHSAXwvpOpcodeCreateRejectsUntranslatableEVM(t *testing.T) {
	sdb := newMockStateDB()
	parent := Address{0xAA}
	initCode := []byte{0x60, 0x80, 0x60, 0x40, 0x52, 0xEF, 0x00}
	env, contractAddr, off := newR38P1CreateParentEnv(t, sdb, parent, false, initCode)
	interp := NewInterpreter()
	interp.gasTable = DefaultGasTable()

	res := r38P1RunCreate(t, interp, env, false, off, uint64(len(initCode)))
	if res != (Address{}) {
		t.Fatalf("untranslatable EVM CREATE returned address %x, want zero", res)
	}
	if code := sdb.GetCode(contractAddr); len(code) != 0 {
		t.Fatalf("untranslatable EVM CREATE deployed code %x", code)
	}
}
