package qvm

import (
	"bytes"
	"testing"
)

func TestGHSAXwvpReturnRevertDoNotReuseSubcallBuffer(t *testing.T) {
	subcall := []byte{0xde, 0xad, 0xbe, 0xef}
	interp := NewInterpreter()

	newEnv := func() *Environment {
		return &Environment{
			stack:      NewStack(),
			memory:     NewMemory(),
			gas:        NewGasMeter(100000),
			returnData: append([]byte(nil), subcall...),
		}
	}

	// RETURN(0,0) must produce empty frame output, not the last sub-call data.
	env := newEnv()
	_ = env.stack.PushUint64(0)
	_ = env.stack.PushUint64(0)
	if err := interp.opReturn(env); err != nil {
		t.Fatalf("opReturn: %v", err)
	}
	if len(env.output) != 0 {
		t.Fatalf("RETURN(0,0) leaked sub-call output %x", env.output)
	}
	if !bytes.Equal(env.returnData, subcall) {
		t.Fatalf("RETURN mutated last sub-call buffer: %x", env.returnData)
	}

	// REVERT(0,0) likewise must clear frame output.
	env = newEnv()
	_ = env.stack.PushUint64(0)
	_ = env.stack.PushUint64(0)
	if err := interp.opRevert(env); err != nil {
		t.Fatalf("opRevert: %v", err)
	}
	if len(env.output) != 0 {
		t.Fatalf("REVERT(0,0) leaked sub-call output %x", env.output)
	}
	if !env.reverted {
		t.Fatal("REVERT did not mark environment reverted")
	}

	// Explicit RETURN payload still works.
	env = newEnv()
	if err := env.memory.Set(0, []byte{1, 2, 3, 4}); err != nil {
		t.Fatalf("memory.Set: %v", err)
	}
	_ = env.stack.PushUint64(4) // size
	_ = env.stack.PushUint64(0) // offset (top)
	if err := interp.opReturn(env); err != nil {
		t.Fatalf("opReturn(payload): %v", err)
	}
	if !bytes.Equal(env.output, []byte{1, 2, 3, 4}) {
		t.Fatalf("RETURN payload = %x", env.output)
	}
}
