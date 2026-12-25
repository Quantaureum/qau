package qvm

import (
	"errors"
	"testing"
)

func pushOverflowedWord(t *testing.T, s *Stack) {
	t.Helper()
	var w Word
	w[23] = 1 // 2^64, high bits set, low 64 bits zero
	if err := s.Push(w); err != nil {
		t.Fatalf("push overflowed word: %v", err)
	}
}

func TestGHSAXwvpH13PopUint64RejectsTruncation(t *testing.T) {
	s := NewStack()
	pushOverflowedWord(t, s)
	if _, err := s.PopUint64(); !errors.Is(err, ErrWordOverflow) {
		t.Fatalf("PopUint64 overflow error = %v, want ErrWordOverflow", err)
	}
	if err := s.PushUint64(42); err != nil {
		t.Fatalf("push: %v", err)
	}
	v, err := s.PopUint64()
	if err != nil || v != 42 {
		t.Fatalf("PopUint64 normal = (%d,%v), want (42,nil)", v, err)
	}
}

func TestGHSAXwvpH13MemoryAndJumpOperandsRejectTruncation(t *testing.T) {
	interp := NewInterpreter()
	newEnv := func() *Environment {
		return &Environment{
			stack:  NewStack(),
			memory: NewMemory(),
			gas:    NewGasMeter(1_000_000),
		}
	}

	// A memory offset of 2^64 must not truncate to zero and read slot 0.
	env := newEnv()
	pushOverflowedWord(t, env.stack)
	if err := interp.opMLoad(env); !errors.Is(err, ErrWordOverflow) {
		t.Fatalf("opMLoad overflow error = %v, want ErrWordOverflow", err)
	}
	if env.memory.Size() != 0 {
		t.Fatalf("opMLoad expanded memory to %d on overflow input", env.memory.Size())
	}

	// A jump destination of 2^64 must not truncate to destination zero.
	env = newEnv()
	pushOverflowedWord(t, env.stack)
	if err := interp.executeOp(env, JUMP); !errors.Is(err, ErrWordOverflow) {
		t.Fatalf("JUMP overflow error = %v, want ErrWordOverflow", err)
	}
	if env.pc != 0 {
		t.Fatalf("JUMP moved pc to %d on overflow input", env.pc)
	}
}

func TestGHSAXwvpH13CallOperandsRejectTruncation(t *testing.T) {
	interp := NewInterpreter()
	// EVM order: push retSize, retOffset, argsSize, argsOffset, value, addr, gas
	// so gas is on top of the stack.
	env := &Environment{
		stack:  NewStack(),
		memory: NewMemory(),
		gas:    NewGasMeter(1_000_000),
		ctx:    &ExecutionContext{EVMCompatible: true},
	}
	_ = env.stack.PushUint64(0) // retSize
	_ = env.stack.PushUint64(0) // retOffset
	// argsSize = 2^64 (must be rejected)
	pushOverflowedWord(t, env.stack)
	_ = env.stack.PushUint64(0) // argsOffset
	_ = env.stack.PushUint64(0) // value
	_ = env.stack.PushUint64(0) // addr (zero address would otherwise hit helper)
	_ = env.stack.PushUint64(0) // gas
	if err := interp.opCall(env); !errors.Is(err, ErrWordOverflow) {
		t.Fatalf("opCall overflow error = %v, want ErrWordOverflow", err)
	}
}
