// Quantaureum Node source, version 1.0.0.
package qvm

import (
	"math/big"
	"testing"
)

// ghsaQxc5StaticClearBytecode returns PUSH1 0, PUSH1 0, SSTORE, STOP (clear slot 0).
func ghsaQxc5StaticClearBytecode() []byte {
	return []byte{
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(SSTORE),
		byte(STOP),
	}
}

func ghsaQxc5NewRefundTestState(addr Address) *mockStateDB {
	s := newMockStateDB()
	s.SetBalance(addr, big.NewInt(1_000_000))
	s.exist[addr] = true
	slot := Hash{}
	orig := Hash{}
	orig[31] = 0x01
	if s.storage[addr] == nil {
		s.storage[addr] = make(map[Hash]Hash)
	}
	if s.committedStorage[addr] == nil {
		s.committedStorage[addr] = make(map[Hash]Hash)
	}
	s.storage[addr][slot] = orig
	s.committedStorage[addr][slot] = orig
	return s
}

func ghsaQxc5ExecRefundTest(t *testing.T, activationHeight uint64, code []byte, state *mockStateDB, addr Address, gas uint64) *ExecutionResult {
	t.Helper()
	ex := NewExecutor()
	ex.SetRefundFixActivationHeight(activationHeight)
	ctx := &ExecutionContext{
		Origin:      Address{0x01},
		GasPrice:    big.NewInt(1),
		Caller:      Address{0x01},
		Address:     addr,
		Value:       big.NewInt(0),
		BlockNumber: 100,
		Timestamp:   1234,
		Coinbase:    Address{0x10},
		GasLimit:    1_000_000,
		ChainID:     1668,
		BlockHashes: make(map[uint64]Hash),
		Code:        code,
		Input:       []byte{},
		Gas:         gas,
		Depth:       0,
		ReadOnly:    false,
	}
	return ex.Execute(ctx, state)
}

func TestGHSA_QXC5_TopLevelRevertDiscardsRefund(t *testing.T) {
	// Clear a committed slot, then REVERT. The reverted state change must not
	// pay an SSTORE-clear refund.
	code := ghsaQxc5StaticClearBytecode()
	// Replace STOP with PUSH1 0, PUSH1 0, REVERT.
	code = code[:len(code)-1]
	code = append(code, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(REVERT))

	fixedState := ghsaQxc5NewRefundTestState(Address{0x02})
	fixed := ghsaQxc5ExecRefundTest(t, 1, code, fixedState, Address{0x02}, 100_000)
	if fixed.Err == nil || !fixed.Reverted {
		t.Fatalf("expected reverted execution, got err=%v reverted=%v", fixed.Err, fixed.Reverted)
	}
	if fixed.GasRefund != 0 {
		t.Fatalf("reverted tx paid refund %d, want 0", fixed.GasRefund)
	}
	if fixed.GasUsed != fixed.GasUsedGross {
		t.Fatalf("reverted tx GasUsed=%d, gross=%d; must not discount gas", fixed.GasUsed, fixed.GasUsedGross)
	}

	legacyState := ghsaQxc5NewRefundTestState(Address{0x02})
	legacy := ghsaQxc5ExecRefundTest(t, 0, code, legacyState, Address{0x02}, 100_000)
	if legacy.GasUsed >= fixed.GasUsed {
		t.Fatalf("pre-fix behavior unexpectedly charged >= fixed: legacy=%d fixed=%d", legacy.GasUsed, fixed.GasUsed)
	}
}

func TestGHSA_QXC5_RepeatedClearCreditsOnce(t *testing.T) {
	// Burn enough gas that the 1/5 refund cap is above a single clear refund,
	// then run original 1 -> 0 -> 2 -> 0. EIP-3529/EIP-2200 net effect is one
	// clear refund (4800), not two.
	var code []byte
	for i := 0; i < 6000; i++ {
		code = append(code, byte(PUSH1), 0x00, byte(POP))
	}
	code = append(code,
		byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(SSTORE), // 1 -> 0
		byte(PUSH1), 0x02, byte(PUSH1), 0x00, byte(SSTORE), // 0 -> 2
		byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(SSTORE), // 2 -> 0
		byte(STOP),
	)

	fixedState := ghsaQxc5NewRefundTestState(Address{0x02})
	fixed := ghsaQxc5ExecRefundTest(t, 1, code, fixedState, Address{0x02}, 1_000_000)
	if fixed.Err != nil {
		t.Fatalf("fixed exec error: %v", fixed.Err)
	}
	if fixed.GasRefund != GasSStoreClear {
		t.Fatalf("fixed refund=%d, want exactly one clear refund %d (gross=%d)", fixed.GasRefund, GasSStoreClear, fixed.GasUsedGross)
	}

	legacyState := ghsaQxc5NewRefundTestState(Address{0x02})
	legacy := ghsaQxc5ExecRefundTest(t, 0, code, legacyState, Address{0x02}, 1_000_000)
	if legacy.Err != nil {
		t.Fatalf("legacy exec error: %v", legacy.Err)
	}
	if legacy.GasUsed >= fixed.GasUsed {
		t.Fatalf("legacy double-clear accounting did not over-refund: legacyGas=%d fixedGas=%d", legacy.GasUsed, fixed.GasUsed)
	}
}

func ghsaQxc5NestedCallCode(childAddr byte) []byte {
	// QVM CALL stack pop order: outSize, outOffset, inSize, inOffset, value,
	// addr, gas. Push in reverse order.
	var code []byte
	code = append(code, byte(PUSH2), 0xC3, 0x50) // gas = 50000
	code = append(code, byte(PUSH1), childAddr)
	code = append(code, byte(PUSH1), 0x00) // value
	code = append(code, byte(PUSH1), 0x00) // inOffset
	code = append(code, byte(PUSH1), 0x00) // inSize
	code = append(code, byte(PUSH1), 0x00) // outOffset
	code = append(code, byte(PUSH1), 0x00) // outSize
	code = append(code, byte(CALL))
	code = append(code, byte(POP), byte(STOP))
	return code
}

func TestGHSA_QXC5_RevertedSubCallCannotPayRefund(t *testing.T) {
	parent := Address{0x02}
	var child Address
	child[19] = 0x33
	childCode := []byte{
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(SSTORE),
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(REVERT),
	}

	buildState := func() *mockStateDB {
		s := newMockStateDB()
		for _, a := range []Address{parent, child} {
			s.SetBalance(a, big.NewInt(1_000_000))
			s.exist[a] = true
			orig := Hash{}
			orig[31] = 0x01
			slot := Hash{}
			if s.storage[a] == nil {
				s.storage[a] = make(map[Hash]Hash)
				s.committedStorage[a] = make(map[Hash]Hash)
			}
			s.storage[a][slot] = orig
			s.committedStorage[a][slot] = orig
		}
		s.SetCode(child, childCode)
		return s
	}

	fixedState := buildState()
	fixed := ghsaQxc5ExecRefundTest(t, 1, ghsaQxc5NestedCallCode(0x33), fixedState, parent, 500_000)
	if fixed.Err != nil {
		t.Fatalf("fixed parent err=%v", fixed.Err)
	}
	if fixed.GasRefund != 0 {
		t.Fatalf("reverted sub-call leaked refund %d into parent tx", fixed.GasRefund)
	}
	if fixed.GasUsed != fixed.GasUsedGross {
		t.Fatalf("fixed parent GasUsed=%d gross=%d after reverted child", fixed.GasUsed, fixed.GasUsedGross)
	}

	legacyState := buildState()
	legacy := ghsaQxc5ExecRefundTest(t, 0, ghsaQxc5NestedCallCode(0x33), legacyState, parent, 500_000)
	if legacy.Err != nil {
		t.Fatalf("legacy parent err=%v", legacy.Err)
	}
	if legacy.GasUsed >= fixed.GasUsed {
		t.Fatalf("legacy reverted-child refund did not reduce gas: legacy=%d fixed=%d", legacy.GasUsed, fixed.GasUsed)
	}
}

func TestGHSA_QXC5_OutOfGasSubCallConsumesAllGasAndDropsRefund(t *testing.T) {
	parent := Address{0x02}
	var child Address
	child[19] = 0x33
	// Clear slot, then loop gas consumption until out-of-gas.
	childCode := []byte{
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(SSTORE),
		byte(JUMPDEST), // offset 5
		byte(PUSH1), 0x05,
		byte(JUMP),
	}

	buildState := func() *mockStateDB {
		s := newMockStateDB()
		for _, a := range []Address{parent, child} {
			s.SetBalance(a, big.NewInt(1_000_000))
			s.exist[a] = true
			orig := Hash{}
			orig[31] = 0x01
			slot := Hash{}
			if s.storage[a] == nil {
				s.storage[a] = make(map[Hash]Hash)
				s.committedStorage[a] = make(map[Hash]Hash)
			}
			s.storage[a][slot] = orig
			s.committedStorage[a][slot] = orig
		}
		s.SetCode(child, childCode)
		return s
	}

	fixedState := buildState()
	fixed := ghsaQxc5ExecRefundTest(t, 1, ghsaQxc5NestedCallCode(0x33), fixedState, parent, 500_000)
	if fixed.Err != nil {
		t.Fatalf("fixed parent err=%v", fixed.Err)
	}
	if fixed.GasRefund != 0 {
		t.Fatalf("out-of-gas sub-call leaked refund %d into parent tx", fixed.GasRefund)
	}
	if fixed.GasUsed != fixed.GasUsedGross {
		t.Fatalf("fixed parent GasUsed=%d gross=%d after OOG child", fixed.GasUsed, fixed.GasUsedGross)
	}

	legacyState := buildState()
	legacy := ghsaQxc5ExecRefundTest(t, 0, ghsaQxc5NestedCallCode(0x33), legacyState, parent, 500_000)
	if legacy.Err != nil {
		t.Fatalf("legacy parent err=%v", legacy.Err)
	}
	if legacy.GasUsed >= fixed.GasUsed {
		t.Fatalf("legacy OOG-child refund did not reduce gas: legacy=%d fixed=%d", legacy.GasUsed, fixed.GasUsed)
	}
}

func TestGHSA_QXC5_RefundTrackerSnapshotRollback(t *testing.T) {
	tr := newTxRefundTracker()
	key := sstoreSlotKey{addr: Address{0x02}, slot: Hash{}}
	tr.setClearClaim(key, true, GasSStoreClear)
	tr.setClearClaim(key, true, GasSStoreClear)
	if tr.rawRefund() != GasSStoreClear {
		t.Fatalf("repeated claim raw=%d want %d", tr.rawRefund(), GasSStoreClear)
	}
	snap := tr.snapshot()
	tr.setClearClaim(key, false, GasSStoreClear)
	if tr.rawRefund() != 0 {
		t.Fatalf("clear claim reversal raw=%d want 0", tr.rawRefund())
	}
	tr.setClearClaim(key, true, GasSStoreClear)
	tr.restore(snap)
	if tr.rawRefund() != GasSStoreClear {
		t.Fatalf("restored raw=%d want %d", tr.rawRefund(), GasSStoreClear)
	}
	tr.setClearClaim(key, false, GasSStoreClear)
	if tr.rawRefund() != 0 {
		t.Fatalf("post-restore reversal raw=%d want 0", tr.rawRefund())
	}
}

func TestGHSA_QXC5_SuccessfulClearRefundMatchesLegacyAndCapsOnce(t *testing.T) {
	code := ghsaQxc5StaticClearBytecode()
	fixed := ghsaQxc5ExecRefundTest(t, 1, code, ghsaQxc5NewRefundTestState(Address{0x02}), Address{0x02}, 100_000)
	if fixed.Err != nil {
		t.Fatalf("fixed exec error: %v", fixed.Err)
	}
	if fixed.GasRefund == 0 || fixed.GasRefund != fixed.GasUsedGross/5 {
		t.Fatalf("fixed refund=%d gross=%d, want capped gross/5", fixed.GasRefund, fixed.GasUsedGross)
	}
	if fixed.GasUsed != fixed.GasUsedGross-fixed.GasRefund {
		t.Fatalf("fixed GasUsed=%d gross=%d refund=%d", fixed.GasUsed, fixed.GasUsedGross, fixed.GasRefund)
	}
	legacy := ghsaQxc5ExecRefundTest(t, 0, code, ghsaQxc5NewRefundTestState(Address{0x02}), Address{0x02}, 100_000)
	if legacy.GasUsed != fixed.GasUsed {
		t.Fatalf("single successful clear diverged: legacy=%d fixed=%d", legacy.GasUsed, fixed.GasUsed)
	}

	// Parent and child each clear a pre-existing slot; both raw refunds must be
	// combined and capped once at the transaction level.
	parent := Address{0x02}
	var child Address
	child[19] = 0x33
	childCode := []byte{
		byte(PUSH1), 0x00,
		byte(PUSH1), 0x00,
		byte(SSTORE),
		byte(STOP),
	}
	build := func() *mockStateDB {
		s := newMockStateDB()
		for _, a := range []Address{parent, child} {
			s.SetBalance(a, big.NewInt(1_000_000))
			s.exist[a] = true
			orig := Hash{}
			orig[31] = 0x01
			slot := Hash{}
			if s.storage[a] == nil {
				s.storage[a] = make(map[Hash]Hash)
				s.committedStorage[a] = make(map[Hash]Hash)
			}
			s.storage[a][slot] = orig
			s.committedStorage[a][slot] = orig
		}
		s.SetCode(child, childCode)
		return s
	}
	parentCode := make([]byte, 0, 6000*3+5+len(ghsaQxc5NestedCallCode(0x33)))
	for i := 0; i < 6000; i++ {
		parentCode = append(parentCode, byte(PUSH1), 0x00, byte(POP))
	}
	parentCode = append(parentCode, byte(PUSH1), 0x00, byte(PUSH1), 0x00, byte(SSTORE))
	parentCode = append(parentCode, ghsaQxc5NestedCallCode(0x33)...)

	nested := ghsaQxc5ExecRefundTest(t, 1, parentCode, build(), parent, 1_000_000)
	if nested.Err != nil {
		t.Fatalf("nested exec error: %v", nested.Err)
	}
	if nested.GasRefund != nested.GasUsedGross/5 {
		t.Fatalf("nested refund=%d gross=%d, want single tx-level cap gross/5", nested.GasRefund, nested.GasUsedGross)
	}
	if nested.GasUsed != nested.GasUsedGross-nested.GasRefund {
		t.Fatalf("nested GasUsed=%d gross=%d refund=%d", nested.GasUsed, nested.GasUsedGross, nested.GasRefund)
	}
}

func TestGHSA_QXC5_JITPathFallsBackWhenActive(t *testing.T) {
	ex := NewExecutorWithJIT()
	ex.enableJITForTesting()
	ex.SetRefundFixActivationHeight(1)
	state := ghsaQxc5NewRefundTestState(Address{0x02})
	ctx := &ExecutionContext{
		Origin:      Address{0x01},
		GasPrice:    big.NewInt(1),
		Caller:      Address{0x01},
		Address:     Address{0x02},
		Value:       big.NewInt(0),
		BlockNumber: 100,
		Timestamp:   1234,
		Coinbase:    Address{0x10},
		GasLimit:    1_000_000,
		ChainID:     1668,
		BlockHashes: make(map[uint64]Hash),
		Code:        ghsaQxc5StaticClearBytecode(),
		Input:       []byte{},
		Gas:         100_000,
		Depth:       0,
		ReadOnly:    false,
	}
	res := ex.Execute(ctx, state)
	if res.Err != nil {
		t.Fatalf("JIT fallback execution error: %v", res.Err)
	}
	if res.GasUsedGross == 0 || res.GasRefund == 0 {
		t.Fatalf("JIT fallback did not use refund-fix accounting: gross=%d refund=%d", res.GasUsedGross, res.GasRefund)
	}
}

func TestGHSA_QXC5_ActivationGateDefaultsOff(t *testing.T) {
	code := ghsaQxc5StaticClearBytecode()
	// No activation height: legacy result exposes no gross field.
	legacy := ghsaQxc5ExecRefundTest(t, 0, code, ghsaQxc5NewRefundTestState(Address{0x02}), Address{0x02}, 100_000)
	if legacy.GasUsedGross != 0 {
		t.Fatalf("disabled gate reported gross gas %d", legacy.GasUsedGross)
	}
	active := ghsaQxc5ExecRefundTest(t, 100, code, ghsaQxc5NewRefundTestState(Address{0x02}), Address{0x02}, 100_000)
	if active.GasUsedGross == 0 {
		t.Fatalf("gate did not activate at configured block height")
	}
	// Block 100 is below activation 101: stays legacy.
	below := ghsaQxc5ExecRefundTest(t, 101, code, ghsaQxc5NewRefundTestState(Address{0x02}), Address{0x02}, 100_000)
	if below.GasUsedGross != 0 {
		t.Fatalf("gate activated below configured height")
	}
}
