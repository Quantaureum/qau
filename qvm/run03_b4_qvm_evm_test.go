// Quantaureum Node source, version 1.0.0.
package qvm

import (
	"math/big"
	"strings"
	"testing"
)

// Regression tests for fresh-2026-12-16 run-03 batch b4-qau-qvm-tss:
//
//   - qau.qvm.evm-translate-deploys-unverified-semantics: EVM-bytecode
//     deployments must stay fail-closed even when translation succeeds
//     (docs/EVM-COMPATIBILITY.md R122/R124).
//   - qau.qvm.evmtranslatedmarker-nop-false-positive: QVM-native code that
//     starts with eight NOP bytes must not be classified as EVM-translated.

func run03EVMBlockCtx() *BlockContext {
	return &BlockContext{
		BlockNumber: 1, Timestamp: 100, Coinbase: Address{0x10}, GasLimit: 10_000_000,
		GasPrice: big.NewInt(1), ChainID: 1, BlockHashes: make(map[uint64]Hash),
	}
}

// Solidity-style EVM initcode whose every opcode is mappable, so
// TranslateEVMBytecode succeeds: PUSH1 0x80 PUSH1 0x40 MSTORE STOP.
var run03EVMCleanInitCode = []byte{0x60, 0x80, 0x60, 0x40, 0x52, 0x00}

func TestRun03B4_EVMTranslatedDeployRejectedCreate(t *testing.T) {
	executor := NewExecutor()
	stateDB := newMockStateDB()
	caller := Address{0x51}
	stateDB.SetNonce(caller, 1)

	res, addr := executor.Create(stateDB, caller, run03EVMCleanInitCode, 5_000_000, big.NewInt(0), run03EVMBlockCtx(), 0)
	if res == nil || res.Err == nil {
		t.Fatalf("translatable EVM initcode must be rejected while translated semantics are unverified, got res=%+v addr=%x", res, addr)
	}
	if !strings.Contains(res.Err.Error(), "fail-closed") {
		t.Fatalf("rejection must carry the fail-closed reason, got: %s", res.Err.Error())
	}
	if code := stateDB.GetCode(addr); len(code) != 0 {
		t.Fatalf("rejected EVM deploy must leave no code, got %x", code)
	}
}

func TestRun03B4_EVMTranslatedDeployRejectedCreate2(t *testing.T) {
	executor := NewExecutor()
	stateDB := newMockStateDB()
	caller := Address{0x52}
	stateDB.SetNonce(caller, 1)

	res, addr := executor.Create2(stateDB, caller, run03EVMCleanInitCode, Hash{0x01}, 5_000_000, big.NewInt(0), run03EVMBlockCtx(), 0)
	if res == nil || res.Err == nil {
		t.Fatalf("translatable EVM initcode must be rejected in Create2 too, got res=%+v addr=%x", res, addr)
	}
	if !strings.Contains(res.Err.Error(), "fail-closed") {
		t.Fatalf("rejection must carry the fail-closed reason, got: %s", res.Err.Error())
	}
	if code := stateDB.GetCode(addr); len(code) != 0 {
		t.Fatalf("rejected EVM deploy must leave no code, got %x", code)
	}
}

// TestRun03B4_EVMTranslatedRuntimeDeployRejected: a QVM-native init program
// that returns translatable EVM runtime code must still revert at deploy time.
func TestRun03B4_EVMTranslatedRuntimeDeployRejected(t *testing.T) {
	executor := NewExecutor()
	stateDB := newMockStateDB()
	caller := Address{0x53}
	stateDB.SetNonce(caller, 1)

	rt := run03EVMCleanInitCode
	init := []byte{
		byte(PUSH2), 0x00, byte(len(rt)),
		byte(PUSH2), 0x00, 0x40,
		byte(PUSH2), 0x00, 0x00,
		byte(CODECOPY),
		byte(PUSH2), 0x00, byte(len(rt)),
		byte(PUSH2), 0x00, 0x00,
		byte(RETURN),
	}
	for len(init) < 0x40 {
		init = append(init, byte(STOP))
	}
	init = append(init, rt...)

	res, addr := executor.Create(stateDB, caller, init, 5_000_000, big.NewInt(0), run03EVMBlockCtx(), 0)
	if res == nil || res.Err == nil {
		t.Fatalf("translatable EVM runtime code must be rejected, got res=%+v addr=%x", res, addr)
	}
	if !strings.Contains(res.Err.Error(), "fail-closed") {
		t.Fatalf("rejection must carry the fail-closed reason, got: %s", res.Err.Error())
	}
	if code := stateDB.GetCode(addr); len(code) != 0 {
		t.Fatalf("rejected EVM deploy must leave no code, got %x", code)
	}
}

func TestRun03B4_NOPPrefixIsNotEVMTranslated(t *testing.T) {
	native := append([]byte(EVMTranslatedMarker), byte(PUSH1), 0x01, byte(STOP))
	if isEVMTranslatedCode(native) {
		t.Fatal("QVM-native code starting with eight NOP bytes must not be classified as EVM-translated")
	}
	if IsEVMTranslatedCodeExported(native) {
		t.Fatal("exported classifier must agree: NOP prefix is not EVM provenance")
	}
}
