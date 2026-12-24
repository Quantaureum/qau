// Quantaureum Node source, version 1.0.0.
package qvm

import (
	"math/big"
	"testing"
)

// TestRun10_CreateReportsEIP3860CreateDataGas verifies that the EIP-3860
// create-data charge deducted from the init frame allocation is included in
// the returned GasUsed for both Create and Create2.
func TestRun10_CreateReportsEIP3860CreateDataGas(t *testing.T) {
	executor := NewExecutor()
	caller := Address{0x01}
	blockCtx := &BlockContext{
		BlockNumber: 1, Timestamp: 100, Coinbase: Address{0x10}, GasLimit: 1000000,
		GasPrice: big.NewInt(1), ChainID: 1, BlockHashes: make(map[uint64]Hash),
	}

	// 64 zero bytes = two 32-byte initcode words; each byte is STOP.
	initCode := make([]byte, 64)
	createDataCost := ((uint64(len(initCode)) + 31) / 32) * GasCreateData
	if createDataCost == 0 {
		t.Fatal("precondition: GasCreateData must be non-zero")
	}

	db := newMockStateDB()
	db.SetBalance(caller, big.NewInt(1000000))
	db.SetNonce(caller, 1)
	result, _ := executor.Create(db, caller, initCode, 100000, big.NewInt(0), blockCtx, 0)
	if result.Err != nil {
		t.Fatalf("Create failed: %v", result.Err)
	}
	if result.GasUsed < createDataCost {
		t.Fatalf("Create GasUsed = %d, want at least the EIP-3860 create-data cost %d", result.GasUsed, createDataCost)
	}

	db2 := newMockStateDB()
	db2.SetBalance(caller, big.NewInt(1000000))
	db2.SetNonce(caller, 1)
	result2, _ := executor.Create2(db2, caller, initCode, Hash{0x01}, 100000, big.NewInt(0), blockCtx, 0)
	if result2.Err != nil {
		t.Fatalf("Create2 failed: %v", result2.Err)
	}
	if result2.GasUsed < createDataCost {
		t.Fatalf("Create2 GasUsed = %d, want at least the EIP-3860 create-data cost %d", result2.GasUsed, createDataCost)
	}
}
