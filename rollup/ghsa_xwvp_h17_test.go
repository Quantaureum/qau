package rollup

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpH17ProcessBatchSkippingInvalidRollsBackOnlyBadTx(t *testing.T) {
	cfg := DefaultRollupConfig()
	sm := NewStateManager(cfg)
	from := types.Address{0x11}
	to := types.Address{0x22}
	sm.mu.Lock()
	acc := sm.getOrCreateAccount(from)
	acc.Balance.SetInt64(1_000_000)
	prevRoot := sm.computeStateRoot()
	sm.mu.Unlock()

	txs := []*RollupTransaction{
		{Nonce: 0, GasPrice: 1, GasLimit: 21000, Value: big.NewInt(100), From: from, To: &to},
		{Nonce: 99, GasPrice: 1, GasLimit: 21000, Value: big.NewInt(200), From: from, To: &to},
		{Nonce: 1, GasPrice: 1, GasLimit: 21000, Value: big.NewInt(300), From: from, To: &to},
	}
	root, gas, kept, dropped, err := sm.ProcessBatchSkippingInvalid(0, prevRoot, txs)
	if err != nil {
		t.Fatalf("ProcessBatchSkippingInvalid: %v", err)
	}
	if len(kept) != 2 || len(dropped) != 1 {
		t.Fatalf("kept=%d dropped=%d, want 2/1", len(kept), len(dropped))
	}
	if gas != 42000 {
		t.Fatalf("gas=%d, want 42000", gas)
	}
	if root == prevRoot {
		t.Fatal("state root unchanged after valid txs")
	}
	if got := sm.GetAccount(from).Nonce; got != 2 {
		t.Fatalf("nonce=%d, want 2", got)
	}
	if got := sm.GetAccount(to).Balance; got.Cmp(big.NewInt(400)) != 0 {
		t.Fatalf("to balance=%s, want 400", got.String())
	}
	if archived, ok := sm.GetStateRoot(0); !ok || archived != root {
		t.Fatalf("archived root mismatch: ok=%v archived=%x root=%x", ok, archived, root)
	}
	simRoot, _, err := sm.SimulateBatch(prevRoot, kept)
	if err != nil {
		t.Fatalf("SimulateBatch(kept) failed: %v", err)
	}
	if simRoot != root {
		t.Fatalf("simulated root %x != applied root %x", simRoot, root)
	}
}

func TestGHSAXwvpH17EngineDropsInvalidTxWithoutDroppingBatch(t *testing.T) {
	cfg := DefaultRollupConfig()
	engine, err := NewRollupEngine(cfg)
	if err != nil {
		t.Fatalf("NewRollupEngine: %v", err)
	}
	sm := engine.GetStateManager()
	from := types.Address{0x11}
	to := types.Address{0x22}
	if err := sm.MintBalance(from, big.NewInt(1_000_000)); err != nil {
		t.Fatalf("MintBalance: %v", err)
	}
	sm.mu.RLock()
	root := sm.computeStateRoot()
	sm.mu.RUnlock()
	engine.batchManager.mu.Lock()
	engine.batchManager.lastStateRoot = root
	engine.batchManager.mu.Unlock()
	engine.SetRequireTxSig(false)
	engine.mu.Lock()
	engine.status = RollupStatusRunning
	engine.mu.Unlock()

	good1 := &RollupTransaction{Nonce: 0, GasPrice: 1, GasLimit: 21000, Value: big.NewInt(100), From: from, To: &to}
	bad := &RollupTransaction{Nonce: 99, GasPrice: 1, GasLimit: 21000, Value: big.NewInt(200), From: from, To: &to}
	good2 := &RollupTransaction{Nonce: 1, GasPrice: 1, GasLimit: 21000, Value: big.NewInt(300), From: from, To: &to}
	for _, tx := range []*RollupTransaction{good1, bad, good2} {
		if err := engine.batchManager.AddTransaction(tx); err != nil {
			t.Fatalf("AddTransaction: %v", err)
		}
	}
	engine.tryBuildAndSubmitBatch()

	b, err := engine.batchManager.GetBatch(0)
	if err != nil {
		t.Fatalf("GetBatch(0): %v", err)
	}
	if b.Status != BatchStatusSubmitted {
		t.Fatalf("batch status=%d, want Submitted", b.Status)
	}
	if len(b.Transactions) != 2 || b.TxCount != 2 {
		t.Fatalf("batch kept %d txs (TxCount=%d), want 2", len(b.Transactions), b.TxCount)
	}
	if got := sm.GetAccount(from).Nonce; got != 2 {
		t.Fatalf("nonce=%d, want 2", got)
	}
	if got := sm.GetAccount(to).Balance; got.Cmp(big.NewInt(400)) != 0 {
		t.Fatalf("to balance=%s, want 400", got.String())
	}
}
