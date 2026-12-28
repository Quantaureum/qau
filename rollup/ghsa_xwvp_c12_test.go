package rollup

import (
	"math/big"
	"testing"

	"github.com/quantaureum/qau/qaudb/db"
	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpC12DepositAtomicRootAndRestartPersistence(t *testing.T) {
	cfg := DefaultRollupConfig()
	cfg.MinTxPerBatch = 1
	engine, err := NewRollupEngine(cfg)
	if err != nil {
		t.Fatalf("NewRollupEngine: %v", err)
	}
	persist := NewPersistence(db.NewMemDB())
	engine.SetPersistence(persist)
	engine.SetRequireTxSig(false)
	sm := engine.GetStateManager()
	l1 := NewMemoryL1Bridge()
	l2 := NewL2Bridge(l1, sm, types.Address{0xff})
	engine.SetWithdrawalProcessor(l2) // also wires the batch manager

	user := types.Address{0x42}
	recipient := types.Address{0x43}
	depositHash, err := l1.Deposit(user, big.NewInt(1000))
	if err != nil {
		t.Fatalf("L1 Deposit: %v", err)
	}
	if err := l2.ProcessDeposit(depositHash); err != nil {
		t.Fatalf("ProcessDeposit: %v", err)
	}
	if got := sm.GetAccount(user); got == nil || got.Balance.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("balance after deposit = %v, want 1000", got)
	}
	sm.mu.RLock()
	depositRoot := sm.computeStateRoot()
	sm.mu.RUnlock()
	if got := engine.GetBatchManager().GetLastStateRoot(); got != depositRoot {
		t.Fatalf("batch manager lastStateRoot=%x, deposit root=%x", got, depositRoot)
	}
	if _, ok := sm.GetStateRoot(0); ok {
		t.Fatal("deposit should not fabricate a batch state-root entry")
	}
	// The post-deposit state root must be archived for fraud-proof simulation.
	if _, ok := sm.stateHistory[depositRoot]; !ok {
		t.Fatal("deposit post-state snapshot not archived")
	}

	// A subsequent batch must start from the deposit root and execute normally.
	tx := &RollupTransaction{
		Nonce: 0, GasPrice: 0, GasLimit: 21000,
		Value: big.NewInt(100), From: user, To: &recipient, ChainID: cfg.ChainID,
	}
	if err := engine.GetBatchManager().AddTransaction(tx); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}
	batch, err := engine.GetBatchManager().BuildBatch()
	if err != nil {
		t.Fatalf("BuildBatch: %v", err)
	}
	if batch.PrevStateRoot != depositRoot {
		t.Fatalf("batch prevRoot=%x, want deposit root %x", batch.PrevStateRoot, depositRoot)
	}
	postRoot, _, err := sm.ProcessBatch(batch.Index, batch.PrevStateRoot, batch.Transactions)
	if err != nil {
		t.Fatalf("ProcessBatch after deposit: %v", err)
	}
	if postRoot == depositRoot {
		t.Fatal("batch did not transition state")
	}
	if got := sm.GetAccount(recipient).Balance; got.Cmp(big.NewInt(100)) != 0 {
		t.Fatalf("recipient balance=%s, want 100", got.String())
	}

	// Double-crediting the same deposit hash must fail without mutating state.
	beforeRoot := postRoot
	if _, err := sm.CreditDeposit(depositHash, user, big.NewInt(1000)); err != ErrDepositAlreadyMinted {
		t.Fatalf("duplicate CreditDeposit error=%v, want ErrDepositAlreadyMinted", err)
	}
	sm.mu.RLock()
	afterRoot := sm.computeStateRoot()
	sm.mu.RUnlock()
	if afterRoot != beforeRoot {
		t.Fatal("duplicate deposit mutated state root")
	}

	// Restart from the persisted snapshot: the deposit balance and root survive.
	engine2, err := NewRollupEngine(cfg)
	if err != nil {
		t.Fatalf("NewRollupEngine(restart): %v", err)
	}
	// Restore from the same persisted MemDB snapshot store.
	engine2.SetPersistence(persist)
	if err := engine2.RestoreState(); err != nil {
		t.Fatalf("RestoreState: %v", err)
	}
	sm2 := engine2.GetStateManager()
	if got := sm2.GetAccount(user); got == nil || got.Balance.Cmp(big.NewInt(1000)) != 0 {
		t.Fatalf("balance after restart = %v, want 1000", got)
	}
	if got := engine2.GetBatchManager().GetLastStateRoot(); got != depositRoot {
		t.Fatalf("restored lastStateRoot=%x, want %x", got, depositRoot)
	}
}
