// Quantaureum Node source, version 1.0.0.
package bridge

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// r26FailingExecutedPersistStore fails only the VERIFIED -> EXECUTED status
// persistence, simulating a transient store failure after target-chain
// execution already succeeded.
type r26FailingExecutedPersistStore struct {
	MessageStore
}

func (s *r26FailingExecutedPersistStore) UpdateMessageStatus(ctx context.Context, id string, oldStatus, newStatus BridgeMessageStatus) error {
	if oldStatus == MessageStatusVerified && newStatus == MessageStatusExecuted {
		return errors.New("r26 mock: persist EXECUTED failed")
	}
	return s.MessageStore.UpdateMessageStatus(ctx, id, oldStatus, newStatus)
}

func TestR26_ProcessMessagePersistFailureMustNotReexecute(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := NewBoltMessageStore(filepath.Join(dir, "r26-bridge.db"))
	if err != nil {
		t.Fatalf("NewBoltMessageStore failed: %v", err)
	}
	defer store.Close()

	b := NewQuantumBridge(DefaultBridgeConfig()).(*QuantumBridge)
	if err := b.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	b.SetStore(&r26FailingExecutedPersistStore{MessageStore: store})

	dst := &qnt09GatedAdapter{chainID: "r26-dst"}
	src := &qnt09GatedAdapter{chainID: "r26-src"}
	b.adapters["r26-src"] = src
	b.adapters["r26-dst"] = dst

	msg := insertQNT09Message(b, "r26-persist-1", MessageStatusPending, "r26-dst")
	msg.SourceChain = "r26-src"
	if err := store.SaveMessage(ctx, msg); err != nil {
		t.Fatalf("SaveMessage failed: %v", err)
	}
	// ProcessMessage requires a pending message snapshot.
	snapshot := *msg
	if err := b.ProcessMessage(ctx, &snapshot); err == nil {
		t.Fatal("ProcessMessage should return the EXECUTED persistence error")
	}
	if got := dst.CallCount(); got != 1 {
		t.Fatalf("ExecuteMessage calls after failed persist = %d, want 1", got)
	}
	if got := qnt09LiveStatus(b, "r26-persist-1"); got != MessageStatusExecuted {
		t.Fatalf("live status after failed persist = %s, want EXECUTED (no rollback to VERIFIED)", got)
	}

	for i := 0; i < 2; i++ {
		b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
		time.Sleep(30 * time.Millisecond)
	}
	if got := dst.CallCount(); got != 1 {
		t.Fatalf("ExecuteMessage re-executed after persist failure: calls=%d, want 1", got)
	}
}
