// Quantaureum Node source, version 1.0.0.
package bridge

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// r27FailingPersistStore fails VERIFIED -> EXECUTED persistence while
// delegating the execution-claim methods to the real Bolt store.
type r27FailingPersistStore struct {
	*BoltMessageStore
}

func (s *r27FailingPersistStore) UpdateMessageStatus(ctx context.Context, id string, oldStatus, newStatus BridgeMessageStatus) error {
	if oldStatus == MessageStatusVerified && newStatus == MessageStatusExecuted {
		return errors.New("r27 mock: persist EXECUTED failed")
	}
	return s.BoltMessageStore.UpdateMessageStatus(ctx, id, oldStatus, newStatus)
}

func TestR27_ClaimedExecutionIsNotReexecutedAfterRestart(t *testing.T) {
	ctx := context.Background()
	realStore, err := NewBoltMessageStore(filepath.Join(t.TempDir(), "r27-bridge.db"))
	if err != nil {
		t.Fatalf("NewBoltMessageStore failed: %v", err)
	}
	defer realStore.Close()

	b1 := NewQuantumBridge(DefaultBridgeConfig()).(*QuantumBridge)
	b1.SetStore(&r27FailingPersistStore{BoltMessageStore: realStore})
	if err := b1.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	dst := &qnt09GatedAdapter{chainID: "r27-dst"}
	src := &qnt09GatedAdapter{chainID: "r27-src"}
	b1.adapters["r27-src"] = src
	b1.adapters["r27-dst"] = dst

	msg := insertQNT09Message(b1, "r27-claim-1", MessageStatusPending, "r27-dst")
	msg.SourceChain = "r27-src"
	if err := realStore.SaveMessage(ctx, msg); err != nil {
		t.Fatalf("SaveMessage failed: %v", err)
	}
	snapshot := *msg
	if err := b1.ProcessMessage(ctx, &snapshot); err == nil {
		t.Fatal("expected persistence error")
	}
	if dst.CallCount() != 1 {
		t.Fatalf("calls after first execution = %d, want 1", dst.CallCount())
	}

	// Simulate a process restart against the same durable store.
	b2 := NewQuantumBridge(DefaultBridgeConfig()).(*QuantumBridge)
	b2.SetStore(realStore)
	if err := b2.Initialize(ctx); err != nil {
		t.Fatalf("restart Initialize failed: %v", err)
	}
	if got := qnt09LiveStatus(b2, "r27-claim-1"); got == MessageStatusVerified {
		t.Fatalf("claimed message restored as VERIFIED after restart (status=%s)", got)
	}
	if _, requeued := b2.messages["r27-claim-1"]; requeued {
		t.Fatal("durably claimed message was re-queued into the live retry pipeline after restart")
	}
	dst2 := &qnt09GatedAdapter{chainID: "r27-dst"}
	src2 := &qnt09GatedAdapter{chainID: "r27-src"}
	b2.adapters["r27-src"] = src2
	b2.adapters["r27-dst"] = dst2
	b2.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	if dst2.CallCount() != 0 {
		t.Fatalf("claimed message was re-executed after restart (calls=%d)", dst2.CallCount())
	}
}
