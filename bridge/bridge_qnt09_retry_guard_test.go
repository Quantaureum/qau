// Quantaureum Node source, version 1.0.0.
// GHSA-w3wp-c3p7-qvpj (QNT-09) regression tests: EXECUTING in-flight state.
//
// These tests exercise the state-machine side of the fix: the VERIFIED →
// EXECUTING transition before dispatch, the EXECUTING → EXECUTED / FAILED /
// VERIFIED resolutions, and the restart semantics for a persisted EXECUTING
// record. They reference MessageStatusExecuting and therefore only compile on
// the fixed branch (the base-compilable exactly-once tests live in
// bridge_qnt09_retry_double_exec_test.go).
package bridge

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// TestQNT09ExecutingBlocksSecondDispatch covers requirement 2: while an
// execution is in flight the message sits in EXECUTING, and a retry pass
// triggered during that window must skip it (no second dispatch).
func TestQNT09ExecutingBlocksSecondDispatch(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.MaxRetries = 5
	b := NewQuantumBridge(cfg).(*QuantumBridge)

	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst", gate: make(chan struct{})}
	b.adapters["qnt09-dst"] = adapter

	insertQNT09Message(b, "qnt09-exec-block-1", MessageStatusVerified, "qnt09-dst")

	// Pass 1: dispatches the gated execution.
	go b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	qnt09WaitFor(t, "first ExecuteMessage dispatch", func() bool {
		return adapter.CallCount() >= 1
	}, 2*time.Second)

	// While in flight, the live status must be EXECUTING (the in-flight
	// marker), not VERIFIED.
	if got := qnt09LiveStatus(b, "qnt09-exec-block-1"); got != MessageStatusExecuting {
		t.Fatalf("in-flight status = %s, want EXECUTING", got)
	}

	// Pass 2 during the in-flight window must not dispatch a second execution.
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	time.Sleep(100 * time.Millisecond)
	if got := adapter.CallCount(); got != 1 {
		t.Fatalf("second pass during EXECUTING dispatched execution (calls=%d, want 1)", got)
	}
	if got := qnt09LiveStatus(b, "qnt09-exec-block-1"); got != MessageStatusExecuting {
		t.Fatalf("status after overlapping pass = %s, want EXECUTING (unchanged)", got)
	}

	// Release and confirm the single execution completes to EXECUTED.
	close(adapter.gate)
	qnt09WaitFor(t, "message to reach EXECUTED", func() bool {
		return qnt09LiveStatus(b, "qnt09-exec-block-1") == MessageStatusExecuted
	}, 2*time.Second)
	if got := adapter.CallCount(); got != 1 {
		t.Fatalf("adapter.ExecuteMessage called %d times in total (want 1)", got)
	}
}

// TestQNT09FailedExecutionRestoresVerifiedThenFailsAtMaxRetries covers
// requirement 3: a retriable execution failure resolves EXECUTING back to
// VERIFIED (the message must not get stuck in EXECUTING), and repeated
// failures still terminate in FAILED after MaxRetries attempts.
func TestQNT09FailedExecutionRestoresVerifiedThenFailsAtMaxRetries(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.MaxRetries = 2
	// Tiny polling interval so the retry backoff (base * 2^attempts) is
	// short enough for the test loop to exhaust MaxRetries quickly.
	cfg.PollingInterval = 1 * time.Millisecond
	b := NewQuantumBridge(cfg).(*QuantumBridge)

	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst", failMode: true}
	b.adapters["qnt09-dst"] = adapter

	insertQNT09Message(b, "qnt09-fail-retry-1", MessageStatusVerified, "qnt09-dst")

	// First pass: execution fails (silent failure, false/nil). After the
	// in-flight goroutine resolves, the message must be back in VERIFIED
	// (retryable), NOT stuck in EXECUTING.
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	qnt09WaitFor(t, "first failed execution to resolve back to VERIFIED", func() bool {
		return qnt09LiveStatus(b, "qnt09-fail-retry-1") == MessageStatusVerified && adapter.CallCount() == 1
	}, 2*time.Second)

	// Keep passing until MaxRetries is exhausted and the message goes FAILED.
	qnt09WaitFor(t, "message to reach FAILED after MaxRetries", func() bool {
		b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
		return qnt09LiveStatus(b, "qnt09-fail-retry-1") == MessageStatusFailed
	}, 5*time.Second)

	if got := adapter.CallCount(); got != cfg.MaxRetries {
		t.Fatalf("adapter.ExecuteMessage called %d times, want exactly MaxRetries (%d)", got, cfg.MaxRetries)
	}
	// FAILED is terminal: further passes must not execute again.
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	time.Sleep(100 * time.Millisecond)
	if got := adapter.CallCount(); got != cfg.MaxRetries {
		t.Fatalf("terminal FAILED message was executed again (calls=%d, want %d)", got, cfg.MaxRetries)
	}
}

// TestQNT09ExecutingPersistedDuringFlight verifies the durable in-flight
// marker: with a store attached, the VERIFIED → EXECUTING transition is
// persisted before dispatch and resolved to EXECUTED on completion.
func TestQNT09ExecutingPersistedDuringFlight(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "qnt09-flight.db")

	store, err := NewBoltMessageStore(dbPath)
	if err != nil {
		t.Fatalf("NewBoltMessageStore failed: %v", err)
	}
	defer store.Close()

	cfg := DefaultBridgeConfig()
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	b.SetStore(store)
	if err := b.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst", gate: make(chan struct{})}
	b.adapters["qnt09-dst"] = adapter

	msg := insertQNT09Message(b, "qnt09-flight-1", MessageStatusVerified, "qnt09-dst")
	if err := store.SaveMessage(ctx, msg); err != nil {
		t.Fatalf("SaveMessage failed: %v", err)
	}

	go b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	qnt09WaitFor(t, "first ExecuteMessage dispatch", func() bool {
		return adapter.CallCount() >= 1
	}, 2*time.Second)

	// While in flight, the durable record must read EXECUTING.
	persisted, err := store.LoadMessage(ctx, msg.ID)
	if err != nil {
		t.Fatalf("LoadMessage during flight failed: %v", err)
	}
	if persisted.Status != MessageStatusExecuting {
		t.Fatalf("durable status during flight = %s, want EXECUTING", persisted.Status)
	}

	close(adapter.gate)
	qnt09WaitFor(t, "message to reach EXECUTED", func() bool {
		return qnt09LiveStatus(b, msg.ID) == MessageStatusExecuted
	}, 2*time.Second)
	persisted, err = store.LoadMessage(ctx, msg.ID)
	if err != nil {
		t.Fatalf("LoadMessage after completion failed: %v", err)
	}
	if persisted.Status != MessageStatusExecuted {
		t.Fatalf("durable status after completion = %s, want EXECUTED", persisted.Status)
	}
}

// TestQNT09RestartRevertsExecutingToVerified covers requirement 5: a message
// persisted as EXECUTING (execution dispatched, outcome never recorded —
// i.e., a crash mid-execution) is reverted to VERIFIED on restore so it
// re-enters the normal retry pipeline and is executed after restart.
func TestQNT09RestartRevertsExecutingToVerified(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "qnt09-restart.db")

	// Phase 1: persist an EXECUTING message (the crash-leftover record).
	store1, err := NewBoltMessageStore(dbPath)
	if err != nil {
		t.Fatalf("first NewBoltMessageStore failed: %v", err)
	}
	msg := insertQNT09Message(NewQuantumBridge(DefaultBridgeConfig()).(*QuantumBridge), "qnt09-restart-1", MessageStatusExecuting, "qnt09-dst")
	if err := store1.SaveMessage(ctx, msg); err != nil {
		t.Fatalf("SaveMessage failed: %v", err)
	}
	if err := store1.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Phase 2: restart over the same store.
	store2, err := NewBoltMessageStore(dbPath)
	if err != nil {
		t.Fatalf("second NewBoltMessageStore failed: %v", err)
	}
	defer store2.Close()

	b := NewQuantumBridge(DefaultBridgeConfig()).(*QuantumBridge)
	b.SetStore(store2)
	if err := b.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	// In-memory status must be VERIFIED (reverted from EXECUTING).
	if got := qnt09LiveStatus(b, msg.ID); got != MessageStatusVerified {
		t.Fatalf("in-memory status after restart = %s, want VERIFIED", got)
	}
	// The durable record must be reverted too (the retry path's VERIFIED →
	// EXECUTING CAS would keep failing against a stale EXECUTING record).
	persisted, err := store2.LoadMessage(ctx, msg.ID)
	if err != nil {
		t.Fatalf("LoadMessage after restart failed: %v", err)
	}
	if persisted.Status != MessageStatusVerified {
		t.Fatalf("durable status after restart = %s, want VERIFIED", persisted.Status)
	}
	// The message must be discoverable by the retry loop's status query.
	verified, err := b.GetMessagesByStatus(ctx, MessageStatusVerified)
	if err != nil {
		t.Fatalf("GetMessagesByStatus failed: %v", err)
	}
	found := false
	for _, m := range verified {
		if m.ID == msg.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("restarted EXECUTING message not present in the VERIFIED index")
	}

	// Phase 3: the message is executable after restart (liveness preserved).
	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst"}
	b.adapters["qnt09-dst"] = adapter
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	qnt09WaitFor(t, "post-restart execution to complete", func() bool {
		return qnt09LiveStatus(b, msg.ID) == MessageStatusExecuted
	}, 2*time.Second)
	if got := adapter.CallCount(); got != 1 {
		t.Fatalf("post-restart adapter.ExecuteMessage calls = %d, want 1", got)
	}
}

// qnt09FailingRevertStore wraps a real store but fails UpdateMessageStatus
// for EXECUTING → VERIFIED transitions, simulating a durable-revert I/O
// failure at restore time. In that degraded mode the retry path's
// VERIFIED → EXECUTING CAS keeps failing against the stale EXECUTING record
// and the message must NOT be executed (fail-closed).
type qnt09FailingRevertStore struct {
	MessageStore
}

func (s *qnt09FailingRevertStore) UpdateMessageStatus(ctx context.Context, id string, oldStatus, newStatus BridgeMessageStatus) error {
	if oldStatus == MessageStatusExecuting && newStatus == MessageStatusVerified {
		return errors.New("qnt09 mock: durable revert I/O failure")
	}
	return s.MessageStore.UpdateMessageStatus(ctx, id, oldStatus, newStatus)
}

// TestQNT09RestartRevertFailureStaysFailClosed verifies the degraded mode of
// requirement 5: when the restart revert cannot be persisted, the message is
// still restored to memory (visible/diagnosable) but the retry path refuses
// to execute it, because dispatch requires a successful VERIFIED → EXECUTING
// CAS against the durable record.
func TestQNT09RestartRevertFailureStaysFailClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	realStore, err := NewBoltMessageStore(filepath.Join(dir, "qnt09-fc.db"))
	if err != nil {
		t.Fatalf("NewBoltMessageStore failed: %v", err)
	}
	defer realStore.Close()

	msg := insertQNT09Message(NewQuantumBridge(DefaultBridgeConfig()).(*QuantumBridge), "qnt09-fc-1", MessageStatusExecuting, "qnt09-dst")
	if err := realStore.SaveMessage(ctx, msg); err != nil {
		t.Fatalf("SaveMessage failed: %v", err)
	}

	b := NewQuantumBridge(DefaultBridgeConfig()).(*QuantumBridge)
	b.SetStore(&qnt09FailingRevertStore{MessageStore: realStore})
	if err := b.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	// Restored to memory as VERIFIED (visible), durable record stays EXECUTING.
	if got := qnt09LiveStatus(b, msg.ID); got != MessageStatusVerified {
		t.Fatalf("in-memory status after failed revert = %s, want VERIFIED", got)
	}
	persisted, err := realStore.LoadMessage(ctx, msg.ID)
	if err != nil {
		t.Fatalf("LoadMessage failed: %v", err)
	}
	if persisted.Status != MessageStatusExecuting {
		t.Fatalf("durable status after failed revert = %s, want EXECUTING (revert failed)", persisted.Status)
	}

	// Retry passes must NOT execute the message (fail-closed).
	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst"}
	b.adapters["qnt09-dst"] = adapter
	for i := 0; i < 3; i++ {
		b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
		time.Sleep(20 * time.Millisecond)
	}
	if got := adapter.CallCount(); got != 0 {
		t.Fatalf("message with failed durable revert was executed (calls=%d, want 0)", got)
	}
}
