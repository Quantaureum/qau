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

// TestQNT09AdapterPanicResolvesExecutingAndRedispatches is the F-6
// regression test: when adapter.ExecuteMessage panics mid-flight, the
// goroutine's recover path must resolve the in-flight EXECUTING state back
// to VERIFIED (in-process self-heal, restoring the pre-QNT-09 behavior
// where a crashed execution simply left the message VERIFIED), so the next
// retry pass can re-dispatch and complete.
func TestQNT09AdapterPanicResolvesExecutingAndRedispatches(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.MaxRetries = 3
	b := NewQuantumBridge(cfg).(*QuantumBridge)

	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst", panicMode: true}
	b.adapters["qnt09-dst"] = adapter

	insertQNT09Message(b, "qnt09-panic-1", MessageStatusVerified, "qnt09-dst")

	// Pass 1: execution panics; the recover path resolves EXECUTING ->
	// VERIFIED (memory + index; durable CAS runs when a store is present).
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	qnt09WaitFor(t, "message restored to VERIFIED after adapter panic", func() bool {
		return qnt09LiveStatus(b, "qnt09-panic-1") == MessageStatusVerified && adapter.CallCount() == 1
	}, 2*time.Second)

	// Pass 2: the message must be re-dispatchable (the panic happens only
	// on the adapter's first call) and complete to EXECUTED.
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	qnt09WaitFor(t, "re-dispatched execution to complete", func() bool {
		return qnt09LiveStatus(b, "qnt09-panic-1") == MessageStatusExecuted && adapter.CallCount() == 2
	}, 2*time.Second)
}

// TestQNT09StalePendingSnapshotRejectedByLiveGuard is the F-2 regression
// test: ProcessMessage's PENDING -> VERIFIED transition must also verify
// the LIVE object, so a caller holding a stale PENDING snapshot cannot
// corrupt a message whose in-memory state has already moved on (in memory
// mode there is no durable CAS backstop). Negative case: the call is
// rejected and nothing is executed.
func TestQNT09StalePendingSnapshotRejectedByLiveGuard(t *testing.T) {
	cfg := DefaultBridgeConfig()
	b := NewQuantumBridge(cfg).(*QuantumBridge)

	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst"}
	b.adapters["qnt09-src"] = adapter
	b.adapters["qnt09-dst"] = adapter

	live := insertQNT09Message(b, "qnt09-stale-1", MessageStatusVerified, "qnt09-dst")

	// A stale caller-side snapshot that still claims PENDING for a message
	// whose live state is already VERIFIED.
	stale := *live
	stale.Status = MessageStatusPending

	err := b.ProcessMessage(context.Background(), &stale)
	if err == nil {
		t.Fatal("ProcessMessage with a stale PENDING snapshot must be rejected by the live-object guard")
	}
	if got := qnt09LiveStatus(b, live.ID); got != MessageStatusVerified {
		t.Fatalf("live status corrupted by stale snapshot: %s, want VERIFIED (unchanged)", got)
	}
	if got := adapter.CallCount(); got != 0 {
		t.Fatalf("stale-snapshot ProcessMessage executed the message (calls=%d, want 0)", got)
	}
}

// TestQNT09QuorumLostPersistsDurableFailed is the F-4 regression test: when
// the retry-time quorum re-check fails and MaxRetries is exhausted, the
// FAILED transition must be persisted (durable FAILED, not VERIFIED), so
// the message does not silently re-enter the VERIFIED retry pipeline after
// a restart.
func TestQNT09QuorumLostPersistsDurableFailed(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "qnt09-quorum.db")

	store, err := NewBoltMessageStore(dbPath)
	if err != nil {
		t.Fatalf("NewBoltMessageStore failed: %v", err)
	}
	defer store.Close()

	cfg := DefaultBridgeConfig()
	cfg.MaxRetries = 1
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	b.SetStore(store)
	if err := b.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	// Validator network with an empty aggregator: no signatures recorded,
	// so HasQuorumForHash is always false and the retry pass takes the
	// quorum-lost branch immediately.
	agg, err := NewSignatureAggregator(1, nil, nil)
	if err != nil {
		t.Fatalf("NewSignatureAggregator failed: %v", err)
	}
	b.SetValidatorNetwork(&ValidatorNetwork{aggregator: agg})

	// The retry path needs a registered target adapter before it reaches
	// the quorum re-check, so the quorum-lost branch actually runs.
	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst"}
	b.adapters["qnt09-dst"] = adapter

	msg := insertQNT09Message(b, "qnt09-quorum-1", MessageStatusVerified, "qnt09-dst")
	if err := store.SaveMessage(ctx, msg); err != nil {
		t.Fatalf("SaveMessage failed: %v", err)
	}

	// One retry pass: quorum lost, attempts (1) reaches MaxRetries (1) ->
	// FAILED with durable persist.
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	qnt09WaitFor(t, "message to reach FAILED on quorum loss", func() bool {
		return qnt09LiveStatus(b, msg.ID) == MessageStatusFailed
	}, 2*time.Second)

	persisted, err := store.LoadMessage(ctx, msg.ID)
	if err != nil {
		t.Fatalf("LoadMessage failed: %v", err)
	}
	if persisted.Status != MessageStatusFailed {
		t.Fatalf("durable status after quorum loss = %s, want FAILED", persisted.Status)
	}

	// Restart over the same store: the message must be restored as FAILED
	// (not silently revived as VERIFIED) and must not be executed by the
	// VERIFIED retry path.
	b2 := NewQuantumBridge(DefaultBridgeConfig()).(*QuantumBridge)
	b2.SetStore(store)
	if err := b2.Initialize(ctx); err != nil {
		t.Fatalf("restart Initialize failed: %v", err)
	}
	if got := qnt09LiveStatus(b2, msg.ID); got != MessageStatusFailed {
		t.Fatalf("in-memory status after restart = %s, want FAILED (not revived)", got)
	}
	adapter2 := &qnt09GatedAdapter{chainID: "qnt09-dst"}
	b2.adapters["qnt09-dst"] = adapter2
	b2.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	time.Sleep(100 * time.Millisecond)
	if got := adapter2.CallCount(); got != 0 {
		t.Fatalf("revived-as-FAILED message was executed after restart (calls=%d, want 0)", got)
	}
}

// TestQNT09RetriableFailurePersistsDurableVerified is the F-5 regression
// test: a retriable execution failure resolves the in-flight EXECUTING
// state back to VERIFIED durably (the store record returns to VERIFIED so
// the next retry pass's VERIFIED -> EXECUTING CAS can succeed).
func TestQNT09RetriableFailurePersistsDurableVerified(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "qnt09-retry-ver.db")

	store, err := NewBoltMessageStore(dbPath)
	if err != nil {
		t.Fatalf("NewBoltMessageStore failed: %v", err)
	}
	defer store.Close()

	cfg := DefaultBridgeConfig()
	cfg.MaxRetries = 5
	// Tiny polling interval so the post-failure retry backoff (base *
	// 2^attempts) does not gate the second dispatch assertion below.
	cfg.PollingInterval = 1 * time.Millisecond
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	b.SetStore(store)
	if err := b.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst", failFirstN: 1}
	b.adapters["qnt09-dst"] = adapter

	msg := insertQNT09Message(b, "qnt09-retry-ver-1", MessageStatusVerified, "qnt09-dst")
	if err := store.SaveMessage(ctx, msg); err != nil {
		t.Fatalf("SaveMessage failed: %v", err)
	}

	// One pass: dispatch (durable EXECUTING) -> silent failure -> resolve
	// EXECUTING -> VERIFIED in memory AND in the store.
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	qnt09WaitFor(t, "message to be restored to VERIFIED after failed execution", func() bool {
		return qnt09LiveStatus(b, msg.ID) == MessageStatusVerified && adapter.CallCount() == 1
	}, 2*time.Second)

	persisted, err := store.LoadMessage(ctx, msg.ID)
	if err != nil {
		t.Fatalf("LoadMessage failed: %v", err)
	}
	if persisted.Status != MessageStatusVerified {
		t.Fatalf("durable status after retriable failure = %s, want VERIFIED", persisted.Status)
	}

	// The durable VERIFIED record keeps the retry pipeline functional: a
	// second dispatch is possible (the VERIFIED -> EXECUTING CAS succeeds)
	// and, with the adapter failing only the first call, it completes.
	// The batch call runs INSIDE the wait loop (same pattern as
	// TestQNT09FailedExecutionRestoresVerifiedThenFailsAtMaxRetries): a
	// single call can be skipped by the retry backoff gate (PollingInterval
	// * 2^attempts), so keep passing until the second dispatch completes.
	qnt09WaitFor(t, "second dispatch to complete after retriable failure", func() bool {
		b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
		return adapter.CallCount() == 2 && qnt09LiveStatus(b, msg.ID) == MessageStatusExecuted
	}, 5*time.Second)
	persisted, err = store.LoadMessage(ctx, msg.ID)
	if err != nil {
		t.Fatalf("LoadMessage after second dispatch failed: %v", err)
	}
	if persisted.Status != MessageStatusExecuted {
		t.Fatalf("durable status after second execution = %s, want EXECUTED", persisted.Status)
	}
}
