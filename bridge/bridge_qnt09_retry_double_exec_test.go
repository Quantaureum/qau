// Quantaureum Node source, version 1.0.0.
// GHSA-w3wp-c3p7-qvpj (QNT-09) regression tests: exactly-once execution for
// VERIFIED messages on the bridge retry path.
//
// The defect (Dirga QNT-09): processPendingBatch's VERIFIED retry section
// re-checked the message status under msgMu, released msgMu, and only then
// dispatched a goroutine calling adapter.ExecuteMessage. The status stayed
// VERIFIED until the goroutine completed, so a second overlapping pass
// (next poll tick or an unpause wakeup) re-snapshot the same message,
// passed the same re-check and dispatched a SECOND concurrent execution.
// Additionally the re-check read the loop's SNAPSHOT copy (GetMessagesByStatus
// returns deep copies), which could be stale even when msgMu was held.
//
// These tests are deliberately written against pre-existing identifiers only
// (no MessageStatusExecuting references) so they compile — and fail — on the
// unfixed base, proving the regression reproduces (red check), while passing
// on the fixed branch.
package bridge

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

// qnt09GatedAdapter is a ChainAdapter whose ExecuteMessage records every call
// and, on the first call, blocks until the test closes the gate channel. This
// models a slow target-chain RPC so overlapping retry passes are observable
// deterministically. When failMode is set, ExecuteMessage reports a silent
// execution failure (false, nil) — the R61-BR-C1 contract.
type qnt09GatedAdapter struct {
	chainID  ChainID
	gate     chan struct{}
	gateOnce sync.Once

	mu       sync.Mutex
	calls    []string
	failMode bool
	// failFirstN makes the first N ExecuteMessage calls report a silent
	// execution failure (false, nil); later calls succeed. Used by the F-5
	// regression test to prove the retry pipeline stays functional after a
	// retriable failure (second dispatch completes to EXECUTED).
	failFirstN int
	// panicMode makes the FIRST ExecuteMessage call panic (simulating an
	// adapter crash mid-execution); later calls succeed. Used by the F-6
	// regression test to prove the retry path re-dispatches after a panic.
	panicMode bool
}

func (a *qnt09GatedAdapter) ChainID() ChainID { return a.chainID }

func (a *qnt09GatedAdapter) SubmitMessage(ctx context.Context, msg *BridgeMessage) (string, error) {
	return "0xqnt09mocktx", nil
}

func (a *qnt09GatedAdapter) VerifyMessage(ctx context.Context, msg *BridgeMessage) (bool, error) {
	return true, nil
}

func (a *qnt09GatedAdapter) ExecuteMessage(ctx context.Context, msg *BridgeMessage) (bool, error) {
	a.mu.Lock()
	a.calls = append(a.calls, msg.ID)
	firstCall := len(a.calls) == 1
	a.mu.Unlock()
	if a.panicMode && firstCall {
		panic("qnt09 simulated adapter panic mid-execution")
	}
	if a.gate != nil {
		a.gateOnce.Do(func() { <-a.gate })
	}
	if a.failMode || (a.failFirstN > 0 && len(a.calls) <= a.failFirstN) {
		return false, nil
	}
	return true, nil
}

func (a *qnt09GatedAdapter) HasSufficientConfirmations(ctx context.Context, blockNumber uint64) (bool, error) {
	return true, nil
}

func (a *qnt09GatedAdapter) GetTransactionBlockNumber(ctx context.Context, txHash string) (uint64, error) {
	return 1, nil
}

func (a *qnt09GatedAdapter) GetMessageProof(ctx context.Context, msgID string) ([]byte, error) {
	return nil, nil
}

func (a *qnt09GatedAdapter) WatchEvents(ctx context.Context, callback func(*BridgeMessage) error) error {
	return nil
}

func (a *qnt09GatedAdapter) FetchMerkleRootFromChain(ctx context.Context) (types.Hash, error) {
	return types.Hash{}, nil
}

func (a *qnt09GatedAdapter) VerifyBurnTransaction(ctx context.Context, req *BurnVerificationRequest) (bool, error) {
	return true, nil
}

// CallCount returns the number of ExecuteMessage invocations recorded so far.
func (a *qnt09GatedAdapter) CallCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.calls)
}

// insertQNT09Message inserts a message with the given status directly into the
// bridge's in-memory state (bypassing SubmitMessage), mirroring the
// insertVerifiedMessage helper used by the BRIDGE-R13-H01 tests.
func insertQNT09Message(b *QuantumBridge, id string, status BridgeMessageStatus, target ChainID) *BridgeMessage {
	msg := &BridgeMessage{
		ID:            id,
		SourceChain:   "qnt09-src",
		TargetChain:   target,
		SourceAddress: "qnt09-src-addr",
		TargetAddress: "qnt09-dst-addr",
		Status:        status,
		Timestamp:     time.Now().Unix(),
		MessageType:   MessageTypeAssetTransfer,
		Nonce:         1,
		BlockNumber:   1,
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.messages[id] = msg
	if b.messagesByStatus[status] == nil {
		b.messagesByStatus[status] = make(map[string]bool)
	}
	b.messagesByStatus[status][id] = true
	return msg
}

// qnt09LiveStatus reads the LIVE in-memory status of a message (not a
// snapshot copy). Safe for concurrent use.
func qnt09LiveStatus(b *QuantumBridge, id string) BridgeMessageStatus {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if msg, ok := b.messages[id]; ok {
		return msg.Status
	}
	return ""
}

// qnt09WaitFor polls cond until it holds or the deadline expires.
func qnt09WaitFor(t *testing.T, what string, cond func() bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestQNT09VerifiedRetryOverlappingPassesExecuteOnce is the original defect
// scenario: two overlapping processPendingBatch passes over the same VERIFIED
// message must dispatch exactly ONE adapter.ExecuteMessage. Before the fix
// both passes passed the status re-check and executed concurrently (the
// reported reproduction observed 2 calls).
func TestQNT09VerifiedRetryOverlappingPassesExecuteOnce(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.MaxRetries = 5
	b := NewQuantumBridge(cfg).(*QuantumBridge)

	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst", gate: make(chan struct{})}
	b.adapters["qnt09-dst"] = adapter

	insertQNT09Message(b, "qnt09-overlap-1", MessageStatusVerified, "qnt09-dst")

	// Pass 1: dispatches the (gated, in-flight) execution.
	go b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	qnt09WaitFor(t, "first ExecuteMessage dispatch", func() bool {
		return adapter.CallCount() >= 1
	}, 2*time.Second)

	// Pass 2: overlapping pass while the first execution is still in flight.
	// This is exactly what two poll ticks (or a tick plus an unpause wakeup)
	// do when an execution outlasts the polling interval.
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	// Give a hypothetical second dispatch time to materialize.
	time.Sleep(150 * time.Millisecond)

	if got := adapter.CallCount(); got != 1 {
		t.Fatalf("adapter.ExecuteMessage called %d times for one VERIFIED message across two overlapping retry passes (pre-fix bug: 2)", got)
	}

	// Release the in-flight execution and let it complete.
	close(adapter.gate)
	qnt09WaitFor(t, "message to reach EXECUTED", func() bool {
		return qnt09LiveStatus(b, "qnt09-overlap-1") == MessageStatusExecuted
	}, 2*time.Second)

	// After completion, further passes must not re-execute the message.
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	time.Sleep(100 * time.Millisecond)
	if got := adapter.CallCount(); got != 1 {
		t.Fatalf("adapter.ExecuteMessage called %d times after completion (want exactly 1)", got)
	}
}

// TestQNT09MainPathAndRetryPathExactlyOnce covers requirement 4: the main
// ProcessMessage path (PENDING → VERIFIED → ExecuteMessage under msgMu) and
// the VERIFIED retry path running concurrently must execute the message
// exactly once. Before the fix the retry pass re-checked its SNAPSHOT copy
// (still VERIFIED while the main path was mid-execution) and dispatched a
// second execution after the main path completed.
func TestQNT09MainPathAndRetryPathExactlyOnce(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.MaxRetries = 5
	b := NewQuantumBridge(cfg).(*QuantumBridge)

	adapter := &qnt09GatedAdapter{chainID: "qnt09-dst", gate: make(chan struct{})}
	// Same adapter instance for the source chain (confirmation-depth check)
	// and the target chain (execution).
	b.adapters["qnt09-src"] = adapter
	b.adapters["qnt09-dst"] = adapter

	msg := insertQNT09Message(b, "qnt09-main-retry-1", MessageStatusPending, "qnt09-dst")

	// Main path in flight: holds msgMu across its ExecuteMessage call.
	done := make(chan error, 1)
	go func() { done <- b.ProcessMessage(context.Background(), msg) }()
	qnt09WaitFor(t, "main path ExecuteMessage dispatch", func() bool {
		return adapter.CallCount() >= 1
	}, 2*time.Second)

	// Retry passes while the main path is mid-execution. Each pass runs in
	// its own goroutine: the VERIFIED retry section blocks on msgMu (held by
	// the main path across its ExecuteMessage call) until the gate is
	// released, so inline calls would deadlock the test.
	for i := 0; i < 3; i++ {
		go b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
		time.Sleep(20 * time.Millisecond)
	}
	if got := adapter.CallCount(); got != 1 {
		t.Fatalf("adapter.ExecuteMessage called %d times while main path was in flight (want 1)", got)
	}

	// Let the main path complete.
	close(adapter.gate)
	if err := <-done; err != nil {
		t.Fatalf("ProcessMessage failed: %v", err)
	}
	qnt09WaitFor(t, "message to reach EXECUTED", func() bool {
		return qnt09LiveStatus(b, "qnt09-main-retry-1") == MessageStatusExecuted
	}, 2*time.Second)

	// Additional passes after completion must not re-execute.
	b.processPendingBatch(make(chan struct{}, MaxConcurrentProcessing))
	time.Sleep(100 * time.Millisecond)
	if got := adapter.CallCount(); got != 1 {
		t.Fatalf("adapter.ExecuteMessage called %d times in total (want exactly 1)", got)
	}
}
