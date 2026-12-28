package bridge

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/quantaureum/qau/types"
)

type c13BurnAdapter struct {
	*trackingAdapter
	burnBlock    uint64
	blockErr     error
	verifyResult bool
	verifyErr    error
	verifyCalls  int
	blockCalls   int
	lastReq      *BurnVerificationRequest
}

func (a *c13BurnAdapter) GetTransactionBlockNumber(ctx context.Context, txHash string) (uint64, error) {
	a.blockCalls++
	return a.burnBlock, a.blockErr
}

func (a *c13BurnAdapter) VerifyBurnTransaction(ctx context.Context, req *BurnVerificationRequest) (bool, error) {
	a.verifyCalls++
	a.lastReq = req
	return a.verifyResult, a.verifyErr
}

func c13SetupUnlock(t *testing.T) (*AssetLockManager, *c13BurnAdapter) {
	t.Helper()
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	t.Cleanup(func() { b.Stop(context.Background()) })
	src := &trackingAdapter{chainID: "source-chain"}
	dst := &c13BurnAdapter{trackingAdapter: &trackingAdapter{chainID: "target-chain"}, burnBlock: 5, verifyResult: true}
	b.adapters["source-chain"] = src
	b.adapters["target-chain"] = dst
	return NewAssetLockManager(b, types.Address{}), dst
}

func TestGHSAXwvpC13UnlockRequiresVerifiedBurnInclusion(t *testing.T) {
	ctx := context.Background()

	t.Run("matching verified burn unlocks", func(t *testing.T) {
		alm, adapter := c13SetupUnlock(t)
		lock := insertBurnedLock(alm, "lock-c13-ok", "source-chain", "target-chain")
		lock.BurnTxHash = "0xburn-ok"
		if err := alm.UnlockAsset(ctx, lock.ID, 5); err != nil {
			t.Fatalf("UnlockAsset: %v", err)
		}
		if adapter.blockCalls != 1 || adapter.verifyCalls != 1 {
			t.Fatalf("burn verification calls: block=%d verify=%d, want 1/1", adapter.blockCalls, adapter.verifyCalls)
		}
		if adapter.lastReq == nil || adapter.lastReq.LockID != lock.ID ||
			adapter.lastReq.Token != lock.TokenAddress || adapter.lastReq.Owner != lock.Owner ||
			adapter.lastReq.Amount.Cmp(lock.Amount) != 0 {
			t.Fatalf("burn verification request missing lock binding: %+v", adapter.lastReq)
		}
	})

	t.Run("block mismatch rejects", func(t *testing.T) {
		alm, adapter := c13SetupUnlock(t)
		lock := insertBurnedLock(alm, "lock-c13-block", "source-chain", "target-chain")
		lock.BurnTxHash = "0xburn-block"
		if err := alm.UnlockAsset(ctx, lock.ID, 6); err == nil {
			t.Fatal("UnlockAsset accepted burn block mismatch")
		}
		if adapter.verifyCalls != 0 {
			t.Fatalf("VerifyBurnTransaction called %d times on block mismatch", adapter.verifyCalls)
		}
		got, _ := alm.GetLock(lock.ID)
		if got.Status != LockStatusBurned {
			t.Fatalf("status mutated on failed unlock: %d", got.Status)
		}
	})

	t.Run("missing burn tx hash rejects", func(t *testing.T) {
		alm, adapter := c13SetupUnlock(t)
		lock := insertBurnedLock(alm, "lock-c13-notx", "source-chain", "target-chain")
		lock.BurnTxHash = ""
		if err := alm.UnlockAsset(ctx, lock.ID, 5); err == nil {
			t.Fatal("UnlockAsset accepted missing burn tx hash")
		}
		if adapter.blockCalls != 0 {
			t.Fatalf("block lookup called %d times with empty burn hash", adapter.blockCalls)
		}
	})

	t.Run("unverified burn rejects", func(t *testing.T) {
		alm, adapter := c13SetupUnlock(t)
		lock := insertBurnedLock(alm, "lock-c13-verify", "source-chain", "target-chain")
		lock.BurnTxHash = "0xburn-bad"
		adapter.verifyResult = false
		if err := alm.UnlockAsset(ctx, lock.ID, 5); err == nil {
			t.Fatal("UnlockAsset accepted unverified burn")
		}
		adapter.verifyResult = true
		adapter.verifyErr = errors.New("rpc down")
		if err := alm.UnlockAsset(ctx, lock.ID, 5); err == nil {
			t.Fatal("UnlockAsset accepted burn verification error")
		}
	})

	t.Run("lookup error rejects", func(t *testing.T) {
		alm, adapter := c13SetupUnlock(t)
		lock := insertBurnedLock(alm, "lock-c13-lookup", "source-chain", "target-chain")
		lock.BurnTxHash = "0xburn-lookuperr"
		adapter.blockErr = fmt.Errorf("rpc unavailable")
		if err := alm.UnlockAsset(ctx, lock.ID, 5); err == nil {
			t.Fatal("UnlockAsset accepted burn lookup error")
		}
	})
}

func TestGHSAXwvpC13EventLogIndexDistinguishesEventsAndNonceIsMonotonic(t *testing.T) {
	id1 := computeBridgeMessageID("0xtx", 100, "0xblock", "burn", "0xuser", "quantaureum", 0)
	id2 := computeBridgeMessageID("0xtx", 100, "0xblock", "burn", "0xuser", "quantaureum", 1)
	if id1 == id2 {
		t.Fatal("computeBridgeMessageID omitted logIndex")
	}
	n1, err := eventNonce(100, 0)
	if err != nil {
		t.Fatalf("eventNonce(100,0): %v", err)
	}
	n2, err := eventNonce(100, 1)
	if err != nil {
		t.Fatalf("eventNonce(100,1): %v", err)
	}
	n3, err := eventNonce(101, 0)
	if err != nil {
		t.Fatalf("eventNonce(101,0): %v", err)
	}
	if !(n1 < n2 && n2 < n3) {
		t.Fatalf("event nonces not monotonic: %d %d %d", n1, n2, n3)
	}
	if n1 == 0 {
		t.Fatal("zero event nonce")
	}
}

func TestGHSAXwvpC13HandleBridgeEventIsIdempotentAfterWatcherRetry(t *testing.T) {
	cfg := DefaultBridgeConfig()
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	t.Cleanup(func() { b.Stop(context.Background()) })
	adapter := &trackingAdapter{chainID: "source-chain"}
	b.adapters["source-chain"] = adapter
	msg := &BridgeMessage{
		ID:            "event-c13-idem",
		SourceChain:   "source-chain",
		TargetChain:   "target-chain",
		SourceAddress: "0xowner",
		TargetAddress: "0xrecipient",
		AssetType:     AssetTypeNative,
		Amount:        "10",
		Nonce:         1,
		MessageType:   MessageTypeAssetTransfer,
		Timestamp:     1,
	}
	b.mu.Lock()
	b.messages[msg.ID] = msg
	b.mu.Unlock()
	adapter.mu.Lock()
	before := len(adapter.submitCalls)
	adapter.mu.Unlock()
	if err := b.handleBridgeEvent(msg); err != nil {
		t.Fatalf("handleBridgeEvent on stored message: %v", err)
	}
	adapter.mu.Lock()
	after := len(adapter.submitCalls)
	adapter.mu.Unlock()
	if after != before {
		t.Fatalf("handleBridgeEvent re-submitted stored message: calls %d -> %d", before, after)
	}
}
