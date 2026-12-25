package bridge

import (
	"context"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/quantaureum/qau/types"
)

func TestGHSAXwvpBridgeAPIEmptyKeyFailsClosed(t *testing.T) {
	qb := NewQuantumBridge(DefaultBridgeConfig()).(*QuantumBridge)
	api := NewBridgeAPI(qb, nil, nil, nil, "")
	called := false
	h := api.authenticate(func(http.ResponseWriter, *http.Request) { called = true })

	req := httptest.NewRequest(http.MethodGet, "/api/v1/bridge/status", nil)
	req.RemoteAddr = "10.9.9.9:1234"
	req.Header.Set("X-API-Key", "")
	rr := httptest.NewRecorder()
	h(rr, req)
	if called {
		t.Fatal("handler called with empty configured API key")
	}
	if rr.Code == http.StatusOK {
		t.Fatalf("empty configured API key status = %d, want rejection", rr.Code)
	}

	api2 := NewBridgeAPI(qb, nil, nil, nil, "secret-key")
	h2 := api2.authenticate(func(http.ResponseWriter, *http.Request) { called = true })
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/bridge/status", nil)
	req2.RemoteAddr = "10.9.9.10:1234"
	rr2 := httptest.NewRecorder()
	h2(rr2, req2)
	if called || rr2.Code != http.StatusUnauthorized {
		t.Fatalf("missing header: called=%v status=%d, want 401", called, rr2.Code)
	}
}

func TestGHSAXwvpRefundRequiresConfirmedLockEvidence(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	b.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}
	alm := NewAssetLockManager(b, types.Address{})

	lock := &AssetLock{
		ID:           "unconfirmed-refund",
		SourceChain:  "source-chain",
		TargetChain:  "target-chain",
		AssetType:    AssetTypeQRC20,
		TokenAddress: types.Address{0x11},
		Amount:       big.NewInt(1000),
		Owner:        types.Address{0xAA},
		Recipient:    types.Address{0xBB},
		Status:       LockStatusFailed,
		FailedAt:     time.Now().Unix(),
		FailedReason: "never confirmed",
	}
	alm.mu.Lock()
	alm.locks[lock.ID] = lock
	alm.locksByStatus[LockStatusFailed] = map[string]bool{lock.ID: true}
	alm.mu.Unlock()

	err := alm.refundFailedLockLegacy(context.Background(), lock.ID)
	if err == nil || !strings.Contains(err.Error(), "confirmed source-chain lock evidence") {
		t.Fatalf("unconfirmed refund err = %v, want evidence rejection", err)
	}
	got, _ := alm.GetLock(lock.ID)
	if got.Status != LockStatusFailed {
		t.Fatalf("unconfirmed lock status = %d, want Failed", got.Status)
	}
}
