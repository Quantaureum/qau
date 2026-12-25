// Quantaureum Node source, version 1.0.0.
// Regression tests for GHSA-gmm8-xh55-8xj8 (QNT-04).
//
// Defect: all four AssetLock lifecycle flows (mint/burn/unlock/refund)
// built unsigned messages that the bridge signature gate always rejected,
// so locked assets had no release path (permanent lockup).
//
// Fix: an internal lifecycle submission lane, reachable ONLY from the four
// lifecycle methods of the AssetLock state machine, gated by strict
// invariants (unsigned message, type/ID whitelist, lock-evidence field
// binding, armed lane) and failing closed with metrics + audit logs on
// every violation. External submission paths keep full quantum-signature
// verification.
package bridge

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/types"
)

// gmm8SetupBridge builds a QuantumBridge with tracking adapters on
// "source-chain"/"target-chain" and an AssetLockManager (which arms the
// internal lifecycle lane). Returns the tracking target adapter so tests
// can assert ExecuteMessage calls.
func gmm8SetupBridge(t *testing.T) (*QuantumBridge, *AssetLockManager, *trackingAdapter, *trackingAdapter) {
	t.Helper()
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	t.Cleanup(func() { b.Stop(context.Background()) })

	src := &trackingAdapter{chainID: "source-chain"}
	dst := &trackingAdapter{chainID: "target-chain"}
	b.adapters["source-chain"] = src
	b.adapters["target-chain"] = dst

	alm := NewAssetLockManager(b, types.Address{})
	return b, alm, src, dst
}

// gmm8StoredMessage fetches the stored bridge message (deep copy preserves
// the unexported internalLifecycle lane flag) and asserts it exists.
func gmm8StoredMessage(t *testing.T, b *QuantumBridge, id string) *BridgeMessage {
	t.Helper()
	msg, err := b.GetMessage(context.Background(), id)
	if err != nil {
		t.Fatalf("message %s not stored in bridge: %v", id, err)
	}
	return msg
}

// gmm8ProcessToExecuted drives ProcessMessage on the stored message and
// asserts the full PENDING → VERIFIED → EXECUTED transition succeeded.
func gmm8ProcessToExecuted(t *testing.T, b *QuantumBridge, id string) {
	t.Helper()
	msg := gmm8StoredMessage(t, b, id)
	if !msg.internalLifecycle {
		t.Fatalf("message %s lost its internalLifecycle lane flag", id)
	}
	if msg.Status != MessageStatusPending {
		t.Fatalf("message %s expected PENDING after submission, got %s", id, msg.Status)
	}
	if err := b.ProcessMessage(context.Background(), msg); err != nil {
		t.Fatalf("ProcessMessage failed for internal-lane message %s: %v", id, err)
	}
	got := gmm8StoredMessage(t, b, id)
	if got.Status != MessageStatusExecuted {
		t.Fatalf("message %s expected EXECUTED after processing, got %s", id, got.Status)
	}
}

// TestGHSA_GMM8_LifecycleE2E covers the four lifecycle flows end to end:
// construct → submit via the internal lane → (signature gate skipped by
// lane invariants) → ProcessMessage executes → lock state transitions.
func TestGHSA_GMM8_LifecycleE2E(t *testing.T) {
	ctx := context.Background()

	t.Run("mint executes and marks lock Minted", func(t *testing.T) {
		b, alm, _, dst := gmm8SetupBridge(t)
		insertLockedLock(alm, "lock-gmm8-mint", "source-chain", "target-chain")

		if err := alm.MintAsset(ctx, "lock-gmm8-mint"); err != nil {
			t.Fatalf("MintAsset should succeed on the internal lane: %v", err)
		}
		lock, ok := alm.GetLock("lock-gmm8-mint")
		if !ok || lock.Status != LockStatusMinted {
			t.Fatalf("lock should be Minted after successful mint submission, got %+v (ok=%v)", lock, ok)
		}

		id := "lock-gmm8-mint-mint"
		msg := gmm8StoredMessage(t, b, id)
		if len(msg.QuantumSignature) != 0 || len(msg.QuantumPublicKey) != 0 {
			t.Fatal("internal-lane mint message must remain unsigned")
		}
		gmm8ProcessToExecuted(t, b, id)
		found := false
		for _, callID := range dst.executeCalls {
			if callID == id {
				found = true
			}
		}
		if !found {
			t.Fatal("target adapter never received the mint message for execution")
		}
	})

	t.Run("burn executes and marks lock Burned", func(t *testing.T) {
		b, alm, src, _ := gmm8SetupBridge(t)
		insertMintedLock(alm, "lock-gmm8-burn", "source-chain", "target-chain")

		if err := alm.BurnAsset(ctx, "lock-gmm8-burn"); err != nil {
			t.Fatalf("BurnAsset should succeed on the internal lane: %v", err)
		}
		lock, ok := alm.GetLock("lock-gmm8-burn")
		if !ok || lock.Status != LockStatusBurnPending {
			t.Fatalf("lock should be BurnPending after burn submission (Burned requires verified inclusion), got %+v (ok=%v)", lock, ok)
		}

		id := "lock-gmm8-burn-burn"
		gmm8StoredMessage(t, b, id)
		gmm8ProcessToExecuted(t, b, id)
		// The burn message's target chain is the lock's SOURCE chain — that
		// is where the wrapped-asset burn instruction executes.
		found := false
		for _, callID := range src.executeCalls {
			if callID == id {
				found = true
			}
		}
		if !found {
			t.Fatal("source-chain adapter never received the burn message for execution")
		}
	})

	t.Run("unlock executes and marks lock Unlocked", func(t *testing.T) {
		b, alm, src, _ := gmm8SetupBridge(t)
		insertBurnedLock(alm, "lock-gmm8-unlock", "source-chain", "target-chain")

		if err := alm.UnlockAsset(ctx, "lock-gmm8-unlock", 1); err != nil {
			t.Fatalf("UnlockAsset should succeed on the internal lane: %v", err)
		}
		lock, ok := alm.GetLock("lock-gmm8-unlock")
		if !ok || lock.Status != LockStatusUnlocked {
			t.Fatalf("lock should be Unlocked after successful unlock submission, got %+v (ok=%v)", lock, ok)
		}

		id := "lock-gmm8-unlock-unlock"
		gmm8StoredMessage(t, b, id)
		gmm8ProcessToExecuted(t, b, id)
		// The unlock releases funds on the lock's SOURCE chain.
		found := false
		for _, callID := range src.executeCalls {
			if callID == id {
				found = true
			}
		}
		if !found {
			t.Fatal("source-chain adapter never received the unlock message for execution")
		}
	})

	t.Run("refund executes and marks lock Refunded", func(t *testing.T) {
		b, alm, src, _ := gmm8SetupBridge(t)
		insertFailedLock(alm, "lock-gmm8-refund", "source-chain", "target-chain",
			"mint submit failed: simulated (was Locked)")

		// R35-P0-13: external refund entry points are authorized-only; the
		// internal timeout-watcher path (refundFailedLockLegacy) is the
		// caller exercised here, same as production.
		if err := alm.refundFailedLockLegacy(ctx, "lock-gmm8-refund"); err != nil {
			t.Fatalf("refundFailedLockLegacy should succeed on the internal lane: %v", err)
		}
		lock, ok := alm.GetLock("lock-gmm8-refund")
		if !ok || lock.Status != LockStatusRefunded {
			t.Fatalf("lock should be Refunded after successful refund submission, got %+v (ok=%v)", lock, ok)
		}

		id := "lock-gmm8-refund-refund"
		gmm8StoredMessage(t, b, id)
		gmm8ProcessToExecuted(t, b, id)
		found := false
		for _, callID := range src.executeCalls {
			if callID == id {
				found = true
			}
		}
		if !found {
			t.Fatal("source-chain adapter never received the refund message for execution")
		}
	})

	t.Run("accepted outcome metric increments per kind", func(t *testing.T) {
		b, alm, _, _ := gmm8SetupBridge(t)
		insertLockedLock(alm, "lock-gmm8-metric", "source-chain", "target-chain")

		before := testutil.ToFloat64(b.metrics.InternalLifecycleMessagesTotal.WithLabelValues("mint", "accepted"))
		if err := alm.MintAsset(ctx, "lock-gmm8-metric"); err != nil {
			t.Fatalf("MintAsset failed: %v", err)
		}
		after := testutil.ToFloat64(b.metrics.InternalLifecycleMessagesTotal.WithLabelValues("mint", "accepted"))
		if after-before != 1 {
			t.Fatalf("accepted metric delta = %v, want 1", after-before)
		}
	})
}

// TestGHSA_GMM8_ForgeryNegatives proves that external submitters cannot
// forge "internal" lifecycle messages:
//   - through the exported SubmitMessage (the only external entry point),
//   - through the bridge HTTP API (POST /api/v1/bridge/message),
//   - by smuggling signatures onto the internal lane,
//   - by tampering with the lock-evidence binding,
//   - by using the lane while it is disarmed.
func TestGHSA_GMM8_ForgeryNegatives(t *testing.T) {
	ctx := context.Background()

	lifecycleShaped := func() *BridgeMessage {
		// Exact shape of an internal mint message (no signature).
		return &BridgeMessage{
			ID:            "lock-forged-mint",
			SourceChain:   "source-chain",
			TargetChain:   "target-chain",
			SourceAddress: types.Address{0xAA}.ToHexAddress(),
			TargetAddress: types.Address{0xBB}.ToHexAddress(),
			AssetType:     AssetTypeQRC20,
			AssetID:       types.Address{0x11}.ToHexAddress(),
			Amount:        "1000",
			MessageType:   MessageTypeAssetTransfer,
			Status:        MessageStatusPending,
			Nonce:         777,
			Timestamp:     time.Now().Unix(),
		}
	}

	t.Run("exported SubmitMessage rejects unsigned lifecycle-shaped message", func(t *testing.T) {
		b, _, _, _ := gmm8SetupBridge(t)
		err := b.SubmitMessage(ctx, lifecycleShaped())
		if err == nil {
			t.Fatal("SubmitMessage must reject an unsigned lifecycle-shaped message")
		}
		if !strings.Contains(err.Error(), "quantum signature is required") {
			t.Fatalf("expected quantum-signature rejection, got: %v", err)
		}
	})

	t.Run("bridge HTTP API rejects internal-shaped message", func(t *testing.T) {
		b, alm, _, _ := gmm8SetupBridge(t)
		api := NewBridgeAPI(b, nil, alm, nil, "test-key")

		body, err := json.Marshal(lifecycleShaped())
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/bridge/message", strings.NewReader(string(body)))
		req.Header.Set("X-API-Key", "test-key")
		req.RemoteAddr = "192.0.2.10:1234"
		rr := httptest.NewRecorder()
		api.handleMessage(rr, req)

		if rr.Code == http.StatusOK {
			t.Fatalf("HTTP API accepted an internal-shaped unsigned message (status %d)", rr.Code)
		}
		if _, gerr := b.GetMessage(ctx, "lock-forged-mint"); gerr == nil {
			t.Fatal("forged message was stored in the bridge despite rejection")
		}
	})

	t.Run("internal lane rejects smuggled signature", func(t *testing.T) {
		b, alm, _, _ := gmm8SetupBridge(t)
		lock := insertLockedLock(alm, "lock-smuggled", "source-chain", "target-chain")

		msg := &BridgeMessage{
			ID:            "lock-smuggled-mint",
			SourceChain:   "source-chain",
			TargetChain:   "target-chain",
			SourceAddress: types.Address{0xAA}.ToHexAddress(),
			TargetAddress: types.Address{0xBB}.ToHexAddress(),
			AssetType:     AssetTypeQRC20,
			AssetID:       types.Address{0x11}.ToHexAddress(),
			Amount:        "1000",
			MessageType:   MessageTypeAssetTransfer,
			Nonce:         778,
			Timestamp:     time.Now().Unix(),
			// Smuggled signature material — must be rejected on the
			// internal lane (no verifier exists for it there).
			QuantumSignature: []byte{0x01},
		}
		ev := lockEvidence(lock, "mint")
		if err := b.submitInternalLifecycleMessage(ctx, msg, ev); err == nil {
			t.Fatal("internal lane must reject a message carrying a signature")
		} else if !strings.Contains(err.Error(), "must not carry a quantum signature") {
			t.Fatalf("unexpected rejection reason: %v", err)
		}
	})

	t.Run("internal lane rejects evidence tampering", func(t *testing.T) {
		b, alm, _, _ := gmm8SetupBridge(t)
		lock := insertLockedLock(alm, "lock-tamper", "source-chain", "target-chain")

		msg := &BridgeMessage{
			ID:            "lock-tamper-mint",
			SourceChain:   "source-chain",
			TargetChain:   "target-chain",
			SourceAddress: types.Address{0xAA}.ToHexAddress(),
			TargetAddress: types.Address{0xBB}.ToHexAddress(),
			AssetType:     AssetTypeQRC20,
			AssetID:       types.Address{0x11}.ToHexAddress(),
			Amount:        "999999", // tampered: lock amount is 1000
			MessageType:   MessageTypeAssetTransfer,
			Nonce:         779,
			Timestamp:     time.Now().Unix(),
		}
		ev := lockEvidence(lock, "mint")

		before := testutil.ToFloat64(b.metrics.InternalLifecycleMessagesTotal.WithLabelValues("mint", "rejected"))
		err := b.submitInternalLifecycleMessage(ctx, msg, ev)
		after := testutil.ToFloat64(b.metrics.InternalLifecycleMessagesTotal.WithLabelValues("mint", "rejected"))

		if err == nil {
			t.Fatal("internal lane must reject a message whose amount diverges from the lock evidence")
		}
		if !strings.Contains(err.Error(), "does not match lock evidence") {
			t.Fatalf("unexpected rejection reason: %v", err)
		}
		if after-before != 1 {
			t.Fatalf("rejected metric delta = %v, want 1", after-before)
		}
	})

	t.Run("internal lane rejects ID/kind mismatch", func(t *testing.T) {
		b, alm, _, _ := gmm8SetupBridge(t)
		insertLockedLock(alm, "lock-idpair", "source-chain", "target-chain")

		msg := &BridgeMessage{
			ID:            "lock-other-mint", // does not match evidence lock ID
			SourceChain:   "source-chain",
			TargetChain:   "target-chain",
			SourceAddress: types.Address{0xAA}.ToHexAddress(),
			TargetAddress: types.Address{0xBB}.ToHexAddress(),
			AssetType:     AssetTypeQRC20,
			AssetID:       types.Address{0x11}.ToHexAddress(),
			Amount:        "1000",
			MessageType:   MessageTypeAssetTransfer,
			Nonce:         780,
			Timestamp:     time.Now().Unix(),
		}
		ev := lockEvidence(alm.locks["lock-idpair"], "mint")
		if err := b.submitInternalLifecycleMessage(ctx, msg, ev); err == nil {
			t.Fatal("internal lane must reject a message whose ID does not match the evidence lock")
		}
	})

	t.Run("disarmed lane rejects everything", func(t *testing.T) {
		cfg := DefaultBridgeConfig()
		cfg.ConfirmationsRequired = 0
		b := NewQuantumBridge(cfg).(*QuantumBridge)
		defer b.Stop(context.Background())
		// No AssetLockManager constructed → lane stays disarmed.
		b.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}
		b.adapters["target-chain"] = &trackingAdapter{chainID: "target-chain"}

		msg := &BridgeMessage{
			ID:            "lock-disarmed-mint",
			SourceChain:   "source-chain",
			TargetChain:   "target-chain",
			SourceAddress: types.Address{0xAA}.ToHexAddress(),
			TargetAddress: types.Address{0xBB}.ToHexAddress(),
			AssetType:     AssetTypeQRC20,
			AssetID:       types.Address{0x11}.ToHexAddress(),
			Amount:        "1000",
			MessageType:   MessageTypeAssetTransfer,
			Nonce:         781,
			Timestamp:     time.Now().Unix(),
		}
		ev := &lifecycleLockEvidence{
			LockID:      "lock-disarmed",
			Kind:        "mint",
			SourceChain: "source-chain",
			TargetChain: "target-chain",
			Owner:       types.Address{0xAA},
			Recipient:   types.Address{0xBB},
			Token:       types.Address{0x11},
			AssetType:   AssetTypeQRC20,
			Amount:      bigNewInt(1000),
		}
		if err := b.submitInternalLifecycleMessage(context.Background(), msg, ev); err == nil {
			t.Fatal("disarmed lane must reject internal lifecycle messages")
		} else if !strings.Contains(err.Error(), "not armed") {
			t.Fatalf("unexpected rejection reason: %v", err)
		}
	})

	t.Run("refund of minted lock without burn proof rejected at lane", func(t *testing.T) {
		b, alm, _, _ := gmm8SetupBridge(t)
		insertFailedLock(alm, "lock-h06", "source-chain", "target-chain",
			"burn submit failed: simulated (was Minted)")
		// Simulate a minted lock that failed without a burn proof.
		alm.mu.Lock()
		alm.locks["lock-h06"].MintedAt = time.Now().Unix()
		alm.locks["lock-h06"].MintTxHash = "lock-h06-mint"
		alm.mu.Unlock()

		msg := &BridgeMessage{
			ID:            "lock-h06-refund",
			SourceChain:   "target-chain",
			TargetChain:   "source-chain",
			SourceAddress: types.Address{0xAA}.ToHexAddress(),
			TargetAddress: types.Address{0xAA}.ToHexAddress(),
			AssetType:     AssetTypeQRC20,
			AssetID:       types.Address{0x11}.ToHexAddress(),
			Amount:        "1000",
			MessageType:   MessageTypeAssetTransfer,
			Nonce:         782,
			Timestamp:     time.Now().Unix(),
		}
		ev := lockEvidence(alm.locks["lock-h06"], "refund")
		if err := b.submitInternalLifecycleMessage(context.Background(), msg, ev); err == nil {
			t.Fatal("internal lane must reject a refund of a minted lock without a burn proof (BRIDGE-H06)")
		} else if !strings.Contains(err.Error(), "BRIDGE-H06") {
			t.Fatalf("unexpected rejection reason: %v", err)
		}
	})
}

// TestGHSA_GMM8_ExternalSignedMessageNoRegress proves the external lane's
// signature semantics are unchanged: a properly signed message from a
// trusted validator key is accepted, and a tampered signature is rejected.
func TestGHSA_GMM8_ExternalSignedMessageNoRegress(t *testing.T) {
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	defer b.Stop(context.Background())
	if err := b.Initialize(context.Background()); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	b.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}

	keyPair, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	b.SetTrustedValidatorKeys([][]byte{keyPair.Public.Bytes()})
	callerAddr := keyPair.Public.Address().ToHexAddress()

	newMsg := func() *BridgeMessage {
		return &BridgeMessage{
			ID:            "gmm8-external-signed",
			SourceChain:   "source-chain",
			TargetChain:   "target-chain",
			SourceAddress: callerAddr,
			TargetAddress: "0xRecipient",
			AssetType:     AssetTypeNative,
			AssetID:       "QAU",
			Amount:        "1000000000000000000",
			MessageType:   MessageTypeAssetTransfer,
			Nonce:         42,
			Timestamp:     time.Now().Unix(),
			BlockNumber:   100,
			Status:        MessageStatusPending,
		}
	}

	// Valid signature → accepted (external lane unchanged).
	msg := newMsg()
	signH01Message(t, b, msg, keyPair)
	if err := b.SubmitMessage(context.Background(), msg); err != nil {
		t.Fatalf("SubmitMessage should accept a properly signed external message: %v", err)
	}

	// Tampered signature → rejected (external lane unchanged).
	bad := newMsg()
	bad.Nonce = 43
	signH01Message(t, b, bad, keyPair)
	bad.Amount = "2000000000000000000" // flip a signed field after signing
	if err := b.SubmitMessage(context.Background(), bad); err == nil {
		t.Fatal("SubmitMessage must reject a message whose signed fields were tampered with")
	}
}

// TestGHSA_GMM8_ProductionAdapterLaneGates asserts the lane gates inside
// the PRODUCTION adapters (not just test mocks): an internal-lane message
// is accepted by VerifyMessage/ExecuteMessage without a signature, while
// the identical message without the lane flag is rejected — proving the
// gate cannot be widened by external data (the flag is unexported and set
// only by the internal lane at submission).
func TestGHSA_GMM8_ProductionAdapterLaneGates(t *testing.T) {
	ctx := context.Background()
	cfg := DefaultBridgeConfig()
	cfg.NodeURLs = map[ChainID]string{
		"quantaureum": "http://localhost:8545",
		"ethereum":    "http://localhost:8546",
	}
	cfg.BridgeContractAddresses = map[ChainID]string{
		"quantaureum": "0xBridgeQau",
		"ethereum":    "0xBridgeEth",
	}
	cfg.InitializerAddress = "0xInitializer"
	qb := NewQuantumBridge(cfg).(*QuantumBridge)
	defer qb.Stop(ctx)
	if err := qb.Initialize(ctx); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	qauAdapter := qb.adapters["quantaureum"].(*QuantaureumChainAdapter)
	ethAdapter := qb.adapters["ethereum"].(*ExternalChainAdapter)

	newMsg := func(internal bool) *BridgeMessage {
		msg := &BridgeMessage{
			ID:            "lock-prod-mint",
			SourceChain:   "ethereum",
			TargetChain:   "quantaureum",
			SourceAddress: types.Address{0xAA}.ToHexAddress(),
			TargetAddress: types.Address{0xBB}.ToHexAddress(),
			AssetType:     AssetTypeQRC20,
			AssetID:       types.Address{0x11}.ToHexAddress(),
			Amount:        "1000",
			MessageType:   MessageTypeAssetTransfer,
			Nonce:         900,
			Timestamp:     time.Now().Unix(),
			Status:        MessageStatusPending,
		}
		msg.internalLifecycle = internal
		return msg
	}

	for _, tc := range []struct {
		name    string
		adapter ChainAdapter
	}{
		{"quantaureum adapter", qauAdapter},
		{"external adapter", ethAdapter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Internal-lane message: accepted without any signature.
			internal := newMsg(true)
			ok, err := tc.adapter.VerifyMessage(ctx, internal)
			if err != nil || !ok {
				t.Fatalf("VerifyMessage should accept an internal-lane message without a signature (ok=%v, err=%v)", ok, err)
			}
			ok, err = tc.adapter.ExecuteMessage(ctx, internal)
			if err != nil || !ok {
				t.Fatalf("ExecuteMessage should execute an internal-lane message (ok=%v, err=%v)", ok, err)
			}

			// Same message without the lane flag: signature gate must fire.
			external := newMsg(false)
			if _, err := tc.adapter.VerifyMessage(ctx, external); err == nil {
				t.Fatal("VerifyMessage must reject an unsigned message without the internal-lane flag")
			}
			if _, err := tc.adapter.ExecuteMessage(ctx, external); err == nil {
				t.Fatal("ExecuteMessage must reject an unsigned message without the internal-lane flag")
			}
		})
	}
}

// gmm8LaneScan is the violation collector shared by the call-graph guard
// and its self-test (R2 follow-up: the collector is a named function so the
// guard's own detection logic can be unit-tested against hand-built AST
// samples without placing forged patterns in production files).
type gmm8LaneScan struct {
	// SubmitCallers / ArmCallers map "caller function" -> file for calls to
	// the two lane entry points.
	SubmitCallers map[string]string
	ArmCallers    map[string]string
	// FlagAssignSites records every function that ASSIGNS the unexported
	// internalLifecycle lane flag via a selector expression
	// (msg.internalLifecycle = ...). Only submitMessageWithLane may do this.
	FlagAssignSites map[string]string
	// FlagLitSites records composite-literal lane-flag constructions —
	// the forgery shapes the R2 and R3 reviews proved MISSED by earlier
	// collectors: a keyed field initializer `&BridgeMessage{internalLifecycle:
	// true}`, a whole-struct overwrite `*msg = BridgeMessage{internalLifecycle:
	// true}`, and a POSITIONAL BridgeMessage literal (`internalLifecycle`
	// is the struct's last field). No production site may construct the
	// flag through a composite literal — keyed or positional. Two declared
	// boundaries are NOT detected at the syntax level (see scanNode's
	// CompositeLit case): elided-type literals and alias-indirect literals
	// (R4) — both are backstopped at runtime by the P2-1 content
	// re-binding.
	FlagLitSites map[string]string
}

func newGmm8LaneScan() *gmm8LaneScan {
	return &gmm8LaneScan{
		SubmitCallers:   map[string]string{},
		ArmCallers:      map[string]string{},
		FlagAssignSites: map[string]string{},
		FlagLitSites:    map[string]string{},
	}
}

// scanNode collects lane calls, lane-flag selector assignments and
// lane-flag composite-literal keys under the given caller attribution.
func (s *gmm8LaneScan) scanNode(caller, file string, n ast.Node) {
	ast.Inspect(n, func(inner ast.Node) bool {
		switch v := inner.(type) {
		case *ast.CallExpr:
			switch sel := v.Fun.(type) {
			case *ast.SelectorExpr:
				s.recordCall(sel.Sel.Name, caller, file)
			case *ast.Ident:
				s.recordCall(sel.Name, caller, file)
			}
		case *ast.AssignStmt:
			for _, lhs := range v.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "internalLifecycle" {
					s.FlagAssignSites[caller] = file
				}
			}
		case *ast.CompositeLit:
			// Guard scope (R2+R3): BOTH literal shapes —
			//   (a) a keyed field `internalLifecycle: ...` on ANY composite
			//       literal (defense over precision: the field name is
			//       unique to BridgeMessage in this package), standing
			//       alone or as the RHS of a whole-struct assignment;
			//   (b) a POSITIONAL BridgeMessage literal — internalLifecycle
			//       is the struct's last field, so
			//       `BridgeMessage{v1, ..., vN, true}` sets it without any
			//       key. Go forbids mixing keyed and positional elements,
			//       so "no KeyValueExpr present" == all positional.
			// KNOWN BOUNDARIES (declared, not detected by the current
			// single-pass collector):
			//   - elided-type literals (Type == nil, e.g. a BridgeMessage
			//     element inside a typed slice `[]*BridgeMessage{{...}}`);
			//   - alias-indirect literals (R4/R5): with `type BM =
			//     BridgeMessage`, a POSITIONAL `BM{"a", true}` has
			//     Type == Ident("BM") and escapes the BridgeMessage gate
			//     above. Widening the positional gate to aliases is
			//     FEASIBLE but NOT IMPLEMENTED here: the alias set usable
			//     in this package is enumerable (a BridgeMessage alias
			//     reachable from package bridge can only be declared in
			//     package bridge — a cross-package declaration would be an
			//     import cycle), via a cross-file alias pre-pass (TypeSpec
			//     with Assign token, RHS Ident("BridgeMessage")) feeding a
			//     widened pass-2 positional gate; the single-pass collector
			//     does not implement it (shadowing precision tradeoffs).
			//     Keyed literals through an alias REMAIN caught by the
			//     type-agnostic key check below.
			// Neither boundary is instantiated in the current tree. The
			// residual risk is bounded at runtime — any such value still
			// flows through submitMessageWithLane's lane gate and the P2-1
			// content re-binding (ProcessMessage / VERIFIED retry), which
			// reject divergent payloads fail-closed.
			for _, elt := range v.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "internalLifecycle" {
						s.FlagLitSites[caller] = file
					}
				}
			}
			if id, ok := v.Type.(*ast.Ident); ok && id.Name == "BridgeMessage" && len(v.Elts) > 0 {
				allPositional := true
				for _, elt := range v.Elts {
					if _, isKV := elt.(*ast.KeyValueExpr); isKV {
						allPositional = false
						break
					}
				}
				if allPositional {
					s.FlagLitSites[caller] = file
				}
			}
		}
		return true
	})
}

func (s *gmm8LaneScan) recordCall(callee, caller, file string) {
	switch callee {
	case "submitInternalLifecycleMessage":
		s.SubmitCallers[caller] = file
	case "armInternalLifecycleLane":
		s.ArmCallers[caller] = file
	}
}

// scanFile walks one parsed production file: FuncDecls attribute to their
// own names (FuncLits nested inside inherit the enclosing function), while
// package-level GenDecl value specs — FuncLit initializers such as
// `var x = func() { ... }()` — attribute to "<pkg-level>".
func (s *gmm8LaneScan) scanFile(file *ast.File, path string) {
	for _, decl := range file.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, val := range vs.Values {
					s.scanNode("<pkg-level>", path, val)
				}
			}
			continue
		}
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			s.scanNode(fn.Name.Name, path, fn.Body)
		}
	}
}

// TestGHSA_GMM8_InternalLaneCallGraphGuard is the executable call-graph
// assertion required by the fix design: the internal lifecycle lane must be
// reachable ONLY from the AssetLock state machine. It parses every
// production source file of the bridge package and fails if:
//   - submitInternalLifecycleMessage is called from anything other than
//     MintAsset / BurnAsset / UnlockAsset / refundFailedLockLegacy;
//   - armInternalLifecycleLane is called from anything other than
//     NewAssetLockManager;
//   - the HTTP API surface (bridge_api.go) references the lane at all;
//   - the internalLifecycle lane flag is assigned anywhere other than
//     submitMessageWithLane (R1 follow-up P3-1: this closes the blind
//     spots of the original FuncDecl-only walk — package-level FuncLit
//     initializers are scanned separately and any lane call or lane-flag
//     assignment inside them is a violation);
//   - the internalLifecycle flag is constructed through a composite
//     literal anywhere in production code — keyed field key OR positional
//     value (R2+R3 follow-up: covers the forgery shapes proven MISSED by
//     earlier collectors — a field init `&BridgeMessage{internalLifecycle:
//     true}`, the whole-struct overwrite `*msg = BridgeMessage{
//     internalLifecycle: true}`, and a positional BridgeMessage literal
//     setting the trailing flag field; elided-type literals are a declared
//     boundary backstopped at runtime by the P2-1 re-binding; the
//     collector itself is unit-tested against hand-built AST samples in
//     TestGHSA_GMM8_GuardCollectorCatchesLiteralForgeries).
//
// A future in-package caller outside the allowlist trips this test, keeping
// the "external data cannot reach the internal lane" red line enforced by
// CI, not just by convention.
func TestGHSA_GMM8_InternalLaneCallGraphGuard(t *testing.T) {
	allowedSubmit := map[string]bool{
		"MintAsset":              true,
		"BurnAsset":              true,
		"UnlockAsset":            true,
		"refundFailedLockLegacy": true,
	}
	allowedArm := map[string]bool{
		"NewAssetLockManager": true,
	}

	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read bridge package dir: %v", err)
	}

	scan := newGmm8LaneScan()
	apiReferences := []string{} // file:line of lane refs in bridge_api.go

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		path := e.Name()
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}

		// The HTTP API surface must never touch the internal lane.
		if path == "bridge_api.go" {
			for i, line := range strings.Split(string(src), "\n") {
				if strings.Contains(line, "submitInternalLifecycleMessage") ||
					strings.Contains(line, "armInternalLifecycleLane") ||
					strings.Contains(line, "internalLifecycle") {
					apiReferences = append(apiReferences, fmt.Sprintf("%s:%d", path, i+1))
				}
			}
		}

		if strings.HasSuffix(path, "_test.go") {
			continue // production call graph only
		}
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		scan.scanFile(file, path)
	}

	submitCallers := scan.SubmitCallers
	armCallers := scan.ArmCallers
	flagAssignSites := scan.FlagAssignSites

	for caller, file := range submitCallers {
		if !allowedSubmit[caller] {
			t.Errorf("submitInternalLifecycleMessage called from %s (%s): not in the allowed lifecycle caller set %v",
				caller, file, allowedSubmit)
		}
	}
	if len(submitCallers) != len(allowedSubmit) {
		t.Errorf("expected exactly %d callers of submitInternalLifecycleMessage, found %d: %v",
			len(allowedSubmit), len(submitCallers), submitCallers)
	}
	for caller, file := range armCallers {
		if !allowedArm[caller] {
			t.Errorf("armInternalLifecycleLane called from %s (%s): only NewAssetLockManager may arm the lane", caller, file)
		}
	}
	// The lane flag may only be set by the submission pipeline itself; any
	// other assignment site (including package-level FuncLits) is a way to
	// forge the lane and must fail this guard.
	for caller, file := range flagAssignSites {
		if caller != "submitMessageWithLane" {
			t.Errorf("internalLifecycle flag assigned in %s (%s): only submitMessageWithLane may set the lane flag", caller, file)
		}
	}
	if len(flagAssignSites) != 1 {
		t.Errorf("expected exactly 1 internalLifecycle assignment site (submitMessageWithLane), found %d: %v",
			len(flagAssignSites), flagAssignSites)
	}
	// R2+R3 follow-up (P3): NO production site may construct the lane flag
	// through a composite literal — keyed or positional (guard scope and
	// elided-type boundary are documented on scanNode's CompositeLit case):
	//   &BridgeMessage{internalLifecycle: true}          (field init, R2)
	//   *msg = BridgeMessage{internalLifecycle: true}    (whole-struct overwrite, R2)
	//   BridgeMessage{v1, ..., vN, true}                 (positional, R3)
	if len(scan.FlagLitSites) != 0 {
		t.Errorf("internalLifecycle composite-literal constructions found (forge-the-lane vector):\n%v", scan.FlagLitSites)
	}
	if len(apiReferences) != 0 {
		t.Errorf("bridge_api.go must not reference the internal lifecycle lane; found:\n%s",
			strings.Join(apiReferences, "\n"))
	}
}

// TestGHSA_GMM8_ProcessMessageRejectsTamperedHandle covers the P2-1 R1
// follow-up: exported accessors return deep copies that preserve the lane
// flag, so an in-process caller can mutate a handle (Amount/Recipient/...)
// and call the exported ProcessMessage. The entry gate must re-fetch the
// stored original and reject any content divergence (fail-closed, counted,
// WARN-logged). The pristine handle still processes to EXECUTED.
func TestGHSA_GMM8_ProcessMessageRejectsTamperedHandle(t *testing.T) {
	ctx := context.Background()
	b, alm, _, _ := gmm8SetupBridge(t)
	insertLockedLock(alm, "lock-tampered-handle", "source-chain", "target-chain")

	if err := alm.MintAsset(ctx, "lock-tampered-handle"); err != nil {
		t.Fatalf("MintAsset failed: %v", err)
	}
	id := "lock-tampered-handle-mint"

	before := testutil.ToFloat64(b.metrics.InternalLifecycleMessagesTotal.WithLabelValues("mint", "rejected"))

	// Tampered handle: same flag, divergent amount.
	tampered := gmm8StoredMessage(t, b, id)
	tampered.Amount = "999999"
	err := b.ProcessMessage(ctx, tampered)
	after := testutil.ToFloat64(b.metrics.InternalLifecycleMessagesTotal.WithLabelValues("mint", "rejected"))

	if err == nil {
		t.Fatal("ProcessMessage must reject a mutated internal-lane handle")
	}
	if !strings.Contains(err.Error(), "content re-binding failed") {
		t.Fatalf("expected content re-binding rejection, got: %v", err)
	}
	if after-before != 1 {
		t.Fatalf("rejected metric delta = %v, want 1", after-before)
	}

	// The stored original is untouched: a pristine handle still executes.
	pristine := gmm8StoredMessage(t, b, id)
	if pristine.Amount != "1000" {
		t.Fatalf("stored original was mutated by the rejected call: %q", pristine.Amount)
	}
	if err := b.ProcessMessage(ctx, pristine); err != nil {
		t.Fatalf("pristine handle should still process: %v", err)
	}
	if got := gmm8StoredMessage(t, b, id); got.Status != MessageStatusExecuted {
		t.Fatalf("message should be EXECUTED after processing, got %s", got.Status)
	}
}

// TestGHSA_GMM8_VerifiedRetryWithFaithfulHandle is the positive control for
// the P2-1 VERIFIED-retry re-bind: a faithful handle (fresh deepCopy of the
// stored original) must still execute through processPendingBatch. The
// rejection branch of the retry re-bind is not deterministically reachable
// from outside the loop (the loop always fetches its own faithful handle);
// it mirrors the ProcessMessage entry gate covered by
// TestGHSA_GMM8_ProcessMessageRejectsTamperedHandle.
func TestGHSA_GMM8_VerifiedRetryWithFaithfulHandle(t *testing.T) {
	ctx := context.Background()
	b, alm, _, _ := gmm8SetupBridge(t)
	insertLockedLock(alm, "lock-retry-ctrl", "source-chain", "target-chain")

	if err := alm.MintAsset(ctx, "lock-retry-ctrl"); err != nil {
		t.Fatalf("MintAsset failed: %v", err)
	}
	id := "lock-retry-ctrl-mint"

	// Transition the stored message to VERIFIED (mirrors ProcessMessage's
	// PENDING -> VERIFIED bookkeeping) so the retry loop picks it up.
	msg := gmm8StoredMessage(t, b, id)
	b.mu.Lock()
	msg.Status = MessageStatusVerified
	if internalMsg, ok := b.messages[id]; ok {
		internalMsg.Status = MessageStatusVerified
	}
	delete(b.messagesByStatus[MessageStatusPending], id)
	if b.messagesByStatus[MessageStatusVerified] == nil {
		b.messagesByStatus[MessageStatusVerified] = make(map[string]bool)
	}
	b.messagesByStatus[MessageStatusVerified][id] = true
	b.mu.Unlock()

	sem := make(chan struct{}, MaxConcurrentProcessing)
	b.processPendingBatch(sem)

	// The retry loop executes in a goroutine — poll for the EXECUTED
	// transition instead of asserting synchronously.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if got := gmm8StoredMessage(t, b, id); got.Status == MessageStatusExecuted {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("VERIFIED message with a faithful handle should execute via the retry path, got %s", got.Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestGHSA_GMM8_PendingEvictionHookRunsAfterUnlock covers the P2-2 R1
// follow-up: the pending-eviction hook must fire AFTER evictOldMessages
// released q.mu (no ABBA window with the lifecycle methods' alm.mu -> q.mu
// order), and the evicted lock must be marked Failed by the real
// AssetLockManager hook.
func TestGHSA_GMM8_PendingEvictionHookRunsAfterUnlock(t *testing.T) {
	ctx := context.Background()
	b, alm, _, _ := gmm8SetupBridge(t)

	// Insert a PENDING lock whose message will be evicted as stale-PENDING.
	lock := &AssetLock{
		ID:           "lock-evicted",
		SourceChain:  "source-chain",
		TargetChain:  "target-chain",
		AssetType:    AssetTypeQRC20,
		TokenAddress: types.Address{0x11},
		Amount:       bigNewInt(1000),
		Owner:        types.Address{0xAA},
		Recipient:    types.Address{0xBB},
		Status:       LockStatusPending,
		LockTxHash:   "0xmocktxhash",
		CreatedAt:    time.Now().Unix(),
	}
	alm.mu.Lock()
	alm.locks[lock.ID] = lock
	alm.locksByOwner[lock.Owner] = append(alm.locksByOwner[lock.Owner], lock.ID)
	if alm.locksByStatus[LockStatusPending] == nil {
		alm.locksByStatus[LockStatusPending] = make(map[string]bool)
	}
	alm.locksByStatus[LockStatusPending][lock.ID] = true
	alm.mu.Unlock()

	// Insert a stale PENDING message directly into the bridge state.
	msg := &BridgeMessage{
		ID:            lock.ID,
		SourceChain:   "source-chain",
		TargetChain:   "target-chain",
		SourceAddress: types.Address{0xAA}.ToHexAddress(),
		TargetAddress: types.Address{0xBB}.ToHexAddress(),
		AssetType:     AssetTypeQRC20,
		AssetID:       types.Address{0x11}.ToHexAddress(),
		Amount:        "1000",
		MessageType:   MessageTypeAssetTransfer,
		Nonce:         950,
		Timestamp:     time.Now().Add(-2 * time.Hour).Unix(),
		Status:        MessageStatusPending,
	}
	b.mu.Lock()
	b.messages[msg.ID] = msg
	if b.messagesByStatus[MessageStatusPending] == nil {
		b.messagesByStatus[MessageStatusPending] = make(map[string]bool)
	}
	b.messagesByStatus[MessageStatusPending][msg.ID] = true
	if b.messagesBySourceChain[msg.SourceChain] == nil {
		b.messagesBySourceChain[msg.SourceChain] = make(map[string]bool)
	}
	b.messagesBySourceChain[msg.SourceChain][msg.ID] = true
	if b.messagesByTargetChain[msg.TargetChain] == nil {
		b.messagesByTargetChain[msg.TargetChain] = make(map[string]bool)
	}
	b.messagesByTargetChain[msg.TargetChain][msg.ID] = true
	b.mu.Unlock()

	// Wire the REAL hook. Inside the hook, q.mu must be free (TryLock
	// succeeds) — pre-fix, evictOldMessages invoked the hook while holding
	// q.mu and TryLock would fail.
	b.SetPendingEvictionHook(alm.HandlePendingMessageEviction)

	hookFired := make(chan string, 1)
	prev := b.pendingEvictionHook
	b.mu.Lock()
	b.pendingEvictionHook = func(messageID string) {
		if !b.mu.TryLock() {
			t.Error("eviction hook invoked while q.mu still held (ABBA window not fixed)")
		} else {
			b.mu.Unlock()
		}
		hookFired <- messageID
		prev(messageID)
	}
	b.mu.Unlock()

	// Force the stale-PENDING eviction branch: maxMessages == 0 is the
	// "no cap" sentinel that only guards SubmitMessage; in evictOldMessages
	// every cap check becomes "len(map) > 0", so our single stale-PENDING
	// message enters the eviction path.
	b.mu.Lock()
	b.maxMessages = 0
	b.mu.Unlock()
	b.evictOldMessages()

	select {
	case firedID := <-hookFired:
		if firedID != lock.ID {
			t.Fatalf("hook fired for %q, want %q", firedID, lock.ID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("eviction hook never fired")
	}

	// The message was evicted and the lock marked Failed by the real hook.
	if _, err := b.GetMessage(ctx, msg.ID); err == nil {
		t.Fatal("stale PENDING message should have been evicted")
	}
	got, ok := alm.GetLock(lock.ID)
	if !ok || got.Status != LockStatusFailed {
		t.Fatalf("lock should be Failed after pending-message eviction, got %+v (ok=%v)", got, ok)
	}
}

// TestGHSA_GMM8_RestartReloadsFlaglessAndFailsClosed covers the R1
// follow-up P3-3 (design-claimed, now tested): the lane flag is unexported
// and has no JSON tag, so a message persisted via SaveMessage and reloaded
// via LoadMessagesByStatus comes back WITHOUT the internalLifecycle flag;
// feeding it to ProcessMessage must fail closed at the external-lane gates
// (source BlockNumber == 0 → confirmation-depth rejection), never execute.
func TestGHSA_GMM8_RestartReloadsFlaglessAndFailsClosed(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "bridge-msgs.db")

	// Phase 1: submit an internal-lane message with a persistent store.
	cfg := DefaultBridgeConfig()
	cfg.ConfirmationsRequired = 0
	b := NewQuantumBridge(cfg).(*QuantumBridge)
	store, err := NewBoltMessageStore(dbPath)
	if err != nil {
		t.Fatalf("NewBoltMessageStore: %v", err)
	}
	b.SetStore(store)
	b.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}
	b.adapters["target-chain"] = &trackingAdapter{chainID: "target-chain"}
	alm := NewAssetLockManager(b, types.Address{})
	insertLockedLock(alm, "lock-restart", "source-chain", "target-chain")
	if err := alm.MintAsset(ctx, "lock-restart"); err != nil {
		t.Fatalf("MintAsset failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("store close: %v", err)
	}
	b.Stop(ctx)

	// Phase 2: reopen the store and reload — the flag must be gone.
	store2, err := NewBoltMessageStore(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = store2.Close() }()
	reloaded, err := store2.LoadMessagesByStatus(ctx, MessageStatusPending)
	if err != nil {
		t.Fatalf("LoadMessagesByStatus: %v", err)
	}
	var mint *BridgeMessage
	for _, m := range reloaded {
		if m.ID == "lock-restart-mint" {
			mint = m
		}
	}
	if mint == nil {
		t.Fatalf("mint message not found among %d reloaded PENDING messages", len(reloaded))
	}
	if mint.internalLifecycle {
		t.Fatal("reloaded message must NOT carry the internalLifecycle flag (unexported, not persisted)")
	}

	// Phase 3: feeding the flagless reloaded message to ProcessMessage must
	// fail closed at the external-lane confirmation-depth gate (no source
	// block number on a lifecycle message), never execute.
	cfg2 := DefaultBridgeConfig()
	cfg2.ConfirmationsRequired = 0
	b2 := NewQuantumBridge(cfg2).(*QuantumBridge)
	defer b2.Stop(ctx)
	b2.adapters["source-chain"] = &trackingAdapter{chainID: "source-chain"}
	b2.adapters["target-chain"] = &trackingAdapter{chainID: "target-chain"}

	if err := b2.ProcessMessage(ctx, mint); err == nil {
		t.Fatal("flagless reloaded lifecycle message must be rejected by ProcessMessage (fail-closed on restart)")
	} else if !strings.Contains(err.Error(), "no source block number") {
		t.Fatalf("expected confirmation-depth rejection, got: %v", err)
	}
}

// TestGHSA_GMM8_GuardCollectorCatchesLiteralForgeries is the self-test for
// the R2-follow-up collector: the two flag-forgery shapes the review proved
// MISSED by the earlier FuncDecl/LHS-only walk must now be CAUGHT when fed
// as hand-built AST samples, and benign look-alikes must stay NOT-CAUGHT.
// The samples live here (not in production files) because the guard
// excludes _test.go from its package scan — exercising the collector
// function directly is the only sound way to assert detection.
func TestGHSA_GMM8_GuardCollectorCatchesLiteralForgeries(t *testing.T) {
	samples := []struct {
		name       string
		code       string
		wantCaught bool
	}{
		{
			// Shape 1 (review P3): composite-literal field init.
			name: "field init &BridgeMessage{internalLifecycle: true}",
			code: `package p
var _ = &BridgeMessage{ID: "x", internalLifecycle: true}
`,
			wantCaught: true,
		},
		{
			// Shape 2 (review P3): whole-struct overwrite via composite
			// literal on the RHS of an assignment.
			name: "whole-struct *msg = BridgeMessage{internalLifecycle: true}",
			code: `package p
func f(msg *BridgeMessage) {
	*msg = BridgeMessage{ID: "x", internalLifecycle: true}
}
`,
			wantCaught: true,
		},
		{
			// Negative control: benign composite literal without the key.
			name: "benign composite literal",
			code: `package p
func f() {
	_ = BridgeMessage{ID: "x"}
}
`,
			wantCaught: false,
		},
		{
			// Negative control: selector assignment to a DIFFERENT field.
			name: "benign selector assignment to another field",
			code: `package p
func f(msg *BridgeMessage) {
	msg.ID = "x"
}
`,
			wantCaught: false,
		},
		{
			// Negative control: assignment to internalLifecycle on a
			// different receiver type is still a flag-shaped write — the
			// collector keys on the selector name only; it must be caught
			// (defense over precision).
			name: "selector assignment to internalLifecycle on any receiver",
			code: `package p
func f(m *other) {
	m.internalLifecycle = true
}
`,
			wantCaught: true,
		},
		{
			// R3 shape: POSITIONAL BridgeMessage literal — internalLifecycle
			// is the struct's last field, so a trailing positional value
			// sets it without any key. Syntax-only parse (no type-check)
			// is sufficient: the collector is purely syntactic.
			name: "positional literal, package level",
			code: `package p
var _ = BridgeMessage{"id", true}
`,
			wantCaught: true,
		},
		{
			// R3 shape via whole-struct overwrite with positional values.
			name: "positional literal, whole-struct overwrite",
			code: `package p
func f(msg *BridgeMessage) {
	*msg = BridgeMessage{"a", true}
}
`,
			wantCaught: true,
		},
		{
			// Declared boundary: elided-type literal inside a typed slice —
			// the inner CompositeLit has Type == nil and is NOT flagged at
			// the syntax level; runtime P2-1 re-binding is the backstop.
			name: "elided-type literal (declared boundary)",
			code: `package p
var _ = []*BridgeMessage{{"a", true}}
`,
			wantCaught: false,
		},
		{
			// Negative control: positional literal of a DIFFERENT type —
			// the positional rule is scoped to BridgeMessage-typed
			// literals only.
			name: "positional literal of another type",
			code: `package p
var _ = other{"a", "b"}
`,
			wantCaught: false,
		},
		{
			// R4 declared boundary: alias-indirect POSITIONAL literal —
			// `type BM = BridgeMessage` gives Type == Ident("BM"), which
			// escapes the BridgeMessage gate. Pinned NOT-CAUGHT to keep
			// the boundary declaration in sync with the implementation.
			name: "alias-indirect positional literal (declared boundary)",
			code: `package p
type BM = BridgeMessage
var _ = BM{"a", true}
`,
			wantCaught: false,
		},
		{
			// Boundary precision control: a KEYED literal through the same
			// alias is still CAUGHT — the key check is type-agnostic, so
			// the alias boundary applies to the positional shape only.
			name: "alias-indirect keyed literal (still caught)",
			code: `package p
type BM = BridgeMessage
var _ = BM{ID: "x", internalLifecycle: true}
`,
			wantCaught: true,
		},
	}

	for _, tc := range samples {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "sample.go", tc.code, 0)
			if err != nil {
				t.Fatalf("parse sample: %v", err)
			}
			scan := newGmm8LaneScan()
			scan.scanFile(file, "sample.go")
			caught := len(scan.FlagLitSites) > 0 || len(scan.FlagAssignSites) > 0
			if caught != tc.wantCaught {
				t.Fatalf("collector caught=%v, want %v (litSites=%v, assignSites=%v)",
					caught, tc.wantCaught, scan.FlagLitSites, scan.FlagAssignSites)
			}
		})
	}
}
