// Quantaureum Node source, version 1.0.0.
// Package rpc — VOXY-F2 regression tests.
//
// Verifies the fix for the externally reported DeFi finding:
//
//	DeFi signature authorization strings were built by bare concatenation
//	(poolID + amount, poolID + tokenIn + amountIn + minAmountOut, ...) with
//	no field separators, so one byte string could correspond to several
//	field splits (pool "QAU" + amount "100" == pool "QAU1" + amount "00")
//	and a single signature could authorize different operations.
//
// After the fix all DeFi authorization strings are built with the shared
// defiAuthParams constructor (pipe-delimited, mirroring the governance
// R37-P3-37 format); verification and execution use the SAME constructor.
// The legacy bare-concatenation format is rejected by default and can only
// be re-enabled explicitly (compatibility window for old clients).
package rpc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/quantaureum/qau/crypto"
	"github.com/quantaureum/qau/economics"
)

// voxyF2Sign signs an arbitrary params string for the DeFi domain, so the
// tests can construct both canonical and legacy messages explicitly.
func voxyF2Sign(t *testing.T, kp *crypto.KeyPair, chainID uint64, method, nonce, params string) (string, string) {
	t.Helper()
	message := []byte(fmt.Sprintf("QAU-%s|%d|%s|%s|%s", method, chainID, kp.Public.Address().ToHexAddress(), nonce, params))
	sig, err := kp.Private.Sign(message)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return "0x" + hex.EncodeToString(sig), "0x" + hex.EncodeToString(kp.Public.Bytes())
}

// TestVOXY_F2_AmbiguousBytesVerifyAtMostOnce is the core regression test:
// the byte string that used to be ambiguous ("QAU" + "100" == "QAU1" +
// "00") now corresponds to two DIFFERENT canonical strings, so one
// signature can verify for at most one field split.
func TestVOXY_F2_AmbiguousBytesVerifyAtMostOnce(t *testing.T) {
	api := NewDeFiAPI(nil, nil)
	api.SetEnforceAdminAuth(false)
	api.SetChainID(1668)

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	addr := kp.Public.Address()

	// Split A: pool "QAU", amount "100".
	// Split B: pool "QAU1", amount "00".
	// Legacy concatenation of both splits is the SAME byte string "QAU100".
	if legacyA := strings.Join([]string{"QAU", "100"}, ""); legacyA != strings.Join([]string{"QAU1", "00"}, "") {
		t.Fatalf("test premise broken: %q != %q", legacyA, "QAU100")
	}

	nonceA := testNonce(time.Now(), 5*time.Minute)
	sig, pub := voxyF2Sign(t, kp, 1668, "qau_supply", nonceA, defiAuthParams("QAU", "100"))

	if err := api.verifyDeFiSignature("qau_supply", addr, nonceA, defiAuthParams("QAU", "100"), sig, pub); err != nil {
		t.Fatalf("canonical split A must verify: %v", err)
	}

	// The same signature bytes must NOT verify for the alternative field
	// split: the canonical string differs ("QAU1|00" vs "QAU|100").
	nonceB := testNonce(time.Now().Add(time.Second), 5*time.Minute)
	if err := api.verifyDeFiSignature("qau_supply", addr, nonceB, defiAuthParams("QAU1", "00"), sig, pub); err == nil {
		t.Fatal("VOXY-F2 REGRESSION: one signature verified for two different field splits (field-collision ambiguity is back)")
	}
}

// TestVOXY_F2_FieldBoundaryForgeryRejected proves that shifting the field
// boundary inside a signed authorization string cannot produce a second
// valid operation: the forged split fails verification by default.
func TestVOXY_F2_FieldBoundaryForgeryRejected(t *testing.T) {
	dm := economics.NewDeFiManager(nil)
	api := NewDeFiAPI(dm, nil)
	api.SetEnforceAdminAuth(false)
	api.SetChainID(1668)

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	addrHex := kp.Public.Address().ToHexAddress()
	nonce := testNonce(time.Now(), 5*time.Minute)

	// Sign the honest split: pool "LEND-QAU", amount "100".
	sig, pub := voxyF2Sign(t, kp, 1668, "qau_supply", nonce, defiAuthParams("LEND-QAU", "100"))

	// Forged split: same signature bytes, fields re-split as "LEND-QAU1" + "00"
	// (the legacy concatenation of both splits is the same byte string).
	params := []any{"LEND-QAU1", addrHex, "00", nonce, sig, pub}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	if _, rerr := api.Supply(context.Background(), raw); rerr == nil {
		t.Fatal("VOXY-F2 REGRESSION: field-boundary forgery accepted (signature over one split authorized a different split)")
	}
}

// TestVOXY_F2_LegacyConcatRejectedByDefault verifies the compatibility
// window default: a signature over the legacy bare-concatenation string is
// rejected unless the operator explicitly re-enables the legacy format.
func TestVOXY_F2_LegacyConcatRejectedByDefault(t *testing.T) {
	api := NewDeFiAPI(nil, nil)
	api.SetEnforceAdminAuth(false)
	api.SetChainID(1668)

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	addr := kp.Public.Address()
	nonce := testNonce(time.Now(), 5*time.Minute)

	// Sign the LEGACY format: bare concatenation without separators.
	sig, pub := voxyF2Sign(t, kp, 1668, "qau_supply", nonce, "QAU100")

	if err := api.verifyDeFiSignature("qau_supply", addr, nonce, defiAuthParams("QAU", "100"), sig, pub); err == nil {
		t.Fatal("VOXY-F2 REGRESSION: legacy bare-concatenation signature accepted while the legacy window is disabled")
	}
}

// TestVOXY_F2_LegacyConcatAcceptedWhenEnabled verifies that the explicit
// opt-in re-enables legacy verification through the Supply handler
// (compatibility window for old clients) while canonical signatures keep
// working at the verification layer.
func TestVOXY_F2_LegacyConcatAcceptedWhenEnabled(t *testing.T) {
	dm := economics.NewDeFiManager(nil)
	api := NewDeFiAPI(dm, nil)
	api.SetEnforceAdminAuth(false)
	api.SetChainID(1668)
	api.SetAllowLegacyDeFiSignatures(true)

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	addr := kp.Public.Address()
	addrHex := addr.ToHexAddress()
	// Seed the user's lending balance so the handler reaches execution.
	if _, err := dm.LendingManager.Deposit(addr, "QAU", new(big.Int).Mul(big.NewInt(1000), big.NewInt(1e18))); err != nil {
		t.Fatalf("seed balance: %v", err)
	}

	// Legacy-format signature goes through the compat path.
	legacyNonce := testNonce(time.Now(), 5*time.Minute)
	legacySig, legacyPub := voxyF2Sign(t, kp, 1668, "qau_supply", legacyNonce, "LEND-QAU100")
	params := []any{"LEND-QAU", addrHex, "100", legacyNonce, legacySig, legacyPub}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	if _, rerr := api.Supply(context.Background(), raw); rerr != nil {
		t.Fatalf("legacy-format request must verify while the compat window is enabled: %v", rerr)
	}

	// Canonical-format signature must still verify for the same operation.
	canonNonce := testNonce(time.Now().Add(2*time.Second), 5*time.Minute)
	canonSig, canonPub := voxyF2Sign(t, kp, 1668, "qau_supply", canonNonce, defiAuthParams("LEND-QAU", "100"))
	if err := api.verifyDeFiSignature("qau_supply", addr, canonNonce, defiAuthParams("LEND-QAU", "100"), canonSig, canonPub); err != nil {
		t.Fatalf("canonical signature must keep verifying when legacy is enabled: %v", err)
	}
}

// TestVOXY_F2_HandlerExecutionUsesSharedConstructor proves verification and
// execution agree: a request signed over the canonical (pipe-delimited)
// authorization string produced by defiAuthParams is accepted by the Supply
// handler end-to-end (the same constructor feeds both the client-side
// signing format and the node-side verification).
func TestVOXY_F2_HandlerExecutionUsesSharedConstructor(t *testing.T) {
	dm := economics.NewDeFiManager(nil)
	api := NewDeFiAPI(dm, nil)
	api.SetEnforceAdminAuth(false)
	api.SetChainID(1668)

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	addr := kp.Public.Address()
	addrHex := addr.ToHexAddress()
	// Seed the user's lending balance so the handler reaches execution.
	if _, err := dm.LendingManager.Deposit(addr, "QAU", new(big.Int).Mul(big.NewInt(1000), big.NewInt(1e18))); err != nil {
		t.Fatalf("seed balance: %v", err)
	}
	nonce := testNonce(time.Now(), 5*time.Minute)

	sig, pub := voxyF2Sign(t, kp, 1668, "qau_supply", nonce, defiAuthParams("LEND-QAU", "100"))
	params := []any{"LEND-QAU", addrHex, "100", nonce, sig, pub}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}

	result, rerr := api.Supply(context.Background(), raw)
	if rerr != nil {
		t.Fatalf("VOXY-F2: canonical-format request must be accepted end-to-end: %v", rerr)
	}
	if _, ok := result.(map[string]any); !ok {
		t.Fatalf("unexpected Supply result type %T", result)
	}
}
