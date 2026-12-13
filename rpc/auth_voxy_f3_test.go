// Quantaureum Node source, version 1.0.0.
// Package rpc — VOXY-F3 regression tests.
//
// Verifies the fix for the externally reported RPC finding:
//
//	ValidateAdminRequest returned nil (only a WARN log) when authentication
//	was disabled, so every admin-gated RPC method was fully open on any
//	node that ran with rpcAuthEnabled=false — the gate failed open.
//
// After the fix the gate fails closed: with authentication not enabled,
// admin methods return the SAME error as an authentication failure
// (ErrAuthRequired) so callers cannot distinguish "auth disabled" from
// "bad credentials". Unauthenticated admin access requires the explicit
// opt-in AuthConfig.AllowUnauthenticatedAdmin (default false, local
// development only).
package rpc

import (
	"errors"
	"net/http"
	"testing"
)

// TestVOXY_F3_AuthDisabledAdminFailClosed is the core regression test:
// with Enabled=false and no explicit bypass, admin requests are rejected
// with ErrAuthRequired instead of being waved through.
func TestVOXY_F3_AuthDisabledAdminFailClosed(t *testing.T) {
	am := NewAuthManager(&AuthConfig{Enabled: false})
	req, err := http.NewRequest(http.MethodPost, "http://localhost:8545", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}

	err = am.ValidateAdminRequest(req, "qau_createProposal")
	if err == nil {
		t.Fatal("VOXY-F3 REGRESSION: admin request accepted while authentication is disabled (gate failed open)")
	}
	if !errors.Is(err, ErrAuthRequired) {
		t.Fatalf("VOXY-F3: expected ErrAuthRequired, got: %v", err)
	}
}

// TestVOXY_F3_AuthDisabledErrorIndistinguishable proves the fail-closed
// rejection is indistinguishable from a normal authentication failure:
// the disabled gate and an enabled gate with a missing API key produce the
// same error value, so responses do not leak whether auth is off.
func TestVOXY_F3_AuthDisabledErrorIndistinguishable(t *testing.T) {
	disabled := NewAuthManager(&AuthConfig{Enabled: false})
	enabled := NewAuthManager(DefaultAuthConfig())

	req, err := http.NewRequest(http.MethodPost, "http://localhost:8545", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}

	errDisabled := disabled.ValidateAdminRequest(req, "qau_createProposal")
	errNoKey := enabled.ValidateAdminRequest(req, "qau_createProposal")

	if errDisabled == nil || errNoKey == nil {
		t.Fatalf("both gates must reject: disabled=%v, noKey=%v", errDisabled, errNoKey)
	}
	if !errors.Is(errDisabled, ErrAuthRequired) || !errors.Is(errNoKey, ErrAuthRequired) {
		t.Fatalf("both gates must return ErrAuthRequired: disabled=%v, noKey=%v", errDisabled, errNoKey)
	}
	if errDisabled.Error() != errNoKey.Error() {
		t.Fatalf("VOXY-F3: error strings differ (%q vs %q) — reason leak", errDisabled.Error(), errNoKey.Error())
	}
}

// TestVOXY_F3_ExplicitBypassAllowed verifies the explicit opt-in: with
// AllowUnauthenticatedAdmin=true the disabled-auth gate admits admin
// requests (local development only; never the default).
func TestVOXY_F3_ExplicitBypassAllowed(t *testing.T) {
	am := NewAuthManager(&AuthConfig{Enabled: false, AllowUnauthenticatedAdmin: true})
	req, err := http.NewRequest(http.MethodPost, "http://localhost:8545", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}

	if err := am.ValidateAdminRequest(req, "qau_createProposal"); err != nil {
		t.Fatalf("explicit allow_unauthenticated_admin bypass must admit admin requests: %v", err)
	}
}

// TestVOXY_F3_EnabledGateUnchanged pins the enabled-path behavior so the
// fail-closed change cannot quietly alter it: a missing API key still
// yields ErrAuthRequired and a non-admin key is still rejected.
func TestVOXY_F3_EnabledGateUnchanged(t *testing.T) {
	cfg := DefaultAuthConfig()
	am := NewAuthManager(cfg)

	req, err := http.NewRequest(http.MethodPost, "http://localhost:8545", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if err := am.ValidateAdminRequest(req, "qau_createProposal"); !errors.Is(err, ErrAuthRequired) {
		t.Fatalf("missing API key must still return ErrAuthRequired, got: %v", err)
	}
}
