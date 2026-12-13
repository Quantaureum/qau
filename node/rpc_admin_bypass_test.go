// Quantaureum Node source, version 1.0.0.
// Package node — VOXY-F3 regression tests for the unauthenticated-admin
// bypass policy check.
package node

import (
	"strings"
	"testing"

	"github.com/quantaureum/qau/params"
)

// TestVOXY_F3_AdminBypassForbiddenOnMainnet verifies the production guard:
// a mainnet-configured node must refuse to start with
// allowUnauthenticatedAdmin=true (fail-closed, not warn-only).
func TestVOXY_F3_AdminBypassForbiddenOnMainnet(t *testing.T) {
	err := validateAdminBypassPolicy(true, params.MainnetChainID)
	if err == nil {
		t.Fatal("VOXY-F3 REGRESSION: allowUnauthenticatedAdmin accepted on mainnet (must refuse to start)")
	}
	if !strings.Contains(err.Error(), "forbidden on production networks") {
		t.Fatalf("unexpected error text: %v", err)
	}
}

// TestVOXY_F3_AdminBypassForbiddenWhenProductionEnv pins the env-var path:
// QAU_PRODUCTION=1 marks ANY network production, so the bypass is refused
// even on a devnet chain ID.
func TestVOXY_F3_AdminBypassForbiddenWhenProductionEnv(t *testing.T) {
	t.Setenv("QAU_PRODUCTION", "1")
	err := validateAdminBypassPolicy(true, params.DevnetChainID)
	if err == nil {
		t.Fatal("VOXY-F3 REGRESSION: allowUnauthenticatedAdmin accepted while QAU_PRODUCTION=1")
	}
}

// TestVOXY_F3_AdminBypassAllowedOnDevnet verifies the legitimate use case:
// a devnet node (not production) may arm the explicit bypass, and an unset
// option is always fine.
func TestVOXY_F3_AdminBypassAllowedOnDevnet(t *testing.T) {
	if err := validateAdminBypassPolicy(true, params.DevnetChainID); err != nil {
		t.Fatalf("devnet bypass must be allowed: %v", err)
	}
	if err := validateAdminBypassPolicy(false, params.MainnetChainID); err != nil {
		t.Fatalf("unset option must never trip the guard: %v", err)
	}
}
