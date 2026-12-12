// Quantaureum Node source, version 1.0.0.
// Package node — startup policy check for the unauthenticated-admin RPC
// bypass (VOXY-F3).
package node

import (
	"fmt"

	"github.com/quantaureum/qau/params"
)

// validateAdminBypassPolicy refuses allowUnauthenticatedAdmin=true on
// production networks. VOXY-F3 (2026-12-12): with RPC authentication
// disabled the admin gate fails closed unless this development-only opt-in
// is set; on mainnet (or any network params.IsProduction classifies as
// production, including QAU_PRODUCTION=1) the option MUST never arm, so a
// misconfigured production node refuses to start instead of exposing
// admin-gated methods. Returns nil when the option is unset or the network
// is a devnet/testnet.
func validateAdminBypassPolicy(allowUnauthenticatedAdmin bool, chainID uint64) error {
	if !allowUnauthenticatedAdmin {
		return nil
	}
	if params.IsProduction(chainID) {
		return fmt.Errorf("allowUnauthenticatedAdmin=true is forbidden on production networks (chainID=%d): unauthenticated admin RPC access is a development-only option", chainID)
	}
	return nil
}
