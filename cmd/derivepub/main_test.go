// Quantaureum Node source, version 1.0.0.
package main

import (
	"strings"
	"testing"
)

// Regression test for
// qau/cmd-plaintext-key-export-gate-bypassed-keyderive-derivepub
// (fresh-2026-12-16 run-05): derivepub prints a full private key and must be
// gated by the shared fail-closed mainnet plaintext-export gate.
func TestDerivepubPlaintextExportGate(t *testing.T) {
	t.Setenv("QAU_NETWORK", "")
	t.Setenv("QAU_CHAIN_ID", "")
	t.Setenv("QAU_NETWORK_ID", "")
	t.Setenv("QAU_PRODUCTION", "")
	t.Setenv(plaintextExportOptInEnv, "")

	err := requirePlaintextExportOptIn()
	if err == nil {
		t.Fatal("derivepub must refuse to print a private key without an explicit opt-in")
	}
	if !strings.Contains(err.Error(), plaintextExportOptInEnv) {
		t.Fatalf("error must name the opt-in variable, got: %v", err)
	}

	t.Setenv(plaintextExportOptInEnv, "1")
	err = requirePlaintextExportOptIn()
	if err == nil {
		t.Fatal("derivepub must refuse an undeclared network (fail-closed mainnet) even with opt-in")
	}

	t.Setenv("QAU_NETWORK", "devnet")
	if err := requirePlaintextExportOptIn(); err != nil {
		t.Fatalf("devnet with explicit opt-in must be allowed: %v", err)
	}
}
