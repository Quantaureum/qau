// Quantaureum Node source, version 1.0.0.
package main

import "testing"

// Regression test for fresh-2026-12-16 run-08 r8-qau-b
// (node/cmd-mnemonic2key-plaintext-export-gate): mnemonic2key must enforce the
// shared fail-closed mainnet gate and the explicit plaintext export opt-in
// before deriving or printing raw key material.
func TestRun08Mnemonic2KeyPlaintextExportGate(t *testing.T) {
	clearEnv := func(t *testing.T) {
		for _, k := range []string{
			"QAU_PRODUCTION", "QAU_CHAIN_ID", "QAU_NETWORK_ID",
			"QAU_NETWORK", "QAU_ALLOW_PLAINTEXT_KEY_EXPORT",
		} {
			t.Setenv(k, "")
		}
	}

	t.Run("undeclared network is treated as mainnet and refuses", func(t *testing.T) {
		clearEnv(t)
		if err := requirePlaintextExportOptIn(); err == nil {
			t.Fatal("plaintext export allowed on an undeclared (mainnet-default) network")
		}
	})

	t.Run("explicit mainnet without opt-in refuses", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("QAU_NETWORK", "mainnet")
		if err := requirePlaintextExportOptIn(); err == nil {
			t.Fatal("plaintext export allowed on mainnet without opt-in")
		}
	})

	t.Run("non-mainnet without opt-in refuses", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("QAU_NETWORK", "testnet")
		if err := requirePlaintextExportOptIn(); err == nil {
			t.Fatal("plaintext export allowed without explicit opt-in")
		}
	})

	t.Run("non-mainnet with opt-in is allowed", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("QAU_NETWORK", "testnet")
		t.Setenv("QAU_ALLOW_PLAINTEXT_KEY_EXPORT", "1")
		if err := requirePlaintextExportOptIn(); err != nil {
			t.Fatalf("plaintext export refused on testnet with opt-in: %v", err)
		}
	})
}
