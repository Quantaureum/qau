// Quantaureum Node source, version 1.0.0.
package main

import "testing"

func TestRequirePlaintextExportOptIn(t *testing.T) {
	t.Setenv("QAU_NETWORK", "devnet")
	t.Setenv(plaintextExportOptInEnv, "")
	if err := requirePlaintextExportOptIn(); err == nil {
		t.Fatal("expected refusal without opt-in on devnet")
	}

	t.Setenv("QAU_NETWORK", "")
	if err := requirePlaintextExportOptIn(); err == nil {
		t.Fatal("expected refusal when network is undeclared (fail-closed mainnet)")
	}

	t.Setenv(plaintextExportOptInEnv, "1")
	if err := requirePlaintextExportOptIn(); err != nil {
		t.Fatalf("explicit opt-in must be accepted: %v", err)
	}
}
