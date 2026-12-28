package main

import (
	"strings"
	"testing"
)

// Regression test for qau/tooling/tss-dkg-seed-argv-exposure
// (fresh-2026-12-16 run-22): the deterministic DKG seed must never be taken
// from argv; the seed is supplied through QAU_TSS_DKG_SEED_HEX instead.
func TestRun22_SeedHexArgumentRejected(t *testing.T) {
	err := runCLI([]string{"-seed-hex", strings.Repeat("ab", 32), "-dry-run"})
	if err == nil {
		t.Fatal("-seed-hex on argv was accepted")
	}
	if !strings.Contains(err.Error(), "QAU_TSS_DKG_SEED_HEX") {
		t.Fatalf("error must point at QAU_TSS_DKG_SEED_HEX, got: %v", err)
	}
}

func TestRun22_SeedEnvGateMessage(t *testing.T) {
	withEnv(t, "QAU_ALLOW_TRUSTED_DEALER_CEREMONY", "")
	outDir := t.TempDir()
	// run() receives the seed value, but main() now sources it from
	// QAU_TSS_DKG_SEED_HEX; the env acknowledgement gate must still hold.
	err := run(2, 3, outDir, "group_public_key.bin", "long-enough-password-here", strings.Repeat("ab", 32), true)
	if err == nil {
		t.Fatal("seeded DKG accepted without QAU_ALLOW_TRUSTED_DEALER_CEREMONY=1")
	}
	if !strings.Contains(err.Error(), "QAU_TSS_DKG_SEED_HEX") {
		t.Fatalf("gate error should name QAU_TSS_DKG_SEED_HEX, got: %v", err)
	}
}
