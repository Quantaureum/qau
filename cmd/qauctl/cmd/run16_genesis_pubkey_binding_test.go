package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encoding/hex"
	"github.com/quantaureum/qau/crypto"
)

// Regression test for
// qau/qauctl-genesis:embedded-pubkey-not-bound-to-private-key
// (fresh-2026-12-16 run-16): genesis generation must reject a key file whose
// embedded public key does not match the private key.
func TestRun16GenesisRejectsUnboundEmbeddedPublicKey(t *testing.T) {
	kp1, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair 1: %v", err)
	}
	kp2, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair 2: %v", err)
	}
	privHex := hex.EncodeToString(kp1.Private.Bytes())
	pub1Hex := hex.EncodeToString(kp1.Public.Bytes())
	pub2Hex := hex.EncodeToString(kp2.Public.Bytes())

	// Matching embedded key is accepted and matches the derived key.
	good := writeKeyFile(t, "dilithium3:"+privHex+":"+pub1Hex)
	got, err := readPublicKeyFromKeyFile(good)
	if err != nil {
		t.Fatalf("readPublicKeyFromKeyFile(matching): %v", err)
	}
	if got != pub1Hex {
		t.Fatalf("matching public key = %s, want %s", got, pub1Hex)
	}

	// Mismatched embedded key must be rejected by both the extractor and
	// genesis generation.
	bad := writeKeyFile(t, "dilithium3:"+privHex+":"+pub2Hex)
	if _, err := readPublicKeyFromKeyFile(bad); err == nil {
		t.Fatal("readPublicKeyFromKeyFile accepted an embedded public key not bound to the private key")
	}
	out := filepath.Join(t.TempDir(), "genesis.json")
	err = generateGenesis(bad, "", out, 1668, 1668, "100", 100, 1000000, 1700000000)
	if err == nil {
		t.Fatal("generateGenesis accepted a validator key file with a mismatched embedded public key")
	}
	if !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Fatal("genesis file was written despite the key binding failure")
	}
}
